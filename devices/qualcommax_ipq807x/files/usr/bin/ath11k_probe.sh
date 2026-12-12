#!/bin/sh
# ath11k soft-lockup probe — read-only time-series sampler for AX3600.
# Goal: capture the metric evolution BEFORE the EAPOL/4-way handshake soft-lockup
# so we can identify the stable trigger condition. Never changes driver state.
#
# Log: /overlay/log/ath11k_probe.log (PERSISTENT across watchdog reboot).
#     Each line = one 30s sample. On reboot a new "BOOT" marker line is written
#     (detect via uptime reset), so pre-crash samples survive in the same file.
# Cron: */1 * * * * /usr/bin/ath11k_probe.sh  (script self-gates to 30s via stamp)
# Rotate: keep last ~2000 lines.
#
# v4: added DMA/coherent + vmalloc unpurged + slab-full-gap accounting to pin the
#     ~110MB SUnreclaim gap that the partial-only slab estimate cannot see.

LOG=/overlay/log/ath11k_probe.log
MAXLINES=2400
STATE=/tmp/ath11k_probe_state
mkdir -p "$(dirname "$LOG")"
mkdir -p "$STATE"

# self-gate: at most once per 25s (cron is per-minute; also support 30s double-run)
now=$(date +%s)
last=$(cat "$STATE/last" 2>/dev/null || echo 0)
case "$last" in ''|*[!0-9]*) last=0 ;; esac
[ $((now - last)) -ge 25 ] || exit 0
echo "$now" > "$STATE/last"

up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)

# Boot detection: if uptime dropped vs last sample, router rebooted (likely watchdog).
prev_up=$(cat "$STATE/prev_up" 2>/dev/null || echo 0)
case "$prev_up" in ''|*[!0-9]*) prev_up=0 ;; esac
boot_mark=""
[ "$up" -lt "$prev_up" ] && boot_mark="BOOT_REBOOT(prev_up=${prev_up}s)"
echo "$up" > "$STATE/prev_up"

ts=$(date '+%m-%d %H:%M:%S')

# CE interrupts (sum all ce* lines, per-CPU col2) — ath11k copy-engine IRQ volume
ce=$(awk '/ ce[0-9]+$/{s+=$2} END{print s+0}' /proc/interrupts 2>/dev/null)
# CE delta since last sample (activity rate, resets on reboot)
prev_ce=$(cat "$STATE/prev_ce" 2>/dev/null || echo 0)
case "$prev_ce" in ''|*[!0-9]*) prev_ce=0 ;; esac
ce_delta=$((ce - prev_ce)); [ "$ce_delta" -lt 0 ] && ce_delta=0
echo "$ce" > "$STATE/prev_ce"

# Counts over a sliding recent window from logread ring buffer (all available history).
assoc=$(logread 2>/dev/null | grep -c 'associated (aid')
eapol=$(logread 2>/dev/null | grep -c 'EAPOL-4WAY-HS-COMPLETED')
deauth=$(logread 2>/dev/null | grep -c 'deauthenticated')
fourfail=$(logread 2>/dev/null | grep -cE '4-way handshake.*fail|EAPOL.*timeout|EAPOL.*retransmit')

# Currently associated (iwinfo) vs authorized (ubus) per AP.
a1=$(iwinfo phy1-ap0 assoclist 2>/dev/null | grep -c SIGNAL)
a2=$(iwinfo phy2-ap0 assoclist 2>/dev/null | grep -c SIGNAL)
u1=$(ubus call hostapd.phy1-ap0 get_clients 2>/dev/null | grep -c '"authorized": true')
u2=$(ubus call hostapd.phy2-ap0 get_clients 2>/dev/null | grep -c '"authorized": true')

# Memory + conntrack
avail=$(awk '/MemAvailable/{print $2}' /proc/meminfo 2>/dev/null)
sunrec=$(awk '/SUnreclaim/{print $2}' /proc/meminfo 2>/dev/null)
slab=$(awk '/^Slab:/{print $2}' /proc/meminfo 2>/dev/null)
anon=$(awk '/AnonPages/{print $2}' /proc/meminfo 2>/dev/null)
cached=$(awk '/^Cached:/{print $2}' /proc/meminfo 2>/dev/null)
vused=$(awk '/VmallocUsed/{print $2}' /proc/meminfo 2>/dev/null)
ct=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)

# Key ath11k/RX slab object counts — the leak fingerprint.
slab_obj() {  # $1=cache name -> active objects count
  local d="/sys/kernel/slab/$1"
  local ops cs op
  ops=$(cat "$d/objs_per_slab" 2>/dev/null); cs=$(cat "$d/cpu_slabs" 2>/dev/null); op=$(cat "$d/objects_partial" 2>/dev/null)
  case "$ops$cs$op" in ''|*[!0-9]*) echo 0 ;; *) echo $((cs * ops + op)) ;; esac
}
skbh=$(slab_obj skbuff_head_cache)
skbd=$(slab_obj skb_data_cache)
k4k=$(slab_obj kmalloc-4k)
k8k=$(slab_obj kmalloc-8k)

# ---- v4 additions: DMA/coherent + vmalloc unpurged + slab-full-gap ----
# dma-coherent: sum of vmalloc area sizes with the "dma-coherent" flag (kB).
dc_kb=$(awk '$0 ~ /dma-coherent/ {b+=$2} END{printf "%d", b/1024}' /proc/vmallocinfo 2>/dev/null)
# unpurged: vunmap'd-but-not-yet-purged vmareas; growth = vmalloc free latency.
unp_kb=$(awk '$0 ~ /unpurged/ {b+=$2} END{printf "%d", b/1024}' /proc/vmallocinfo 2>/dev/null)
unp_n=$(awk '$0 ~ /unpurged/ {n++} END{printf "%d", n+0}' /proc/vmallocinfo 2>/dev/null)
# slab-full-gap: Slab total minus sum of all caches' partial estimate. The gap
# is memory in FULL slabs (sysfs does not export their object count) — the place
# a sustained leak hides. Big/jumping gap => full-slab accumulation.
slab_partial_sum=0
for d in /sys/kernel/slab/*; do
  sz=$(cat "$d/object_size" 2>/dev/null)
  ops=$(cat "$d/objs_per_slab" 2>/dev/null); cs=$(cat "$d/cpu_slabs" 2>/dev/null); op=$(cat "$d/objects_partial" 2>/dev/null)
  case "$sz$ops$cs$op" in ''|*[!0-9]*) continue ;; esac
  slab_partial_sum=$((slab_partial_sum + sz * (cs * ops + op)))
done 2>/dev/null
slab_partial_kb=$((slab_partial_sum / 1024))
slab_full_gap=$((slab - slab_partial_kb)); [ "$slab_full_gap" -lt 0 ] && slab_full_gap=0

# Key process RSS (kB)
r_ua3f=0; r_py=0; r_hostapd=0
for d in /proc/[0-9]*; do
  nm=$(cat "$d/comm" 2>/dev/null)
  v=$(awk '/^VmRSS:/{print $2}' "$d/status" 2>/dev/null || echo 0)
  case "$nm" in
    ua3f) r_ua3f=$((r_ua3f + v)) ;;
    python3) r_py=$((r_py + v)) ;;
    hostapd) r_hostapd=$((r_hostapd + v)) ;;
  esac
done

# watchdog storm state
hs=$(tail -1 /tmp/hs_watchdog.log 2>/dev/null | tr -d '\n')

printf '%s up=%ss ce=%s ce_d=%s assoc=%s eapol=%s deauth=%s 4fail=%s assocAP=%s/%s authAP=%s/%s avail=%skB sunrec=%skB slab=%skB anon=%skB cached=%skB slabobj[skbh=%s skbd=%s k4k=%s k8k=%s] dma[coh=%skB unp=%skB/%s vused=%skB slabGap=%skB partSum=%skB] rss[ua3f=%s py=%s hostapd=%s] ct=%s %s hs[%s]\n' \
  "$ts" "$up" "$ce" "$ce_delta" "$assoc" "$eapol" "$deauth" "$fourfail" \
  "$a1" "$a2" "$u1" "$u2" "$avail" "$sunrec" "$slab" "$anon" "$cached" \
  "$skbh" "$skbd" "$k4k" "$k8k" "$dc_kb" "$unp_kb" "$unp_n" "$vused" "$slab_full_gap" "$slab_partial_kb" \
  "$r_ua3f" "$r_py" "$r_hostapd" "$ct" "$boot_mark" "$hs" >> "$LOG"

# rotate
L=$(wc -l < "$LOG" 2>/dev/null || echo 0)
if [ "$L" -gt "$MAXLINES" ]; then
  tail -1200 "$LOG" > "$LOG.rot" && mv "$LOG.rot" "$LOG"
fi
exit 0
