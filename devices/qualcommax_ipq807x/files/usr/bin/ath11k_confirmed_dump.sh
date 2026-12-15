#!/bin/sh
# CONFIRMED-event crash dump for ath11k soft-lockup.
# Called SYNCHRONOUSLY from wifi_hs_watchdog.sh right after it writes
# "CONFIRMED" and BEFORE the 1s sleep + reboot -- that is the only reliable
# window to capture driver state. All output goes to the PERSISTENT /overlay.
# Never blocks long (bounded timeouts); never changes driver state.
#
# v2: added DMA/coherent + vmalloc classification + slab-full-gap accounting.

DUMP=/overlay/log/ath11k_confirmed_dumps.log
STATE=/tmp/ath11k_probe_state
mkdir -p "$(dirname "$DUMP")" "$STATE"

TS=$(date '+%F %T')
UP=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
GUARD="$STATE/confirmed_dumped"
[ -f "$GUARD" ] && exit 0
echo 1 > "$GUARD"

{
echo "================================================================"
echo "=== ATH11K CONFIRMED SOFT-LOCKUP DUMP @ $TS (uptime=${UP}s) ==="
echo "================================================================"

echo "--- [1] MEMINFO (full) ---"
cat /proc/meminfo 2>/dev/null

echo "--- [2] SLAB memory top (estimated bytes = object_size * (cpu_slabs*objs_per_slab + objects_partial)) ---"
for d in /sys/kernel/slab/*; do
  sz=$(cat "$d/object_size" 2>/dev/null)
  ops=$(cat "$d/objs_per_slab" 2>/dev/null)
  cs=$(cat "$d/cpu_slabs" 2>/dev/null)
  op=$(cat "$d/objects_partial" 2>/dev/null)
  [ -n "$sz" ] && [ -n "$ops" ] && [ -n "$cs" ] && [ -n "$op" ] || continue
  objs=$((cs * ops + op))
  echo "$((sz * objs)) $(basename "$d") objsz=$sz objs=$objs cpu_slabs=$cs partial=$op"
done 2>/dev/null | sort -rn | head -35

echo "--- [2b] SLAB cache DETAIL (all caches: objs/cpu_slabs/partial/slabs_cpu_partial/dma) — top 60 by cpu_slabs ---"
for d in /sys/kernel/slab/*; do
  nm=$(basename "$d")
  sz=$(cat "$d/object_size" 2>/dev/null)
  ops=$(cat "$d/objs_per_slab" 2>/dev/null)
  cs=$(cat "$d/cpu_slabs" 2>/dev/null)
  op=$(cat "$d/objects_partial" 2>/dev/null)
  scp=$(cat "$d/slabs_cpu_partial" 2>/dev/null)
  dma=$(cat "$d/cache_dma" 2>/dev/null)
  case "$sz$ops$cs$op" in ''|*[!0-9]*) continue ;; esac
  echo "$cs $nm objsz=$sz ops=$ops cpu_slabs=$cs partial=$op scp=$scp dma=$dma"
done 2>/dev/null | sort -rn | head -60

echo "--- [2c] SLAB FULL-GAP accounting ---"
slab_kb=$(awk '/^Slab:/{print $2}' /proc/meminfo 2>/dev/null)
srec_kb=$(awk '/SReclaimable/{print $2}' /proc/meminfo 2>/dev/null)
sunrec_kb=$(awk '/SUnreclaim/{print $2}' /proc/meminfo 2>/dev/null)
ps_sum=0
for d in /sys/kernel/slab/*; do
  sz=$(cat "$d/object_size" 2>/dev/null); ops=$(cat "$d/objs_per_slab" 2>/dev/null)
  cs=$(cat "$d/cpu_slabs" 2>/dev/null); op=$(cat "$d/objects_partial" 2>/dev/null)
  case "$sz$ops$cs$op" in ''|*[!0-9]*) continue ;; esac
  ps_sum=$((ps_sum + sz * (cs*ops + op)))
done 2>/dev/null
echo "Slab=${slab_kb}kB SReclaimable=${srec_kb}kB SUnreclaim=${sunrec_kb}kB"
echo "partial_estimate_sum=$((ps_sum/1024))kB full_slab_gap=$((slab_kb - ps_sum/1024))kB"

echo "--- [3] PROCESS RSS (sorted) ---"
for d in /proc/[0-9]*; do
  r=$(awk '/^VmRSS:/{print $2}' "$d/status" 2>/dev/null)
  n=$(cat "$d/comm" 2>/dev/null)
  [ -n "$r" ] && [ "$r" -gt 0 ] && echo "$r $n pid=$(basename "$d")"
done 2>/dev/null | sort -rn | head -20

echo "--- [4] ATH11K fw_stats (both PHY) ---"
for p in phy1 phy2; do
  echo "### $p fw_stats"; cat "/sys/kernel/debug/ieee80211/$p/ath11k/fw_stats" 2>/dev/null | head -120
done

echo "--- [5] ATH11K ext_rx/ext_tx stats (both PHY) ---"
for p in phy1 phy2; do
  echo "### $p ext_rx_stats"; cat "/sys/kernel/debug/ieee80211/$p/ath11k/ext_rx_stats" 2>/dev/null | head -120
  echo "### $p ext_tx_stats"; cat "/sys/kernel/debug/ieee80211/$p/ath11k/ext_tx_stats" 2>/dev/null | head -80
done

echo "--- [6] HTT stats (type 0 default) ---"
for p in phy1 phy2; do
  echo "### $p htt_stats"; cat "/sys/kernel/debug/ieee80211/$p/ath11k/htt_stats" 2>/dev/null | grep -iE "ring|drop|empty|recovery|error|pkt|mpdu|rx_" | head -80
done

echo "--- [7] CE interrupts ---"
grep -E " ce[0-9]+$" /proc/interrupts 2>/dev/null

echo "--- [7b] DMA / COHERENT / VMALLOC accounting ---"
echo "### dma_buf bufinfo"; cat /sys/kernel/debug/dma_buf/bufinfo 2>/dev/null | head -60
echo "### dma-coherent vmalloc (count + bytes)"
awk '$0 ~ /dma-coherent/ {n++; b+=$2} END{printf "entries=%d bytes=%d (%d kB)\n", n+0, b+0, b/1024}' /proc/vmallocinfo 2>/dev/null
echo "### dma-coherent by size top"; grep "dma-coherent" /proc/vmallocinfo 2>/dev/null | awk '{print $2}' | sort -rn | head -20
echo "### vmalloc by caller (kB x count)"; awk '{c=$3; s[c]+=$2; n[c]++} END{for(c in s) printf "%d kB x%d %s\n", s[c]/1024, n[c], c}' /proc/vmallocinfo 2>/dev/null | sort -rn | head -20
echo "### unpurged vmareas"; awk '$0 ~ /unpurged/ {n++; b+=$2} END{printf "entries=%d bytes=%d (%d kB)\n", n+0, b+0, b/1024}' /proc/vmallocinfo 2>/dev/null
echo "### VmallocUsed/KernelStack/PageTables"; grep -E "VmallocUsed|KernelStack|PageTables" /proc/meminfo 2>/dev/null

echo "--- [8] hostapd clients (authorized/assoc) ---"
for p in phy1 phy2; do
  echo "### $p"; iwinfo ${p}-ap0 assoclist 2>/dev/null | head -30
done

echo "--- [9] dmesg tail (crash signatures) ---"
dmesg 2>/dev/null | tail -80

echo "--- [9b] PEER-ACCOUNTING FORENSICS (peer-table-exhaustion signatures) ---"
echo "### [9b-1] hostapd/driver signatures from syslog ring (Could not add STA / insufficient peer / peer delete)"
logread 2>/dev/null | grep -iE 'Could not add STA|insufficient peer|peer delete|failed to create peer' | tail -80
echo "### [9b-2] signature counts (nonzero => peer path implicated)"
echo "CouldNotAddSTA=$(logread 2>/dev/null | grep -ic 'Could not add STA') insufficientPeer=$(logread 2>/dev/null | grep -ic 'insufficient peer') peerDeleteResp=$(logread 2>/dev/null | grep -icE 'peer delete resp|peer delete response') peerCreateFail=$(logread 2>/dev/null | grep -ic 'failed to create peer')"
echo "### [9b-3] firmware peer counters (debugfs node; not exported by this kernel unless patched)"
for d in /sys/kernel/debug/ath11k/*; do
  if [ -r "$d/num_peers" ]; then
    echo "$d/num_peers=$(cat "$d/num_peers" 2>/dev/null) max_num_peers=$(cat "$d/max_num_peers" 2>/dev/null)"
  else
    echo "$d/num_peers=(node not exported by this kernel)"
  fi
done
echo "### [9b-4] live mac80211 station counts per AP (context only; not firmware peer table)"
for d in /sys/kernel/debug/ieee80211/phy*/netdev:*/stations; do
  [ -d "$d" ] && echo "$d = $(ls "$d" 2>/dev/null | wc -l)"
done

echo "--- [10] conntrack / ring ---"
cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null
echo "=== END DUMP ==="
} >> "$DUMP" 2>/dev/null

sync
exit 0
