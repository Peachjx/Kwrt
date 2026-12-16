#!/bin/sh
# wifi_boot_heal.sh - runtime guard: restore WiFi when NO AP interfaces exist.
#
# History:
#   v1 (2026-12-15): boot-only heal, self-guarded by /tmp/wifi_boot_heal.done.
#     BUG: flag was touched at the first boot-time OK (14:36), so a LATER
#     runtime outage (23:22 ath11k DP-init -12, no AP for 30min) was never
#     healed. The storm watchdog also cannot help (assoc=0 < MIN_ASSOC=6).
#   v2 (2026-12-16): continuous runtime guard. No permanent done-flag.
#     - acts only when <2 AP interfaces exist (after 90s boot grace)
#     - cooldown 300s + storm-watchdog reset cooldown 180s (no reset storms)
#     - lock/PID guard + detects a concurrent ath11k_wifi_reset.sh
#     - pre-compacts memory (ath11k DP needs order-9 / 2MB contiguous pages)
#     - if first reset fails: second attempt after deeper compaction
#     - restarts wpad if APs are up but hostapd ctrl sockets are stale
#
# cron every minute; this file is persisted via /etc/sysupgrade.conf.
# HEAL_DRYRUN=1 log-only mode for safe logic validation (no reset executed).

LOG=/overlay/log/wifi_boot_heal.log
RESET=/usr/bin/ath11k_wifi_reset.sh
LAST=/tmp/wifi_boot_heal.last
LASTOK=/tmp/wifi_boot_heal.oklog
LOCK=/tmp/wifi_boot_heal.lock
COOLDOWN=300          # min seconds between heal attempts
HS_COOLDOWN=180       # skip if storm watchdog reset happened this recently
BOOT_GRACE=90         # ignore first 90s of uptime (normal boot brings WiFi up)
MIN_AP=2
DRYRUN="${HEAL_DRYRUN:-0}"

mkdir -p "$(dirname "$LOG")" 2>/dev/null
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }
count_ap() { iw dev 2>/dev/null | grep -cE 'Interface[[:space:]]+phy[0-9]+-ap'; }
is_digit() { case "$1" in ''|*[!0-9]*) return 1;; *) return 0;; esac; }

# log rotation
LC=$(wc -l < "$LOG" 2>/dev/null || echo 0)
[ "$LC" -gt 500 ] && { tail -300 "$LOG" > "$LOG.t" && mv "$LOG.t" "$LOG"; }

UP=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
[ "$UP" -ge "$BOOT_GRACE" ] || exit 0

N=$(count_ap)
if [ "$N" -ge "$MIN_AP" ]; then
    # Healthy: log occasionally (10min) but NEVER lock ourselves out.
    NOWOK=$(date +%s)
    OKL=$(cat "$LASTOK" 2>/dev/null || echo 0)
    is_digit "$OKL" || OKL=0
    if [ $((NOWOK - OKL)) -ge 600 ]; then
        echo "$NOWOK" > "$LASTOK"
        log "OK: $N AP interfaces present, no heal needed"
    fi
    exit 0
fi

# No AP interfaces: avoid overlapping with a reset already in flight.
if ps | grep -q '[a]th11k_wifi_reset.sh'; then
    exit 0
fi

# PID lock so two cron ticks cannot both enter the heal path.
if [ -s "$LOCK" ]; then
    LP=$(cat "$LOCK" 2>/dev/null)
    if is_digit "$LP"; then
        kill -0 "$LP" 2>/dev/null && exit 0
    fi
    rm -f "$LOCK"
fi
echo $$ > "$LOCK"

NOW=$(date +%s)
# Own cooldown
if [ -f "$LAST" ]; then
    L=$(cat "$LAST" 2>/dev/null || echo 0)
    is_digit "$L" || L=0
    if [ $((NOW - L)) -lt "$COOLDOWN" ]; then
        log "SKIP: own cooldown ($((NOW - L))s < ${COOLDOWN}s), ifaces=$N"
        rm -f "$LOCK"; exit 0
    fi
fi
# Storm-watchdog reset cooldown (do not interrupt its recovery window)
HSL=/tmp/hs_wd_reset_last
if [ -f "$HSL" ]; then
    HL=$(cat "$HSL" 2>/dev/null || echo 0)
    is_digit "$HL" || HL=0
    if [ $((NOW - HL)) -lt "$HS_COOLDOWN" ]; then
        log "SKIP: storm-watchdog reset $((NOW - HL))s ago < ${HS_COOLDOWN}s, ifaces=$N"
        rm -f "$LOCK"; exit 0
    fi
fi

if [ "$DRYRUN" = "1" ]; then
    log "DRYRUN: would HEAL (ifaces=$N uptime=${UP}s) - no action taken"
    rm -f "$LOCK"; exit 0
fi

log "WARN: only $N AP interfaces at uptime=${UP}s -> HEAL BEGIN"
echo "$NOW" > "$LAST"

# Pre-compact: ath11k DP init needs 2MB contiguous pages; one compact is
# sometimes not enough (23:22 failure). This raised MemAvailable 111->144MB.
sync
echo 3 > /proc/sys/vm/drop_caches 2>/dev/null
_c=0; while [ $_c -lt 5 ]; do echo 1 > /proc/sys/vm/compact_memory 2>/dev/null; sleep 1; _c=$((_c+1)); done
log "buddy after pre-compact: $(cat /proc/buddyinfo 2>/dev/null | grep DMA)"
log "MemAvailable: $(awk '/MemAvailable/{print $2}' /proc/meminfo 2>/dev/null) kB"

# Attempt 1: the proven reset flow (wifi down -> rmmod -> compact -> modprobe -> wifi up)
[ -x "$RESET" ] && "$RESET" >> "$LOG" 2>&1
RC=$?
N2=$(count_ap)
log "attempt1 rc=$RC ifaces=$N2"

# Attempt 2: if still no AP, deeper compaction then the same proven flow again
if [ "$N2" -lt "$MIN_AP" ]; then
    log "attempt1 failed -> deeper compact + second reset"
    sync
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null
    _c=0; while [ $_c -lt 8 ]; do echo 1 > /proc/sys/vm/compact_memory 2>/dev/null; sleep 1; _c=$((_c+1)); done
    log "buddy after deep compact: $(cat /proc/buddyinfo 2>/dev/null | grep DMA)"
    [ -x "$RESET" ] && "$RESET" >> "$LOG" 2>&1
    RC=$?
    N2=$(count_ap)
    log "attempt2 rc=$RC ifaces=$N2"
fi

# APs up but hostapd ctrl sockets stale -> restart wpad
NC=$(ls /var/run/hostapd/ 2>/dev/null | grep -c '^phy')
if [ "$N2" -ge "$MIN_AP" ] && [ "$NC" -lt "$MIN_AP" ]; then
    log "APs up but only $NC hostapd sockets -> restart wpad"
    /etc/init.d/wpad restart >> "$LOG" 2>&1
    sleep 20
    N2=$(count_ap)
fi

log "HEAL END: ifaces=$N2 rc=$RC"
rm -f "$LOCK"
exit 0
