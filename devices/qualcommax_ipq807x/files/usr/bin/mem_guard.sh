#!/bin/sh
# mem_guard.sh - threshold-based memory guard for Kwrt / ua3f
# Version 1.2 (2026-11-28)
#   1.2: L0 cgroup hard limit on ua3f (OOM kills ua3f only, procd respawns),
#        emergency cooldown bypass, decay-based L3 counter.
# Version 1.1 (2026-11-17)
#   1.1: L3 "reboot guard" + persistent log on /overlay (crash forensics)
# Version 1.0 (2026-11-10)
#
# Modes:
#   check     cron "* * * * *"  threshold driven (recommended)
#   hourly    cron "0 * * * *"  fixed hourly L1 (optional, off by default)
#   status    print live metrics + effective config
#   install   install cron entries (idempotent)
#   uninstall remove cron entries
#   l1        force one L1 pass (for testing)
#   l2        force one ua3f restart (for testing)
#
# Why it is built this way:
#   * A Go heap cannot be freed from outside. drop_caches only releases page
#     cache / reclaimable slab (measured +6..8 MB on this box); the only way
#     to actually release ua3f's ~34 MB RSS is to restart the process.
#   * ua3f runs under procd with `respawn`, so /etc/init.d/ua3f restart (or a
#     cgroup OOM kill) brings it back automatically in 1-3 s.
#   * GOMEMLIMIT (Go soft limit, 32MiB here) is NOT enough: ua3f RSS still
#     reached 40MB and swap 84MB, ending in a watchdog reset. L0 adds a hard
#     cgroup ceiling so ua3f can never drag the whole box down.
#   * Threshold uses MemAvailable/MemTotal, NOT `free` used/total: on this box
#     the two disagree by ~10 points because of reclaimable cache.
#   * L3 (reboot guard) is the ONLY mode that reboots, and it only fires when
#     MemAvailable has stayed under REBOOT_AVAIL_KB for REBOOT_MINUTES in a
#     row. That is better than the 30 s hardware watchdog: a watchdog bite
#     resets the SoC with no log and leaves UBIFS needing recovery, while a
#     controlled `reboot` unmounts cleanly and keeps this log on flash.

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

LOG_FILE=/overlay/log/mem_guard.log   # flash: survives a crash (tmpfs would not)
LOG_MAX_KB=256
STATE=/tmp/mem_guard.state
LOCK=/tmp/mem_guard.lock
REBOOT_STATE=/tmp/mem_guard.reboot
UA3F_LOG=/tmp/log/ua3f/ua3f.log
CRON=/etc/crontabs/root

# ---------------- defaults (overridable via /etc/config/mem_guard) ----------
WARN_PCT=15          # available/total below this -> start counting
RESTART_PCT=12       # after L1 still below this -> consider restarting ua3f
NEED_HITS=3          # consecutive low samples required (anti-flap)
COOLDOWN=600         # min seconds between any action (was 1800: too long)
ALLOW_RESTART=0      # 1 = permit ua3f restart (brief network interruption)
HOURLY_ENABLED=0     # 1 = also do a fixed hourly L1
HOURLY_RESTART=0     # 1 = hourly pass may also restart ua3f
TRIM_LOG_KB=512      # truncate ua3f.log above this size (best effort)
REBOOT_GUARD=1       # 1 = controlled reboot when memory stays critical
REBOOT_AVAIL_KB=16384 # "critical" = MemAvailable below this (4% of 400 MB)
REBOOT_MINUTES=5     # decay counter threshold before rebooting
REBOOT_MIN_UPTIME=300 # never reboot the first 5 min after boot (no reboot loop)
EMERGENCY_KB=24576   # avail below this -> bypass cooldown, force L1+L2

# L0: hard cgroup ceiling on ua3f. Procd creates
# /sys/fs/cgroup/services/ua3f/ua3f on each start, so re-assert every tick.
CG_MAX_BYTES=$(( 48 * 1024 * 1024 ))   # 48 MiB resident
CG_SWAP_BYTES=$(( 32 * 1024 * 1024 ))  # 32 MiB swap => 80 MiB total ceiling

cfg() {
    v=$(uci -q get "mem_guard.main.$1" 2>/dev/null)
    [ -n "$v" ] && printf '%s' "$v" || printf '%s' "$2"
}
load_cfg() {
    [ -f /etc/config/mem_guard ] || return 0
    WARN_PCT=$(cfg warn_pct "$WARN_PCT")
    RESTART_PCT=$(cfg restart_pct "$RESTART_PCT")
    NEED_HITS=$(cfg need_hits "$NEED_HITS")
    COOLDOWN=$(cfg cooldown "$COOLDOWN")
    ALLOW_RESTART=$(cfg allow_restart "$ALLOW_RESTART")
    HOURLY_ENABLED=$(cfg hourly_enabled "$HOURLY_ENABLED")
    HOURLY_RESTART=$(cfg hourly_restart "$HOURLY_RESTART")
    TRIM_LOG_KB=$(cfg trim_log_kb "$TRIM_LOG_KB")
    REBOOT_GUARD=$(cfg reboot_guard "$REBOOT_GUARD")
    REBOOT_AVAIL_KB=$(cfg reboot_avail_kb "$REBOOT_AVAIL_KB")
    REBOOT_MINUTES=$(cfg reboot_minutes "$REBOOT_MINUTES")
    REBOOT_MIN_UPTIME=$(cfg reboot_min_uptime "$REBOOT_MIN_UPTIME")
    LOG_FILE=$(cfg log_file "$LOG_FILE")
}

log_msg() {
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null
    if [ -f "$LOG_FILE" ] && [ "$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)" -gt $(( LOG_MAX_KB * 1024 )) ]; then
        tail -n 500 "$LOG_FILE" > "$LOG_FILE.tmp" 2>/dev/null && mv "$LOG_FILE.tmp" "$LOG_FILE"
    fi
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG_FILE"
    logger -t mem_guard -- "$*"
}

read_metrics() {
    TOTAL=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
    AVAIL=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
    PCT=$(( AVAIL * 100 / TOTAL ))
    UPID=$(pidof ua3f 2>/dev/null | awk '{print $1}')
    RSS=0
    [ -n "$UPID" ] && RSS=$(awk '/^VmRSS:/{print $2}' "/proc/$UPID/status" 2>/dev/null)
    SWAP_USED=$(awk '/^SwapTotal:/{t=$2} /^SwapFree:/{f=$2} END{print t-f}' /proc/meminfo)
}

read_state() {
    HITS=0
    LAST=0
    [ -f "$STATE" ] && { read -r HITS LAST < "$STATE" || { HITS=0; LAST=0; }; }
    case "$HITS" in ''|*[!0-9]*) HITS=0 ;; esac
    case "$LAST" in ''|*[!0-9]*) LAST=0 ;; esac
}
write_state() { echo "$HITS $LAST" > "$STATE"; }

# L0: re-assert the hard cgroup ceiling on ua3f every tick.
# If ua3f exceeds it, the kernel OOM-kills ONLY ua3f; procd respawns it in
# 1-3s. The rest of the box (WiFi, DNS, hostapd) stays up.
enforce_cgroup_limit() {
    cg=""
    [ -d /sys/fs/cgroup/services/ua3f/ua3f ] && cg=/sys/fs/cgroup/services/ua3f/ua3f
    [ -z "$cg" ] && [ -d /sys/fs/cgroup/services/ua3f ] && cg=/sys/fs/cgroup/services/ua3f
    [ -z "$cg" ] && return 0

    # Procd creates the cgroup tree on each start but does not enable the
    # memory controller; sysfs writes are lost on reboot. Re-assert every tick.
    for ctl in /sys/fs/cgroup/cgroup.subtree_control \
               /sys/fs/cgroup/services/cgroup.subtree_control \
               /sys/fs/cgroup/services/ua3f/cgroup.subtree_control; do
        [ -f "$ctl" ] || continue
        case " $(cat "$ctl" 2>/dev/null) " in
            *" memory "*) ;;
            *) echo "+memory" > "$ctl" 2>/dev/null ;;
        esac
    done

    cur=$(cat "$cg/memory.max" 2>/dev/null)
    if [ "$cur" != "$CG_MAX_BYTES" ]; then
        echo "$CG_MAX_BYTES" > "$cg/memory.max" 2>/dev/null && \
            log_msg "L0 cgroup: memory.max=$CG_MAX_BYTES on $cg"
    fi
    cur=$(cat "$cg/memory.swap.max" 2>/dev/null)
    if [ "$cur" != "$CG_SWAP_BYTES" ]; then
        echo "$CG_SWAP_BYTES" > "$cg/memory.swap.max" 2>/dev/null && \
            log_msg "L0 cgroup: memory.swap.max=$CG_SWAP_BYTES on $cg"
    fi
}

# L1: reclaim page cache + reclaimable slab, compact memory. Non-intrusive.
do_l1() {
    before=$AVAIL
    sync
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null
    echo 1 > /proc/sys/vm/compact_memory 2>/dev/null
    sleep 2
    read_metrics
    log_msg "L1 drop_caches: avail ${before}kB -> ${AVAIL}kB (+$(( (AVAIL - before) / 1024 ))MB), now ${PCT}%"

    # best-effort: keep the log from eating tmpfs / flooding logread
    if [ -f "$UA3F_LOG" ]; then
        sz=$(wc -c < "$UA3F_LOG")
        if [ "$sz" -gt $(( TRIM_LOG_KB * 1024 )) ]; then
            : > "$UA3F_LOG"
            log_msg "L1 trimmed ua3f.log from ${sz}B"
        fi
    fi
}

# L2: full ua3f restart. procd respawns it in 1-3s; this is the ONLY way to
# actually return the Go heap to the OS. Deliberately simple and API-free:
# the previous API-based graceful step collided with multidial's UA reloads
# during auth storms and caused restart loops. Keep it dumb and reliable.
do_l2() {
    [ "$ALLOW_RESTART" = "1" ] || { log_msg "L2 skipped (allow_restart=0)"; return 0; }
    [ -n "$UPID" ] || { log_msg "L2 skipped (ua3f not running)"; return 0; }
    before=$RSS
    log_msg "L2 restarting ua3f (pid $UPID, RSS ${before}kB, avail ${PCT}%)"
    /etc/init.d/ua3f restart >/dev/null 2>&1
    sleep 3
    read_metrics
    log_msg "L2 done: pid=$UPID RSS=${before}kB -> ${RSS}kB, avail=${AVAIL}kB (${PCT}%)"
}

# L3: controlled reboot. Uses a decay counter: each critical minute +1,
# each non-critical minute -1 (was: single sample above threshold reset all).
# Fires at REBOOT_MINUTES. Still never reboots inside REBOOT_MIN_UPTIME.
reboot_guard() {
    [ "$REBOOT_GUARD" = "1" ] || return 0
    if [ "$AVAIL" -ge "$REBOOT_AVAIL_KB" ]; then
        N=$(cat "$REBOOT_STATE" 2>/dev/null)
        case "$N" in ''|*[!0-9]*) N=0 ;; esac
        [ "$N" -gt 0 ] && N=$(( N - 1 ))
        echo "$N" > "$REBOOT_STATE"
        return 0
    fi
    UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)
    case "$UP" in ''|*[!0-9]*) UP=0 ;; esac
    if [ "$UP" -lt "$REBOOT_MIN_UPTIME" ]; then
        log_msg "critical memory avail=${AVAIL}kB but uptime ${UP}s < ${REBOOT_MIN_UPTIME}s, reboot guard held"
        return 0
    fi
    N=$(cat "$REBOOT_STATE" 2>/dev/null)
    case "$N" in ''|*[!0-9]*) N=0 ;; esac
    N=$(( N + 1 ))
    [ "$N" -gt "$REBOOT_MINUTES" ] && N=$REBOOT_MINUTES
    echo "$N" > "$REBOOT_STATE"
    log_msg "critical memory: avail=${AVAIL}kB < ${REBOOT_AVAIL_KB}kB, ${N}/${REBOOT_MINUTES} min (decay)"
    if [ "$N" -ge "$REBOOT_MINUTES" ]; then
        rm -f "$REBOOT_STATE"
        log_msg "REBOOT GUARD: avail stayed critical -> controlled reboot (clean UBIFS, this log survives) instead of a watchdog bite"
        sync
        sleep 1
        reboot
    fi
}

act() {
    NOW=$(date +%s)
    read_state
    AGE=$(( NOW - LAST ))
    # Emergency bypass: when memory is nearly gone, ignore cooldown entirely.
    if [ "$AVAIL" -lt "$EMERGENCY_KB" ]; then
        log_msg "EMERGENCY: avail=${AVAIL}kB < ${EMERGENCY_KB}kB, bypass cooldown (${AGE}s/${COOLDOWN}s)"
        do_l1
        do_l2
        HITS=0
        LAST=$NOW
        write_state
        return 0
    fi
    if [ "$AGE" -lt "$COOLDOWN" ]; then
        log_msg "cooldown active (${AGE}s / ${COOLDOWN}s), no action"
        return 0
    fi
    do_l1
    if [ "$PCT" -lt "$RESTART_PCT" ]; then do_l2; fi
    HITS=0
    LAST=$NOW
    write_state
}

check() {
    load_cfg
    read_metrics
    enforce_cgroup_limit
    read_state
    reboot_guard
    if [ "$PCT" -ge "$WARN_PCT" ]; then
        [ "$HITS" -ne 0 ] && { HITS=0; write_state; }
        return 0
    fi
    HITS=$(( HITS + 1 ))
    log_msg "low memory: avail=${AVAIL}kB (${PCT}%) hit ${HITS}/${NEED_HITS} ua3fRSS=${RSS}kB swap=${SWAP_USED}kB"
    if [ "$HITS" -ge "$NEED_HITS" ]; then act; else write_state; fi
}

hourly() {
    load_cfg
    [ "$HOURLY_ENABLED" = "1" ] || return 0
    read_metrics
    log_msg "hourly pass: avail=${AVAIL}kB (${PCT}%) ua3fRSS=${RSS}kB"
    ALLOW_RESTART_SAVE=$ALLOW_RESTART
    [ "$HOURLY_RESTART" = "1" ] && ALLOW_RESTART=1 || ALLOW_RESTART=0
    act
    ALLOW_RESTART=$ALLOW_RESTART_SAVE
}

status() {
    load_cfg
    read_metrics
    read_state
    echo "mem_guard status"
    echo "  MemTotal      : $TOTAL kB"
    echo "  MemAvailable  : $AVAIL kB  (${PCT}%)"
    echo "  used-equiv    : $(( 100 - PCT ))%   [free used/total口径会低约10点]"
    echo "  SwapUsed      : $SWAP_USED kB"
    echo "  ua3f          : pid=${UPID:-none} RSS=${RSS} kB"
    echo "  thresholds    : warn=${WARN_PCT}% restart=${RESTART_PCT}% hits=${HITS}/${NEED_HITS} cooldown=${COOLDOWN}s emergency=${EMERGENCY_KB}kB"
    echo "  allow_restart : $ALLOW_RESTART   hourly=$HOURLY_ENABLED/$HOURLY_RESTART"
    echo "  reboot guard  : ${REBOOT_GUARD} (avail<${REBOOT_AVAIL_KB}kB x ${REBOOT_MINUTES}min decay, min uptime ${REBOOT_MIN_UPTIME}s)"
    echo "  reboot counter: $(cat "$REBOOT_STATE" 2>/dev/null || echo 0)/${REBOOT_MINUTES} min"
    cg=""
    [ -d /sys/fs/cgroup/services/ua3f/ua3f ] && cg=/sys/fs/cgroup/services/ua3f/ua3f
    [ -z "$cg" ] && [ -d /sys/fs/cgroup/services/ua3f ] && cg=/sys/fs/cgroup/services/ua3f
    echo "  L0 cgroup     : ${cg:-not-found} max=$(cat "$cg/memory.max" 2>/dev/null || echo n/a) swap=$(cat "$cg/memory.swap.max" 2>/dev/null || echo n/a)"
    echo "  log file      : $LOG_FILE"
    echo "  last action   : $([ "$LAST" -gt 0 ] && date -d "@$LAST" '+%F %T' || echo never)"
}

install_cron() {
    load_cfg
    sed -i '/mem_guard\.sh/d' "$CRON"
    echo '* * * * * /usr/bin/mem_guard.sh check' >> "$CRON"
    [ "$HOURLY_ENABLED" = "1" ] && echo '0 * * * * /usr/bin/mem_guard.sh hourly' >> "$CRON"
    /etc/init.d/cron restart >/dev/null 2>&1
    log_msg "cron installed"
    echo "installed; current entries:"; grep mem_guard "$CRON"
}

uninstall_cron() {
    sed -i '/mem_guard\.sh/d' "$CRON"
    /etc/init.d/cron restart >/dev/null 2>&1
    rm -f "$STATE" "$REBOOT_STATE"
    echo "mem_guard cron removed (script left in place)"
}

# --- serialise: cron runs every minute, never overlap ---
case "$1" in
    status)   status; exit 0 ;;
    uninstall) uninstall_cron; exit 0 ;;
esac
[ -d "$LOCK" ] && exit 0
mkdir "$LOCK" 2>/dev/null || exit 0
trap 'rmdir "$LOCK" 2>/dev/null' EXIT INT TERM

case "$1" in
    check)   check ;;
    hourly)  hourly ;;
    install) install_cron ;;
    l1)      load_cfg; read_metrics; do_l1 ;;
    l2)      load_cfg; ALLOW_RESTART=1; read_metrics; do_l2 ;;
    *)       echo "Usage: $0 {check|hourly|status|install|uninstall|l1|l2}"; exit 1 ;;
esac
exit 0
