#!/bin/sh
# ============================================================================
# router_probe.sh - 3-day rolling health / error / crash-reboot probe (AX3600)
# ============================================================================
# Design goals:
#   * PERSISTENT storage under /overlay (survives reboot - crash evidence matters)
#   * Rolling 3-day retention (daily shards + auto-prune)
#   * Capture errors (dmesg/logread) with de-duplication so noisy lines
#     (e.g. 75x "kmodloader tls") do not drown real failures
#   * Detect每个 reboot via boot_id change, record gap + last-seen snapshot +
#     crash signatures so a watchdog/panic reboot can be told from a planned one
#   * Keep a rolling "latest tail" of kernel/syslog so the seconds BEFORE a
#     crash survive even though the old boot's ring buffer is lost on reboot
#   * PURE POSIX sh + busybox: no python3 dependency (survives sysupgrade wipes)
#
# Install: cron every minute:
#   * * * * * /usr/bin/router_probe.sh >/dev/null 2>&1
# Logs:    /overlay/log/router-probe/
#            YYYY-MM-DD.events.log   - errors + reboots + milestones (daily)
#            YYYY-MM-DD.snap.log     - 1/min health snapshot (daily)
#            latest-tail.log         - overwritten tail of dmesg+logread (pre-crash)
#            reboots.log             - compact reboot ledger (all retained days)
# State:   /tmp/router-probe-state/  - lightweight counters (tmpfs OK)
# Query:   /usr/bin/router_probe.sh report [days]
# ============================================================================

PROBE_DIR=/overlay/log/router-probe
STATE=/tmp/router-probe-state
RETENTION=3                      # days
mkdir -p "$PROBE_DIR" "$STATE" 2>/dev/null || exit 0

DAY=$(date '+%Y-%m-%d')
TS=$(date '+%F %T')
EPOCH=$(date +%s)
EVENTS="$PROBE_DIR/$DAY.events.log"
SNAP="$PROBE_DIR/$DAY.snap.log"
TAIL="$PROBE_DIR/latest-tail.log"
REBOOTS="$PROBE_DIR/reboots.log"

BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | cut -c1-8)
[ -z "$BOOT" ] && BOOT=unknown
UP=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)

# ---------------------------------------------------------------------------
# report mode: print a consolidated human-readable summary of last N days
# ---------------------------------------------------------------------------
if [ "$1" = "report" ]; then
    DAYS=${2:-3}
    echo "========== ROUTER PROBE REPORT (last $DAYS day(s)) =========="
    echo "generated: $TS  uptime=${UP}s  boot=$BOOT"
    echo
    echo "----- REBOOT LEDGER -----"
    [ -f "$REBOOTS" ] && tail -30 "$REBOOTS" || echo "(no reboots recorded)"
    echo
    echo "----- ERRORS (grouped by signature, last $DAYS day(s)) -----"
    for f in $(ls -1t "$PROBE_DIR"/*.events.log 2>/dev/null | head -$DAYS); do
        echo "### $f"
        grep -F '[ERR]' "$f" 2>/dev/null | tail -40
    done
    echo
    echo "----- CRITICAL SIGNATURES (all retained days) -----"
    grep -hE 'PANIC|OOM|SOFTLOCKUP|WATCHDOG|ATH11K_FAIL|REBOOT_CRASH' "$PROBE_DIR"/*.events.log 2>/dev/null | tail -40 || echo "(none)"
    echo
    echo "----- LATEST PRE-CRASH TAIL -----"
    [ -f "$TAIL" ] && tail -30 "$TAIL" || echo "(none)"
    echo "==========================================================="
    exit 0
fi

# ---------------------------------------------------------------------------
# 1) Reboot detection (boot_id change) + classify planned vs crash
# ---------------------------------------------------------------------------
LASTBOOT="$STATE/last_boot"
LASTSEEN="$STATE/last_seen"       # epoch of previous sample in prior boot
LASTUP="$STATE/last_up"

CURBOOT=$(cat "$LASTBOOT" 2>/dev/null || echo "")
if [ -n "$CURBOOT" ] && [ "$CURBOOT" != "$BOOT" ]; then
    # A reboot happened since last sample. Gap = time between last sample and now.
    PREV_SEEN=$(cat "$LASTSEEN" 2>/dev/null || echo 0)
    GAP=$((EPOCH - PREV_SEEN))
    [ "$GAP" -lt 0 ] && GAP=0
    PREV_UP=$(cat "$LASTUP" 2>/dev/null || echo 0)

    # Crash signatures available in the NEW boot's dmesg (panic/oops may persist)
    SIG=$(dmesg 2>/dev/null | grep -iE 'kernel panic|general protection fault| oops:|soft lockup|watchdog.*reset|out of memory|killed process' | grep -viE 'ramoops|reserved mem' | tail -3 | tr '\n' ';')

    # Classify: planned reboots are the 06:00 cron or a clean 'reboot' command;
    # a short gap + no shutdown marker + crash sig => likely crash/watchdog.
    KIND=UNKNOWN
    if [ "$SIG" != "" ]; then
        KIND=REBOOT_CRASH
    elif [ "$GAP" -le 120 ]; then
        KIND=REBOOT_FAST      # fast cycle - suspicious (watchdog reboots are quick)
    else
        KIND=REBOOT
    fi

    LINE="$TS $KIND old_boot=$CURBOOT new_boot=$BOOT last_seen_epoch=$PREV_SEEN gap=${GAP}s prev_uptime=${PREV_UP}s sig=[$SIG]"
    echo "$LINE" >> "$EVENTS" 2>/dev/null
    echo "$LINE" >> "$REBOOTS" 2>/dev/null
    logger -t router-probe "$KIND gap=${GAP}s" 2>/dev/null
fi
echo "$BOOT" > "$LASTBOOT"
echo "$EPOCH" > "$LASTSEEN"
echo "$UP" > "$LASTUP"

# ---------------------------------------------------------------------------
# 2) Rolling tail: keep the seconds-before-crash kernel + syslog context
#    (overwrite every run; on reboot the old ring buffer is gone, but this file
#     under /overlay survives and shows what happened just before the crash)
# ---------------------------------------------------------------------------
{
    echo "===== TAIL @ $TS boot=$BOOT up=${UP}s ====="
    echo "--- dmesg tail (80) ---"
    dmesg 2>/dev/null | tail -80
    echo "--- logread tail (80) ---"
    logread 2>/dev/null | tail -80
    echo "--- ath11k probe tail (10) ---"
    tail -10 /overlay/log/ath11k_probe.log 2>/dev/null
} > "$TAIL" 2>/dev/null

# ---------------------------------------------------------------------------
# 3) Error scan from dmesg + logread, with signature de-duplication.
#    Only log when a signature's COUNT changes; periodic reappearance is still
#    recorded because we compare against the previous count per signature.
# ---------------------------------------------------------------------------
scan_errors() {
    src="$1"     # 'dmesg' or 'log'
    case "$src" in
        dmesg) RAW=$(dmesg 2>/dev/null | tail -400) ;;
        log)   RAW=$(logread 2>/dev/null | tail -400) ;;
    esac
    [ -z "$RAW" ] && return 0

    # For each class, count matches. Classes chosen to cover real failures while
    # ignoring known-noise via the exclude filter below.
    for CLASS in OOM SOFTLOCKUP PANIC ATH11K_FAIL CRASH_RECOVERY FS_ERROR NETFAIL KMOD; do
        case "$CLASS" in
            OOM)           PAT='out of memory|oom-kill|killed process|Memory cgroup out of memory' ;;
            SOFTLOCKUP)    PAT='soft lockup|watchdog.*hard lockup|BUG: soft lockup' ;;
            PANIC)         PAT='kernel panic|general protection fault|(^|[^a-z])oops:|stack traceback|Unable to handle kernel' ;;
            ATH11K_FAIL)   PAT='ath11k.*(fail|error|crash|timeout|not up)|failed to load board|calibration timed|remoteproc.*(fail|crash)' ;;
            CRASH_RECOVERY)PAT='ath11k.*crash recovery|ath11k.*recovery completed|htt.*reset|qmi.*timeout' ;;
            FS_ERROR)      PAT='EXT4-fs error|I/O error|jbd2.*abort|ubi.*error|UBI error' ;;
            NETFAIL)       PAT='link is not ready|carrier lost|nexthop.*unreachable|nud.*failed' ;;
            KMOD)          PAT='kmodloader: failed to find dependency' ;;
        esac
        # Exclude known noise: ath10k (2.4G aux, disabled), self-referential probe
        # log lines, and (for KMOD class) nothing extra - that class IS the tls noise.
        # m3-dump-addr "ignore ... mem req" is a one-time benign boot notice
        EXCL='ath10k|htt event 48|router-probe: ERR|UBIFS.*recovery completed|m3-dump-addr|ignore m3 dump mem req'
        CNT=$(printf '%s\n' "$RAW" | grep -iE "$PAT" | grep -viE "$EXCL" | wc -l)
        CNT=$(printf '%d' "$CNT" 2>/dev/null || echo 0)
        KEY="$STATE/cnt_${src}_${CLASS}"
        PREV=$(cat "$KEY" 2>/dev/null || echo 0)
        if [ "$CNT" -gt "$PREV" ]; then
            # KMOD (kmodloader tls dependency) is known-benign noise: track the
            # count but do not spam events with it.
            if [ "$CLASS" != "KMOD" ]; then
                # Count rose: log a delta event with one sample line (newest match)
                SAMPLE=$(printf '%s\n' "$RAW" | grep -iE "$PAT" | grep -viE "$EXCL" | tail -1 | cut -c1-180)
                echo "$TS [ERR] src=$src class=$CLASS count=$CNT delta=$((CNT-PREV)) sample=[$SAMPLE]" >> "$EVENTS" 2>/dev/null
                case "$CLASS" in
                    OOM|SOFTLOCKUP|PANIC|ATH11K_FAIL)
                        logger -t router-probe "ERR $src/$CLASS count=$CNT" 2>/dev/null ;;
                esac
            fi
        fi
        echo "$CNT" > "$KEY"
    done
}
scan_errors dmesg
scan_errors log

# ---------------------------------------------------------------------------
# 4) 1/min health snapshot (compact single line)
# ---------------------------------------------------------------------------
AVAIL=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
SUNREC=$(awk '/SUnreclaim/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
LOAD=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null)
CT=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
WIFI=$(iw dev 2>/dev/null | grep -c 'Interface')
VD=$(ip -4 addr show 2>/dev/null | grep -oE '10\.60\.225\.[0-9]+' | sort -u | wc -l)
DSTATE=$(ps w 2>/dev/null | awk '$3 ~ /D/ {c++} END{print c+0}')
ZOMB=$(ps w 2>/dev/null | awk '$3 ~ /Z/ {c++} END{print c+0}')
echo "$TS boot=$BOOT up=${UP}s load=$LOAD avail=${AVAIL}MB sunrec=${SUNREC}MB ct=$CT wifi=$WIFI vdial_ip=$VD dstate=$DSTATE zombie=$ZOMB" >> "$SNAP" 2>/dev/null

# ---------------------------------------------------------------------------
# 5) Rolling retention: prune events/snapshots older than RETENTION days
#    (reboots.log is compact and kept longer; tail is single file)
# ---------------------------------------------------------------------------
find "$PROBE_DIR" -maxdepth 1 -type f \( -name '*.events.log' -o -name '*.snap.log' \) -mtime +$RETENTION -delete 2>/dev/null

exit 0
