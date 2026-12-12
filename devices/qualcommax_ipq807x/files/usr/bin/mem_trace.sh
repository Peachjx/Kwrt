#!/bin/sh
# mem_trace.sh - one line per minute of memory/load history on FLASH
#
# Why: when the box dies from memory pressure it is reset by the 30 s hardware
# watchdog, which leaves nothing in RAM behind (crash/crash_syslog partitions
# stay empty). This trace is the only way to tell afterwards whether memory
# bled out slowly (leak) or collapsed in a spike, and what the last minutes
# looked like.
#
# Cost: ~5 short-lived processes + one ~110 byte line per minute.
#       Rotates at 1 MB (keeps the last 6000 lines, ~4 days at 1/min).
#
# cron: * * * * * /usr/bin/mem_trace.sh tick

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

LOG=/overlay/log/mem_trace.log
MAX_KB=1024

mkdir -p "$(dirname "$LOG")" 2>/dev/null
[ -f "$LOG" ] || echo "# ts avail_kB free_kB swap_used_kB load1 conntrack ua3fRSS_kB dials_up" > "$LOG"

TS=$(date '+%Y-%m-%d %H:%M:%S')
LD=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null)
CT=$(wc -l < /proc/net/nf_conntrack 2>/dev/null)
UPID=$(pidof ua3f 2>/dev/null | awk '{print $1}')
URSS=0
[ -n "$UPID" ] && URSS=$(awk '/^VmRSS:/{print $2}' "/proc/$UPID/status" 2>/dev/null)
DUP=$(awk '$2=="UP"{n++} END{print n+0}' /tmp/multidial/dial_state 2>/dev/null)

awk -v ts="$TS" -v ld="$LD" -v ct="$CT" -v ur="$URSS" -v dup="$DUP" '
  /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} /^SwapTotal:/{t=$2} /^SwapFree:/{s=$2}
  END{printf "%s %d %d %d %s %s %s %s\n", ts, a+0, f+0, t-s, (ld==""?"-":ld), (ct==""?"-":ct), ur+0, dup+0}
' /proc/meminfo >> "$LOG"

if [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt $(( MAX_KB * 1024 )) ]; then
    tail -n 6000 "$LOG" > "$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG"
fi
exit 0
