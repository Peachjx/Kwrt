#!/bin/sh
# Rotate /tmp/dnsquery.log with copytruncate semantics: dnsmasq keeps writing
# to the same inode, so no restart and no lost queries during rotation.
# Keeps 2 historical files (.1 = latest, .2 = previous). Runs from cron.
# multidial's game_dns_scan / lat_dns_scan already handle a shrinking file
# (their *_off offset is reset to 0 when it exceeds current size).

LOG=/tmp/dnsquery.log
KEEP=2
MAXKB=2048          # rotate when larger than 2 MiB

[ -f "$LOG" ] || exit 0
sz=$(wc -c < "$LOG" 2>/dev/null || echo 0)
case "$sz" in ''|*[!0-9]*) sz=0 ;; esac
[ "$sz" -gt $(( MAXKB * 1024 )) ] || exit 0

# Shift .(KEEP-1) .. .1, then snapshot current log to .1, then truncate in place.
i=$(( KEEP - 1 ))
while [ "$i" -ge 1 ]; do
    [ -f "$LOG.$i" ] && mv -f "$LOG.$i" "$LOG.$((i + 1))"
    i=$(( i - 1 ))
done
cp "$LOG" "$LOG.1" 2>/dev/null || exit 0
: > "$LOG"
# Reset scan offsets so the truncated log is read from byte 0.
echo 0 > /tmp/multidial/game_dns_off 2>/dev/null
echo 0 > /tmp/multidial/dns_off 2>/dev/null
logger -t dnsquery-rotate "rotated $LOG (${sz} bytes) -> $LOG.1"
