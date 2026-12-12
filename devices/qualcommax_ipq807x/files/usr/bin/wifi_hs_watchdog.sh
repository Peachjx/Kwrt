#!/bin/sh
# WiFi EAPOL/4-way handshake storm watchdog for AX3600 ath11k.
#
# Fingerprint of the ath11k soft-lockup (2026-12-10 incidents):
#   clients bounce "authenticated" -> "associated (aid N)" over and over,
#   but ZERO "EAPOL-4WAY-HS-COMPLETED" -- never become authorized.
# v2 fix (2026-12-10 19:07): original used AP-STA-CONNECTED as the attempt
#   counter, but that event NEVER appears during a storm, so assoc=0 and the
#   watchdog silently no-op'd while WiFi was down. Use "associated (aid" as
#   the handshake-ATTEMPT counter instead; COMPLETED remains the success mark.
#   Storm = many ATTEMPTS and (almost) no COMPLETED within the window.
#
# Logic: over a sliding WINDOW seconds, count ATTEMPTS vs COMPLETED
# (epoch computed in pure awk -- busybox date -d cannot parse syslog stamps).
# Storm = ATTEMPTS >= MIN_ASSOC AND COMPLETED <= MAX_DONE within the window.
# Require STREAK consecutive detections before acting (avoid transient blips).
# Action: log + (if ARMED=1) sync && reboot to clear the driver lockup.
#
# cron every minute. Default DRY-RUN (ARMED=0). arm via /etc/config: set
# UCI campus_auth.multidial.hs_watchdog_armed=1 (script reads it if no env).

ARMED="${HS_WD_ARMED:-}"
[ -n "$ARMED" ] || ARMED=$(uci -q get campus_auth.multidial.hs_watchdog_armed 2>/dev/null)
[ -n "$ARMED" ] || ARMED=0
WINDOW="${HS_WD_WINDOW:-120}"
MIN_ASSOC="${HS_WD_MIN_ASSOC:-6}"
MAX_DONE="${HS_WD_MAX_DONE:-1}"
STREAK="${HS_WD_STREAK:-2}"
STATE=/tmp/hs_watchdog
mkdir -p "$STATE"
LOG=/tmp/hs_watchdog.log
NOW=$(date +%s)

# Ignore boot-time association burst.
UP=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
[ "$UP" -ge 300 ] || exit 0

# Parse last 800 syslog lines. Convert "Mon Dec 10 HH:MM:SS YYYY" to epoch
# purely in awk (days-from-civil algorithm), no per-line date fork.
EV=$(logread -l 800 2>/dev/null | awk -v now="$NOW" -v win="$WINDOW" '
function epoch(yr,mon,day,hh,mm,ss,   jdn) {
    # Fliegel-Van Flandern Julian Day Number -> Unix epoch (local UTC+8).
    jdn=int((1461*(yr+4800+int((mon-14)/12)))/4) + \
        int((367*(mon-2-12*int((mon-14)/12)))/12) - \
        int((3*int((yr+4900+int((mon-14)/12))/100))/4) + day - 32075
    return (jdn-2440588)*86400 + hh*3600 + mm*60 + ss - 28800
}
function mnum(s,   i) {
    split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",mn," ")
    for(i=1;i<=12;i++) if(s==mn[i]) return i
    return 0
}
function stamp(   mo,d,t,z,h,mi,se,y) {
    mo=mnum($2); d=$3+0; split($4,t,":"); h=t[1]+0; mi=t[2]+0; se=t[3]+0; y=$5+0
    if(mo==0||y==0) return 0
    return epoch(y,mo,d,h,mi,se)
}
/associated \(aid/ && /hostapd/ {
    t=stamp(); if(t>0 && now-t<=win && now-t>=0) assoc++
}
/EAPOL-4WAY-HS-COMPLETED/ && /hostapd/ {
    t=stamp(); if(t>0 && now-t<=win && now-t>=0) done++
}
END { printf "%d %d\n", assoc+0, done+0 }
')
ASSOC=$(echo "$EV" | awk '{print $1}')
DONE=$(echo "$EV" | awk '{print $2}')
case "$ASSOC" in ''|*[!0-9]*) ASSOC=0 ;; esac
case "$DONE" in ''|*[!0-9]*) DONE=0 ;; esac

STORM=0
[ "$ASSOC" -ge "$MIN_ASSOC" ] && [ "$DONE" -le "$MAX_DONE" ] && STORM=1

printf '%s assoc=%s done=%s storm=%s armed=%s\n' \
    "$(date '+%m-%d %H:%M:%S')" "$ASSOC" "$DONE" "$STORM" "$ARMED" >> "$LOG"

if [ "$STORM" -eq 1 ]; then
    C=$(cat "$STATE/streak" 2>/dev/null || echo 0)
    case "$C" in ''|*[!0-9]*) C=0 ;; esac
    C=$((C + 1))
    echo "$C" > "$STATE/streak"
    if [ "$C" -ge "$STREAK" ]; then
        logger -t hs-watchdog "STORM confirmed assoc=$ASSOC done=$DONE over ${WINDOW}s (streak=$C)"
        echo "$(date '+%F %T') CONFIRMED assoc=$ASSOC done=$DONE" >> "$LOG"
        # CONFIRMED crash dump: capture ath11k/driver/slab/DMA state BEFORE reboot.
        # (guard inside dump script keeps it once per boot; never blocks long)
        [ -x /usr/bin/ath11k_confirmed_dump.sh ] && /usr/bin/ath11k_confirmed_dump.sh >/dev/null 2>&1
        if [ "$ARMED" = "1" ]; then
            logger -t hs-watchdog "ARMED: rebooting to clear ath11k handshake lockup"
            sync
            sleep 1
            reboot
        fi
    fi
else
    echo 0 > "$STATE/streak"
fi

L=$(wc -l < "$LOG" 2>/dev/null || echo 0)
[ "$L" -gt 300 ] && { tail -150 "$LOG" > "$LOG.rot"; mv "$LOG.rot" "$LOG"; }
exit 0
