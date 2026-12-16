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
# v4 (2026-12-13 18:45): WiFi-only reset via ath11k module reload before reboot.
#   UCI campus_auth.multidial.hs_wifi_reset_mode (1=reset-first, 0=reboot-only).
#   LAN/wan untouched on reset. Falls back to reboot after 2 failed resets.
# v3 (2026-12-13 14:25): on CONFIRMED, extract per-MAC association attempt counts
#   within the SAME sliding window into a PERSISTENT log (/overlay/log) so the
#   culprit client survives the watchdog reboot. Also record which AP (phy).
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
# v4 (2026-12-13): WiFi-only reset before reboot. RESET_MODE=1 -> try
# ath11k module reload (LAN stays up); if it keeps storming, fall back to reboot.
RESET_MODE="${HS_WD_RESET_MODE:-}"
[ -n "$RESET_MODE" ] || RESET_MODE=$(uci -q get campus_auth.multidial.hs_wifi_reset_mode 2>/dev/null)
[ -n "$RESET_MODE" ] || RESET_MODE=1
RESET_COUNT_FILE=/tmp/hs_wd_reset_count
RESET_LAST_FILE=/tmp/hs_wd_reset_last
COOLDOWN=180
WINDOW="${HS_WD_WINDOW:-120}"
MIN_ASSOC="${HS_WD_MIN_ASSOC:-6}"
MAX_DONE="${HS_WD_MAX_DONE:-1}"
STREAK="${HS_WD_STREAK:-2}"
STATE=/tmp/hs_watchdog
mkdir -p "$STATE"
LOG=/tmp/hs_watchdog.log
MACLOG=/overlay/log/ath11k_storm_macs.log
mkdir -p "$(dirname "$MACLOG")" 2>/dev/null
NOW=$(date +%s)

# Ignore boot-time association burst.
UP=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
[ "$UP" -ge 300 ] || exit 0

# Cooldown after a WiFi reset: let assoc log drain + WiFi stabilize.
if [ -f "$RESET_LAST_FILE" ]; then
    RL=$(cat "$RESET_LAST_FILE" 2>/dev/null || echo 0)
    case "$RL" in ''|*[!0-9]*) RL=0 ;; esac
    [ $((NOW - RL)) -ge "$COOLDOWN" ] || exit 0
fi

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
        # v3: capture per-MAC assoc-attempt counts over the SAME window into a
        # PERSISTENT log (survives the reboot). Format: time assoc=N done=N | MAC count AP
        # Uses the same epoch/stamp functions so the window matches STORM exactly.
        logread -l 800 2>/dev/null | awk -v now="$NOW" -v win="$WINDOW" -v ts="$(date '+%F %T')" -v na="$ASSOC" -v nd="$DONE" '
        function epoch(yr,mon,day,hh,mm,ss,   jdn) {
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
            t=stamp(); if(t<=0 || now-t>win || now-t<0) next
            mac=""; ap=""
            for(i=1;i<=NF;i++){
                if($i ~ /^[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:/) mac=$i
                if($i ~ /^phy[0-9]+-ap[0-9]+:/) { ap=$i; sub(/:$/,"",ap) }
            }
            if(mac!=""){ cnt[mac]++; where[mac]=ap }
        }
        /EAPOL-4WAY-HS-COMPLETED/ && /hostapd/ {
            t=stamp(); if(t<=0 || now-t>win || now-t<0) next
            for(i=1;i<=NF;i++) if($i ~ /^[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:/) ok[$i]++
        }
        END {
            printf "%s | assoc=%s done=%s | === storm window %ss (MAC assoc attempts, completed in parens) ===\n", ts, na, nd, win
            n=0
            for(m in cnt){
                printf "  %s  count=%d  done=%d  ap=%s\n", m, cnt[m], ok[m]+0, where[m]
                n++
            }
            if(n==0) print "  (no MAC parsed)"
        }
        ' >> "$MACLOG" 2>/dev/null
        logger -t hs-watchdog "storm MAC breakdown written to $MACLOG"
        # CONFIRMED crash dump: capture ath11k/driver/slab/DMA state BEFORE reset.
        # Clear the dump guard on EVERY confirmed storm: with reset-first the box
        # never reboots, so /tmp guard would otherwise survive and silently skip
        # all later dumps in the same boot. 180s reset cooldown prevents spamming.
        rm -f /tmp/ath11k_probe_state/confirmed_dumped 2>/dev/null
        [ -x /usr/bin/ath11k_confirmed_dump.sh ] && /usr/bin/ath11k_confirmed_dump.sh >/dev/null 2>&1
        if [ "$ARMED" = "1" ]; then
            # Decide: WiFi-only reset first, reboot only if repeated resets fail.
            DO_REBOOT=0
            RC=$(cat "$RESET_COUNT_FILE" 2>/dev/null || echo 0)
            case "$RC" in ''|*[!0-9]*) RC=0 ;; esac
            if [ "$RESET_MODE" = "1" ] && [ -x /usr/bin/ath11k_wifi_reset.sh ]; then
                # v5 (2026-12-13): only RAPID re-storms count as reset failures.
                # If the last reset was long ago, WiFi clearly stayed up -> this
                # is a NEW independent storm event; restart the counter so we
                # keep doing WiFi-only reset (LAN stays up) instead of needlessly
                # rebooting the whole box. Without this, 3 storms hours apart
                # all counted as "failures" and forced a full reboot.
                if [ "$RC" -gt 0 ] && [ -f "$RESET_LAST_FILE" ]; then
                    RL2=$(cat "$RESET_LAST_FILE" 2>/dev/null || echo 0)
                    case "$RL2" in ''|*[!0-9]*) RL2=0 ;; esac
                    STABLE="${HS_WD_STABLE_WINDOW:-900}"
                    if [ "$RL2" -gt 0 ] && [ $((NOW - RL2)) -ge "$STABLE" ]; then
                        logger -t hs-watchdog "RESET_MODE: last reset $((NOW-RL2))s ago (>${STABLE}s stable) -> new event, reset count $RC to 0"
                        RC=0
                        echo 0 > "$RESET_COUNT_FILE"
                    fi
                fi
                # If we already reset >=2 times RECENTLY in this boot, the
                # reset is not clearing the lockup -> fall back to full reboot.
                if [ "$RC" -ge 2 ]; then
                    logger -t hs-watchdog "RESET_MODE: $RC resets failed to clear lockup -> falling back to reboot"
                    DO_REBOOT=1
                else
                    logger -t hs-watchdog "RESET_MODE: resetting WiFi only (attempt $((RC+1))), LAN stays up"
                    /usr/bin/ath11k_wifi_reset.sh >/dev/null 2>&1
                    RR=$?
                    RC=$((RC + 1))
                    echo "$RC" > "$RESET_COUNT_FILE"
                    date +%s > "$RESET_LAST_FILE"
                    echo 0 > "$STATE/streak"
                    if [ "$RR" -eq 0 ]; then
                        logger -t hs-watchdog "RESET_MODE: WiFi reset OK (count=$RC), no reboot"
                    else
                        logger -t hs-watchdog "RESET_MODE: WiFi reset FAILED (rc=$RR, count=$RC)"
                    fi
                fi
            else
                DO_REBOOT=1
            fi
            if [ "$DO_REBOOT" = "1" ]; then
                logger -t hs-watchdog "ARMED: rebooting to clear ath11k handshake lockup"
                sync
                sleep 1
                reboot
            fi
        fi
    fi
else
    echo 0 > "$STATE/streak"
fi

L=$(wc -l < "$LOG" 2>/dev/null || echo 0)
[ "$L" -gt 300 ] && { tail -150 "$LOG" > "$LOG.rot"; mv "$LOG.rot" "$LOG"; }
exit 0
