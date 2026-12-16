#!/bin/sh
# Storm-TRIGGERED 802.11 monitor capture.
# Rationale: always-on monitor caused ath11k_dp_rx_mon_deliver warn flood + memory
# pinning (46MB avail). This daemon keeps monitor OFF during normal operation and
# ONLY brings it up when the EAPOL collector shows a storm signature:
#   >=3 consecutive 5s windows with txcp>0 AND rxcp=0  (1/4 sent, no 2/4 back)
# It then captures raw over-the-air EAPOL-Key frames for 90s, tears down, and
# writes to a dedicated log so we can answer the decisive question:
#   air has 2/4 but cfg80211 rxcp=0 -> driver/MAC drops uplink 2/4
#   air has NO 2/4                  -> client never transmitted 2/4
# Runs via cron every minute. Handles PHY renumber (dynamic phy discovery).
# NOTE: no pkill/pgrep/timeout on this box - use kill + pidfile.
EAPLOG=/overlay/log/ath11k_eapol_path.log
AIRLOG=/overlay/log/airmon_storm.log
WLOG=/overlay/log/storm_airmon_daemon.log
SNIFF=/usr/bin/airmon_eapol.py
PDIR=/tmp/storm_airmon_pids
STATE=/tmp/storm_airmon_state
mkdir -p "$PDIR"
log(){ echo "$(date '+%F %T') $*" >> "$WLOG"; }

# --- storm detection: last 6 EAPOL windows, count orphan (txcp>0 & rxcp=0) ---
orphan=$(tail -6 "$EAPLOG" 2>/dev/null | awk '
  /txcp=/{tx=0;rx=0;for(i=1;i<=NF;i++){
    if($i~/^txcp=/){split($i,a,"=");tx=a[2]+0}
    if($i~/^rxcp=/){split($i,a,"=");rx=a[2]+0}}
    if(tx>0&&rx==0)o++}
  END{print o+0}')

now=$(date +%s)
active=$(cat "$STATE" 2>/dev/null || echo 0)

if [ "$orphan" -ge 3 ] && [ "$active" -lt "$now" ]; then
  log "STORM DETECTED orphan=$orphan -> start capture 90s"
  echo $((now+90)) > "$STATE"
  active=$((now+90))
fi

if [ "$active" -ge "$now" ]; then
  # discover active AP phys
  PHYS=$(for a in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
    case "$a" in *-ap0) echo "$a"|sed 's/-ap0//';; esac
  done | sort -u)
  idx=0; NEW=" "
  for p in $PHYS; do
    idx=$((idx+1)); mon="wlanstorm$idx"
    want=$(cat "/sys/class/ieee80211/$p/index" 2>/dev/null)
    cur=""
    if iw dev "$mon" info >/dev/null 2>&1; then
      cw=$(iw dev "$mon" info 2>/dev/null | awk '/wiphy/{print $2}')
      [ -n "$cw" ] && cur=$(cat "/sys/class/ieee80211/phy$cw/index" 2>/dev/null)
    fi
    if ! iw dev "$mon" info >/dev/null 2>&1 || [ "$cur" != "$want" ]; then
      iw dev "$mon" del >/dev/null 2>&1
      pf="$PDIR/$mon"; [ -f "$pf" ] && { kill "$(cat "$pf")" >/dev/null 2>&1; rm -f "$pf"; }
      iw phy "$p" interface add "$mon" type monitor >/dev/null 2>&1 || { log "add $mon on $p FAILED"; continue; }
      ip link set "$mon" up 2>/dev/null
      sleep 1
      setsid python3 "$SNIFF" "$mon" "$AIRLOG" >/dev/null 2>&1 < /dev/null &
      echo $! > "$PDIR/$mon"
      log "started $mon on $p (idx=$want) pid=$! -> $AIRLOG"
    fi
    NEW="$NEW$mon "
  done
  # remove stale storm monitors
  for m in $(iw dev 2>/dev/null | awk '/Interface/{print $2}' | grep '^wlanstorm'); do
    case " $NEW " in *" $m "*) ;; *)
      pf="$PDIR/$m"; [ -f "$pf" ] && { kill "$(cat "$pf")" >/dev/null 2>&1; rm -f "$pf"; }
      iw dev "$m" del >/dev/null 2>&1; log "removed stale $m";; esac
  done
else
  # capture window ended (or forced off) -> always clean up any wlanstorm leftovers
  leftovers=$(iw dev 2>/dev/null | awk '/Interface/{print $2}' | grep -c '^wlanstorm')
  procs=$(ps | grep 'airmon_eapol.py wlanstorm' | grep -v grep | wc -l)
  if [ "$leftovers" -gt 0 ] || [ "$procs" -gt 0 ]; then
    log "capture window ended -> teardown (ifaces=$leftovers procs=$procs)"
    for pf in "$PDIR"/*; do
      [ -f "$pf" ] || continue
      kill "$(cat "$pf")" >/dev/null 2>&1; rm -f "$pf"
    done
    # kill by cmdline too (pidfile may be stale after PHY drift)
    for pid in $(ps | grep 'airmon_eapol.py wlanstorm' | grep -v grep | awk '{print $1}'); do
      kill "$pid" >/dev/null 2>&1
    done
    for m in $(iw dev 2>/dev/null | awk '/Interface/{print $2}' | grep '^wlanstorm'); do
      iw dev "$m" del >/dev/null 2>&1
    done
    log "teardown done"
  fi
  echo 0 > "$STATE"
fi
