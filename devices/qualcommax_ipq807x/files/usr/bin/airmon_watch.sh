#!/bin/sh
# Monitor-mode EAPOL sniffer keeper (v2).
# Ensures one monitor interface per active AP phy, and one sniffer per monitor.
# Runs every minute via cron; self-heals after ath11k reset (PHY renumber).
# NOTE: this box has NO pkill/pgrep/timeout - use kill + ps/grep + pidfiles.
LOG=/overlay/log/airmon_watch.log
SNIFF=/usr/bin/airmon_eapol.py
MAXLOG=/overlay/log/airmon_eapol.log
PDIR=/tmp/airmon_pids
mkdir -p "$PDIR"

log(){ echo "$(date '+%F %T') $*" >> "$LOG"; }

kill_sniffer(){  # $1 = monitor iface name
  local pf="$PDIR/$1"
  [ -f "$pf" ] && { kill "$(cat "$pf")" >/dev/null 2>&1; rm -f "$pf"; }
}

sniffer_alive(){  # $1 = iface
  local pf="$PDIR/$1"
  [ -f "$pf" ] || return 1
  kill -0 "$(cat "$pf")" >/dev/null 2>&1 || return 1
  # also confirm cmdline matches this iface
  tr '\0' ' ' < "/proc/$(cat "$pf")/cmdline" 2>/dev/null | grep -q "airmon_eapol.py $1" || return 1
  return 0
}

# bound log
L=$(wc -l < "$MAXLOG" 2>/dev/null || echo 0)
[ "$L" -gt 8000 ] && { tail -5000 "$MAXLOG" > "$MAXLOG.rot" && mv "$MAXLOG.rot" "$MAXLOG"; }

# discover AP phys currently up (netdev phyN-ap0 -> phy N)
PHYS=$(for a in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
  case "$a" in *-ap0) echo "$a" | sed 's/-ap0//';; esac
done | sort -u)

idx=0
NEW=" "
for p in $PHYS; do
  idx=$((idx+1))
  mon="wlanmon$idx"
  wantphy=$(cat "/sys/class/ieee80211/$p/index" 2>/dev/null)
  curphy=""
  if iw dev "$mon" info >/dev/null 2>&1; then
    curw=$(iw dev "$mon" info 2>/dev/null | awk '/wiphy/{print $2}')
    [ -n "$curw" ] && curphy=$(cat "/sys/class/ieee80211/phy$curw/index" 2>/dev/null)
  fi
  if ! iw dev "$mon" info >/dev/null 2>&1 || [ "$curphy" != "$wantphy" ]; then
    iw dev "$mon" del >/dev/null 2>&1
    kill_sniffer "$mon"
    iw phy "$p" interface add "$mon" type monitor >/dev/null 2>&1
    ip link set "$mon" up 2>/dev/null
    log "recreated $mon on $p (index=$wantphy old=$curphy)"
    sleep 1
    setsid python3 "$SNIFF" "$mon" >/dev/null 2>&1 < /dev/null &
    echo $! > "$PDIR/$mon"
    log "started sniffer $mon pid=$!"
  fi
  NEW="$NEW$mon "
done

# remove stale monitors not wanted
for m in $(iw dev 2>/dev/null | awk '/Interface/{print $2}' | grep '^wlanmon'); do
  case " $NEW " in *" $m "*) ;; *)
    kill_sniffer "$m"
    iw dev "$m" del >/dev/null 2>&1
    log "removed stale $m"
    ;; esac
done

# ensure each wanted monitor has a live sniffer
for m in $NEW; do
  [ -z "$m" ] && continue
  if ! sniffer_alive "$m"; then
    kill_sniffer "$m"
    setsid python3 "$SNIFF" "$m" >/dev/null 2>&1 < /dev/null &
    echo $! > "$PDIR/$m"
    log "restarted sniffer $m pid=$!"
  fi
done
