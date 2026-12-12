#!/bin/sh
# wifi_stability_watch.sh - read-only WiFi stability observer (rebuilt 2026-12-12)
LOG=/tmp/wifi_stability.log
ASSOC=$(iw dev 2>/dev/null | grep -c 'Interface phy')
HOSTAPD=$(ps | grep -c '[h]ostapd')
AUTH=$(logread 2>/dev/null | grep -c 'auth' )
DEAUTH30=$(logread 2>/dev/null | grep -c 'deauth')
echo "$(date '+%F %T') ifaces=$ASSOC hostapd=$HOSTAPD auth=$AUTH deauth=$DEAUTH30" >> $LOG
[ $(wc -l < $LOG 2>/dev/null || echo 0) -gt 1200 ] && tail -600 $LOG > $LOG.tmp && mv $LOG.tmp $LOG
