#!/bin/sh
# gomem_monitor.sh - lightweight memory monitor (rebuilt 2026-12-12)
LOG=/overlay/log/gomem-test.log
mkdir -p /overlay/log 2>/dev/null
MEMAVAIL=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
MEMTOTAL=$(awk '/MemTotal/{print $2}' /proc/meminfo)
PCT=$((MEMAVAIL*100/MEMTOTAL))
echo "$(date '+%F %T') MemAvailable=${MEMAVAIL}kB total=${MEMTOTAL}kB pct=${PCT}% load=$(cat /proc/loadavg | awk '{print $1}')" >> $LOG
[ $(wc -l < $LOG 2>/dev/null || echo 0) -gt 2000 ] && tail -1000 $LOG > $LOG.tmp && mv $LOG.tmp $LOG
