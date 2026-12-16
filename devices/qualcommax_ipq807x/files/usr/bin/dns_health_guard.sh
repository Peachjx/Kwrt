#!/bin/sh
# dns_health_guard.sh - keep DNS resolvable and /tmp from filling (runs from cron).
# Guards against: dead 127.0.0.1#5353 upstream (smartdns removed), dnsquery.log
# growing unbounded, logrotate script losing exec bit after flash.
LOG=/tmp/dnsquery.log
# 1) exec bit for rotator
chmod +x /usr/bin/dnsquery_rotate.sh 2>/dev/null
# 2) /tmp pressure emergency: if > 90% or dnsquery.log > 8MB, truncate
TMPUSED=$(df -P /tmp 2>/dev/null | awk 'NR==2{gsub("%","",$5);print $5}')
case "$TMPUSED" in ''|*[!0-9]*) TMPUSED=0;; esac
SZ=0; [ -f "$LOG" ] && SZ=$(wc -c < "$LOG" 2>/dev/null || echo 0)
case "$SZ" in ''|*[!0-9]*) SZ=0;; esac
if [ "$TMPUSED" -ge 90 ] || [ "$SZ" -gt 8388608 ]; then
    tail -200 "$LOG" > /overlay/log/dnsquery.emergency.log 2>/dev/null
    : > "$LOG" 2>/dev/null
    logger -t dns-guard "emergency truncate dnsquery.log (tmp=${TMPUSED}% size=${sz}B)"
fi
# 3) repair dead upstream
if grep -q "127.0.0.1#5353" /etc/config/dhcp; then
    uci -q delete dhcp.@dnsmasq[0].server
    uci add_list dhcp.@dnsmasq[0].server="211.80.233.7"
    uci add_list dhcp.@dnsmasq[0].server="119.29.29.29"
    uci commit dhcp
    /etc/init.d/dnsmasq restart >/dev/null 2>&1
    logger -t dns_health_guard "repaired dead DNS upstream"
fi
