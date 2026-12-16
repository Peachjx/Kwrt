#!/bin/sh
# One-click rollback for the local captive-portal probe responder.
# Removes: UCI address= entries, nft redirect rule, service, files.
set -e

FAKEIP=172.31.255.254

echo "[rollback 1/5] stop & disable service"
/etc/init.d/captive_portal stop 2>/dev/null || true
/etc/init.d/captive_portal disable 2>/dev/null || true

echo "[rollback 2/5] remove nft redirect rule & unbind fake IP"
for h in $(nft -a list chain ip nat PREROUTING 2>/dev/null | awk '/captive204/{print $NF}'); do
    nft delete rule ip nat PREROUTING handle "$h" 2>/dev/null || true
done
ip addr del "$FAKEIP/32" dev br-lan 2>/dev/null || true

echo "[rollback 3/5] remove dnsmasq address= entries"
for d in connectivitycheck.gstatic.com clients3.google.com captive.apple.com \
         www.msftconnecttest.com www.msftncsi.com www.google.com; do
    uci -q del_list "dhcp.@dnsmasq[0].address=/$d/$FAKEIP"
done
uci -q del_list "dhcp.@dnsmasq[0].address=/www.google.com/$FAKEIP"
uci commit dhcp 2>/dev/null || true
/etc/init.d/dnsmasq restart 2>/dev/null || true

echo "[rollback 4/5] remove cron watchdog entry"
sed -i '/captive_portal_watch/d' /etc/crontabs/root 2>/dev/null || true
/etc/init.d/cron restart 2>/dev/null || true

echo "[rollback 5/5] remove files"
kill "$(cat /var/run/captive_portal.pid 2>/dev/null)" 2>/dev/null || true
rm -f /usr/bin/captive_portal.py /etc/init.d/captive_portal /usr/bin/captive_portal_watch.sh
rm -f /overlay/log/captive_portal.log

echo "ROLLBACK DONE. DNS/probe restored to pre-install state."
