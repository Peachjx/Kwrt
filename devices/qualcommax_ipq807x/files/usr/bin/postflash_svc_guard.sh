#!/bin/sh
# post-flash service guard: services that failed at boot (exit 127, python3 was absent)
# must be re-launched once python3 is available. Runs each minute from cron.
[ -x /usr/bin/python3 ] || exit 0
# ua3f
if ! ps w 2>/dev/null | grep -q '[u]sr/bin/ua3f'; then
    /etc/init.d/ua3f restart >/dev/null 2>&1
    logger -t svc-guard "ua3f relaunched"
fi
# bandix
if ! ps w 2>/dev/null | grep -q '[u]sr/bin/bandix'; then
    /etc/init.d/bandix restart >/dev/null 2>&1
    logger -t svc-guard "bandix relaunched"
fi
# multidial (5 dials) - check agg daemon as proxy
if ! ps w 2>/dev/null | grep -q '[a]gg_apply.sh daemon'; then
    chmod +x /usr/libexec/campus-auth/*.sh 2>/dev/null
    /etc/init.d/campus-multidial start >/dev/null 2>&1
    logger -t svc-guard "multidial relaunched"
fi
