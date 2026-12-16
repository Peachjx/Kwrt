#!/bin/sh
# campus-auth-api daemon watchdog (re-launch collector if python3 was missing at boot).
P=/usr/libexec/campus-auth/multidial_api.py
[ -x /usr/bin/python3 ] || exit 0
[ -f "$P" ] || exit 0
if ps w 2>/dev/null | grep -F "$P --mode daemon" | grep -v grep >/dev/null 2>&1; then
	exit 0
fi
/etc/init.d/campus-auth-api restart >/dev/null 2>&1
logger -t campus-api-guard "collector was down, restarted"
