#!/bin/sh
# [2026-12-09] Architecture: main WAN is a physical uplink and needs NO ePortal auth.
# Only virtual vdial egresses are authenticated (by multidial.sh auth_dial).
# Skip the legacy main-WAN auth probe/login so it cannot flip degraded=1 or
# rotate the WAN MAC for no reason. Controlled by campus_auth.auth.skip_wan_auth.
if [ "$(uci -q get campus_auth.auth.skip_wan_auth 2>/dev/null)" = "1" ]; then
    exit 0
fi

# /usr/libexec/campus-auth/monitor.sh
# Invoked by cron every minute. If the router is NOT online on the campus
# network, trigger a portal login. If the failure looks like a shared-internet
# ban, back off (do NOT hammer the login endpoint) and rotate the WAN MAC for a
# fresh identity if enabled.
#
# IMPORTANT: this campus signals a shared-internet BAN by returning a 302
# redirect to www.sharecnt.asia (or selfservice) with an EMPTY body. The ban is
# therefore visible only in the redirect Location header, never in the body.
# We must inspect both the body AND the redirect Location to classify state.
#
# To avoid a re-login storm: after a successful login the campus session takes
# ~10-30s to come up. A fresh login *resets* that delay, so if we keep logging in
# every minute the session never stabilizes. We therefore enforce a LOGIN_GRACE
# window during which we will not submit another login, letting the session settle.
#
# FAILURE COOLDOWN: if auto-login fails FAIL_LIMIT times in a row, we stop trying
# for COOLDOWN seconds (default 30 min). This prevents two failure modes:
#   1. hammering the endpoint and tripping an account-level penalty / graphic
#      captcha (which then forces manual verification anyway);
#   2. fighting the user while they manually verify on a device behind the router
#      (the popup auth page). The cooldown window is when manual verification
#      happens, after which the next cycle will try again.

CFG="campus_auth.auth"
enabled=$(uci -q get $CFG.enabled 2>/dev/null)
[ "$enabled" != "1" ] && exit 0

# Dedicated, human-readable auth log for troubleshooting (timestamped, file + syslog).
CAUTH_LOGDIR=/tmp/log/campus-auth
mkdir -p "$CAUTH_LOGDIR" 2>/dev/null
log(){
	local msg="[$(date '+%Y-%m-%d %H:%M:%S')] [monitor] $*"
	echo "$msg" >> "$CAUTH_LOGDIR/auth.log" 2>/dev/null
	printf '%s\n' "$*" | logger -t campus-auth 2>/dev/null
}

# DEGRADED state: auto-login gave up after a failure and stepped aside so the
# devices behind the router can authenticate manually. Sticky until the user
# clears it. This distinguishes "user turned it off" from "auto-degraded".
degraded=$(uci -q get $CFG.degraded 2>/dev/null)
if [ "$degraded" = "1" ]; then
	log "DEGRADED (manual login active on devices behind router). Resume auto-login: uci set campus_auth.auth.degraded=0; uci commit campus_auth"
	exit 0
fi

LOGIN_GRACE=120                      # s: don't re-login within this window after an attempt
FAIL_LIMIT=1                        # consecutive login failures before backing off
COOLDOWN=1800                       # s: 30-min cooldown after FAIL_LIMIT consecutive failures

FAILFILE=/tmp/.campus_failcount
COOLFILE=/tmp/.campus_cooldown_until
LASTLOGIN=$(cat /tmp/.campus_lastlogin 2>/dev/null)
now=$(date +%s)

failcount=$(cat "$FAILFILE" 2>/dev/null); [ -z "$failcount" ] && failcount=0
cooldown_until=$(cat "$COOLFILE" 2>/dev/null); [ -z "$cooldown_until" ] && cooldown_until=0

# Probe real egress. Capture status, body, and the redirect Location header.
code=$(curl -ks -m 8 -o /tmp/.campus_probe -D /tmp/.campus_hdr -w '%{http_code}' http://example.com 2>/dev/null)
body=$(cat /tmp/.campus_probe 2>/dev/null)
rdr=$(grep -iE '^[[:space:]]*location:' /tmp/.campus_hdr 2>/dev/null | tail -1 | sed -E 's/^[[:space:]]*location:[[:space:]]*//I' | tr -d '\r')

# Classify the probe:
#   online  - 200 and no portal markers
#   banned  - any sharecnt.asia / selfservice reference (body or redirect)
#   offline - everything else (ePortal reachable but not authenticated)
online=0; banned=0
if [ "$code" = "200" ] && ! echo "$body" | grep -qiE 'index\.jsp|sharecnt\.asia|selfservice'; then
	online=1
fi
if echo "$body $rdr" | grep -qiE 'sharecnt\.asia|selfservice'; then
	banned=1
fi

# Already online -> clear any login grace / failure / cooldown state and exit.
if [ "$online" = "1" ]; then
	rm -f "$FAILFILE" "$COOLFILE" /tmp/.campus_lastlogin /tmp/.campus_qs /tmp/.campus_qs_raw
	exit 0
fi

MR="campus_auth.macrand"
if [ "$banned" = "1" ]; then
	# A shared-internet ban is active. Do NOT hammer the login endpoint (that can
	# worsen an account-level penalty). Rotate the WAN MAC (if enabled) for a
	# fresh identity, with a cooldown, and wait for the ban to lift.
	# A ban is NOT counted toward the login-failure limit.
	rm -f "$FAILFILE"
	log "shared-internet BAN detected (redirect to sharecnt/selfservice); backing off, not logging in"
	if [ "$(uci -q get $MR.enabled 2>/dev/null)" = "1" ] \
	   && [ "$(uci -q get $MR.mode 2>/dev/null)" = "onfail" ]; then
		# A ban is authoritative, so recover fast: rotate as soon as 60s have
		# passed since the last rotation (guards against a tight MAC-flapping
		# loop while still clearing the ban far quicker than the 600s default).
		last=$(uci -q get $MR.last_ts 2>/dev/null)
		if [ -z "$last" ] || [ $((now - ${last:-0})) -ge 60 ]; then
			/usr/libexec/campus-auth/macrand.sh randomize
			uci -q set $MR.last_ts="$now"; uci commit campus_auth
			rm -f /tmp/.campus_qs   # new MAC => the cached portal QS is stale
			log "rotated WAN MAC for a fresh identity (will retry login after ban lifts)"
			# Re-authenticate immediately (backgrounded) so the unauthenticated
			# window - during which HTTPS is redirected to the portal with a
			# mismatched cert (browser "隐私错误") - is as short as possible.
			( sleep 6; /usr/libexec/campus-auth/autologin.sh --force ) >/dev/null 2>&1 &
		fi
	fi
	exit 0
fi

# During the 30-min cooldown after repeated failures, do NOT attempt login.
# This is the window the user uses to verify manually on a device behind the router.
if [ "$now" -lt "$cooldown_until" ]; then
	remain=$((cooldown_until - now))
	log "in ${FAIL_LIMIT}-failure cooldown; ${remain}s remaining; skipping auto-login (verify manually on a device behind the router)"
	exit 0
fi

# Not banned, not online. If we just attempted a login recently, wait for the
# session to establish instead of hammering the endpoint again (each new login
# resets the campus authorization delay, which would prevent stabilization).
if [ -n "$LASTLOGIN" ] && [ $((now - ${LASTLOGIN:-0})) -lt $LOGIN_GRACE ]; then
	log "login attempted $((now - LASTLOGIN))s ago; waiting for session to establish (grace ${LOGIN_GRACE}s), not logging in again"
	exit 0
fi

# Not banned, not authenticated, outside grace and outside cooldown -> log in.
date +%s > /tmp/.campus_lastlogin
/usr/libexec/campus-auth/autologin.sh --force

# Re-classify egress to decide whether THIS attempt succeeded.
code=$(curl -ks -m 8 -o /tmp/.campus_probe -D /tmp/.campus_hdr -w '%{http_code}' http://example.com 2>/dev/null)
body=$(cat /tmp/.campus_probe 2>/dev/null)
rdr=$(grep -iE '^[[:space:]]*location:' /tmp/.campus_hdr 2>/dev/null | tail -1 | sed -E 's/^[[:space:]]*location:[[:space:]]*//I' | tr -d '\r')
if [ "$code" = "200" ] && ! echo "$body" | grep -qiE 'index\.jsp|sharecnt\.asia|selfservice'; then
	# Success: clear failure/cooldown/degraded state.
	rm -f "$FAILFILE" "$COOLFILE" /tmp/.campus_lastlogin
	uci -q set $CFG.degraded=0; uci commit campus_auth
	chmod 600 /etc/config/campus_auth /etc/config/ua3f 2>/dev/null
	log "auto-login succeeded; cleared degraded state"
else
	# Failure: DEGRADE rather than hammer the endpoint. Step aside so the
	# devices behind the router can authenticate manually at the ePortal.
	# Sticky until the user resumes (uci set campus_auth.auth.degraded=0).
	uci -q set $CFG.degraded=1; uci commit campus_auth
	chmod 600 /etc/config/campus_auth /etc/config/ua3f 2>/dev/null
	log "auto-login FAILED once -> DEGRADED: router will NOT retry. Devices behind the router may now log in manually at the ePortal (http://172.16.4.77/eportal/). Resume auto-login: uci set campus_auth.auth.degraded=0; uci commit campus_auth"
fi
