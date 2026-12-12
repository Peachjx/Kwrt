#!/bin/sh
# campus-auth: link aggregation dataplane (per-connection multi-egress)
#
# Aggregated client -> ct mark 1..5 on the first packet of every NEW connection
#                   -> pkt mark = ct mark << 16   (0x10000..0x50000)
#                   -> ip rule fwmark 0xN0000/0x1f0000 lookup 231..235
#                   -> UA3F bypass, so 80/443 is not hijacked into the
#                      single-instance proxy (which can only use one egress)
#
# Devices that are NOT aggregated keep their existing pin rule
# "ip rule from <ip> lookup <table>" at priority 2000+, so both modes coexist.
# Anti-detection (TTL/IPID/MSS) is kernel-level and still applies; devices that
# keep using UA3F keep their UA rewrite untouched.
#
# UA3F hijacks in TWO layers, both must be bypassed:
#   inet UA3F PREROUTING   (nft,    nat, priority -120)  tcp/443 redirect
#   ip   nat  PREROUTING   (iptables, nat, priority -100) tcp/443 + tcp/80
# mwan3 ORs 0x3F00 into every packet mark, hence the /0x1f0000 mask on our
# ip rules -- it must not be able to break the routing decision.
#
# Idempotent. Runs from a procd respawn loop every 15s (see /etc/init.d/campus-agg)
# and right after a config change.  Tick is 45s (was 15s) to keep the
# frequent agg_sync aggregation off the busy download path.

API=/usr/libexec/campus-auth/multidial_api.py
PY=/usr/bin/python3
S=/tmp/campus_agg
LIST=$S/active
PREV=$S/active.prev
NFT=$S/rules.nft
IPT_STATE=$S/ipt_clients
log() { logger -t campus-agg "$*" 2>/dev/null; }

if [ "$1" = "daemon" ]; then
	while :; do
		"$0" >/dev/null 2>&1
		sleep 45
	done
	exit 0
fi

mkdir -p "$S"
"$PY" "$API" --mode agg_emit > "$LIST.new" 2>/dev/null
mv "$LIST.new" "$LIST" 2>/dev/null
[ -f "$LIST" ] || : > "$LIST"

ipspace=$(awk 'NF{printf "%s%s", (n++?" ":""), $1}' "$LIST")

ensure_nft_bypass() {
	# $1 = space separated client IPs
	nft list chain inet UA3F PREROUTING >/dev/null 2>&1 || return 0
	nft list set inet UA3F UA3F_AGG_BYPASS >/dev/null 2>&1 || \
		nft add set inet UA3F UA3F_AGG_BYPASS '{ type ipv4_addr; }' 2>/dev/null
	nft list chain inet UA3F PREROUTING 2>/dev/null | grep -q 'saddr @UA3F_AGG_BYPASS return' || \
		nft insert rule inet UA3F PREROUTING ip saddr @UA3F_AGG_BYPASS return 2>/dev/null
	nft flush set inet UA3F UA3F_AGG_BYPASS 2>/dev/null
	for a in $1; do
		nft add element inet UA3F UA3F_AGG_BYPASS "{ $a }" 2>/dev/null
	done
	return 0
}

ensure_zapret_bypass() {
	# tpws grabs every LAN 443 at dstnat-1 (dnat ip to 127.0.0.127:988).
	nft list chain inet zapret dnat_pre >/dev/null 2>&1 || return 0
	nft list set inet zapret campus_agg_bypass >/dev/null 2>&1 || \
		nft add set inet zapret campus_agg_bypass '{ type ipv4_addr; }' 2>/dev/null
	nft list chain inet zapret dnat_pre 2>/dev/null | grep -q 'saddr @campus_agg_bypass return' || \
		nft insert rule inet zapret dnat_pre ip saddr @campus_agg_bypass return 2>/dev/null
	nft flush set inet zapret campus_agg_bypass 2>/dev/null
	for a in $1; do
		nft add element inet zapret campus_agg_bypass "{ $a }" 2>/dev/null
	done
	return 0
}

ensure_ipt_bypass() {
	# $1 = space separated client IPs
	old=$(cat "$IPT_STATE" 2>/dev/null)
	for a in $old; do
		case " $1 " in
			*" $a "*) ;;
			*) iptables -t nat -D PREROUTING -s "$a" -j RETURN 2>/dev/null ;;
		esac
	done
	: > "$IPT_STATE"
	for a in $1; do
		echo "$a" >> "$IPT_STATE"
		iptables -t nat -C PREROUTING -s "$a" -j RETURN 2>/dev/null || \
			iptables -t nat -I PREROUTING 1 -s "$a" -j RETURN 2>/dev/null
	done
	return 0
}

apply_rules() {
	# Only spread across dials whose table actually has a default route: a
	# scaled-down set (or a dial that failed to come up) must not blackhole
	# 1/N of the connections.
	tables=""
	for t in 231 232 233 234 235 236 237 238 239 240; do
		ip route show table $t 2>/dev/null | grep -q '^default' && tables="$tables $t"
	done
	n=$(echo $tables | wc -w)
	[ "$n" -gt 0 ] || return 1

	{
		echo 'table inet campus_agg {'
		echo '	set clients { type ipv4_addr; }'
		echo '	chain egress {'
		echo '		type filter hook prerouting priority -151; policy accept;'
		echo '		ip saddr @clients ip daddr != { 172.31.255.0/24, 224.0.0.0/4, 169.254.0.0/16, 255.255.255.255 } ct state new ct mark 0 counter ct mark set numgen inc mod '$n' offset 1'
		echo '		ip saddr @clients meta mark set ct mark << 16'
		echo '	}'
		echo '}'
		[ -n "$ipspace" ] && echo "add element inet campus_agg clients { $(echo "$ipspace" | tr ' ' ',') }"
	} > "$NFT"

	if ! nft -f "$NFT" 2>>"$S/err"; then
		log "nft apply failed: $(tail -n 1 "$S/err" 2>/dev/null)"
		return 1
	fi

	i=0
	for t in $tables; do
		p=$((1101 + i))
		m=$(printf '0x%05x' $(( (i + 1) * 65536 )))
		if ! ip rule show 2>/dev/null | grep "^$p:" | grep -q "$m/0x1f0000 lookup $t\$"; then
			ip rule del priority $p 2>/dev/null
			ip rule add fwmark "$m/0x1f0000" lookup "$t" priority $p 2>/dev/null
		fi
		i=$((i + 1))
	done
	while [ $i -lt 10 ]; do
		ip rule del priority $((1101 + i)) 2>/dev/null
		i=$((i + 1))
	done

	ensure_nft_bypass "$ipspace"
	ensure_zapret_bypass "$ipspace"
	ensure_ipt_bypass "$ipspace"
	return 0
}

teardown_rules() {
	nft list table inet campus_agg >/dev/null 2>&1 && nft delete table inet campus_agg
	i=0
	while [ $i -lt 10 ]; do
		ip rule del priority $((1101 + i)) 2>/dev/null
		i=$((i + 1))
	done
	if nft list chain inet UA3F PREROUTING >/dev/null 2>&1; then
		for h in $(nft -a list chain inet UA3F PREROUTING 2>/dev/null \
			| grep 'UA3F_AGG_BYPASS' | grep -oE 'handle [0-9]+' | awk '{print $2}'); do
			nft delete rule inet UA3F PREROUTING handle "$h" 2>/dev/null
		done
		nft flush set inet UA3F UA3F_AGG_BYPASS 2>/dev/null
	fi
	if nft list chain inet zapret dnat_pre >/dev/null 2>&1; then
		for h in $(nft -a list chain inet zapret dnat_pre 2>/dev/null 			| grep 'campus_agg_bypass' | grep -oE 'handle [0-9]+' | awk '{print $2}'); do
			nft delete rule inet zapret dnat_pre handle "$h" 2>/dev/null
		done
		nft flush set inet zapret campus_agg_bypass 2>/dev/null
	fi
	ensure_ipt_bypass ""
	return 0
}

# Always drop our table first: idempotent, and a broken ruleset falls back to
# plain pin-routing instead of leaving half-applied state behind.
nft list table inet campus_agg >/dev/null 2>&1 && nft delete table inet campus_agg

if [ -s "$LIST" ]; then
	apply_rules || teardown_rules
else
	teardown_rules
fi

"$PY" "$API" --mode agg_sync >/dev/null 2>&1

# log only on change, never every 15s
if ! cmp -s "$LIST" "$PREV" 2>/dev/null; then
	cp "$LIST" "$PREV" 2>/dev/null
	if [ -s "$LIST" ]; then
		log "active clients: $(echo "$ipspace" | tr ' ' ',')"
	else
		log "no aggregation clients (pin-routing only)"
	fi
fi
exit 0
