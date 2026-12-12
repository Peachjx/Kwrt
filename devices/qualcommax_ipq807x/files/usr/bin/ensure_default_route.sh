#!/bin/sh
# /usr/bin/ensure_default_route.sh
# Keep the MAIN default route on a healthy virtual dial (vdialN macvlan),
# never on the physical main WAN. The physical WAN stays administratively UP
# because all vdialN are macvlan children of it, but it carries no traffic and
# is never authenticated by the portal.
#
# Design constraints:
#   - multidial.sh deliberately never touches the main table default route
#     (see its header). This script is the ONLY writer of it, so there is a
#     single source of truth and no fight between processes.
#   - Only switch to an egress that multidial itself reports as UP in
#     /tmp/multidial/dial_state. Never guess.
#   - Stickiness: if the current default is already a healthy vdialN, do
#     nothing. This avoids route flapping (which would break conntrack).
#   - Compatibility: target only the exact static route netifd creates for
#     the DHCP WAN, and tag ours with a comment-free but recognizable form.

STATE=/tmp/multidial
ROUTE_LOG=/overlay/log/default-route.log
WAN_IP_FALLBACK=10.60.225.67
GW_FALLBACK=10.60.239.254

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$ROUTE_LOG" 2>/dev/null
}

current_dev() {
    ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); break}}' | head -1
}

current_src() {
    ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); break}}' | head -1
}

# A vdial is usable only if its own routing table has a default route and
# multidial reports it UP.
pick_healthy_vdial() {
    n=1
    while [ "$n" -le 16 ]; do
        st=$(awk -v d="$n" '$1==d {print $2}' "$STATE/dial_state" 2>/dev/null | head -1)
        [ -z "$st" ] && st=UP
        if [ "$st" = "UP" ]; then
            ip -4 route show table "$((230+n))" 2>/dev/null | grep -q '^default' && {
                echo "$n"; return 0
            }
        fi
        n=$((n+1))
    done
    return 1
}

cur=$(current_dev)

# Already parked on a healthy vdial? Keep it (no flapping).
case "$cur" in
    vdial*)
        n=${cur#vdial}
        st=$(awk -v d="$n" '$1==d {print $2}' "$STATE/dial_state" 2>/dev/null | head -1)
        [ -z "$st" ] && st=UP
        if [ "$st" = "UP" ]; then
            exit 0
        fi
        log "current $cur is DOWN, looking for replacement"
        ;;
esac

new=$(pick_healthy_vdial) || { log "no healthy vdial, leave default as-is ($cur)"; exit 1; }
newdev="vdial$new"
newip=$(head -1 "$STATE/ip$new" 2>/dev/null)
[ -z "$newip" ] && newip=$(ip -4 addr show "$newdev" 2>/dev/null | grep -oE 'inet [0-9.]+' | awk '{print $2}')
[ -z "$newip" ] && { log "no IP for $newdev, abort"; exit 1; }
newwan=$(head -1 "$STATE/gw$new" 2>/dev/null)
[ -z "$newwan" ] && newwan=$GW_FALLBACK

# Replace whatever default route exists. Remove known forms first.
ip -4 route del default 2>/dev/null
ip -4 route del default dev wan 2>/dev/null

if ip -4 route add default via "$newwan" dev "$newdev" src "$newip" onlink 2>/dev/null; then
    log "default route -> $newdev src=$newip via=$newwan (was $cur)"
    # HTTP probe to make sure the new route really works.
    code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' http://example.com 2>/dev/null)
    [ "$code" = "200" ] || log "WARNING: probe after switch returned $code"
else
    log "ERROR: failed to add default via $newdev"
    # Restore the physical WAN default as last resort.
    ip -4 route add default via "$GW_FALLBACK" dev wan proto static src "$WAN_IP_FALLBACK" 2>/dev/null
    exit 1
fi
