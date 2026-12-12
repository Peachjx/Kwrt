#!/bin/sh
# =============================================================================
# campus-auth : single-line / multi-line multi-dial engine  (v2)
# -----------------------------------------------------------------------------
# ONE physical uplink -> N extra macvlan WAN egresses. Each egress has its own
# MAC, DHCP fingerprint, IP, Ruijie ePortal session, NAT and routing table.
#
# Design (verified on Kwrt 25.12 / Ruijie ePortal / UA3F 0.7.x):
#  * Exactly ONE UA3F instance and ONE anti-detection ruleset stay running.
#    CA / cert_portal / TTL / IPID / MSS / trust list are NOT touched.
#  * HTTPS policy (campus_auth.multidial.https_mode, default 'proxy'):
#    full TLS MitM (ua3f --mitm) wedges LAN HTTPS in a multi-dial setup -
#    clients get a TCP handshake then zero bytes (A/B verified). With
#    --mitm off, the SAME 443 REDIRECT chain passes HTTPS through fine and
#    HTTP still gets the per-egress SRC-IP UA rewrite. So 'proxy' keeps all
#    shared CA/MitM config unchanged and only pins ua3f.main.mitm_enabled=0,
#    self-healing after a LuCI save or mitm_setup.sh enable flips it back.
#  * UA3F REDIRECT originates its outbound connections from the PRIMARY WAN IP
#    (SO_MARK 201) - DNAT to a dial IP cannot change that (lab-tested).
#    => primary WAN keeps carrying the single UA3F instance's proxy traffic;
#       the N dial egresses carry forwarded traffic (UDP/QUIC, CDN ipset hits,
#       everything that bypasses the UA3F redirect).
#  * "Every egress is a DIFFERENT device": unique MAC + DHCP hostname/client-id
#    + IP + auth session, PLUS a per-egress unified User-Agent delivered by the
#    SINGLE UA3F instance through SRC-IP rules in RULE rewrite mode. Devices
#    inside one egress share that egress' UA (looks like one PC per egress).
#  * LAN clients stay in one L2/L3 (br-lan is never touched).
#  * Clients are distributed by REAL TRAFFIC, not by device count: a balancer
#    reads per-egress byte counters and migrates the heaviest device off the
#    busiest egress onto the idlest one, with hysteresis + cooldown.
#  * The main table / primary WAN default route are NEVER modified.
#
# Subcommands: start | stop | restart | status | tick | balance | route N |
#              auth [N] | uasync | install | uninstall
# =============================================================================
set -u

CFG="campus_auth.multidial"
LOGDIR=/tmp/log/campus-auth
LOG="$LOGDIR/multidial.log"
STATE=/tmp/multidial
PORTAL=172.16.4.77
LOGIN_URL="http://172.16.4.77/eportal/InterFace.do?method=login"
AUTH_UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0"
NFT_TABLE=multidial
NFT_CHAIN=srcnat
PORT_CONF=/etc/config/ua3f
UASTATE=/etc/ua3f/multidial-ua.json
# Persist the original UA3F rewrite config OUTSIDE /tmp: the router reboots
# daily at 06:00, and a /tmp backup would vanish exactly when it is needed.
UAORIG=/etc/ua3f/multidial-orig.conf
# Persisted per-egress "device identity" (MAC + UA). Fully random on first
# use, then STABLE across restarts/reboots so the campus session, the macvlan
# interface and the UA3F rewrite rules all agree on one identity per dial.
# Lives under /etc (not /tmp) so it survives the router's daily reboot.
IDENT_FILE=/etc/ua3f/multidial-identities

mkdir -p "$LOGDIR" "$STATE" 2>/dev/null

log() {
    printf '[%s] %s\n' "$(date '+%F %T')" "$*" >> "$LOG" 2>/dev/null
    printf '%s\n' "$*" | logger -t multidial 2>/dev/null
}

# Record the last auto-scale decision so the dashboard / API can show what the
# engine decided and why (action, trigger, load, how many egresses were added).
scale_info() {
    {
        echo "ts=$(date +%s)"
        echo "action=${1:-}"
        echo "trigger=${2:-}"
        echo "threshold=${3:-}"
        echo "total_load=${4:-0}"
        echo "hot=${5:-0}"
        echo "added=${6:-0}"
        echo "note=${7:-}"
        # Which direction triggered the expansion: down | up | both | ""
        echo "direction=${8:-}"
        # How many egresses the AUTO SHRINK just took offline
        echo "removed=${9:-0}"
    } > "$STATE/scale_info" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Serialise every state-mutating subcommand. cron tick, the boot init script,
# LuCI buttons and manual calls can otherwise overlap and corrupt assign.map /
# dial_state (observed in drills: duplicated client rows, a 2-line dial_state).
op_lock() {
    _olk="$STATE/op.lock"
    if [ -d "$_olk" ]; then
        _olts=$(stat -c %Y "$_olk" 2>/dev/null || echo 0)
        [ $(( $(date +%s) - _olts )) -gt 300 ] && rmdir "$_olk" 2>/dev/null
    fi
    mkdir "$_olk" 2>/dev/null || return 1
    trap 'rmdir "$STATE/op.lock" 2>/dev/null' EXIT INT TERM
    return 0
}

uci_get() { uci -q get "$CFG.$1" 2>/dev/null; }
cfg_count()   { v=$(uci_get count);              echo "${v:-5}"; }
cfg_mode()    { v=$(uci_get mode);               echo "${v:-single}"; }
cfg_parent()  { v=$(uci_get base_iface);         echo "${v:-wan}"; }
cfg_pref()    { v=$(uci_get mac_prefix);         echo "${v:-02:67:0b:ad:78:}"; }
cfg_start()   { v=$(uci_get mac_start);          echo "${v:-193}"; }
cfg_tbl()     { v=$(uci_get table_base);         echo "${v:-231}"; }
cfg_balance() { v=$(uci_get balance);            echo "${v:-traffic}"; }
cfg_pct()     { v=$(uci_get rebalance_pct);      echo "${v:-35}"; }
cfg_cool()    { v=$(uci_get rebalance_cooldown); echo "${v:-900}"; }
cfg_ca_grp()  { v=$(uci_get ca_group);           echo "${v:-1}"; }
cfg_ca_pin()  { v=$(uci_get ca_pin);             echo "${v:-1}"; }
cfg_uasync()  { v=$(uci_get ua_sync);            echo "${v:-1}"; }
cfg_uacool()  { v=$(uci_get ua_sync_cooldown);   echo "${v:-900}"; }
cfg_dhcpid()  { v=$(uci_get dhcp_identity);      echo "${v:-1}"; }
# Stability / failover knobs: the overriding goal is to reassign as RARELY as
# possible while still keeping all 5 egresses busy.
cfg_hold()      { v=$(uci_get min_hold);        echo "${v:-1800}"; }
cfg_batch()     { v=$(uci_get batch_moves);     echo "${v:-3}"; }
cfg_failover()  { v=$(uci_get failover);        echo "${v:-1}"; }
cfg_lat_auto()  { v=$(uci_get latency_detect);  echo "${v:-1}"; }
cfg_lat_list()  { v=$(uci_get latency_clients); echo "$v"; }
# A LAT device with at least this many live connections is considered to be
# actively downloading/streaming. Such devices are NOT migrated by the LAT
# tier split/consolidate logic -- moving an egress mid-transfer breaks every
# TCP connection (the exact cause of slow Xbox downloads via direct WiFi).
# Set 0 to disable the exemption.
cfg_lat_move_conn() { v=$(uci_get lat_move_conn_max); echo "${v:-100}"; }
lat_active_download() {
    _lad_ip=$1
    _lad_max=$(cfg_lat_move_conn)
    case "$_lad_max" in ''|*[!0-9]*) _lad_max=100 ;; esac
    [ "$_lad_max" -gt 0 ] || return 1
    _lad_n=$(awk -v ip="$_lad_ip" '$1==ip {print $2; exit}' "$STATE/conn_per_ip" 2>/dev/null)
    case "$_lad_n" in ''|*[!0-9]*) _lad_n=0 ;; esac
    [ "$_lad_n" -ge "$_lad_max" ]
}
# --- latency-sensitive egress isolation ----------------------------------
# lat_isolate : master switch.  Keep LAT devices on a quiet egress, keep
#               heavy/plain devices OFF egresses that carry a LAT device,
#               and evict plain devices when they saturate a LAT egress.
# lat_evict_pct: an egress carrying a LAT device is considered "crowded" when
#               the SUM of its non-LAT clients reaches this % of the per-egress
#               full-load rate, in EITHER direction (default 60).
# lat_evict_batch: max non-LAT clients evicted per tick (default 2).
# lat_reserve  : keep at least this many egresses free of LAT devices so
#               heavy plain devices always have a clean home (default 1).
# lat_per_egress: max LAT devices packed onto ONE egress (default 6). LAT
#               devices are CONCENTRATED up to this cap instead of one per
#               egress, so the remaining egresses stay clean for bulk traffic.
cfg_lat_isolate()   { v=$(uci_get lat_isolate);    echo "${v:-1}"; }
cfg_lat_evict_pct() { v=$(uci_get lat_evict_pct);  echo "${v:-60}"; }
cfg_lat_evict_batch(){ v=$(uci_get lat_evict_batch); echo "${v:-2}"; }
cfg_lat_reserve()   { v=$(uci_get lat_reserve);    echo "${v:-1}"; }
cfg_lat_per_egress(){ v=$(uci_get lat_per_egress); echo "${v:-6}"; }
# LAT tiering: latency devices with heavy sustained traffic (remote desktop,
# game asset updates) are kept OFF the egresses used by small-traffic latency
# devices (competitive games), because the latter need the quietest path.
# lat_big_kb: a LAT device whose rate exceeds this (KB/s, either direction)
#             is tier-1 "LAT-BIG"; otherwise tier-2 "LAT-LIGHT".
# conn_max  : soft cap on the number of connections assigned to ONE egress.
# conn_cap  : enable/disable the connection-count placement guard.
cfg_lat_big_kb()  { v=$(uci_get lat_big_kb);  echo "${v:-200}"; }
cfg_conn_max()    { v=$(uci_get conn_max);    echo "${v:-2000}"; }
cfg_conn_guard()  { v=$(uci_get conn_guard);  echo "${v:-1}"; }

# Per-client connection counts from bandix eBPF (one local HTTP call per tick).
# Cached to $STATE/conn_per_ip as "<ip> <total>" lines so the API and the
# placement engine never scan conntrack for this. Falls back to empty on any
# failure -> connection guard simply becomes a no-op.
sample_conn_counts() {
    _scc_api=$(uci -q get bandix.main.port 2>/dev/null)
    _scc_port=${_scc_api:-8686}
    _scc_json=$(curl -s --connect-timeout 1 --max-time 3 \
        "http://127.0.0.1:${_scc_port}/api/connection/devices" 2>/dev/null)
    [ -n "$_scc_json" ] || { : > "$STATE/conn_per_ip"; return 0; }
    printf '%s' "$_scc_json" | python3 -c '
import sys,json
try:
    d=json.load(sys.stdin)
    for x in (d.get("data",{}).get("d") or []):
        ip=x.get("ip4",""); n=x.get("total",0)
        if ip: print(ip, int(n or 0))
except Exception:
    pass
' > "$STATE/conn_per_ip.tmp" 2>/dev/null
    [ -s "$STATE/conn_per_ip.tmp" ] && mv "$STATE/conn_per_ip.tmp" "$STATE/conn_per_ip" \
        || rm -f "$STATE/conn_per_ip.tmp"
    return 0
}

# Sum of connection counts of all clients pinned to an egress.
egress_conns() {
    _ec_dial=$1
    _ec_file="$STATE/assign.map"
    [ -s "$STATE/assign.new" ] && _ec_file="$STATE/assign.new"
    awk -v rf="$STATE/conn_per_ip" -v d="$_ec_dial" '
      FILENAME==rf { split($0,a," "); c[a[1]]=a[2]+0; next }
      $2==d { s += c[$1]+0 }
      END { print s+0 }
    ' "$STATE/conn_per_ip" "$_ec_file" 2>/dev/null
}

# Count LAT devices currently pinned to an egress (assign.map is the live plan;
# assign.new is used while a tick is being built).
lat_count_on() {
    _lc_file="$STATE/assign.map"
    [ -s "$STATE/assign.new" ] && _lc_file="$STATE/assign.new"
    awk -v d="$1" '$2==d && $3=="LAT" {n++} END{print n+0}' "$_lc_file" 2>/dev/null
}
# lat_heavy_kb: a single plain client above this many KB/s is "heavy" and is
# moved off a LAT egress even when the egress total is below the evict threshold.
cfg_lat_heavy_kb()  { v=$(uci_get lat_heavy_kb);   echo "${v:-200}"; }

# DNS 证据: 设备最近解析过 game/steam/riot 之类的域名 -> 延迟敏感。
# 端口是随机的, 域名不是; dnsmasq 已经在记 "query[A] <域名> from <客户端IP>"。
cfg_lat_dns()        { v=$(uci_get lat_dns_detect);  echo "${v:-1}"; }
cfg_lat_dns_ttl()    { v=$(uci_get lat_dns_ttl);     echo "${v:-14400}"; }
cfg_lat_dns_file()   { v=$(uci_get lat_dns_log);     echo "${v:-/tmp/dnsquery.log}"; }
cfg_lat_dns_maxkb()  { v=$(uci_get lat_dns_maxkb);   echo "${v:-8192}"; }
cfg_lat_domains()    { v=$(uci_get lat_domains);     echo "${v:-/etc/campus-auth/lat_domains.txt}"; }
# GAME FREEZE: device that queried a game domain gets its egress pinned for a
# short TTL so a rebalance cannot change its source IP mid-match. Independent
# from the LAT machinery (different domain list, different state files, 600s).
cfg_game_freeze()    { v=$(uci_get game_freeze);     echo "${v:-1}"; }
cfg_game_ttl()       { v=$(uci_get game_ttl);        echo "${v:-600}"; }
cfg_game_domains()   { v=$(uci_get game_domains);    echo "${v:-/etc/campus-auth/game_domains.txt}"; }
cfg_game_platforms() { v=$(uci_get game_platforms);  echo "${v:-/etc/campus-auth/platform_domains.txt}"; }
cfg_game_dns_file()  { v=$(uci_get game_dns_file);   echo "${v:-/tmp/dnsquery.log}"; }
cfg_domain_labels()  { v=$(uci_get domain_labels);   echo "${v:-/etc/campus-auth/domain_labels.txt}"; }
# User-maintained lists are separate from the auto-subscribed ones so the
# weekly CDN refresh never wipes hand edits.  Both are merged at runtime.
cfg_game_domains_user()   { echo "/etc/campus-auth/game_domains.user.txt"; }
cfg_game_platforms_user() { echo "/etc/campus-auth/platform_domains.user.txt"; }
cfg_lat_domains_user()    { echo "/etc/campus-auth/lat_domains.user.txt"; }
# Merge auto + user domain lists into one normalized match file in STATE.
# $1 = auto list, $2 = user list, $3 = output. Lines starting '#' ignored.
merge_domain_lists() {
    : > "$3"
    for _ml in "$1" "$2"; do
        [ -f "$_ml" ] || continue
        sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' \
            -e '/^[[:space:]]*$/d' "$_ml" >> "$3" 2>/dev/null
    done
    sort -u "$3" > "$3.u" 2>/dev/null && mv "$3.u" "$3" 2>/dev/null
    return 0
}
# Look up the human label of a domain (exact, then longest suffix).
# $1 = domain -> echoes "<label>" or empty.
# [2026-12-10] The old implementation ONLY did exact match despite this
# comment.  Real DNS queries are subdomains (pvp.ingame.qq.com), while the
# label table holds roots (pvp.qq.com=王者荣耀), so every hit fell back to
# "游戏/平台域名" and the UI never showed the real game name.  Now generate
# the suffix chain of the query (full -> strip leftmost label -> ...) and
# match against the table in ONE awk pass, keeping the LONGEST suffix hit.
domain_label() {
    _dl=$(cfg_domain_labels)
    case "$1" in *[!a-zA-Z0-9.-]*) return 0 ;; esac
    # Merge the subscribed table with the user-maintained one.  The user file
    # is read LAST, so on equal-length suffix hits it wins (hand-added platform
    # names survive the weekly CDN refresh).  Longest suffix still wins first.
    _dlu="/etc/campus-auth/domain_labels.user.txt"
    [ -f "$_dl" ] || [ -f "$_dlu" ] || return 0
    awk -F'\t' -v d="$1" -v ufile="$_dlu" '
        function consider(k, lab, isuser,  kp, kn, rest, x, c) {
            if (k=="") return
            if (k in chain) {
                c=chain[k];
                if (c>best || (c==best && isuser)) { best=c; label=lab }
                return
            }
            kn=split(k, kp, ".");
            if (kn>=2 && kp[1]==first) {
                rest="";
                for (x=2; x<=kn; x++) rest = rest ((x==2)?"":".") kp[x];
                if (d==rest || d ~ ("\\." rest "$")) {
                    if (length(k)>best2 || (length(k)==best2 && isuser)) {
                        best2=length(k); label2=lab
                    }
                }
            }
        }
        BEGIN {
            n=split(d, p, "."); first=p[1];
            for (i=1; i<=n; i++) {
                s="";
                for (j=i; j<=n; j++) s = s ((j==i)?"":".") p[j];
                chain[s]=n-i+1;
            }
        }
        /^[[:space:]]*#/ { next }
        { consider($1, $2, (FILENAME==ufile)?1:0) }
        END { if (label!="") print label; else if (label2!="") print label2 }
    ' "$_dl" "$_dlu" 2>/dev/null
}
# dscpclassify 式否决阈值 (bulk = P2P/下载, hi = 单一服务高吞吐)
cfg_lat_bulk_conns() { v=$(uci_get lat_bulk_conns);  echo "${v:-10}"; }
cfg_lat_bulk_kb()    { v=$(uci_get lat_bulk_kb);     echo "${v:-10}"; }
cfg_lat_hi_conns()   { v=$(uci_get lat_hi_conns);    echo "${v:-3}"; }
cfg_lat_hi_mb()      { v=$(uci_get lat_hi_mb);       echo "${v:-1}"; }
# example.com has two A records and one of them intermittently stalls mid-
# response; a single failed probe must NOT be treated as an egress outage.
cfg_probe_url()   { v=$(uci_get probe_url);   echo "${v:-http://www.baidu.com/}"; }
cfg_probe_fails() { v=$(uci_get probe_fails); echo "${v:-2}"; }

# --- auto dial scaling ---------------------------------------------------
# These live in their own UCI section (campus_auth.mdscale) so the config
# page can present them as a separate block; they fall back to
# campus_auth.multidial.* when the dedicated section is absent.
cfg_as() {
    _ca_v=$(uci -q get "campus_auth.mdscale.$1" 2>/dev/null)
    [ -n "$_ca_v" ] || _ca_v=$(uci_get "$1")
    echo "$_ca_v"
}
cfg_auto_scale() { v=$(cfg_as auto_scale);      echo "${v:-0}"; }
cfg_scale_down() { v=$(cfg_as scale_down_mbps); echo "${v:-12}"; }
cfg_scale_up()   { v=$(cfg_as scale_up_mbps);   echo "${v:-22}"; }
cfg_scale_max()  { v=$(cfg_as scale_max);       echo "${v:-8}"; }
cfg_scale_cool() { v=$(cfg_as scale_cooldown);  echo "${v:-300}"; }
# Maximum number of concurrent multi-dial sessions on ONE physical uplink.
cfg_wan_limit()  { v=$(cfg_as wan_limit);       echo "${v:-8}"; }
# sequential = fill uplink #1 up to wan_limit dials, then move to uplink #2;
# even       = round-robin, every uplink carries the same number of dials.
cfg_wan_dist()   { v=$(cfg_as wan_distribute);  echo "${v:-sequential}"; }
# How the auto-scale decides that it is time to add egresses:
#   rate  : one egress hits the absolute full-load rate (down/up threshold)
#   total : the WHOLE egress set runs at the load threshold (aggregate load)
#   peak  : one new egress per egress that reached the load threshold
cfg_scale_trigger() { v=$(cfg_as scale_trigger); echo "${v:-rate}"; }
# Load threshold in percent of the per-egress capacity (total / peak mode).
cfg_load_pct()     { v=$(cfg_as scale_load_pct); echo "${v:-85}"; }
# Accepted error band of the instantaneous load reading, in percent points:
# the result may sit up to <lo> points below and up to <hi> points above the
# threshold and is still treated as "the target has been reached".
cfg_tol_lo()       { v=$(cfg_as scale_tol_lo);   echo "${v:-15}"; }
cfg_tol_hi()       { v=$(cfg_as scale_tol_hi);   echo "${v:-5}"; }
# Redistribute over the idle egresses BEFORE adding a new one.
cfg_rb_first()     { v=$(cfg_as scale_rebalance_first); echo "${v:-1}"; }

# --- auto shrink ----------------------------------------------------------
# How long the expansion trigger has to stay UN-met before the expanded
# egresses are taken offline again (seconds), and how much free capacity must
# remain afterwards (percent of one session's full load, kept as headroom so
# the set never shrinks so far that it immediately has to expand again).
cfg_shrink_hold() { v=$(cfg_as scale_shrink_hold); echo "${v:-3600}"; }
cfg_shrink_head() { v=$(cfg_as scale_shrink_headroom); echo "${v:-25}"; }
# proxy        : keep CA/MitM config as-is, only disable ua3f --mitm (default)
# passthrough  : also disable campus_auth.mitm so 443 never enters UA3F
# mitm         : allow full TLS MitM again (known to wedge LAN HTTPS here)
cfg_https_mode() { v=$(uci_get https_mode); echo "${v:-proxy}"; }

pw_blob() {
    p=$(uci_get password_enc)
    [ -n "$p" ] || p=$(uci -q get campus_auth.auth.password_enc 2>/dev/null)
    printf '%s' "$p"
}

gw_of() { ip route 2>/dev/null | sed -n 's/^default via \([0-9.]*\).*/\1/p' | head -1; }
lan_subnet() { ip -4 addr show br-lan 2>/dev/null | sed -n 's/.*inet \([0-9./]*\) .*/\1/p' | head -1; }

# ---------------------------------------------------------------------------
# Physical uplink placement
# ---------------------------------------------------------------------------
# The uplinks usable for multi-dial. Single mode has exactly one (the parent
# interface); multi mode uses the configured base_ifaces list.
wan_list() {
    if [ "$(cfg_mode)" = "multi" ]; then
        set -- $(uci_get base_ifaces)
        [ "$#" -gt 0 ] || set -- "$(cfg_parent)"
    else
        set -- "$(cfg_parent)"
    fi
    printf '%s\n' "$@"
}

# Which physical uplink carries egress N.
#   sequential : uplink #1 takes wan_limit dials, then uplink #2, ...
#   even       : round-robin, so every uplink carries the same share.
# The per-uplink limit is what makes "more dials than one WAN can carry"
# spill over onto the next WAN instead of piling up on the first one.
wan_for_dial() {
    _wf_i=$1
    _wf_list=$(wan_list)
    _wf_n=$(printf '%s\n' $_wf_list | wc -w)
    [ "$_wf_n" -ge 1 ] || { echo "$(cfg_parent)"; return 0; }
    _wf_lim=$(cfg_wan_limit)
    case "$_wf_lim" in ''|*[!0-9]*) _wf_lim=8 ;; esac
    [ "$_wf_lim" -ge 1 ] || _wf_lim=1
    if [ "$(cfg_wan_dist)" = "even" ]; then
        _wf_idx=$(( (_wf_i - 1) % _wf_n ))
    else
        _wf_idx=$(( (_wf_i - 1) / _wf_lim % _wf_n ))
    fi
    printf '%s\n' $_wf_list | sed -n "$((_wf_idx+1))p"
}

# ---------------------------------------------------------------------------
# Campus-network accounts (multi-account support)
# ---------------------------------------------------------------------------
# One account may hold several concurrent auth sessions, and different
# accounts may hold different numbers of them. The total number of egresses
# can never exceed the sum of the per-account limits.
acct_sections() {
    uci -q show campus_auth 2>/dev/null | sed -n 's/^campus_auth\.\(mdacct[0-9][0-9]*\)=mdacct$/\1/p'
}
acct_max_total() {
    _at_total=0
    for _at_s in $(acct_sections); do
        [ "$(uci -q get campus_auth.$_at_s.enabled 2>/dev/null)" = "0" ] && continue
        _at_m=$(uci -q get campus_auth.$_at_s.max_dials 2>/dev/null)
        case "$_at_m" in ''|*[!0-9]*) continue ;; esac
        [ "$_at_m" -gt 0 ] && _at_total=$((_at_total + _at_m))
    done
    echo "$_at_total"
}
# Account that authenticates egress N. Accounts are filled in order: the
# first account takes max_dials sessions, the next one takes the following
# block, and so on.
acct_for_dial() {
    _af_i=$1
    _af_base=0
    for _af_s in $(acct_sections); do
        [ "$(uci -q get campus_auth.$_af_s.enabled 2>/dev/null)" = "0" ] && continue
        _af_m=$(uci -q get campus_auth.$_af_s.max_dials 2>/dev/null)
        case "$_af_m" in ''|*[!0-9]*) continue ;; esac
        [ "$_af_m" -gt 0 ] || continue
        if [ "$_af_i" -le "$((_af_base + _af_m))" ]; then echo "$_af_s"; return 0; fi
        _af_base=$((_af_base + _af_m))
    done
    echo ""
}

link_for()   { echo "vdial$1"; }
table_for()  { echo $(( $(cfg_tbl) + $1 - 1 )); }
ip_file()    { echo "$STATE/ip$1"; }
gw_file()    { echo "$STATE/gw$1"; }

# ---------------------------------------------------------------------------
# Per-egress device identity: FULLY RANDOM, generated once, then persisted.
# ---------------------------------------------------------------------------
# The old scheme derived every MAC from a fixed OUI prefix + a sequential
# last byte (02:67:0b:ad:78:c1..c5) and the UAs from 143-n -- predictable and
# obviously "one router cloning five devices". We now generate a genuine
# random identity per dial on first use:
#   * MAC: 6 random bytes from /dev/urandom, byte0 forced to locally-
#     administered unicast (LAA bit set, multicast bit clear) => valid, and
#     the OUI itself differs per dial, so no shared prefix.
#   * UA : random OS / browser family / version from a realistic pool.
# The result is written to $IDENT_FILE (one "N|MAC|UA" line per dial) and
# reused afterwards, so a dial keeps the SAME identity within a run and
# across reboots. Without persistence, create_dial(), build_ua_rules() and
# the status API would each see a different value and the campus session
# would drift -- hence random-once-then-stable is the correct model here.

# Generate one fresh random identity line: "MAC|UA". Uses python3 (already a
# hard dependency of auth_dial) because /dev/urandom + byte masking is far
# cleaner in python than with busybox awk/hexdump, and gives a real PRNG.
gen_identity() {
    python3 -c '
import os, random, sys
b = bytearray(os.urandom(6))
b[0] = (b[0] & 0xfe) | 0x02          # LAA + unicast (bit1=1, bit0=0)
mac = ":".join("%02x" % x for x in b)
oses = [
    ("win64", "Windows NT 10.0; Win64; x64"),
    ("win32", "Windows NT 10.0; WOW64"),
    ("win81", "Windows NT 6.3; Win64; x64"),
    ("mac",   "Macintosh; Intel Mac OS X 10_15_7"),
    ("linux", "X11; Linux x86_64"),
]
tag, osname = random.choice(oses)
kind = random.randint(0, 4)
if kind == 0:                        # Chrome
    v = random.randint(120, 145)
    ua = "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36" % (osname, v)
elif kind == 1:                      # Edge
    v = random.randint(120, 145)
    ua = "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36 Edg/%s.0.0.0" % (osname, v, v)
elif kind == 2:                      # Firefox
    v = random.randint(115, 141)
    ua = "Mozilla/5.0 (%s; rv:%s.0) Gecko/20100101 Firefox/%s.0" % (osname, v, v)
elif kind == 3:                      # Safari (macOS only)
    if tag != "mac":
        v = random.randint(120, 145)
        ua = "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36" % (osname, v)
    else:
        v = random.choice(["16.6", "17.2", "17.4", "18.0"])
        ua = "Mozilla/5.0 (%s) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Safari/605.1.15" % (osname, v)
else:                                # Chrome (older build)
    v = random.randint(108, 119)
    ua = "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36" % (osname, v)
sys.stdout.write(mac + "|" + ua)
' 2>/dev/null
}

# Read field 2 (MAC) or 3 (UA) for dial N from the identity file.
ident_get() {
    awk -F'|' -v n="$1" -v f="$2" '$1==n {print $f; exit}' "$IDENT_FILE" 2>/dev/null
}

# Ensure dial N has a persisted identity; generate + store if missing/blank.
# A lock protects against concurrent first-use from overlapping calls.
ident_ensure() {
    local n="$1" line mac ua
    [ -f "$IDENT_FILE" ] || : > "$IDENT_FILE"
    line=$(awk -F'|' -v n="$n" '$1==n {print; exit}' "$IDENT_FILE" 2>/dev/null)
    if [ -n "$line" ]; then
        mac=$(printf '%s' "$line" | cut -d'|' -f2)
        ua=$(printf '%s' "$line" | cut -d'|' -f3)
        if [ -n "$mac" ] && [ -n "$ua" ]; then
            IDENT_MAC="$mac"; IDENT_UA="$ua"
            return 0
        fi
    fi
    mkdir -p "$STATE/id.lock" 2>/dev/null || {
        # Lost the race: re-read whatever the winner wrote.
        line=$(awk -F'|' -v n="$n" '$1==n {print; exit}' "$IDENT_FILE" 2>/dev/null)
        [ -n "$line" ] && return 0
    }
    line=$(gen_identity)
    mac=$(printf '%s' "$line" | cut -d'|' -f1)
    ua=$(printf '%s' "$line" | cut -d'|' -f2-)
    # Re-read in case another process wrote this dial while we generated.
    local existing
    existing=$(awk -F'|' -v n="$n" '$1==n {print; exit}' "$IDENT_FILE" 2>/dev/null)
    if [ -z "$existing" ]; then
        printf '%s|%s|%s\n' "$n" "$mac" "$ua" >> "$IDENT_FILE"
        chmod 600 "$IDENT_FILE" 2>/dev/null
        log "identity dial$n: generated random MAC=$mac UA=${ua:0:64}..."
    else
        mac=$(printf '%s' "$existing" | cut -d'|' -f2)
        ua=$(printf '%s' "$existing" | cut -d'|' -f3)
    fi
    rmdir "$STATE/id.lock" 2>/dev/null
    IDENT_MAC="$mac"; IDENT_UA="$ua"
}

# stable, unique (fully random, persisted) MAC per dial
mac_for() {
    ident_ensure "$1"
    [ -n "$IDENT_MAC" ] && { printf '%s' "$IDENT_MAC"; return; }
    ident_get "$1" 2
}

# A DIFFERENT, randomly-generated UA per egress, persisted with its MAC.
ua_for() {
    ident_ensure "$1"
    [ -n "$IDENT_UA" ] && { printf '%s' "$IDENT_UA"; return; }
    ident_get "$1" 3
}

# Regenerate ALL identities: delete the file so the next start() (or any
# mac_for/ua_for call) creates fresh random MAC+UA for every egress.
regen_identities() {
    rm -f "$IDENT_FILE"
    log "all egress identities cleared; new random MAC+UA on next (re)start"
    echo "identities cleared: run '/usr/libexec/campus-auth/multidial.sh restart' to apply"
}
default_ua() { uci -q get ua3f.main.ua 2>/dev/null; }

# ---------------------------------------------------------------------------
# udhcpc helper: records lease + installs that dial's routing table.
# Deliberately does NOT touch /etc/resolv.conf or the main table.
write_dhcp_script() {
    cat > "$STATE/dhcp.sh" <<'EOS'
#!/bin/sh
# invoked by udhcpc; $interface = vdialN
idx=$(printf '%s' "${interface:-}" | sed 's/^vdial//')
[ -n "$idx" ] || exit 0
S=/tmp/multidial
case "$1" in
  bound|renew)
    [ -n "${ip:-}" ]     && printf '%s\n' "$ip"     > "$S/ip$idx"
    [ -n "${router:-}" ] && printf '%s\n' "$router" > "$S/gw$idx"
    /usr/libexec/campus-auth/multidial.sh route "$idx" >> "$S/dhcp_route.log" 2>&1
    ;;
  deconfig|leasefail|nak)
    rm -f "$S/ip$idx"
    ;;
esac
exit 0
EOS
    chmod +x "$STATE/dhcp.sh"
}

# Per-dial routing table. The LAN + campus subnet routes are ESSENTIAL:
# without them, reply packets sourced from the dial IP get routed back out of
# the dial device and TCP handshakes to local listeners never complete.
install_dial_route() {
    _di=$1 _dip=$2 _dgw=$3 _ddev=$4 _dt=$5
    ip route flush table "$_dt" 2>/dev/null
    ip route add default via "$_dgw" dev "$_ddev" src "$_dip" onlink table "$_dt" 2>/dev/null
    _dlsn=$(lan_subnet)
    if [ -n "$_dlsn" ]; then
        # lan_subnet() returns the interface ADDRESS (172.31.255.1/24), not the
        # network prefix. "ip route add 172.31.255.1/24" is REJECTED by the kernel
        # (host bits set) and the error used to be swallowed -> LAN-directed
        # replies were sent out of the dial device to the campus gateway.
        _dlnet=$(python3 -c "import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1],strict=False))" "$_dlsn" 2>/dev/null)
        [ -n "$_dlnet" ] || _dlnet="$_dlsn"
        ip route add "$_dlnet" dev br-lan scope link table "$_dt" 2>/dev/null
    fi
    ip route add 172.16.0.0/12 via "$_dgw" dev "$_ddev" src "$_dip" onlink table "$_dt" 2>/dev/null
    ip route add 10.60.224.0/20 dev "$_ddev" scope link table "$_dt" 2>/dev/null
    ip rule del from "$_dip"/32 table "$_dt" pref "$((1000+_di))" 2>/dev/null
    ip rule add from "$_dip"/32 table "$_dt" pref "$((1000+_di))" 2>/dev/null
}

do_route() {
    _ri=$1
    _rip=$(head -1 "$(ip_file "$_ri")" 2>/dev/null)
    [ -n "$_rip" ] || return 1
    _rg=$(head -1 "$(gw_file "$_ri")" 2>/dev/null)
    [ -n "$_rg" ] || _rg=$(gw_of)
    _rdev=$(link_for "$_ri"); _rt=$(table_for "$_ri")
    ip addr flush dev "$_rdev" 2>/dev/null
    ip addr add "$_rip"/32 dev "$_rdev" 2>/dev/null
    install_dial_route "$_ri" "$_rip" "$_rg" "$_rdev" "$_rt"
    log "route: dial$_ri ip=$_rip table=$_rt dev=$_rdev gw=$_rg"
    install_nat
}

# ---------------------------------------------------------------------------
# Per-dial NAT (own nft table so fw4 reloads never wipe it).
install_nat() {
    _nN=$(cat "$STATE/count" 2>/dev/null); _nN=${_nN:-$(cfg_count)}
    nft list table ip "$NFT_TABLE" >/dev/null 2>&1 || nft add table ip "$NFT_TABLE" 2>/dev/null
    nft list chain ip "$NFT_TABLE" "$NFT_CHAIN" >/dev/null 2>&1 || \
        nft add chain ip "$NFT_TABLE" "$NFT_CHAIN" '{ type nat hook postrouting priority 100 ; }' 2>/dev/null
    nft flush chain ip "$NFT_TABLE" "$NFT_CHAIN" 2>/dev/null
    _ni=1
    while [ "$_ni" -le "$_nN" ]; do
        _nd=$(link_for "$_ni")
        _nv=$(head -1 "$(ip_file "$_ni")" 2>/dev/null)
        if [ -n "$_nv" ]; then
            nft add rule ip "$NFT_TABLE" "$NFT_CHAIN" oifname "$_nd" counter snat to "$_nv" 2>/dev/null
        else
            nft add rule ip "$NFT_TABLE" "$NFT_CHAIN" oifname "$_nd" counter masquerade 2>/dev/null
        fi
        _ni=$((_ni+1))
    done
}
remove_nat() {
    nft flush chain ip "$NFT_TABLE" "$NFT_CHAIN" 2>/dev/null
    nft delete chain ip "$NFT_TABLE" "$NFT_CHAIN" 2>/dev/null
    nft delete table ip "$NFT_TABLE" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Sleep a random fractional interval before authenticating the next dial, so
# a boot/redo does NOT hammer the ePortal with all sessions at once. BusyBox
# `sleep` ignores decimals and `usleep` is absent on this build, so use
# python3's time.sleep (python3 is already a hard dependency of auth_dial).
# Honours campus_auth.multidial.auth_jitter_min/max (seconds, decimals OK),
# defaulting to 1.0~2.0s. Falls back to a plain integer sleep if python3 fails.
cfg_jmin() { v=$(uci_get auth_jitter_min); echo "${v:-1.0}"; }
cfg_jmax() { v=$(uci_get auth_jitter_max); echo "${v:-2.0}"; }
auth_jitter() {
    local lo hi d
    lo=$(cfg_jmin); hi=$(cfg_jmax)
    d=$(python3 -c 'import random,sys; lo=float(sys.argv[1]); hi=float(sys.argv[2]); print("%.1f" % random.uniform(lo,hi))' "$lo" "$hi" 2>/dev/null)
    case "$d" in
        ''|*[!0-9.]*) d=2 ;;
    esac
    python3 -c 'import sys,time; time.sleep(float(sys.argv[1]))' "$d" 2>/dev/null || sleep "${d%%.*}"
}

# ---------------------------------------------------------------------------
# Authenticate ONE dial with its OWN queryString.
auth_dial() {
    _ai=$1
    _aip=$(head -1 "$(ip_file "$_ai")" 2>/dev/null)
    [ -n "$_aip" ] || { log "dial$_ai: no lease, skip auth"; return 1; }
    # Per-account credentials when multi-account mode is configured, otherwise
    # the single global campus-network account.
    _asect=$(acct_for_dial "$_ai")
    _auser=""; _ablob=""
    if [ -n "$_asect" ]; then
        _auser=$(uci -q get campus_auth.$_asect.username 2>/dev/null)
        _ablob=$(uci -q get campus_auth.$_asect.password_enc 2>/dev/null)
    fi
    [ -n "$_ablob" ] || _ablob=$(pw_blob)
    [ -n "$_auser" ] || _auser=$(uci -q get campus_auth.auth.username 2>/dev/null)
    [ -n "$_ablob" ] && [ -n "$_auser" ] || { log "dial$_ai: missing password_enc / username"; return 1; }

    curl -s -m 10 --interface "$_aip" -o "$STATE/probe$_ai" "http://example.com/" 2>/dev/null
    if [ -s "$STATE/probe$_ai" ] && ! grep -q 'index\.jsp?' "$STATE/probe$_ai" 2>/dev/null; then
        log "dial$_ai ($_aip): already online"; return 0
    fi
    _arawqs=$(grep -oE 'index\.jsp\?[^"'"'"' <>]+' "$STATE/probe$_ai" 2>/dev/null | head -1 | sed 's/^index\.jsp?//')
    [ -n "$_arawqs" ] || { log "dial$_ai: cannot extract queryString"; return 1; }
    _aqs=$(python3 -c "import urllib.parse as u,sys; print(u.quote(u.quote(sys.argv[1],safe=''),safe=''))" "$_arawqs" 2>/dev/null)
    [ -n "$_aqs" ] || { log "dial$_ai: urlencode failed"; return 1; }

    _adata="userId=${_auser}&password=${_ablob}&service=&queryString=${_aqs}&operatorPwd=&operatorUserId=&validcode=&passwordEncrypt=true"
    _aresp=$(curl -s -m 15 --interface "$_aip" -X POST "$LOGIN_URL" \
        -H "Content-Type: application/x-www-form-urlencoded; charset=UTF-8" \
        -H "User-Agent: $AUTH_UA" --data-raw "$_adata" 2>/dev/null)
    if printf '%s' "$_aresp" | grep -q '"result":"success"'; then
        log "dial$_ai ($_aip): AUTH OK qs=${#_aqs} acct=${_asect:-default}"
        return 0
    fi
    log "dial$_ai ($_aip): AUTH FAIL acct=${_asect:-default} $(printf '%s' "$_aresp" | grep -oE '"result":"[^"]*"|"message":"[^"]*"' | tr '\n' ' ')"
    return 1
}

# ---------------------------------------------------------------------------
# UA3F single-instance per-egress UA rules (SRC-IP + FINAL).
# Only ua3f.main.rewrite_mode / header_rewrite are changed; CA/MitM untouched.
backup_ua_conf() {
    [ -s "$UAORIG" ] || {
        printf 'rewrite_mode=%s\nheader_rewrite=%s\n' \
            "$(uci -q get ua3f.main.rewrite_mode 2>/dev/null)" \
            "$(uci -q get ua3f.main.header_rewrite 2>/dev/null)" > "$UAORIG"
        chmod 600 "$UAORIG" 2>/dev/null
        log "backed up original UA3F rewrite config to $UAORIG"
    }
}
restore_ua_conf() {
    [ -s "$UAORIG" ] || return 0
    rm=$(sed -n 's/^rewrite_mode=//p' "$UAORIG" | head -1)
    hr=$(sed -n 's/^header_rewrite=//p' "$UAORIG" | head -1)
    [ -n "$rm" ] && uci -q set ua3f.main.rewrite_mode="$rm"
    [ -n "$hr" ] && uci -q set ua3f.main.header_rewrite="$hr"
    uci -q commit ua3f
    chmod 600 "$PORT_CONF" 2>/dev/null
    /etc/init.d/ua3f restart >/dev/null 2>&1
    rm -f "$UASTATE"
    log "UA3F rewrite config restored to original (backup kept at $UAORIG)"
}

build_ua_rules() {
    out="$STATE/ua_rules.tmp"
    printf '[' > "$out"
    first=1
    sort -t" " -k1,1 "$STATE/assign.map" > "$STATE/ua_rules.sorted"
    while read -r c d tag; do
        [ -n "$c" ] || continue
        ua=$(ua_for "$d")
        [ "$first" -eq 1 ] || printf ',' >> "$out"
        first=0
        printf '{"enabled":true,"type":"SRC-IP","match_value":"%s","action":"REPLACE","rewrite_header":"User-Agent","rewrite_value":"%s","rewrite_direction":"REQUEST","continue":false}' \
            "$c" "$ua" >> "$out"
    done < "$STATE/ua_rules.sorted"
    du=$(default_ua); [ -n "$du" ] || du="$AUTH_UA"
    [ "$first" -eq 1 ] || printf ',' >> "$out"
    printf '{"enabled":true,"type":"FINAL","action":"REPLACE","rewrite_header":"User-Agent","rewrite_value":"%s","rewrite_direction":"REQUEST","continue":false}]' \
        "$du" >> "$out"
    mv "$out" "$UASTATE"
}

# Keep full TLS MitM off (or explicitly on) according to https_mode.
# Idempotent and fast: only touches UCI / restarts UA3F when the value drifted.
# LuCI "save & apply" and mitm_setup.sh enable rewrite mitm_enabled back to 1;
# this self-heals on every cron tick AND every fw4 reload (uasync_force).
ensure_https_mode() {
    _hm=$(cfg_https_mode)
    case "$_hm" in mitm) _want=1 ;; *) _want=0 ;; esac
    _cur=$(uci -q get ua3f.main.mitm_enabled 2>/dev/null)
    if [ "$_cur" != "$_want" ]; then
        uci -q set ua3f.main.mitm_enabled="$_want"
        uci -q commit ua3f
        chmod 600 "$PORT_CONF" 2>/dev/null
        if [ "$_hm" = "passthrough" ]; then
            uci -q set campus_auth.mitm.enabled=0
            uci -q commit campus_auth
            /usr/libexec/campus-auth/mitm_setup.sh rules >/dev/null 2>&1
        fi
        /etc/init.d/ua3f restart >/dev/null 2>&1
        log "https_mode=$_hm: ua3f.main.mitm_enabled $_cur -> $_want (UA3F restarted)"
    fi
}

do_uasync() {
    _force=${1:-0}
    # Not gated by ua_sync or the rewrite cooldown: HTTPS availability must
    # self-heal within one minute even when per-egress UA rewriting is off.
    ensure_https_mode
    [ "$(cfg_uasync)" = "1" ] || return 0
    backup_ua_conf
    # After a reboot /tmp state is empty: keep the last generated rule file
    # instead of overwriting it with just the FINAL fallback.
    if [ -s "$STATE/assign.map" ]; then
        build_ua_rules
    elif [ ! -s "$UASTATE" ]; then
        return 0
    fi
    rules=$(cat "$UASTATE")
    # UA-DEBOUNCE: hash of generated rules. Rebalance ticks often set ua_dirty
    # without changing the final UA mapping; force=1 used to bypass the
    # cooldown and restart ua3f on every such tick.
    _newhash=$(md5sum "$UASTATE" | cut -d' ' -f1)
    _applied=$(cat "$STATE/ua_applied_hash" 2>/dev/null)
    cur=$(uci -q get ua3f.main.header_rewrite 2>/dev/null)
    mode=$(uci -q get ua3f.main.rewrite_mode 2>/dev/null)
    if [ "$cur" = "$rules" ] && [ "$mode" = "RULE" ] && [ "$_newhash" = "$_applied" ]; then
        return 0
    fi
    now=$(date +%s)
    last=$(cat "$STATE/ua_last" 2>/dev/null || echo 0)
    # NEW-DEVICE FAST PATH [2026-12-09]: a brand-new LAN IP in the generated
    # rules must get its rewritten UA immediately, otherwise that device's
    # captive-portal probe uses the raw UA and the ePortal auth page pops up.
    # Only NEW IPs bypass the debounce; existing devices keep the full 90s /
    # cooldown floor so rebalance churn cannot trigger ua3f restart storms.
    _curips=$(grep -oE '"match_value":"172\.31\.255\.[0-9]+"' "$UASTATE" 2>/dev/null \
        | sed -E 's/.*"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)"/\1/' | sort -u)
    _newip=0
    if [ -s "$STATE/ua_applied_ips" ]; then
        for _ip in $_curips; do
            grep -qx "$_ip" "$STATE/ua_applied_ips" 2>/dev/null || { _newip=1; break; }
        done
    else
        [ -n "$_curips" ] && _newip=1
    fi
    [ "$_newip" = "1" ] || [ $(( now - last )) -ge 90 ] || return 0
    [ "$_newip" = "1" ] || [ "$_force" = "1" ] || [ $(( now - last )) -ge "$(cfg_uacool)" ] || return 0
    uci -q set ua3f.main.rewrite_mode=RULE
    uci -q set ua3f.main.header_rewrite="$rules"
    uci -q commit ua3f
    chmod 600 "$PORT_CONF" 2>/dev/null
    /etc/init.d/ua3f restart >/dev/null 2>&1
    echo "$now" > "$STATE/ua_last"
    printf '%s\n' $_curips > "$STATE/ua_applied_ips"
    printf '%s' "$_newhash" > "$STATE/ua_applied_hash"
    log "UA3F per-egress UA rules applied ($(wc -c < "$UASTATE") bytes, force=$_force)"
}

# ---------------------------------------------------------------------------
# Client discovery + traffic-based assignment.
ca_list() {
    f="$STATE/ca_ips"
    cp /etc/camitm_ok_ips "$f" 2>/dev/null || : > "$f"
    for a in $(uci_get ca_clients); do echo "$a" >> "$f"; done
    # BusyBox sort does NOT honour "sort FILE -o FILE" (it treats -o as an
    # input and prints to stdout), which silently left duplicates here.
    sort -u "$f" > "$f.tmp" 2>/dev/null && mv "$f.tmp" "$f"
}
discover_clients() {
    cli="$STATE/clients"
    grep -oE '172\.31\.255\.[0-9]+' /tmp/dhcp.leases 2>/dev/null | sort -u > "$cli"
    for a in $(uci_get clients); do echo "$a" >> "$cli"; done
    # active but lease-less clients
    awk '$4 ~ /^172\.31\.255\./ {print $4}' /proc/net/arp 2>/dev/null >> "$cli"
    # Deduplicate and order by the LAST octet: BusyBox sort has no -t/-k, so
    # the octet is prefixed as a zero-padded numeric key first.
    awk -F. '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {printf "%03d %s\n", $4, $0}' "$cli" 2>/dev/null \
        | sort -n -u | awk '{print $2}' > "$cli.tmp" 2>/dev/null && mv "$cli.tmp" "$cli"
}
dial_rx() {
    i=$1
    cat "/sys/class/net/$(link_for "$i")/statistics/rx_bytes" 2>/dev/null || echo 0
}
dial_tx() {
    i=$1
    cat "/sys/class/net/$(link_for "$i")/statistics/tx_bytes" 2>/dev/null || echo 0
}
# per-client downstream bytes, from conntrack reply-direction counters
client_bytes() {
    awk -v want="$1" '
      BEGIN { sum=0 }
      /^ipv4/ {
        first=0
        for (i=1;i<=NF;i++) if ($i ~ /^src=/) { split($i,a,"="); first=a[2]; break }
        if (first != want) next
        n=0
        for (i=1;i<=NF;i++) if ($i ~ /^bytes=/) { n++; if (n==2) { split($i,b,"="); sum+=b[2] } }
      }
      END { print sum+0 }
    ' /proc/net/nf_conntrack 2>/dev/null
}

# ---------------------------------------------------------------------------
# Per-client instantaneous throughput (for LAT egress isolation).
#
# client_bytes() above is a CUMulative conntrack counter, useless for deciding
# "is this plain client currently flooding the LAT egress?".  We snapshot every
# client's cumulative bytes each tick and keep the previous snapshot; the delta
# over the sampling window is the current throughput.
#
#   sample_client_rates <window_sec>
#     -> writes $STATE/client_rates : "<ip> <down_bps> <up_bps>" per line
#        plus $STATE/client_bytes.snap (this tick's raw cumulative counters)
#
# conntrack stores two tuples per flow.  The reply-direction (2nd) bytes value
# is the DOWNLOAD seen by the LAN client; the original-direction (1st) bytes is
# the UPLOAD.  Both are summed per source IP.
sample_client_rates() {
    _scr_win=$1
    [ "$_scr_win" -ge 1 ] || _scr_win=1
    cp "$STATE/client_bytes.snap" "$STATE/client_bytes.prev" 2>/dev/null || : > "$STATE/client_bytes.prev"
    awk -v want="" '
      /^ipv4/ {
        first="";
        for (i=1;i<=NF;i++) if ($i ~ /^src=/) { split($i,a,"="); first=a[2]; break }
        if (first !~ /^172\./) next
        n=0; up=0; down=0
        for (i=1;i<=NF;i++) if ($i ~ /^bytes=/) {
            n++; split($i,b,"=");
            if (n==1) up=b[2]+0; else if (n==2) down=b[2]+0
        }
        D[first]+=down; U[first]+=up
      }
      END { for (ip in D) printf "%s %d %d\n", ip, D[ip], U[ip] }
    ' /proc/net/nf_conntrack 2>/dev/null > "$STATE/client_bytes.snap"
    : > "$STATE/client_rates"
    while read -r _cr_ip _cr_d _cr_u; do
        [ -n "$_cr_ip" ] || continue
        _cr_pd=0; _cr_pu=0
        _cr_prev=$(awk -v ip="$_cr_ip" '$1==ip {print $2" "$3; exit}' "$STATE/client_bytes.prev" 2>/dev/null)
        if [ -n "$_cr_prev" ]; then
            set -- $_cr_prev; _cr_pd=$1; _cr_pu=$2
        fi
        _cr_dd=$(( _cr_d - _cr_pd )); [ "$_cr_dd" -lt 0 ] && _cr_dd=0
        _cr_du=$(( _cr_u - _cr_pu )); [ "$_cr_du" -lt 0 ] && _cr_du=0
        echo "$_cr_ip $(( _cr_dd / _scr_win )) $(( _cr_du / _scr_win ))" >> "$STATE/client_rates"
    done < "$STATE/client_bytes.snap"
}

# ---- DOWNLOAD-PERIOD SUPPRESSION -------------------------------------------
# A device whose throughput stays >= cfg_heavy_rate() for cfg_heavy_hold()
# seconds is in a sustained download.  Moving its egress mid-transfer breaks
# every TCP flow AND forces a UA3F UA reload; under load that stalls LuCI.
# Freeze such a device for cfg_heavy_cool() seconds instead:
#   heavy_since.<ip>   timestamp of the first tick at/above threshold
#   heavy_freeze.<ip>  timestamp of the last frozen tick (refreshed while hot)
# can_move() honours the per-device freeze; the periodic rebalances also
# stretch their global cooldown to cfg_heavy_cool() while any freeze is live.
cfg_heavy_rate() { v=$(uci_get heavy_rate); echo "${v:-1048576}"; }
cfg_heavy_hold() { v=$(uci_get heavy_hold); echo "${v:-1200}"; }
cfg_heavy_cool() { v=$(uci_get heavy_cool); echo "${v:-1800}"; }

track_heavy_devices() {
    _thr=$(cfg_heavy_rate); case "$_thr" in ''|*[!0-9]*) _thr=1048576 ;; esac
    _thh=$(cfg_heavy_hold); case "$_thh" in ''|*[!0-9]*) _thh=1200 ;; esac
    _thc=$(cfg_heavy_cool); case "$_thc" in ''|*[!0-9]*) _thc=1800 ;; esac
    _thn=$(date +%s)
    _thgttl=$(cfg_game_ttl); case "$_thgttl" in ''|*[!0-9]*) _thgttl=600 ;; esac
    _thgfreeze=$(cfg_game_freeze)
    while read -r _th_ip _th_d _th_u; do
        [ -n "$_th_ip" ] || continue
        [ "$_th_ip" = "172.31.255.1" ] && continue
        # A device already pinned by a game-domain hit is governed by the
        # game freeze (game_ttl, normally 600s).  Do NOT also apply the much
        # longer generic heavy freeze on top -- can_move() takes the max of
        # both, which used to keep a game download locked for 30 min after
        # the game had stopped.  Drop any heavy state so the shorter, precise
        # game TTL wins.
        if [ "$_thgfreeze" = "1" ]; then
            _thgs=$(cut -d' ' -f1 "$STATE/game_seen.$_th_ip" 2>/dev/null || echo 0)
            case "$_thgs" in ''|*[!0-9]*) _thgs=0 ;; esac
            if [ $(( _thn - _thgs )) -lt "$_thgttl" ]; then
                rm -f "$STATE/heavy_since.$_th_ip" "$STATE/heavy_freeze.$_th_ip"
                continue
            fi
        fi
        _th_sum=$(( ${_th_d:-0} + ${_th_u:-0} ))
        if [ "$_th_sum" -ge "$_thr" ]; then
            _ths=$(cat "$STATE/heavy_since.$_th_ip" 2>/dev/null || echo 0)
            case "$_ths" in ''|*[!0-9]*) _ths=0 ;; esac
            [ "$_ths" -gt 0 ] || _ths=$_thn
            echo "$_ths" > "$STATE/heavy_since.$_th_ip"
            if [ $(( _thn - _ths )) -ge "$_thh" ]; then
                echo "$_thn" > "$STATE/heavy_freeze.$_th_ip"
            fi
        else
            rm -f "$STATE/heavy_since.$_th_ip"
        fi
    done < "$STATE/client_rates"
    # Expire stale freeze markers so the glob stays small.
    for _thf in "$STATE"/heavy_freeze.*; do
        [ -f "$_thf" ] || continue
        _thft=$(cat "$_thf" 2>/dev/null || echo 0)
        case "$_thft" in ''|*[!0-9]*) rm -f "$_thf"; continue ;; esac
        [ $(( _thn - _thft )) -ge "$_thc" ] && rm -f "$_thf"
    done
}

heavy_freeze_active() {
    _hfan=$(date +%s)
    _hfac=$(cfg_heavy_cool); case "$_hfac" in ''|*[!0-9]*) _hfac=1800 ;; esac
    for _hfaf in "$STATE"/heavy_freeze.*; do
        [ -f "$_hfaf" ] || continue
        _hfats=$(cat "$_hfaf" 2>/dev/null || echo 0)
        case "$_hfats" in ''|*[!0-9]*) continue ;; esac
        [ $(( _hfan - _hfats )) -lt "$_hfac" ] && return 0
    done
    return 1
}

# Sum of the non-LAT clients' throughput on one egress.  LAT and CA clients are
# excluded: they are the ones we are protecting / pinning.  Reads assign.map
# (ip dial tag) and client_rates (ip down up); echoes "<down_bps> <up_bps>".
plain_rate_on() {
    _pr_dial=$1
    _pr_capin=$(cfg_ca_pin)
    awk -v dial="$_pr_dial" -v capin="$_pr_capin" -v rf="$STATE/client_rates" '
      FILENAME==rf { if ($1!="") { dn[$1]=$2+0; up[$1]=$3+0 } next }
      {
        if ($2 != dial) next
        if ($3 == "LAT") next
        if (capin == "1" && $3 == "CA") next
        sd += dn[$1]; su += up[$1]
      }
      END { printf "%d %d\n", sd+0, su+0 }
    ' "$STATE/client_rates" "$STATE/assign.map" 2>/dev/null
}

# True when this egress carries at least one latency-sensitive client.
egress_has_lat() {
    _eh_dial=$1
    awk -v d="$_eh_dial" '$2==d && $3=="LAT" {found=1; exit} END{print found+0}' \
        "$STATE/assign.map" 2>/dev/null
}


# Pick a "clean" egress for a latency-sensitive client: no LAT device yet,
# and among those the lowest load (plain devices penalised). Falls back to the
# ordinary quietest egress when every online egress already has a LAT device.
#   pick_clean_lat <online_list>
pick_clean_lat() {
    # Now a "LAT home" picker: CONCENTRATE latency devices onto egresses that
    # already carry LAT devices but are below the per-egress cap.  Only when
    # every LAT egress is full do we open a fresh (clean) egress.  This keeps
    # the majority of egresses free of LAT devices for heavy plain traffic.
    _pcl_list=$1
    _pcl_cap=$(cfg_lat_per_egress)
    case "$_pcl_cap" in ''|*[!0-9]*) _pcl_cap=6 ;; esac
    [ "$_pcl_cap" -ge 1 ] || _pcl_cap=1

    _pcl_open=""    # has LAT, still has room  -> preferred (concentrate)
    _pcl_clean=""   # no LAT at all            -> fallback
    for _pcl_d in $_pcl_list; do
        [ "$(dial_up "$_pcl_d")" = "UP" ] || continue
        _pcl_n=$(lat_count_on "$_pcl_d")
        if [ "$_pcl_n" -ge "$_pcl_cap" ]; then
            continue                      # full: never place a 7th LAT here
        elif [ "$_pcl_n" -ge 1 ]; then
            _pcl_open="$_pcl_open $_pcl_d"
        else
            _pcl_clean="$_pcl_clean $_pcl_d"
        fi
    done
    if [ -n "$_pcl_open" ]; then
        # Among open LAT egresses pick by count DESC (fill one up first),
        # then by load ASC as tie-break -> fewer egresses touched by LAT.
        _pcl_best=""; _pcl_bn=-1; _pcl_bs=-1
        for _pcl_d in $_pcl_open; do
            _pcl_n=$(lat_count_on "$_pcl_d")
            _pcl_r=$(dial_rate "$_pcl_d")
            if [ "$_pcl_n" -gt "$_pcl_bn" ] || \
               { [ "$_pcl_n" -eq "$_pcl_bn" ] && [ "$_pcl_bs" -lt 0 -o "$_pcl_r" -lt "$_pcl_bs" ]; }; then
                _pcl_best=$_pcl_d; _pcl_bn=$_pcl_n; _pcl_bs=$_pcl_r
            fi
        done
        echo "$_pcl_best"
    elif [ -n "$_pcl_clean" ]; then
        pick_target "$_pcl_clean" 1
    else
        # Everything is at cap. Fall back to any online egress that is not
        # over cap; if truly none, pick_target all (cap cannot be honoured
        # without more egresses -> the LAT-isolate expand path will add one).
        pick_target "$_pcl_list" 1
    fi
}

# Pick an idle landing egress for an EVICTED plain client: must be ONLINE,
# must NOT carry a LAT device (never pollute a clean LAT egress), and prefers
# the lowest rate. Empty result -> caller expands.
#   pick_evict_target <online_list> <source_dial>
pick_evict_target() {
    _pet_list=$1
    _pet_src=$2
    _pet_best=""; _pet_score=-1
    for _pet_d in $_pet_list; do
        [ "$_pet_d" = "$_pet_src" ] && continue
        [ "$(dial_up "$_pet_d")" = "UP" ] || continue
        [ "$(egress_has_lat "$_pet_d")" = "1" ] && continue
        _pet_r=$(dial_rate "$_pet_d")
        if [ "$_pet_score" -lt 0 ] || [ "$_pet_r" -lt "$_pet_score" ]; then
            _pet_best=$_pet_d; _pet_score=$_pet_r
        fi
    done
    echo "$_pet_best"
}

# Return the sub-list of egresses WITHOUT any latency-sensitive client.
# If every egress in the list carries a LAT device, return the original list
# unchanged (better to rebalance than to do nothing).
plain_safe_targets() {
    _pst_list=$1
    [ "$(cfg_lat_isolate)" = "1" ] || { echo "$_pst_list"; return 0; }
    _pst_clean=""
    for _pst_d in $_pst_list; do
        [ "$(egress_has_lat "$_pst_d")" = "1" ] || _pst_clean="$_pst_clean $_pst_d"
    done
    if [ -n "$_pst_clean" ]; then echo "$_pst_clean"; else echo "$_pst_list"; fi
}

# LAT egress isolation. Runs each tick AFTER assign_clients:
#   1) crowded LAT egress (non-LAT sum >= evict_pct% of full load in either
#      direction) -> evict the heaviest non-LAT clients to a clean idle egress;
#   2) no clean idle egress available -> expand (when auto-scale is on) and
#      seed the evicted client onto the new egress.
# All moves are batched into ONE apply / ONE UA reload per tick.
lat_isolate() {
    _li_N=$1
    [ "$(cfg_lat_isolate)" = "1" ] || return 0
    [ -s "$STATE/assign.map" ] || return 0
    [ "$(cfg_balance)" = "traffic" ] || return 0
    _li_up=$(online_list "$_li_N")
    [ -n "$_li_up" ] || return 0

    _li_pct=$(cfg_lat_evict_pct); case "$_li_pct" in ''|*[!0-9]*) _li_pct=60 ;; esac
    _li_batch=$(cfg_lat_evict_batch); case "$_li_batch" in ''|*[!0-9]*) _li_batch=2 ;; esac
    _li_full_d=$(full_down_bps); _li_full_u=$(full_up_bps)
    _li_thr_d=$(( _li_full_d * _li_pct / 100 ))
    _li_thr_u=$(( _li_full_u * _li_pct / 100 ))
    _li_heavy_kb=$(cfg_lat_heavy_kb); case "$_li_heavy_kb" in ''|*[!0-9]*) _li_heavy_kb=200 ;; esac
    _li_heavy_bps=$(( _li_heavy_kb * 1024 ))

    _li_moved=0
    : > "$STATE/lat_evict.list"
    rm -f "$STATE/lat_expand.need"

    for _li_d in $_li_up; do
        [ "$(egress_has_lat "$_li_d")" = "1" ] || continue
        set -- $(plain_rate_on "$_li_d"); _li_rd=${1:-0}; _li_ru=${2:-0}
        _li_crowded=0
        [ "$_li_rd" -ge "$_li_thr_d" ] && _li_crowded=1
        [ "$_li_ru" -ge "$_li_thr_u" ] && _li_crowded=1

        # Evictable non-LAT clients on this egress, heaviest first.
        : > "$STATE/lat_cand"
        while read -r _li_ip _li_dd _li_tag; do
            [ -n "$_li_ip" ] || continue
            [ "$_li_dd" = "$_li_d" ] || continue
            [ "$_li_tag" = "LAT" ] && continue
            [ "$(cfg_ca_pin)" = "1" ] && [ "$_li_tag" = "CA" ] && continue
            can_move "$_li_ip" || continue
            _li_rr=$(awk -v ip="$_li_ip" '$1==ip {print $2" "$3; exit}' "$STATE/client_rates" 2>/dev/null)
            [ -n "$_li_rr" ] || continue
            set -- $_li_rr; _li_cd=${1:-0}; _li_cu=${2:-0}
            # A single heavy plain device sharing a LAT egress is itself a
            # reason to move it, even if the egress total is below threshold.
            if [ "$_li_cd" -ge "$_li_heavy_bps" ] || [ "$_li_cu" -ge "$_li_heavy_bps" ]; then
                _li_crowded=1
            fi
            _li_sd=$(( _li_cd * 100 / (_li_full_d + 1) ))
            _li_su=$(( _li_cu * 100 / (_li_full_u + 1) ))
            _li_sc=$_li_sd
            [ "$_li_su" -gt "$_li_sc" ] && _li_sc=$_li_su
            printf '%s %s %s\n' "$_li_sc" "$_li_ip" "$_li_d" >> "$STATE/lat_cand"
        done < "$STATE/assign.map"
        [ "$_li_crowded" = "1" ] || continue
        [ -s "$STATE/lat_cand" ] || continue
        sort -rn "$STATE/lat_cand" > "$STATE/lat_cand.tmp" && mv "$STATE/lat_cand.tmp" "$STATE/lat_cand"

        _li_t=$(pick_evict_target "$_li_up" "$_li_d")
        if [ -z "$_li_t" ]; then
            echo "$_li_d $(head -1 "$STATE/lat_cand" | awk '{print $2}')" > "$STATE/lat_expand.need"
            continue
        fi
        while read -r _li_sc _li_ip _li_src; do
            [ "$_li_moved" -ge "$_li_batch" ] && break
            printf '%s %s %s\n' "$_li_ip" "$_li_src" "$_li_t" >> "$STATE/lat_evict.list"
            mark_move "$_li_ip"
            bump_rate "$_li_t" 1048576
            _li_moved=$(( _li_moved + 1 ))
        done < "$STATE/lat_cand"
    done

    if [ -s "$STATE/lat_expand.need" ] && [ "$(cfg_auto_scale)" = "1" ]; then
        _li_src=$(awk '{print $1}' "$STATE/lat_expand.need")
        _li_victim=$(awk '{print $2}' "$STATE/lat_expand.need")
        _li_max=$(cfg_scale_max); case "$_li_max" in ''|*[!0-9]*) _li_max=8 ;; esac
        _li_cur=$(cat "$STATE/count" 2>/dev/null || echo "$_li_N")
        if [ "$_li_cur" -lt "$_li_max" ]; then
            _li_next=$(( _li_cur + 1 ))
            if add_dial "$_li_next"; then
                log "LAT-ISOLATE: expanded to dial$_li_next to relieve crowded dial$_li_src (LAT egress)"
                N=$(( N + 1 ))
                sed -i "s/^${_li_victim} ${_li_src} /${_li_victim} ${_li_next} /" "$STATE/assign.map"
                mark_move "$_li_victim"
                _li_moved=$(( _li_moved + 1 ))
            fi
        fi
    fi
    rm -f "$STATE/lat_expand.need"

    if [ "$_li_moved" -gt 0 ]; then
        cp "$STATE/assign.map" "$STATE/assign.work"
        while read -r _li_ip _li_src _li_t; do
            sed -i "s/^${_li_ip} ${_li_src} /${_li_ip} ${_li_t} /" "$STATE/assign.work"
            log "LAT-ISOLATE: evict $_li_ip dial$_li_src -> dial$_li_t (plain traffic crowded a LAT egress)"
        done < "$STATE/lat_evict.list"
        mv "$STATE/assign.work" "$STATE/assign.map"
        apply_assign "$N"
        touch "$STATE/ua_dirty"
    fi
    rm -f "$STATE/lat_evict.list" "$STATE/lat_cand" "$STATE/lat_cand.tmp"
    return 0
}
apply_assign() {
    N=$1
    tbl=$(cfg_tbl)
    for p in $(ip rule 2>/dev/null | sed -n 's/^\(2[0-9][0-9][0-9]\):.*/\1/p'); do
        ip rule del pref "$p" 2>/dev/null
    done
    pref=2000
    while read -r c d tag; do
        [ -n "$c" ] || continue
        t=$(( tbl + d - 1 ))
        ip rule add from "$c"/32 table "$t" pref "$pref" 2>/dev/null
        pref=$((pref+1))
    done < "$STATE/assign.map"
    write_egress_map
}

# Client IP -> egress source address map, consumed by the UA3F proxy.
#
# UA3F terminates the clients' TCP connections and re-dials the upstream
# server itself.  Those upstream sockets are LOCAL sockets, so without an
# explicit source address the kernel picks the router's primary WAN
# address (10.60.225.67) for ALL of them -- every dial's traffic is then
# billed by the campus network against that single session, which collapses
# five egresses into one ~10 MB/s bucket no matter how many are active.
#
# By giving UA3F the egress address of the client it is serving, the
# upstream socket leaves through the matching vdial (the "ip rule from
# <egress-ip> lookup <table>" rules already do that) and the campus network
# accounts each dial separately.
#
# Format: one "<client-ip> <egress-ip>" pair per line.  The file is
# rewritten atomically; a missing file simply leaves UA3F on its original
# behaviour.
write_egress_map() {
    _em="$STATE/egress_map"
    _emt="$STATE/egress_map.new"
    : > "$_emt"
    [ -s "$STATE/assign.map" ] || { rm -f "$_emt"; return 0; }
    while read -r c d tag; do
        [ -n "$c" ] || continue
        [ -n "$d" ] || continue
        _dip=$(head -1 "$(ip_file "$d")" 2>/dev/null)
        [ -n "$_dip" ] || continue
        printf '%s %s\n' "$c" "$_dip" >> "$_emt"
    done < "$STATE/assign.map"
    if [ -s "$_emt" ]; then
        mv -f "$_emt" "$_em"
    else
        rm -f "$_emt"
    fi
}

# ---------------------------------------------------------------------------
# Egress health, traffic sampling, latency classification, batch failover.
# All assignment changes only set $STATE/ua_dirty; do_tick performs AT MOST
# ONE UA3F reload per tick. This is the key to "reassign as rarely as possible".
# ---------------------------------------------------------------------------
# $STATE/dial_state : "<N> UP|DOWN" per egress, refreshed every 120s.
probe_dials() {
    _pn=$1
    _ptmp="$STATE/dial_state.new.$$"
    _pold="$STATE/dial_state.old.$$"
    _purl=$(cfg_probe_url)
    _pfails=$(cfg_probe_fails)
    cp "$STATE/dial_state" "$_pold" 2>/dev/null || : > "$_pold"
    : > "$_ptmp"
    _pi=1
    while [ "$_pi" -le "$_pn" ]; do
        # A retired egress is not probed and stays out of the running set.
        if is_retired "$_pi"; then
            echo "$_pi RETIRED" >> "$_ptmp"
            _pi=$((_pi+1)); continue
        fi
        _pv=$(head -1 "$(ip_file "$_pi")" 2>/dev/null)
        _pst=DOWN
        if [ -n "$_pv" ]; then
            # Campus portal also returns HTTP 200 (JS redirect to index.jsp? /
            # eportal). A bare status-code check therefore reports a deauthed
            # egress as UP. Inspect the body and use the SAME criterion as
            # auth_dial(): a portal page means DOWN.
            _pbody="$STATE/probe.body.$$.$_pi"
            curl -s -m 6 --interface "$_pv" -o "$_pbody" "$_purl" 2>/dev/null
            if [ -s "$_pbody" ] && ! grep -q 'index\.jsp?' "$_pbody" 2>/dev/null \
                && ! grep -q 'eportal' "$_pbody" 2>/dev/null; then
                _pst=UP
            fi
            rm -f "$_pbody"
        fi
        # Debounce: only declare DOWN after N consecutive failed probes.
        if [ "$_pst" = "UP" ]; then
            echo 0 > "$STATE/down_count.$_pi"
        else
            _dc=$(cat "$STATE/down_count.$_pi" 2>/dev/null || echo 0)
            _dc=$((_dc+1))
            echo "$_dc" > "$STATE/down_count.$_pi"
            [ "$_dc" -lt "$_pfails" ] && _pst=UP
        fi
        echo "$_pi $_pst" >> "$_ptmp"
        # The uptime clock restarts whenever the egress comes back up.
        _pwas=$(awk -v d="$_pi" '$1==d {print $2}' "$_pold" 2>/dev/null | head -1)
        if [ "$_pst" = "UP" ] && [ "$_pwas" != "UP" ]; then
            dial_mark_online "$_pi"
        fi
        _pi=$((_pi+1))
    done
    mv "$_ptmp" "$STATE/dial_state"
    rm -f "$_pold"
}
# Before the first health probe every egress is assumed UP (backwards
# compatible with state produced by older engine versions).
dial_up() {
    [ -s "$STATE/dial_state" ] || { echo UP; return 0; }
    awk -v d="$1" '$1==d {print $2}' "$STATE/dial_state" 2>/dev/null | head -1
}

# ---------------------------------------------------------------------------
# Egress lifetime bookkeeping: uptime, retirement, baseline gap filling.
#
#   online_since.<N>  epoch second at which egress N came online the last
#                     time. It is reset on every DOWN -> UP transition, so
#                     "uptime" always means "how long has this egress been
#                     continuously usable".
#   retired            list of egress ids that were dropped from the running
#                     set (see handle_down_egresses). They stay in the pool
#                     so they can be revived later without a new DHCP lease.
#   retire_flag        present while the auto-scale trigger is no longer met
#                     (the load dropped after an expansion). Only then may a
#                     dead egress be retired instead of re-authenticated.
# ---------------------------------------------------------------------------
dial_uptime_file() { echo "$STATE/online_since.$1"; }
dial_mark_online() { date +%s > "$(dial_uptime_file "$1")"; }

is_retired() {
    [ -s "$STATE/retired" ] || return 1
    grep -qx "$1" "$STATE/retired" 2>/dev/null
}
retired_ids() {
    [ -s "$STATE/retired" ] || return 0
    cat "$STATE/retired"
}
retired_count() {
    [ -s "$STATE/retired" ] || { echo 0; return 0; }
    wc -l < "$STATE/retired" | tr -d ' '
}

# The number of egresses the user configured, i.e. the set BEFORE any
# auto-scaling happened. The engine never drops below this many ONLINE
# egresses.
base_count() {
    _bc=$(cfg_count)
    case "$_bc" in ''|*[!0-9]*) _bc=5 ;; esac
    [ "$_bc" -ge 1 ] && [ "$_bc" -le 16 ] || _bc=5
    _bc=$(cap_count "$_bc")
    [ "$_bc" -ge 1 ] || _bc=1
    # Cached so the dashboard can show the baseline without re-deriving it.
    echo "$_bc" > "$STATE/baseline" 2>/dev/null
    echo "$_bc"
}

# Egresses that are currently usable (UP and not retired).
online_count() {
    _oc_n=$1; _oc=0; _oc_i=1
    while [ "$_oc_i" -le "$_oc_n" ]; do
        [ "$(dial_up "$_oc_i")" = "UP" ] && _oc=$((_oc+1))
        _oc_i=$((_oc_i+1))
    done
    echo "$_oc"
}

# Update one egress' health state inside dial_state.
set_dial_state() {
    _ss_d=$1; _ss_st=$2
    [ -f "$STATE/dial_state" ] || : > "$STATE/dial_state"
    if grep -q "^$_ss_d " "$STATE/dial_state" 2>/dev/null; then
        sed -i "s/^$_ss_d .*/$_ss_d $_ss_st/" "$STATE/dial_state"
    else
        echo "$_ss_d $_ss_st" >> "$STATE/dial_state"
    fi
}

# Retire mode = "the auto-scale trigger is no longer met". Set by auto_scale.
retire_flag_set() {
    case "$1" in
    on)  echo "$(date +%s)" > "$STATE/retire_flag" ;;
    off) rm -f "$STATE/retire_flag" ;;
    esac
}
retire_flag_on() { [ -f "$STATE/retire_flag" ]; }

# cold_since = the epoch second at which the auto-scale trigger was FIRST
# found un-met (the whole set cooled down). auto_shrink uses the AGE of this
# stamp as its hold timer, so the timer is not restarted by every tick.
cold_mark() {
    case "$1" in
    on)  [ -f "$STATE/cold_since" ] || date +%s > "$STATE/cold_since" ;;
    off) rm -f "$STATE/cold_since" ;;
    esac
}
cold_age() {
    _cgs=$(cat "$STATE/cold_since" 2>/dev/null || echo 0)
    case "$_cgs" in ''|*[!0-9]*) _cgs=0 ;; esac
    [ "$_cgs" -gt 0 ] || { echo 0; return 0; }
    echo $(( $(date +%s) - _cgs ))
}

# Drop an egress from the running set: it is not re-authenticated any more,
# its routing is removed and the failover pass moves its clients to the idle
# online egresses. The egress itself stays in the pool as a warm spare.
retire_dial() {
    _rd_i=$1
    is_retired "$_rd_i" && return 0
    echo "$_rd_i" >> "$STATE/retired"
    set_dial_state "$_rd_i" RETIRED
    _rd_tbl=$(table_for "$_rd_i")
    ip route flush table "$_rd_tbl" 2>/dev/null
    _rd_ip=$(head -1 "$(ip_file "$_rd_i")" 2>/dev/null)
    [ -n "$_rd_ip" ] && ip rule del from "$_rd_ip"/32 table "$_rd_tbl" 2>/dev/null
    log "RETIRE dial$_rd_i: dropped from the running set (no re-auth while the auto-scale trigger is not met)"
    return 0
}

# Take an egress FULLY offline (used by auto_shrink, not by failover):
# the DHCP client is stopped, the macvlan is removed and the routing table is
# flushed, so the campus session is actually released instead of being kept as
# a warm spare. The id is recorded in $STATE/retired so the health probe never
# brings it back on its own; a later expansion recreates it from scratch.
shutdown_dial() {
    _sd_i=$1
    _sd_tbl=$(table_for "$_sd_i")
    _sd_ip=$(head -1 "$(ip_file "$_sd_i")" 2>/dev/null)
    is_retired "$_sd_i" || echo "$_sd_i" >> "$STATE/retired"
    set_dial_state "$_sd_i" RETIRED
    if [ -f "$STATE/udhcpc$_sd_i.pid" ]; then
        kill "$(cat "$STATE/udhcpc$_sd_i.pid" 2>/dev/null)" 2>/dev/null
    fi
    [ -f "$STATE/pid$_sd_i" ] && kill "$(cat "$STATE/pid$_sd_i" 2>/dev/null)" 2>/dev/null
    rm -f "$STATE/udhcpc$_sd_i.pid" "$STATE/pid$_sd_i" "$STATE/udhcpc$_sd_i.log"
    [ -n "$_sd_ip" ] && ip rule del from "$_sd_ip"/32 table "$_sd_tbl" 2>/dev/null
    ip route flush table "$_sd_tbl" 2>/dev/null
    ip link del "$(link_for "$_sd_i")" 2>/dev/null
    rm -f "$(ip_file "$_sd_i")" "$(gw_file "$_sd_i")"
    rm -f "$STATE/online_since.$_sd_i" "$STATE/down_count.$_sd_i"
    log "SHRINK dial$_sd_i: taken offline (DHCP client stopped, macvlan deleted, table $_sd_tbl flushed)"
}

# Bring a retired egress back into the running set.
revive_dial() {
    _rv_i=$1
    _rv_ip=$(head -1 "$(ip_file "$_rv_i")" 2>/dev/null)
    if [ -z "$_rv_ip" ]; then
        # The DHCP lease is gone -> recreate the egress from scratch.
        create_dial "$_rv_i"
        _rv_k=0
        while [ "$_rv_k" -lt 25 ]; do
            [ -s "$(ip_file "$_rv_i")" ] && break
            sleep 1; _rv_k=$((_rv_k+1))
        done
        [ -s "$(ip_file "$_rv_i")" ] || { log "REVIVE dial$_rv_i: no DHCP lease, failed"; return 1; }
    fi
    do_route "$_rv_i"
    if auth_dial "$_rv_i"; then
        set_dial_state "$_rv_i" UP
        dial_mark_online "$_rv_i"
        sed -i "/^$_rv_i$/d" "$STATE/retired" 2>/dev/null
        install_nat
        log "REVIVE dial$_rv_i: back in the running set"
        return 0
    fi
    log "REVIVE dial$_rv_i: authentication failed"
    return 1
}

# Restore retired egresses until the configured baseline is covered again.
# Only used when the DOWN egresses cannot cover the gap on their own.
revive_missing() {
    _rm_n=$1; _rm_base=$2
    _rm_online=$(online_count "$_rm_n")
    [ "$_rm_online" -lt "$_rm_base" ] || return 0
    for _rm_i in $(retired_ids); do
        [ "$_rm_online" -ge "$_rm_base" ] && break
        if revive_dial "$_rm_i"; then
            _rm_online=$((_rm_online+1))
        fi
    done
    [ "$_rm_online" -ge "$_rm_base" ] && \
        log "FILL: revived retired egresses to reach the configured baseline $_rm_base (online $_rm_online)"
    return 0
}

# Decide what to do with every egress that is currently down.
#
#   * While the auto-scale trigger is no longer met (the load dropped after
#     an expansion) and the configured baseline is still covered, a dead
#     egress is RETIRED: it leaves the running set and is NOT
#     re-authenticated. The regular failover pass moves its clients to the
#     idle online egresses.
#   * As soon as fewer egresses are online than the configured baseline, the
#     missing ones are restored instead ("fill the gap"): down egresses are
#     re-authenticated first, retired egresses are revived afterwards.
#   * Otherwise the egress is re-authenticated, as before.
handle_down_egresses() {
    _hd_n=$1
    _hd_base=$(base_count)
    _hd_online=$(online_count "$_hd_n")
    _hd_short=$(( _hd_base - _hd_online ))
    # _hd_mode:
    #   0  the expansion is still wanted -> always re-authenticate
    #   1  the load dropped below the trigger -> retire a dead egress
    #   2  the baseline is not covered any more -> fill the gap
    _hd_mode=0
    if retire_flag_on; then
        if [ "$_hd_short" -gt 0 ]; then _hd_mode=2; else _hd_mode=1; fi
    fi
    _hd_i=1
    while [ "$_hd_i" -le "$_hd_n" ]; do
        [ "$(dial_up "$_hd_i")" = "DOWN" ] || { _hd_i=$((_hd_i+1)); continue; }
        if [ "$_hd_mode" = "1" ]; then
            # The expanded set may shrink back: drop this egress instead of
            # re-authenticating it.
            retire_dial "$_hd_i"
        elif [ "$_hd_mode" = "2" ]; then
            # Fill the gap: restore exactly as many egresses as are missing.
            if [ "$_hd_short" -gt 0 ]; then
                log "tick: dial$_hd_i offline, re-auth (fill the gap: $_hd_short missing)"
                if auth_dial "$_hd_i"; then
                    set_dial_state "$_hd_i" UP
                    dial_mark_online "$_hd_i"
                    _hd_online=$((_hd_online+1))
                    _hd_short=$((_hd_short-1))
                fi
            fi
        else
            log "tick: dial$_hd_i offline, re-auth (MAC unchanged)"
            if auth_dial "$_hd_i"; then
                set_dial_state "$_hd_i" UP
                dial_mark_online "$_hd_i"
                _hd_online=$((_hd_online+1))
            fi
        fi
        _hd_i=$((_hd_i+1))
    done
    # Still short of the baseline -> bring retired egresses back.
    _hd_online=$(online_count "$_hd_n")
    [ "$_hd_online" -lt "$_hd_base" ] && revive_missing "$_hd_n" "$_hd_base"
    return 0
}

# $STATE/rates : byte delta per dial for the current window.
# $STATE/rx_rates / tx_rates : the same window split per direction, so the
# auto-scale thresholds can be checked against down/up speed independently.
sample_rates() {
    _sn=$1
    : > "$STATE/rates"
    : > "$STATE/rx_rates"
    : > "$STATE/tx_rates"
    _si=1
    while [ "$_si" -le "$_sn" ]; do
        _sr=$(dial_rx "$_si"); _st=$(dial_tx "$_si")
        _sp=$(sed -n "${_si}p" "$STATE/rx_prev" 2>/dev/null); [ -n "$_sp" ] || _sp=$_sr
        _sq=$(sed -n "${_si}p" "$STATE/tx_prev" 2>/dev/null); [ -n "$_sq" ] || _sq=$_st
        _sdr=$(( _sr - _sp )); [ "$_sdr" -lt 0 ] && _sdr=0
        _sdt=$(( _st - _sq )); [ "$_sdt" -lt 0 ] && _sdt=0
        echo "$(( _sdr + _sdt ))" >> "$STATE/rates"
        echo "$_sdr" >> "$STATE/rx_rates"
        echo "$_sdt" >> "$STATE/tx_rates"
        _si=$((_si+1))
    done
    : > "$STATE/rx_prev"; : > "$STATE/tx_prev"
    _si=1
    while [ "$_si" -le "$_sn" ]; do
        dial_rx "$_si" >> "$STATE/rx_prev"
        dial_tx "$_si" >> "$STATE/tx_prev"
        _si=$((_si+1))
    done
    # Window length of the sample just taken (seconds) so byte deltas can be
    # turned into a rate.
    _sn_now=$(date +%s)
    _sn_prev=$(cat "$STATE/rate_window_ts" 2>/dev/null || echo 0)
    if [ "$_sn_prev" -gt 0 ] && [ $(( _sn_now - _sn_prev )) -gt 0 ]; then
        echo $(( _sn_now - _sn_prev )) > "$STATE/rate_window"
    else
        echo 0 > "$STATE/rate_window"
    fi
    echo "$_sn_now" > "$STATE/rate_window_ts"
}
dial_rate() { _dv=$(sed -n "${1}p" "$STATE/rates" 2>/dev/null); echo "${_dv:-0}"; }
# Down / up throughput in bytes per second over the last sampling window.
dial_rx_rate() {
    _drr_v=$(sed -n "${1}p" "$STATE/rx_rates" 2>/dev/null); [ -n "$_drr_v" ] || _drr_v=0
    _drr_w=$(cat "$STATE/rate_window" 2>/dev/null || echo 0)
    [ "$_drr_w" -ge 1 ] || { echo 0; return 0; }
    echo $(( _drr_v / _drr_w ))
}
dial_tx_rate() {
    _dtr_v=$(sed -n "${1}p" "$STATE/tx_rates" 2>/dev/null); [ -n "$_dtr_v" ] || _dtr_v=0
    _dtr_w=$(cat "$STATE/rate_window" 2>/dev/null || echo 0)
    [ "$_dtr_w" -ge 1 ] || { echo 0; return 0; }
    echo $(( _dtr_v / _dtr_w ))
}
bump_rate() {
    awk -v d="$1" -v v="$2" 'NR==d {print $1+v; next} {print}' \
        "$STATE/rates" > "$STATE/rates.new" 2>/dev/null
    mv "$STATE/rates.new" "$STATE/rates"
}

# ---------------------------------------------------------------------------
# Load model
# ---------------------------------------------------------------------------
# "Full load" of ONE egress is the per-session ceiling of this campus network
# (configurable, default 12 MB/s down / 22 MB/s up).  The LOAD of an egress is
# the busier of the two directions:
#
#       load% = max(down_bps / full_down, up_bps / full_up) * 100
#
# The TOTAL load of the whole set is the aggregate throughput measured against
# the aggregate capacity of the ONLINE egresses:
#
#       total% = max(sum(down) / (n * full_down), sum(up) / (n * full_up)) * 100
#
# All arithmetic stays inside 32 bit: the aggregate is expressed as the
# AVERAGE load of the egresses instead of a byte sum.  Because every egress
# has the same capacity the average is mathematically identical to
# sum(traffic) / (n * capacity) - but it can never overflow.
full_down_bps() { echo $(( $(cfg_scale_down) * 1024 * 1024 )); }
full_up_bps()   { echo $(( $(cfg_scale_up) * 1024 * 1024 )); }

# Down / up load of ONE egress in percent of the per-egress capacity.
dial_dn_pct() {
    _dd_dn=$(full_down_bps)
    [ "$_dd_dn" -ge 100 ] || { echo 0; return 0; }
    echo $(( $(dial_rx_rate "$1") / (_dd_dn / 100) ))
}
dial_up_pct() {
    _du_up=$(full_up_bps)
    [ "$_du_up" -ge 100 ] || { echo 0; return 0; }
    echo $(( $(dial_tx_rate "$1") / (_du_up / 100) ))
}
# Load of one egress in percent (the busier direction decides).
dial_load_pct() {
    _dl_p=$(dial_dn_pct "$1"); _dl_q=$(dial_up_pct "$1")
    [ "$_dl_q" -gt "$_dl_p" ] && _dl_p=$_dl_q
    echo "$_dl_p"
}

# Saturation of ONE egress, evaluated per direction.
#
#   egress_saturated_bps <dial> <down_bps> <up_bps>
#
# Sets HOT_DIR to "down", "up", "both" or "" and returns 0 when the egress is
# saturated.  The two directions are compared SEPARATELY and combined with a
# strict OR: EITHER the download OR the upload reaching its threshold is
# enough.  One busy direction justifies another egress exactly as much as a
# busy one in both directions - the campus network limits the session per
# direction, so a saturated uplink is just as expensive as a saturated
# downlink.
egress_saturated_bps() {
    _es_n=$1
    _es_dn=$2
    _es_up=$3
    _es_r=$(dial_rx_rate "$_es_n")
    _es_t=$(dial_tx_rate "$_es_n")
    HOT_DIR=""
    if [ "$_es_r" -ge "$_es_dn" ]; then HOT_DIR="down"; fi
    if [ "$_es_t" -ge "$_es_up" ]; then
        if [ -n "$HOT_DIR" ]; then HOT_DIR="both"; else HOT_DIR="up"; fi
    fi
    [ -n "$HOT_DIR" ]
}

# Human readable trigger direction out of two independent hits.
#   dir_label <down_hits> <up_hits>  ->  down | up | both | ""
dir_label() {
    _dl_d=$1
    _dl_u=$2
    if [ "$_dl_d" -gt 0 ] && [ "$_dl_u" -gt 0 ]; then echo "both"
    elif [ "$_dl_d" -gt 0 ]; then echo "down"
    elif [ "$_dl_u" -gt 0 ]; then echo "up"
    else echo ""; fi
}

# Snapshot of the whole egress set.  Fills the globals:
#   LOAD_N_UP    number of ONLINE egresses
#   LOAD_DN_PCT  average down load of an egress in percent
#   LOAD_UP_PCT  average up load of an egress in percent
#   LOAD_TOT     total load in percent (the busier direction of the average)
#   LOAD_HOT     number of egresses at/over the load threshold
load_snapshot() {
    _ls_N=$1
    _ls_pct=$2
    LOAD_N_UP=0; LOAD_DN_PCT=0; LOAD_UP_PCT=0; LOAD_TOT=0; LOAD_HOT=0
    _ls_sd=0; _ls_su=0
    _ls_i=1
    while [ "$_ls_i" -le "$_ls_N" ]; do
        if [ "$(dial_up "$_ls_i")" = "UP" ]; then
            LOAD_N_UP=$(( LOAD_N_UP + 1 ))
            _ls_sd=$(( _ls_sd + $(dial_dn_pct "$_ls_i") ))
            _ls_su=$(( _ls_su + $(dial_up_pct "$_ls_i") ))
            [ "$(dial_load_pct "$_ls_i")" -ge "$_ls_pct" ] && LOAD_HOT=$(( LOAD_HOT + 1 ))
        fi
        _ls_i=$((_ls_i+1))
    done
    [ "$LOAD_N_UP" -ge 1 ] || return 1
    LOAD_DN_PCT=$(( _ls_sd / LOAD_N_UP ))
    LOAD_UP_PCT=$(( _ls_su / LOAD_N_UP ))
    LOAD_TOT=$LOAD_DN_PCT
    [ "$LOAD_UP_PCT" -gt "$LOAD_TOT" ] && LOAD_TOT=$LOAD_UP_PCT
    return 0
}

# Can the current traffic be redistributed over the EXISTING egresses without
# pushing any of them over the threshold?  Every egress has the same capacity,
# so after a redistribution every egress carries about the average load.
# The average therefore has to be STRICTLY below the threshold - at exactly
# the threshold the redistribution would not free anything and the trigger
# would fire again on the next tick.
# Traffic is treated as perfectly divisible here; the real rebalance moves
# whole clients.
redistributable() {
    _rd_pct=$1
    [ "$LOAD_DN_PCT" -lt "$_rd_pct" ] || return 1
    [ "$LOAD_UP_PCT" -lt "$_rd_pct" ] || return 1
    return 0
}

# How many extra egresses are needed so that the total load comes back to the
# threshold?  The traffic stays the same while the capacity grows with every
# new egress, so the load after adding K egresses is LOAD_TOT * n / (n + K).
# The accepted band (threshold-tol_lo .. threshold+tol_hi) removes the need for
# an exact hit, so one egress less is used whenever the result would still land
# inside the band.
scale_needed() {
    _sn_N=$1; _sn_pct=$2; _sn_lo=$3; _sn_hi=$4
    [ "$_sn_N" -ge 1 ] || _sn_N=1
    _sn_k=0
    while [ "$_sn_k" -lt 64 ]; do
        _sn_n=$(( _sn_N + _sn_k ))
        [ "$_sn_n" -ge 1 ] || _sn_n=1
        _sn_p=$(( LOAD_TOT * _sn_N / _sn_n ))
        [ "$_sn_p" -le "$_sn_pct" ] && break
        _sn_k=$(( _sn_k + 1 ))
    done
    # The trigger already fired, so at least one egress has to be added.
    [ "$_sn_k" -ge 1 ] || _sn_k=1
    # One egress less is enough when the result would still land inside the
    # accepted band - this is where the instantaneous error band pays off.
    while [ "$_sn_k" -gt 1 ]; do
        _sn_n=$(( _sn_N + _sn_k - 1 ))
        [ "$_sn_n" -ge 1 ] || _sn_n=1
        _sn_p=$(( LOAD_TOT * _sn_N / _sn_n ))
        [ "$_sn_p" -ge "$_sn_lo" ] && [ "$_sn_p" -le "$_sn_hi" ] || break
        _sn_k=$(( _sn_k - 1 ))
    done
    echo "$_sn_k"
}

# Latency-sensitive classification.
#
# 参考现成方案:
#   Segalmen/openwrt-custom (DSCP Policies for SQM) -- 游戏/远程桌面端口表
#   https://github.com/Segalmen/openwrt-custom
#   关键结论: PC 游戏客户端常用 UDP 10000-45000, 单靠端口范围会误伤 P2P,
#             必须叠加 "priority device / 双向有包" 条件。
#
# 本实现只认三类明确的实时流量 (不含"所有移动设备"):
#   1. 远程桌面/交互 shell : TCP  22/3389/5900/4899/5938, ESTABLISHED + 双向有包
#   2. 游戏/串流知名端口   : UDP  3074,3478-3481,3659,50000-50059 (Xbox/Steam/Teams/Zoom)
#                            TCP  1935/1936 (RTMP 串流)
#   3. 高位游戏 UDP        : UDP  10000-45000, 但必须同时满足:
#                            - [ASSURED] 双向已建立 (排除 UNREPLIED 的 P2P 探测)
#                            - 两个方向 packets 都 > 0 (排除单向心跳/推送)
#                            - 源端口不是已知 P2P 固定端口 (8567 等直播/P2P 客户端)
#                            - 至少 2 个不同的远端 IP (游戏会连多个服务器; P2P 多为单源)
#   4. 端口白名单补充 Source/Steam 27015-27050、PSN 9308; 高位端口那条同时
#      要求高位流总数 <=12 (游戏只连几个服务器, P2P/下载会开几十上百条)。
#      两条被否掉的放宽方案(实测误判):
#        - 允许 packets/bytes 为 0 的流: conntrack 复用过期表项会清零计数器,
#          放开后浏览器零散 UDP 也被判成实时流量, 3/16 台误判;
#        - "任意端口对称小包 UDP": 实测 7/16 台误判。
#      误判会把正常设备钉死在独占出口并驱逐邻居, 所以宁可漏判 ——
#      确定的设备请用"额外指定延迟敏感设备 IP"(latency_clients) 手动钉住。
#
# sticky 标记带 TTL (默认 12h): 只在近期真正检测到实时流量时才续期,
# 设备不再有游戏流量后会自动降级为 PLAIN, 不再永久占用 LAT 标签。
#
cfg_lat_ttl()  { v=$(uci_get latency_sticky_ttl); echo "${v:-43200}"; }

# ---------------------------------------------------------------------------
# DNS evidence for the latency classifier
#
# A game server port is random (CoD: local 3074, remote 30000-65535), so port
# heuristics always leak. The DOMAIN is not random: resolving smoba.qq.com /
# steampowered.com / riotgames.com is what a player does right before a match.
# dnsmasq already logs every query with the client address (log-queries ->
# /tmp/dnsquery.log), so this is one grep over the NEW lines per tick and costs
# no packet capture at all.
#
# Evidence: $STATE/lat_dns.<ip> = "<epoch> <domain>", honoured by is_latency()
# for cfg_lat_dns_ttl() seconds.
#
# Side effect: caps that log. It is a tmpfs file with no rotation and grew to
# 24 MB in ~2 h on this box, i.e. it eats the RAM the router needs.
# ---------------------------------------------------------------------------
lat_dns_scan() {
    [ "$(cfg_lat_dns)" = "1" ] || return 0
    _dl=$(cfg_lat_dns_file)
    [ -f "$_dl" ] || return 0
    # auto + user list -> runtime merged match file
    merge_domain_lists "$(cfg_lat_domains)" "$(cfg_lat_domains_user)" "$STATE/lat.match"
    _dfile="$STATE/lat.match"
    [ -s "$_dfile" ] || return 0
    _sz=$(wc -c < "$_dl" 2>/dev/null || echo 0)
    case "$_sz" in ''|*[!0-9]*) _sz=0 ;; esac
    [ "$_sz" -gt 0 ] || return 0
    _off=$(cat "$STATE/dns_off" 2>/dev/null || echo 0)
    case "$_off" in ''|*[!0-9]*) _off=0 ;; esac
    [ "$_off" -gt "$_sz" ] && _off=0          # truncated/rotated -> start over
    _start=$_off
    [ $(( _sz - _start )) -gt 524288 ] && _start=$(( _sz - 524288 ))
    echo "$_sz" > "$STATE/dns_off"
    _now=$(date +%s)
    _tmp="$STATE/dns_new.$$"
    tail -c +$(( _start + 1 )) "$_dl" 2>/dev/null | grep -F 'query[' > "$_tmp" 2>/dev/null
    [ -s "$_tmp" ] || { rm -f "$_tmp"; }
    if [ -s "$_tmp" ]; then
        sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$_dfile" > "$_tmp.pat" 2>/dev/null
        if [ -s "$_tmp.pat" ]; then
            grep -Fi -f "$_tmp.pat" "$_tmp" > "$_tmp.hit" 2>/dev/null
            if [ -s "$_tmp.hit" ]; then
                awk '{
                    ip=""; dom="";
                    for (i=1;i<=NF;i++) {
                        if ($i ~ /^query\[/) dom=$(i+1)
                        else if ($i=="from") ip=$(i+1)
                    }
                    if (ip != "" && dom != "") print ip, dom
                }' "$_tmp.hit" > "$_tmp.parsed" 2>/dev/null
                while read -r _ip _dom; do
                    [ -n "$_ip" ] && [ -n "$_dom" ] || continue
                    grep -qx "$_ip" "$STATE/clients" 2>/dev/null || continue
                    _prev=$(cut -d' ' -f1 "$STATE/lat_dns.$_ip" 2>/dev/null)
                    case "$_prev" in ''|*[!0-9]*) _prev=0 ;; esac
                    echo "$_now $_dom" > "$STATE/lat_dns.$_ip"
                    [ $(( _now - _prev )) -ge 600 ] && \
                        log "LAT-DNS: $_ip queried $_dom -> latency-sensitive"
                done < "$_tmp.parsed"
                rm -f "$_tmp.parsed"
            fi
            rm -f "$_tmp.hit"
        fi
        rm -f "$_tmp.pat"
        rm -f "$_tmp"
    fi
    _cap=$(cfg_lat_dns_maxkb)
    case "$_cap" in ''|*[!0-9]*) _cap=8192 ;; esac
    [ "$_cap" -ge 512 ] || _cap=8192
    if [ "$_sz" -gt $(( _cap * 1024 )) ]; then
        : > "$_dl"
        echo 0 > "$STATE/dns_off"
        log "LAT-DNS: $_dl exceeded ${_cap}KB (tmpfs), truncated"
    fi
    return 0
}
# GAME FREEZE (2026-12-10): independent of the LAT machinery. A DNS query for
# a game/voice domain marks the device "in a match" for cfg_game_ttl() seconds.
# can_move() refuses to migrate such a device so its source IP stays stable.
# Failover is a separate path that ignores can_move(), so a DOWN egress still
# evicts it. Uses its own offset file so LAT truncation cannot confuse it.
game_dns_scan() {
    [ "$(cfg_game_freeze)" = "1" ] || return 0
    _gdl=$(cfg_game_dns_file)
    [ -f "$_gdl" ] || return 0
    # Merge auto-subscribed + user-maintained lists; only ever match the
    # merged runtime copies so hand edits survive the weekly CDN refresh.
    merge_domain_lists "$(cfg_game_domains)" "$(cfg_game_domains_user)" "$STATE/game.match"
    merge_domain_lists "$(cfg_game_platforms)" "$(cfg_game_platforms_user)" "$STATE/platform.match"
    _gdf="$STATE/game.match"           # in-match game servers   -> GAME-PLAY
    _gpf="$STATE/platform.match"       # launcher / CDN / update -> GAME-DL
    [ -s "$_gdf" ] || [ -s "$_gpf" ] || return 0
    _gttl=$(cfg_game_ttl); case "$_gttl" in ''|*[!0-9]*) _gttl=600 ;; esac
    _grate=$(cfg_heavy_rate); case "$_grate" in ''|*[!0-9]*) _grate=1048576 ;; esac
    _gsz=$(wc -c < "$_gdl" 2>/dev/null || echo 0)
    case "$_gsz" in ''|*[!0-9]*) _gsz=0 ;; esac
    [ "$_gsz" -gt 0 ] || return 0
    _goff=$(cat "$STATE/game_dns_off" 2>/dev/null || echo 0)
    case "$_goff" in ''|*[!0-9]*) _goff=0 ;; esac
    [ "$_goff" -gt "$_gsz" ] && _goff=0          # log truncated/rotated
    _gstart=$_goff
    [ $(( _gsz - _gstart )) -gt 524288 ] && _gstart=$(( _gsz - 524288 ))
    echo "$_gsz" > "$STATE/game_dns_off"
    _gnow=$(date +%s)
    _gtmp="$STATE/game_dns_new.$$"
    tail -c +$(( _gstart + 1 )) "$_gdl" 2>/dev/null | grep -F 'query[' > "$_gtmp" 2>/dev/null
    if [ -s "$_gtmp" ]; then
        # Parse "query[A] <domain> from <ip>" -> "ip domain" pairs, once.
        awk '{
            ip=""; dom="";
            for (i=1;i<=NF;i++) {
                if ($i ~ /^query\[/) dom=$(i+1)
                else if ($i=="from") ip=$(i+1)
            }
            if (ip != "" && dom != "") print ip, dom
        }' "$_gtmp" > "$_gtmp.parsed" 2>/dev/null
        : > "$_gtmp.merged"
        if [ -s "$_gtmp.parsed" ]; then
            [ -s "$_gdf" ] && {
                grep -Fi -f "$_gdf" "$_gtmp.parsed" 2>/dev/null | sed 's/^/PLAY /' >> "$_gtmp.merged"
            }
            [ -s "$_gpf" ] && {
                grep -Fi -f "$_gpf" "$_gtmp.parsed" 2>/dev/null | sed 's/^/DL /' >> "$_gtmp.merged"
            }
        fi
        # For one IP keep the most informative hit: DL (download/update) wins
        # over PLAY, so the evidence shown matches the freeze reason.
        if [ -s "$_gtmp.merged" ]; then
            awk '{
                tag=$1; ip=$2; dom=$3;
                key=ip;
                rank=(tag=="DL"?2:1);
                if (!(key in best) || rank>best[key]) { best[key]=rank; line[key]=$0 }
            } END { for (k in line) print line[k] }' "$_gtmp.merged" > "$_gtmp.best" 2>/dev/null
            while read -r _gtag _gip _gdom; do
                [ -n "$_gip" ] && [ -n "$_gdom" ] || continue
                grep -qx "$_gip" "$STATE/clients" 2>/dev/null || continue
                _gkind="$_gtag"
                if [ "$_gkind" = "PLAY" ]; then
                    _gbytes=$(awk -v ip="$_gip" '$1==ip {print $2+$3; exit}' "$STATE/client_rates" 2>/dev/null)
                    case "$_gbytes" in ''|*[!0-9]*) _gbytes=0 ;; esac
                    [ "$_gbytes" -ge "$_grate" ] && _gkind="DL"
                fi
                _glabel=$(domain_label "$_gdom")
                [ -n "$_glabel" ] || _glabel="游戏/平台域名"
                # game_seen.<ip> = "<epoch> <tag> <domain> <label>" (f1 = epoch,
                # consumed by can_move via cut -d' ' -f1).
                echo "$_gnow $_gkind $_gdom $_glabel" > "$STATE/game_seen.$_gip"
                _gprev=$(cut -d' ' -f1 "$STATE/game_logged.$_gip" 2>/dev/null)
                case "$_gprev" in ''|*[!0-9]*) _gprev=0 ;; esac
                if [ $(( _gnow - _gprev )) -ge 600 ]; then
                    echo "$_gnow" > "$STATE/game_logged.$_gip"
                    log "GAME-FREEZE: $_gip $_gkind $_gdom ($_glabel) -> pinned ${_gttl}s"
                fi
            done < "$_gtmp.best"
            rm -f "$_gtmp.best"
        fi
        # MULTI-GAME: game_seen.<ip> stays a single line (can_move/track_heavy
        # read f1 only).  Keep a separate all-domains file so a device playing /
        # downloading several games at once shows every matched game+label.
        # Format: one "<epoch> <tag> <domain>" per line, TTL-filtered + de-duped.
        if [ -s "$_gtmp.merged" ]; then
            awk '{ print $2, $1, $3 }' "$_gtmp.merged" | sort -u > "$_gtmp.byip"
            awk '{ print $1 }' "$_gtmp.byip" | sort -u | while read -r _mip; do
                [ -n "$_mip" ] || continue
                grep -qx "$_mip" "$STATE/clients" 2>/dev/null || continue
                _mf="$STATE/game_seen_multi.$_mip"
                : > "$_mf.new"
                if [ -f "$_mf" ]; then
                    awk -v now="$_gnow" -v ttl="$_gttl" \
                        '$1 ~ /^[0-9]+$/ && (now-$1)<ttl' "$_mf" >> "$_mf.new"
                fi
                awk -v ip="$_mip" -v now="$_gnow" '$1==ip {print now, $2, $3}' \
                    "$_gtmp.byip" >> "$_mf.new"
                # keep freshest per domain (last write wins), stable order
                awk '{ k=$3; line[k]=$0 } END { for (k in line) print line[k] }' \
                    "$_mf.new" | sort -k3,3 > "$_mf"
                rm -f "$_mf.new"
            done
            rm -f "$_gtmp.byip"
        fi
        rm -f "$_gtmp.merged" "$_gtmp.parsed"
    fi
    rm -f "$_gtmp"
    return 0
}
lat_scan_all() {
    # 一次扫描 conntrack，为所有客户端算出 LAT 评分，写入 lat_scan.cache。
    # 旧实现是 assign_clients 对每台设备调 is_latency，每次全表扫描 conntrack
    # (实测 21 台 x 3733 条 = 83 秒/轮，cron 每分钟跑，CPU 长期被打满)。
    # 判定逻辑与旧版逐字一致，只是把计数器按客户端分组。
    _ct=${LAT_CT:-/proc/net/nf_conntrack}
    [ -r "$_ct" ] || return 1
    awk -v BULK_C="${_LAT_BULK_C:-10}" -v BULK_KB="${_LAT_BULK_KB:-10}" \
        -v HI_C="${_LAT_HI_C:-3}" -v HI_MB="${_LAT_HI_MB:-1}" \
        -v STUN_PK="${_LAT_STUN_PK:-40}" \
        -v BIG_BYTES="$(( ${_LAT_BIG_KB:-200} * 1024 ))" '
      FNR==NR { if ($1!="") want[$1]=1; next }
      /^ipv4/ {
        proto=$3
        established=0
        for (z=1; z<=8 && z<=NF; z++) if ($z=="ESTABLISHED") established=1
        s1=""; s2=""; i=1
        while (i <= NF && $i !~ /^src=/) i++
        if (i > NF) next
        st1=i; i++
        while (i <= NF && $i !~ /^src=/) i++
        st2=i
        if (st2 <= st1) next
        a1=""; a2=""
        for (j=st1;j<st2;j++) if ($j ~ /^src=/) { split($j,t,"="); a1=t[2]; break }
        for (j=st2;j<=NF;j++) if ($j ~ /^dst=/) { split($j,t,"="); a2=t[2]; break }
        if (a1 in want) { ip=a1; from_a1=1 }
        else if (a2 in want) { ip=a2; from_a1=0 }
        else next

        spa=0; dpa=0; spb=0; dpb=0; da=""; sb=""
        for (j=st1;j<st2;j++) {
          if ($j~/^dst=/){split($j,t,"=");da=t[2]}
          else if($j~/^sport=/){split($j,t,"=");spa=t[2]+0}
          else if($j~/^dport=/){split($j,t,"=");dpa=t[2]+0}
        }
        for (j=st2;j<=NF;j++) {
          if ($j~/^src=/){split($j,t,"=");sb=t[2]}
          else if($j~/^sport=/){split($j,t,"=");spb=t[2]+0}
          else if($j~/^dport=/){split($j,t,"=");dpb=t[2]+0}
        }
        if (from_a1) { cp=spa; sp=dpa; peer=da }
        else         { cp=dpb; sp=spb; peer=sb }

        if (sp==53 || sp==123 || sp==443 || sp==5353 || sp==853) next
        if (cp==8567 || cp==8568) next
        kc=ip SUBSEP cp
        cpflow[kc]++

        assured=0; unreplied=0; p1=0; p2=0; b1=0; b2=0
        for (j=1;j<=NF;j++) {
          if ($j=="[ASSURED]") assured=1
          if ($j=="[UNREPLIED]") unreplied=1
          if ($j~/^packets=/) { split($j,t,"="); if (p1==0) p1=t[2]+0; else if (p2==0) p2=t[2]+0 }
          if ($j~/^bytes=/)   { split($j,t,"="); if (b1==0) b1=t[2]+0; else if (b2==0) b2=t[2]+0 }
        }
        cpconn[kc]++
        cpbytes[kc] += b1 + b2
        kp=ip SUBSEP peer
        pconn[kp]++
        pup[kp] += b1
        pdown[kp] += b2

        if (unreplied || !assured || p1<5 || p2<5) next

        hit=0
        if (proto=="tcp" && established) {
          if (sp==3389||sp==5900||sp==22||sp==4899||sp==5938) hit=1
          if (sp==1935||sp==1936||sp==2396||sp==2935) hit=1
        }
        if (proto=="udp") {
          # STUN/WebRTC ports 3478-3481 are heavily used by ordinary browsers
          # (Google Meet, web RTC, Discord web). Require sustained packets on
          # BOTH directions before treating them as a game hit, otherwise a
          # laptop with a video tab gets pinned as latency-sensitive.
          if (sp==3074||sp==3659||(sp>=50000&&sp<=50059)) hit=1
          if (sp>=3478&&sp<=3481) { if (p1>=STUN_PK && p2>=STUN_PK) hit=1 }
          if (sp>=27015&&sp<=27050) hit=1
          if (sp==9308) hit=1
          if (cp==3074||(cp>=27015&&cp<=27050)||cp==9308) hit=1
          if (sp>=10000 && sp<=45000) {
            hk=ip SUBSEP peer ":" sp
            if (!(hk in seen)) { seen[hk]=1; hi[ip]++ }
            if (!(kp in hipeers)) { hipeers[kp]=1; nhi[ip]++ }
          }
        }
        if (hit) { firm[ip]++; if (!(kp in peers)) { peers[kp]=1; np[ip]++ }
                   if (proto=="tcp") { tcpfirm[ip]=1; tcpbytes[ip]+=b1+b2 } }
        latbytes[ip] += b1 + b2
      }
      END {
        for (ip in want) {
          score=0; veto=0; heavy=0
          for (c in cpconn) { split(c,lp,SUBSEP); if (lp[1]==ip && cpconn[c]>=BULK_C && cpbytes[c]>=BULK_KB*1024) { veto=1; break } }
          if (!veto) for (c in cpflow) { split(c,lp,SUBSEP); if (lp[1]==ip && lp[2]+0>=10000 && cpflow[c]>=8) { veto=1; break } }
          if (!veto) for (p in pconn) { split(p,lp,SUBSEP); if (lp[1]==ip && pconn[p]>=HI_C && (pup[p]+pdown[p])>=HI_MB*1048576 && pdown[p]>=4*pup[p]) { veto=1; break } }
          if (!veto && firm[ip]>=1) score=9
          else if (!veto && hi[ip]>=2 && nhi[ip]>=2 && hi[ip]<=12) score=8
          # Tier hint: remote-desktop TCP or a large byte volume on the LAT
          # device itself => LAT-BIG. Pure game small UDP packets => LAT-LIGHT.
          if (tcpfirm[ip]==1 || latbytes[ip]>=BIG_BYTES) heavy=1
          print ip, score, heavy
        }
      }
    ' "$STATE/clients" "$_ct" > "$STATE/lat_scan.cache.tmp" 2>/dev/null
    mv "$STATE/lat_scan.cache.tmp" "$STATE/lat_scan.cache" 2>/dev/null
}

# Evidence-driven latency classification.
# OLD design kept a sticky mark for cfg_lat_ttl() (12h) and returned early
# WITHOUT re-checking evidence, so devices that had stopped gaming stayed LAT
# for hours.  NEW design re-evaluates evidence on EVERY tick:
#   - a fresh DNS/conntrack hit (re)writes lat_seen.<ip> as "<epoch> <src> <detail>"
#   - with no hit, the mark survives only a short grace window (lat_grace),
#     then is removed together with tier/placed so it can re-classify cleanly.
# This keeps detection responsive in both directions without flapping during a
# brief pause between matches.
cfg_lat_grace() { v=$(uci_get lat_grace); echo "${v:-180}"; }
is_latency() {
    _lc=$1
    _now=$(date +%s)
    _sf="$STATE/lat_seen.$_lc"
    _grace=$(cfg_lat_grace); case "$_grace" in ''|*[!0-9]*) _grace=180 ;; esac

    _ev_src=""; _ev_detail=""

    # Manual list: permanent, highest priority.
    for _lx in $(cfg_lat_list); do
        [ "$_lx" = "$_lc" ] && {
            echo "$_now manual manual" > "$_sf"
            return 0
        }
    done

    # ---- 1) DNS evidence: "<epoch> <domain>" ------------------------------
    if [ "${_LAT_DNS_ON:-1}" = "1" ] && [ -f "$STATE/lat_dns.$_lc" ]; then
        _dt=$(cut -d' ' -f1 "$STATE/lat_dns.$_lc" 2>/dev/null)
        _dd=$(cut -d' ' -f2 "$STATE/lat_dns.$_lc" 2>/dev/null)
        case "$_dt" in ''|*[!0-9]*) _dt=0 ;; esac
        if [ $(( _now - _dt )) -lt "${_LAT_DNS_TTL:-14400}" ]; then
            _ev_src="dns"; _ev_detail="${_dd:-?}"
        fi
    fi

    # ---- 2) conntrack evidence (batch cache, one scan per tick) -----------
    if [ -z "$_ev_src" ] && [ "$(cfg_lat_auto)" = "1" ]; then
        [ -f "$STATE/lat_scan.cache" ] || lat_scan_all
        _ln=$(awk -v ip="$_lc" '$1==ip {print $2; exit}' "$STATE/lat_scan.cache" 2>/dev/null)
        case "$_ln" in ''|*[!0-9]*) _ln=0 ;; esac
        if [ "$_ln" -ge 1 ]; then
            _ev_src="port"; _ev_detail="realtime-udp/tcp"
        fi
    fi

    if [ -n "$_ev_src" ]; then
        echo "$_now $_ev_src $_ev_detail" > "$_sf"
        return 0
    fi

    # No current evidence: keep a short grace window, then fully release.
    if [ -f "$_sf" ]; then
        _st=$(cut -d' ' -f1 "$_sf" 2>/dev/null)
        case "$_st" in ''|*[!0-9]*) _st=$(stat -c %Y "$_sf" 2>/dev/null || echo 0) ;; esac
        if [ $(( _now - _st )) -lt "$_grace" ]; then
            return 0
        fi
        rm -f "$_sf" "$STATE/lat_tier.$_lc" "$STATE/lat_placed.$_lc"
    fi
    return 1
}

# LAT tier of a device: reads the one-pass scan cache (no extra conntrack scan).
# Echoes "BIG" or "LIGHT".
lat_tier() {
    _lt_h=$(awk -v ip="$1" '$1==ip {print $3; exit}' "$STATE/lat_scan.cache" 2>/dev/null)
    [ "${_lt_h:-0}" = "1" ] && echo BIG || echo LIGHT
}
can_move() {
    _ml=$(cat "$STATE/last_move.$1" 2>/dev/null || echo 0)
    [ $(( $(date +%s) - _ml )) -ge "$(cfg_hold)" ] || return 1
    # DOWNLOAD-PERIOD SUPPRESSION: sustained heavy device is frozen.
    _hfc=$(cat "$STATE/heavy_freeze.$1" 2>/dev/null || echo 0)
    case "$_hfc" in ''|*[!0-9]*) return 0 ;; esac
    _hfcool=$(cfg_heavy_cool); case "$_hfcool" in ''|*[!0-9]*) _hfcool=1800 ;; esac
    [ $(( $(date +%s) - _hfc )) -ge "$_hfcool" ] || return 1
    # GAME FREEZE: recent game-domain query pins this device's egress. Failover
    # does NOT call can_move(), so a DOWN egress still evicts it immediately.
    [ "$(cfg_game_freeze)" = "1" ] || return 0
    _gsc=$(cut -d' ' -f1 "$STATE/game_seen.$1" 2>/dev/null || echo 0)
    case "$_gsc" in ''|*[!0-9]*) return 0 ;; esac
    _gttl=$(cfg_game_ttl); case "$_gttl" in ''|*[!0-9]*) _gttl=600 ;; esac
    [ $(( $(date +%s) - _gsc )) -ge "$_gttl" ]
}
# Floor repair uses a shorter quiet period than the normal rebalance hold: an
# empty BASE egress is a structural defect that should be healed within a few
# minutes, but we still avoid yanking the same client back and forth.
cfg_floor_hold() { v=$(uci_get floor_hold); echo "${v:-300}"; }
can_move_floor() {
    _fml=$(cat "$STATE/last_move.$1" 2>/dev/null || echo 0)
    [ $(( $(date +%s) - _fml )) -ge "$(cfg_floor_hold)" ]
}
mark_move() { date +%s > "$STATE/last_move.$1"; }

# Quietest ONLINE egress. Latency clients additionally avoid egresses that
# already carry many heavy (non-LAT) clients, i.e. they share with small
# flows only. Bumping rates between picks spreads a batch across egresses.
pick_target() {
    _pt_list="$1"; _pt_lat="$2"
    _pt_best=""; _pt_score=-1
    for _pt_d in $_pt_list; do
        [ "$(dial_up "$_pt_d")" = "UP" ] || continue
        _pt_r=$(dial_rate "$_pt_d")
        _pt_s=$_pt_r
        if [ "$_pt_lat" = "1" ]; then
            _pt_heavy=$(awk -v d="$_pt_d" '$2==d && $3!="LAT" && $3!="CA" {n++} END{print n+0}' \
                        "$STATE/assign.map" 2>/dev/null)
            _pt_s=$(( _pt_r + _pt_heavy * 1048576 ))
        fi
        if [ "$_pt_score" -lt 0 ] || [ "$_pt_s" -lt "$_pt_score" ]; then
            _pt_best=$_pt_d; _pt_score=$_pt_s
        fi
    done
    echo "$_pt_best"
}
# Latency clients must be SPREAD across egresses (fewest LAT peers, then
# fewest heavy neighbours, then lowest rate) - never piled onto one dial.
pick_lat_target() {
    _plt_list="$1"
    _plt_best=""; _plt_score=-1
    for _plt_d in $_plt_list; do
        [ "$(dial_up "$_plt_d")" = "UP" ] || continue
        _plt_nlat=$(awk -v d="$_plt_d" '$2==d && $3=="LAT" {n++} END{print n+0}' "$STATE/assign.new" 2>/dev/null)
        _plt_nheavy=$(awk -v d="$_plt_d" '$2==d && $3=="PLAIN" {n++} END{print n+0}' "$STATE/assign.new" 2>/dev/null)
        _plt_r=$(dial_rate "$_plt_d")
        _plt_s=$(( _plt_r + _plt_nlat * 4194304 + _plt_nheavy * 1048576 ))
        if [ "$_plt_score" -lt 0 ] || [ "$_plt_s" -lt "$_plt_score" ]; then
            _plt_best=$_plt_d; _plt_score=$_plt_s
        fi
    done
    echo "$_plt_best"
}
online_list() {
    _ol=""; _oi=1
    if [ ! -s "$STATE/dial_state" ]; then
        while [ "$_oi" -le "$1" ]; do _ol="$_ol $_oi"; _oi=$((_oi+1)); done
        echo "$_ol"; return 0
    fi
    while [ "$_oi" -le "$1" ]; do
        [ "$(dial_up "$_oi")" = "UP" ] && _ol="$_ol $_oi"
        _oi=$((_oi+1))
    done
    echo "$_ol"
}

# Batch failover: move EVERY client off DOWN egresses in ONE apply.
failover() {
    _fn=$1
    [ "$(cfg_failover)" = "1" ] || return 0
    [ -s "$STATE/dial_state" ] || return 0
    _fup=$(online_list "$_fn")
    [ -n "$_fup" ] || { log "FAILOVER: no online egress, keeping assignments"; return 0; }
    : > "$STATE/assign.new"
    _fm=0
    while read -r c d tag; do
        [ -n "$c" ] || continue
        # Any egress that is not usable (DOWN or RETIRED) hands its clients
        # over to an idle online egress.
        if [ "$(dial_up "$d")" != "UP" ]; then
            _flat=0; [ "$tag" = "LAT" ] && _flat=1
            _fd=$(pick_target "$_fup" "$_flat")
            if [ -n "$_fd" ]; then
                log "FAILOVER $c dial$d($(dial_up "$d")) -> dial$_fd ($tag)"
                d=$_fd; _fm=$((_fm+1))
                # Spread the batch: make this egress progressively less
                # attractive so the next client picks a different one.
                bump_rate "$_fd" 1048576
            fi
        fi
        printf '%s %s %s\n' "$c" "$d" "$tag" >> "$STATE/assign.new"
    done < "$STATE/assign.map"
    [ "$_fm" -gt 0 ] || { rm -f "$STATE/assign.new"; return 0; }
    mv "$STATE/assign.new" "$STATE/assign.map"
    apply_assign "$_fn"
    touch "$STATE/ua_dirty"
    echo "$(date +%s)" > "$STATE/failover_ts"
    log "FAILOVER moved $_fm clients off down egresses in ONE batch"
}

# One UA3F reload per tick at most.
flush_ua() {
    if [ -f "$STATE/ua_dirty" ]; then
        do_uasync 1
        rm -f "$STATE/ua_dirty"
    fi
}

# Baseline egress floor: every ONLINE base egress (id <= base_count) should
# carry at least one client.  Expanded egresses (id > baseline) are allowed to
# stay idle.  We only heal when there are enough clients to go around, we never
# touch LAT/CA clients or a down/retired egress, and recent moves are respected
# via the shorter floor hold.  Runs inside assign_clients on assign.new.
baseline_floor() {
    _bf_N=$1
    _bf_base=$(base_count)
    case "$_bf_base" in ''|*[!0-9]*) _bf_base=5 ;; esac
    _bf_up=$(online_list "$_bf_N")
    [ -n "$_bf_up" ] || return 0
    _bf_nup=0; for _bf_x in $_bf_up; do _bf_nup=$(( _bf_nup + 1 )); done
    _bf_ncli=$(wc -l < "$STATE/assign.new" 2>/dev/null || echo 0)
    # Not enough clients to give every online egress one -> nothing to spread.
    [ "$_bf_ncli" -ge "$_bf_nup" ] || return 0

    _bf_moved=0
    _bf_d=1
    while [ "$_bf_d" -le "$_bf_base" ] && [ "$_bf_d" -le "$_bf_N" ]; do
        # Only baseline egresses; only online ones.
        [ "$(dial_up "$_bf_d")" = "UP" ] || { _bf_d=$(( _bf_d + 1 )); continue; }
        _bf_cnt=$(awk -v d="$_bf_d" '$2==d {n++} END{print n+0}' "$STATE/assign.new" 2>/dev/null)
        [ "${_bf_cnt:-0}" -eq 0 ] || { _bf_d=$(( _bf_d + 1 )); continue; }

        # Donor = most-populated ONLINE egress with at least 2 clients.
        # Among its clients pick the lightest movable PLAIN one.
        _bf_donor=""; _bf_donorn=1
        for _bf_o in $_bf_up; do
            _bf_oc=$(awk -v d="$_bf_o" '$2==d {n++} END{print n+0}' "$STATE/assign.new" 2>/dev/null)
            [ "${_bf_oc:-0}" -gt "$_bf_donorn" ] && { _bf_donorn=$_bf_oc; _bf_donor=$_bf_o; }
        done
        [ -n "$_bf_donor" ] || { _bf_d=$(( _bf_d + 1 )); continue; }

        _bf_victim=""; _bf_vmin=""
        while read -r _bf_c _bf_cd _bf_tag; do
            [ "$_bf_cd" = "$_bf_donor" ] || continue
            [ "$_bf_tag" = "PLAIN" ] || continue
            can_move_floor "$_bf_c" || continue
            _bf_rate=$(awk -v ip="$_bf_c" '$1==ip {print ($2+$3); exit}' "$STATE/client_rates" 2>/dev/null)
            case "${_bf_rate:-}" in ''|*[!0-9]*) _bf_rate=0 ;; esac
            if [ -z "$_bf_vmin" ] || [ "$_bf_rate" -lt "$_bf_vmin" ]; then
                _bf_vmin=$_bf_rate; _bf_victim=$_bf_c
            fi
        done < "$STATE/assign.new"
        [ -n "$_bf_victim" ] || { _bf_d=$(( _bf_d + 1 )); continue; }

        sed -i "s/^${_bf_victim} ${_bf_donor} /${_bf_victim} ${_bf_d} /" "$STATE/assign.new"
        mark_move "$_bf_victim"
        log "BASE-FLOOR dial$_bf_d was empty: moved $_bf_victim ($_bf_vmin B/s) dial$_bf_donor -> dial$_bf_d"
        _bf_moved=$(( _bf_moved + 1 ))
        _bf_d=$(( _bf_d + 1 ))
    done
    return 0
}

assign_clients() {
    N=$1
    ca_list
    discover_clients
    grp=$(cfg_ca_grp)
    [ -n "$grp" ] || grp=1
    [ "$grp" -ge 1 ] && [ "$grp" -le "$N" ] || grp=1
    _capin=$(cfg_ca_pin)
    _up=$(online_list "$N")
    # 每 tick 读一次即可: is_latency 每个客户端都会被调用, 别为每个客户端
    # 再 fork 9 次 uci。
    _LAT_DNS_ON=$(cfg_lat_dns)
    _LAT_DNS_TTL=$(cfg_lat_dns_ttl)
    _LAT_BULK_C=$(cfg_lat_bulk_conns)
    _LAT_BULK_KB=$(cfg_lat_bulk_kb)
    _LAT_HI_C=$(cfg_lat_hi_conns)
    _LAT_HI_MB=$(cfg_lat_hi_mb)
    _LAT_BIG_KB=$(cfg_lat_big_kb)
    _CONN_MAX=$(cfg_conn_max); case "$_CONN_MAX" in ''|*[!0-9]*) _CONN_MAX=2000 ;; esac
    _CONN_GUARD=$(cfg_conn_guard)
    # 一次扫描 conntrack 算出所有设备的 LAT 评分/tier; 循环里的 is_latency 直接读缓存。
    lat_scan_all
    # 一次本地 curl 拿每 IP 连接数 (bandix eBPF), 不扫 conntrack。
    sample_conn_counts

    # Heaviest-first ordering for NEW clients: a big plain device then picks
    # its clean egress before small ones do. Existing devices keep their slot
    # via the `old` branch, so count balance is preserved.
    awk -v rf="$STATE/client_rates" '
        FNR==NR { split($0,a," "); w=a[2]+0+a[3]+0; if (w>16777215) w=16777215; wt[a[1]]=w; next }
        { w=wt[$1]+0; printf "%010d %s\n", 16777215-w, $1 }
    ' "$STATE/client_rates" "$STATE/clients" 2>/dev/null \
        | sort -n | awk '{print $2}' > "$STATE/clients.work" 2>/dev/null
    [ -s "$STATE/clients.work" ] || cp "$STATE/clients" "$STATE/clients.work"

    : > "$STATE/assign.new"
    : > "$STATE/tier.map.new"
    while read -r c; do
        [ -n "$c" ] || continue
        old=$(awk -v c="$c" '$1==c {print $2}' "$STATE/assign.map" 2>/dev/null | head -1)
        _ca=0; grep -qx "$c" "$STATE/ca_ips" 2>/dev/null && _ca=1
        _lat=0
        [ "$_ca" = "0" ] && is_latency "$c" && _lat=1
        tag=PLAIN
        if [ "$_lat" = "1" ]; then
            tag=LAT
            # Tier must be STICKY. Re-judging from lat_scan.cache every tick
            # made a downloading device (heavy<->light) flip tiers, which
            # triggered LAT-SPLIT migrations mid-transfer and killed all its
            # TCP connections (Xbox download was 5x slower than via PC hotspot).
            # Only classify on first sight; keep the persisted value afterwards.
            [ -s "$STATE/lat_tier.$c" ] || lat_tier_set "$c" "$(lat_tier "$c")"
        fi
        [ "$_ca" = "1" ] && tag=CA
        # tier.map: "<ip> <BIG|LIGHT>" for every LAT device, used by the
        # placement helpers to keep the two tiers on separate egresses.
        if [ "$tag" = "LAT" ]; then echo "$c $(lat_tier_get "$c")" >> "$STATE/tier.map.new"; fi

        # ONLINE-GATE [2026-12-09]: never place a client on a DOWN/RETIRED
        # egress. If the pinned CA home dial is offline, fall through to the
        # count-based placement below which only picks online egresses.
        if [ "$_ca" = "1" ] && [ "$_capin" = "1" ] && [ "$(dial_up "$grp")" = "UP" ]; then
            d=$grp
        elif [ -n "$old" ] && [ "$old" -ge 1 ] && [ "$old" -le "$N" ]              && [ "$(dial_up "$old")" = "UP" ] && ! is_retired "$old"; then
            # A retired egress (auto-shrink took it offline) must not keep any
            # client pinned to it: fall through to the count-based placement.
            d=$old
            # A newly classified latency client gets exactly ONE move to the
            # quietest egress; min_hold then keeps it there.
            if [ "$_lat" = "1" ] && [ ! -f "$STATE/lat_placed.$c" ] && [ -n "$_up" ]; then
                _t=$(pick_lat_home "$_up" "$c")
                [ -n "$_t" ] && { d=$_t; mark_move "$c"; }
                touch "$STATE/lat_placed.$c"
            fi
        elif [ "$_ca" = "1" ] && [ "$(dial_up "$grp")" = "UP" ]; then
            d=$grp
        else
            # New plain client: spread by COUNT, but skip egresses that already
            # carry a latency-sensitive device (LAT isolation). Fall back to
            # the plain count-only pick when every egress has a LAT device.
            d=1; best=999999; bestn=""; bestrate=0; bestconn=0
            _clean=0
            for _aci in $(online_list "$N"); do
                [ "$(egress_has_lat "$_aci")" = "1" ] || _clean=$(( _clean + 1 ))
            done
            _aci=1
            while [ "$_aci" -le "$N" ]; do
                [ "$(dial_up "$_aci")" = "UP" ] || { _aci=$((_aci+1)); continue; }
                if [ "$(cfg_lat_isolate)" = "1" ] && [ "$_clean" -gt 0 ] &&                    [ "$(egress_has_lat "$_aci")" = "1" ]; then
                    _aci=$((_aci+1)); continue
                fi
                # Skip an egress already over the connection soft cap.
                if [ "${_CONN_GUARD:-1}" = "1" ]; then
                    _acn=$(egress_conns "$_aci")
                    [ "$_acn" -ge "$_CONN_MAX" ] && { _aci=$((_aci+1)); continue; }
                fi
                _acnt=$(awk -v d="$_aci" '$2==d {n++} END{print n+0}' "$STATE/assign.new" 2>/dev/null)
                [ -n "$_acnt" ] || _acnt=0
                # 2026-12-09 综合评分: count 优先(保持均分), 打平时按实时负载(rate)
                # 再按连接数. 修复原"count相同总选编号最小出口"导致 dial1 隐性过载.
                _arate=$(dial_rate "$_aci"); case "$_arate" in ''|*[!0-9]*) _arate=0 ;; esac
                _aconn=$(egress_conns "$_aci"); case "$_aconn" in ''|*[!0-9]*) _aconn=0 ;; esac
                if [ -z "$bestn" ] || [ "$_acnt" -lt "$bestn" ] || \
                   { [ "$_acnt" -eq "$bestn" ] && [ "$_arate" -lt "$bestrate" ]; } || \
                   { [ "$_acnt" -eq "$bestn" ] && [ "$_arate" -eq "$bestrate" ] && [ "$_aconn" -lt "$bestconn" ]; }; then
                    bestn=$_acnt; bestrate=$_arate; bestconn=$_aconn; d=$_aci
                fi
                _aci=$((_aci+1))
            done
            # Latency newcomers go to a clean (LAT-free) quiet egress.
            if [ "$_lat" = "1" ] && [ -n "$_up" ]; then
                _t=$(pick_lat_home "$_up" "$c")
                [ -n "$_t" ] && d=$_t
            fi
        fi
        printf '%s %s %s\n' "$c" "$d" "$tag" >> "$STATE/assign.new"
    done < "$STATE/clients.work"
    mv "$STATE/tier.map.new" "$STATE/tier.map" 2>/dev/null
    # Heal empty BASE egresses (expanded ones may stay idle).
    baseline_floor "$N"
    mv "$STATE/assign.new" "$STATE/assign.map.new"
    # No churn when nothing changed: tick runs every minute.
    if [ -s "$STATE/assign.map" ] && cmp -s "$STATE/assign.map" "$STATE/assign.map.new"; then
        rm -f "$STATE/assign.map.new"
        return 0
    fi
    mv "$STATE/assign.map.new" "$STATE/assign.map"
    apply_assign "$N"
    touch "$STATE/ua_dirty"
    log "assigned $(wc -l < "$STATE/assign.map") LAN clients across $N dials (CA->dial$grp)"
}


# Rebalance by LOAD (device count + connection count), independent of traffic
# rate. The traffic rebalance() bails out below 1 MB/s, so a burst of idle
# devices can pile onto one egress (e.g. dial2 with 12 devices) while the rest
# sit empty. This pass evens out device counts and respects the per-egress
# connection soft cap (conn_max). LAT / CA devices are never moved here.
rebalance_load() {
    _rbl_N=$1
    [ -s "$STATE/assign.map" ] || return 0
    _rbl_up=$(online_list "$_rbl_N")
    [ -n "$_rbl_up" ] || return 0
    _rbl_max=$(cfg_conn_max); case "$_rbl_max" in ''|*[!0-9]*) _rbl_max=2000 ;; esac
    _rbl_now=$(date +%s)
    _rbl_last=$(cat "$STATE/rbl_last" 2>/dev/null || echo 0)
    _rbl_cool=600
    heavy_freeze_active && _rbl_cool=$(cfg_heavy_cool)
    [ $(( _rbl_now - _rbl_last )) -ge "$_rbl_cool" ] || return 0

    # score[dial] = devices*100 + conns/20 (conns dominate only when big)
    : > "$STATE/rbl.stat"
    for _rbl_d in $_rbl_up; do
        _rbl_c=$(awk -v d="$_rbl_d" '$2==d {n++} END{print n+0}' "$STATE/assign.map" 2>/dev/null)
        _rbl_cn=$(egress_conns "$_rbl_d")
        _rbl_score=$(( _rbl_c * 100 + _rbl_cn / 20 ))
        printf '%s %s %s %s\n' "$_rbl_d" "$_rbl_c" "$_rbl_cn" "$_rbl_score" >> "$STATE/rbl.stat"
    done
    # busiest / emptiest by score
    _rbl_busy=$(sort -rn -k4 "$STATE/rbl.stat" | head -1 | awk '{print $1}')
    _rbl_idle=$(sort -n -k4 "$STATE/rbl.stat" | head -1 | awk '{print $1}')
    [ -n "$_rbl_busy" ] && [ -n "$_rbl_idle" ] && [ "$_rbl_busy" != "$_rbl_idle" ] || return 0
    _rbl_bc=$(awk -v d="$_rbl_busy" '$1==d{print $2}' "$STATE/rbl.stat")
    _rbl_ic=$(awk -v d="$_rbl_idle" '$1==d{print $2}' "$STATE/rbl.stat")
    [ $(( _rbl_bc - _rbl_ic )) -ge 3 ] || return 0   # only real imbalance

    # pick the lightest movable PLAIN client on the busy egress (prefer one
    # whose own connection count is small, so we don't move a 500-conn device)
    _rbl_victim=""; _rbl_vmin=""
    while read -r _rbl_ip _rbl_dd _rbl_tag; do
        [ "$_rbl_dd" = "$_rbl_busy" ] || continue
        [ "$_rbl_tag" = "PLAIN" ] || continue
        can_move "$_rbl_ip" || continue
        # EGRESS-FLOOR GUARD: don't drain the busy egress to zero devices.
        _rbl_srcn=$(awk -v dd="$_rbl_busy" '$2==dd {n++} END{print n+0}' "$STATE/assign.map" 2>/dev/null)
        case "${_rbl_srcn:-0}" in ''|*[!0-9]*) _rbl_srcn=0 ;; esac
        [ "$_rbl_srcn" -ge 2 ] || continue
        _rbl_vc=$(awk -v ip="$_rbl_ip" '$1==ip{print $2+0}' "$STATE/conn_per_ip" 2>/dev/null)
        case "${_rbl_vc:-}" in ''|*[!0-9]*) _rbl_vc=0 ;; esac
        if [ -z "$_rbl_vmin" ] || [ "$_rbl_vc" -lt "$_rbl_vmin" ]; then
            _rbl_vmin=$_rbl_vc; _rbl_victim=$_rbl_ip
        fi
    done < "$STATE/assign.map"
    [ -n "$_rbl_victim" ] || return 0

    # don't push target over the connection cap
    _rbl_tcn=$(egress_conns "$_rbl_idle")
    if [ $(( _rbl_tcn + ${_rbl_vmin:-0} )) -gt "$_rbl_max" ]; then
        return 0
    fi
    cp "$STATE/assign.map" "$STATE/assign.work"
    sed -i "s/^${_rbl_victim} ${_rbl_busy} /${_rbl_victim} ${_rbl_idle} /" "$STATE/assign.work"
    mv "$STATE/assign.work" "$STATE/assign.map"
    mark_move "$_rbl_victim"
    echo "$_rbl_now" > "$STATE/rbl_last"
    apply_assign "$_rbl_N"
    touch "$STATE/ua_dirty"
    log "LOAD-REBALANCE $_rbl_victim dial$_rbl_busy(dev=$_rbl_bc,conns=$_rbl_cn) -> dial$_rbl_idle(dev=$_rbl_ic,conns=$_rbl_tcn) cap=$_rbl_max"
    return 0
}

# ---- LAT tiering: GAME (small) vs BIG (remote-desktop / asset updates) -----
# Tier is persisted in $STATE/lat_tier.<ip> so an existing LAT device keeps its
# class even when traffic pauses (sticky), exactly like lat_seen.<ip>.
lat_tier_set() {
    _lts_ip=$1; _lts_t=$2
    echo "$_lts_t" > "$STATE/lat_tier.$_lts_ip"
}
lat_tier_get() {
    _ltg_t=$(cat "$STATE/lat_tier.$1" 2>/dev/null)
    [ "$_ltg_t" = "BIG" ] && echo BIG || echo LIGHT
}

# Count LAT devices of a given tier on an egress.
lat_count_tier() {
    _lct_d=$1; _lct_t=$2
    _lct_file="$STATE/assign.map"
    [ -s "$STATE/assign.new" ] && _lct_file="$STATE/assign.new"
    awk -v d="$_lct_d" -v t="$_lct_t" -v tf="$STATE/tier.map" '
      BEGIN { while ((getline line < tf) > 0) { split(line,a," "); tier[a[1]]=a[2] } close(tf) }
      $2==d && $3=="LAT" { if (tier[$1]==t) n++ }
      END { print n+0 }
    ' "$_lct_file" 2>/dev/null
}

# Pick an egress for a LAT device, keeping GAME and BIG tiers on SEPARATE
# egresses. Priority: GAME devices get the quietest game-only egress; BIG
# devices get big-only egresses; a tier never shares an egress with the other.
# Falls back to any below-cap LAT egress when no tier-pure egress is free.
pick_lat_home() {
    _plh_list=$1; _plh_ip=$2
    _plh_cap=$(cfg_lat_per_egress); case "$_plh_cap" in ''|*[!0-9]*) _plh_cap=6 ;; esac
    [ "$_plh_cap" -ge 1 ] || _plh_cap=1
    _plh_t=$(lat_tier_get "$_plh_ip")
    if [ "$_plh_t" = "BIG" ]; then _plh_other=LIGHT; else _plh_other=BIG; fi

    _plh_pure=""; _plh_mixed=""
    for _plh_d in $_plh_list; do
        [ "$(dial_up "$_plh_d")" = "UP" ] || continue
        _plh_n=$(lat_count_tier "$_plh_d" "$_plh_t")
        [ "$_plh_n" -ge "$_plh_cap" ] && continue
        _plh_other_n=$(lat_count_tier "$_plh_d" "$_plh_other")
        if [ "$_plh_other_n" -ge 1 ]; then
            continue                       # never mix tiers
        elif [ "$_plh_n" -ge 1 ]; then
            _plh_pure="$_plh_pure $_plh_d" # already same tier -> concentrate
        else
            _plh_mixed="$_plh_mixed $_plh_d"  # clean egress (new tier home)
        fi
    done
    if [ -n "$_plh_pure" ]; then
        # fill the most-populated same-tier egress first, load as tie-break
        _plh_best=""; _plh_bn=-1; _plh_bs=-1
        for _plh_d in $_plh_pure; do
            _plh_n=$(lat_count_tier "$_plh_d" "$_plh_t"); _plh_r=$(dial_rate "$_plh_d")
            if [ "$_plh_n" -gt "$_plh_bn" ] || { [ "$_plh_n" -eq "$_plh_bn" ] && [ "$_plh_bs" -lt 0 -o "$_plh_r" -lt "$_plh_bs" ]; }; then
                _plh_best=$_plh_d; _plh_bn=$_plh_n; _plh_bs=$_plh_r
            fi
        done
        echo "$_plh_best"
    elif [ -n "$_plh_mixed" ]; then
        pick_target "$_plh_mixed" 1
    else
        # No tier-pure egress left. Prefer another tier's egress that still
        # has room over dumping into an over-cap one (LAT-isolate will expand).
        _plh_any=""
        for _plh_d in $_plh_list; do
            [ "$(lat_count_on "$_plh_d")" -lt "$_plh_cap" ] && _plh_any="$_plh_any $_plh_d"
        done
        [ -n "$_plh_any" ] && pick_target "$_plh_any" 1 || pick_target "$_plh_list" 1
    fi
}

# Gently re-pack latency devices so a few egresses hold up to lat_per_egress
# LAT devices and the rest stay clean for heavy plain traffic. Runs once per
# tick. Safety rules:
#   - only moves LAT devices that sit ALONE on their egress (n==1);
#   - target must already have LAT devices and be below the cap;
#   - must not eat the last `lat_reserve` clean egresses;
#   - can_move() (min_hold) throttles churn; at most lat_evict_batch per tick.
lat_consolidate() {
    _lgc_N=$1
    [ "$(cfg_lat_isolate)" = "1" ] || return 0
    [ -s "$STATE/assign.map" ] || return 0
    _lgc_cap=$(cfg_lat_per_egress); case "$_lgc_cap" in ''|*[!0-9]*) _lgc_cap=6 ;; esac
    [ "$_lgc_cap" -ge 1 ] || _lgc_cap=1
    _lgc_res=$(cfg_lat_reserve);   case "$_lgc_res" in ''|*[!0-9]*) _lgc_res=1 ;; esac
    _lgc_batch=$(cfg_lat_evict_batch); case "$_lgc_batch" in ''|*[!0-9]*) _lgc_batch=2 ;; esac
    _lgc_up=$(online_list "$_lgc_N")
    [ -n "$_lgc_up" ] || return 0

    _lgc_clean=0
    for _lgc_d in $_lgc_up; do
        [ "$(lat_count_on "$_lgc_d")" -eq 0 ] && _lgc_clean=$(( _lgc_clean + 1 ))
    done

    _lgc_moved=0
    # ---- A) Split MIXED egresses: BIG and LIGHT must never share an egress.
    # Move the tier with the FEWER devices out, to a same-tier egress with
    # room or a clean egress. This repairs placements made before tiering
    # was introduced (e.g. all LAT piled on one egress).
    for _lgc_src in $_lgc_up; do
        [ "$_lgc_moved" -ge "$_lgc_batch" ] && break
        _lgc_nb=$(lat_count_tier "$_lgc_src" BIG)
        _lgc_nl=$(lat_count_tier "$_lgc_src" LIGHT)
        [ "$_lgc_nb" -ge 1 ] && [ "$_lgc_nl" -ge 1 ] || continue
        if [ "$_lgc_nb" -le "$_lgc_nl" ]; then _lgc_minor=BIG; else _lgc_minor=LIGHT; fi
        _lgc_victim=$(awk -v d="$_lgc_src" -v t="$_lgc_minor" -v tf="$STATE/tier.map" '
          BEGIN{while((getline l<tf)>0){split(l,a," ");tier[a[1]]=a[2]}close(tf)}
          $2==d && $3=="LAT" && tier[$1]==t {print $1; exit}
        ' "$STATE/assign.map" 2>/dev/null)
        [ -n "$_lgc_victim" ] || continue
        can_move "$_lgc_victim" || continue
        # Never yank an actively downloading device to another egress: the
        # source-IP change resets all its TCP connections mid-transfer.
        if lat_active_download "$_lgc_victim"; then
            log "LAT-SPLIT deferred: $_lgc_victim has $(awk -v ip="$_lgc_victim" '$1==ip{print $2}' "$STATE/conn_per_ip" 2>/dev/null) live conns (downloading)"
            continue
        fi
        # prefer same-tier egress with room, then a clean egress
        _lgc_tgt=$(pick_lat_home "$_lgc_up" "$_lgc_victim")
        [ -n "$_lgc_tgt" ] && [ "$_lgc_tgt" != "$_lgc_src" ] || continue
        sed -i "s/^${_lgc_victim} ${_lgc_src} /${_lgc_victim} ${_lgc_tgt} /" "$STATE/assign.map"
        mark_move "$_lgc_victim"
        _lgc_moved=$(( _lgc_moved + 1 ))
        log "LAT-SPLIT: $_lgc_victim ($_lgc_minor) dial$_lgc_src -> dial$_lgc_tgt (mixed-tier egress repaired)"
    done

    # ---- B) Consolidate LONELY LAT devices (only one of their tier on the
    # egress) onto same-tier egresses, keeping clean egresses for bulk traffic.
    for _lgc_src in $_lgc_up; do
        [ "$_lgc_moved" -ge "$_lgc_batch" ] && break
        _lgc_nb=$(lat_count_tier "$_lgc_src" BIG)
        _lgc_nl=$(lat_count_tier "$_lgc_src" LIGHT)
        _lgc_total=$(( _lgc_nb + _lgc_nl ))
        [ "$_lgc_total" -eq 1 ] || continue
        if [ "$_lgc_nb" -eq 1 ]; then _lgc_tier=BIG; else _lgc_tier=LIGHT; fi
        [ "$_lgc_clean" -le "$_lgc_res" ] && break

        _lgc_victim=$(awk -v d="$_lgc_src" -v t="$_lgc_tier" -v tf="$STATE/tier.map" '
          BEGIN{while((getline l<tf)>0){split(l,a," ");tier[a[1]]=a[2]}close(tf)}
          $2==d && $3=="LAT" && tier[$1]==t {print $1; exit}
        ' "$STATE/assign.map" 2>/dev/null)
        [ -n "$_lgc_victim" ] || continue
        can_move "$_lgc_victim" || continue
        if lat_active_download "$_lgc_victim"; then
            log "LAT-CONSOLIDATE deferred: $_lgc_victim actively downloading"
            continue
        fi
        _lgc_tgt=$(pick_lat_home "$_lgc_up" "$_lgc_victim")
        [ -n "$_lgc_tgt" ] && [ "$_lgc_tgt" != "$_lgc_src" ] || continue
        sed -i "s/^${_lgc_victim} ${_lgc_src} /${_lgc_victim} ${_lgc_tgt} /" "$STATE/assign.map"
        mark_move "$_lgc_victim"
        _lgc_clean=$(( _lgc_clean + 1 ))
        _lgc_moved=$(( _lgc_moved + 1 ))
        log "LAT-CONSOLIDATE: $_lgc_victim ($_lgc_tier) dial$_lgc_src -> dial$_lgc_tgt (cap=$_lgc_cap, clean=$_lgc_clean)"
    done
    [ "$_lgc_moved" -gt 0 ] && apply_assign "$_lgc_N"
    return 0
}

# After an egress comes back UP its rate counter is ~0, so a rate-only balancer
# would leave clients piled on the egresses that carried them during the outage.
# Rebalance by DEVICE COUNT instead, moving the HEAVIEST clients from the most
# crowded egress to the emptiest one(s), in ONE batch / ONE UA reload.
recovery_rebalance() {
    _rn=$1
    _rup=$(online_list "$_rn")
    [ -n "$_rup" ] || return 1
    : > "$STATE/counts.work"
    _ri=1
    while [ "$_ri" -le "$_rn" ]; do
        [ "$(dial_up "$_ri")" = "UP" ] || { _ri=$((_ri+1)); continue; }
        _rc=$(awk -v d="$_ri" '$2==d {n++} END{print n+0}' "$STATE/assign.map")
        echo "$_ri $_rc" >> "$STATE/counts.work"
        _ri=$((_ri+1))
    done
    [ -s "$STATE/counts.work" ] || return 1
    # BusyBox sort has no -k, so the busiest/emptiest egress is derived with
    # awk in one pass instead of "sort -k2,2nr | head -1" (that used to fall
    # back to the input order and pick an arbitrary egress).
    _rstat=$(awk 'NR==1 {mx=$2; mxi=$1; mn=$2} {if ($2>mx) {mx=$2; mxi=$1} if ($2<mn) mn=$2} END {print mx, mxi, mn}' \
             "$STATE/counts.work" 2>/dev/null)
    _rmaxc=$(echo "$_rstat" | awk '{print $1}')
    _rfull=$(echo "$_rstat" | awk '{print $2}')
    _rminc=$(echo "$_rstat" | awk '{print $3}')
    case "$_rmaxc" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_rmaxc" -ge $(( _rminc + 2 )) ] || return 1

    _capin=$(cfg_ca_pin)
    : > "$STATE/move.cand"
    while read -r c d tag; do
        [ "$d" = "$_rfull" ] || continue
        [ "$_capin" = "1" ] && [ "$tag" = "CA" ] && continue
        # Recovery rebalance is by device COUNT, but latency-sensitive clients
        # still must not be moved: they were placed on the quietest egress on
        # purpose and a count-only sweep would undo that. Only a real egress
        # outage (failover) may move them.
        [ "$tag" = "LAT" ] && continue
        can_move "$c" || continue
        _b=$(client_bytes "$c")
        printf '%s %s %s\n' "$_b" "$c" "$d" >> "$STATE/move.cand"
    done < "$STATE/assign.map"
    [ -s "$STATE/move.cand" ] || return 1
    sort -rn "$STATE/move.cand" > "$STATE/move.cand.tmp" && mv "$STATE/move.cand.tmp" "$STATE/move.cand"

    batch=$(cfg_batch)
    moved=0
    cp "$STATE/assign.map" "$STATE/assign.work"
    while read -r _b c d; do
        [ "$moved" -lt "$batch" ] || break
        _t=$(awk 'NR==1 {t=$1; mn=$2} $2<mn {mn=$2; t=$1} END {print t}' "$STATE/counts.work" 2>/dev/null)
        [ -n "$_t" ] || break
        [ "$_t" = "$d" ] && break
        sed -i "s/^${c} ${d} /${c} ${_t} /" "$STATE/assign.work"
        awk -v s="$d" -v t="$_t" '$1==s {$2--} $1==t {$2++} {print}' \
            "$STATE/counts.work" > "$STATE/counts.tmp" 2>/dev/null
        mv "$STATE/counts.tmp" "$STATE/counts.work"
        mark_move "$c"; moved=$((moved+1))
        log "RECOVERY $c ($_b B) dial$d -> dial$_t"
    done < "$STATE/move.cand"
    rm -f "$STATE/move.cand" "$STATE/counts.work"
    [ "$moved" -gt 0 ] || { rm -f "$STATE/assign.work"; return 1; }
    mv "$STATE/assign.work" "$STATE/assign.map"
    apply_assign "$_rn"
    touch "$STATE/ua_dirty"
    echo "$(date +%s)" > "$STATE/rb_last"
    log "RECOVERY batch moved $moved heavy clients after egress restore (ONE apply)"
    return 0
}

# Event-driven BATCH traffic rebalance.
#   * triggered by an egress state change (recovery) or every rebalance_cooldown
#     seconds, whichever produces FEWER reassignments
#   * moves up to batch_moves heavy clients in ONE apply / ONE UA reload
#   * CA-pinned and latency-sensitive clients are never moved by traffic
#   * each client has a min_hold quiet period after being moved
#   * target rates are bumped between picks so a batch spreads across egresses
rebalance() {
    N=$1
    changed=${2:-0}
    [ "$(cfg_balance)" = "traffic" ] || return 0
    [ -s "$STATE/assign.map" ] || return 0
    [ -s "$STATE/rates" ] || return 0
    now=$(date +%s)
    last=$(cat "$STATE/rb_last" 2>/dev/null || echo 0)
    cool=$(cfg_cool)
    heavy_freeze_active && cool=$(cfg_heavy_cool)
    if [ "$changed" = "1" ]; then
        _evt_cool=300
        heavy_freeze_active && _evt_cool=$(cfg_heavy_cool)
        [ $(( now - last )) -ge "$_evt_cool" ] || return 0
        # Recovery is device-count based and works even at near-zero rates.
        recovery_rebalance "$N" && return 0
        _minrate=0
    else
        [ $(( now - last )) -ge "$cool" ] || return 0
        _minrate=1048576
    fi

    max=0; min=0; busy=1; idle=1; i=1
    while [ "$i" -le "$N" ]; do
        v=$(dial_rate "$i")
        if [ "$i" -eq 1 ]; then max=$v; min=$v; busy=1; idle=1; fi
        [ "$v" -gt "$max" ] && { max=$v; busy=$i; }
        [ "$v" -lt "$min" ] && { min=$v; idle=$i; }
        i=$((i+1))
    done
    [ "$max" -gt "$_minrate" ] || return 0
    [ "$busy" != "$idle" ] || return 0
    pct=$(cfg_pct)
    [ $(( (max - min) * 100 / (max + 1) )) -ge "$pct" ] || return 0

    _up=$(online_list "$N")
    [ -n "$_up" ] || return 0
    _up=$(plain_safe_targets "$_up")

    _capin=$(cfg_ca_pin)
    : > "$STATE/move.cand"
    half=$(( max / 2 ))
    while read -r c d tag; do
        [ -n "$c" ] || continue
        [ "$_capin" = "1" ] && [ "$tag" = "CA" ] && continue
        [ "$tag" = "LAT" ] && continue
        [ "$(dial_up "$d")" = "UP" ] || continue
        can_move "$c" || continue
        _r=$(dial_rate "$d")
        [ "$_r" -ge "$half" ] || continue
        _b=$(client_bytes "$c")
        printf '%s %s %s\n' "$_b" "$c" "$d" >> "$STATE/move.cand"
    done < "$STATE/assign.map"
    [ -s "$STATE/move.cand" ] || return 0
    sort -rn "$STATE/move.cand" > "$STATE/move.cand.tmp" && mv "$STATE/move.cand.tmp" "$STATE/move.cand"

    batch=$(cfg_batch)
    moved=0
    cp "$STATE/assign.map" "$STATE/assign.work"
    while read -r _b c d; do
        [ "$moved" -lt "$batch" ] || break
        _t=$(pick_target "$_up" 0)
        [ -n "$_t" ] || break
        [ "$_t" = "$d" ] && continue

        # Gain pre-check: only move when the peak really drops.
        # Moving a whole client cannot split its flow.  In the "fewer heavy
        # clients than egresses" case every egress but one is idle, so dumping
        # the single heavy client onto an idle egress just relocates the peak
        # (idle 0 + client 50M == busy 50M) - the imbalance never improves and
        # the client bounces between egresses forever.  Require that AFTER the
        # move the target stays below the current busy egress, i.e. the peak
        # actually comes down.  Rates here are instantaneous bytes/s from the
        # same sampling window (dial_rate + client_rates), so the addition is
        # unit-consistent with max.
        _crate=$(awk -v ip="$c" '$1==ip {print $2+$3; exit}' "$STATE/client_rates" 2>/dev/null)
        case "${_crate:-}" in ''|*[!0-9]*) _crate=0 ;; esac
        _tload=$(dial_rate "$_t")
        case "${_tload:-}" in ''|*[!0-9]*) _tload=0 ;; esac
        if [ $(( _tload + _crate )) -ge "$max" ]; then
            log "REBALANCE SKIP $c: moving to dial$_t would not lower peak (target=$_tload + client=$_crate >= busy=$max)"
            continue
        fi

        # EGRESS-FLOOR GUARD [2026-12-10]: never drain an ONLINE egress to
        # zero.  A batch rebalance picks candidates by SOURCE egress rate, so
        # every movable client on the busy egress qualifies; with batch>1 it
        # can move ALL of them and leave the egress idle for ~16 min until
        # baseline_floor heals it (300s floor hold + victim scan).  That empty
        # window is exactly what the dashboard showed as "dial3: 0 devices".
        # Count sources on the LIVE assign.work (updated as we move), so a
        # batch moving off the same egress stops when one client remains.
        _srcn=$(awk -v dd="$d" '$2==dd {n++} END{print n+0}' "$STATE/assign.work" 2>/dev/null)
        case "${_srcn:-0}" in ''|*[!0-9]*) _srcn=0 ;; esac
        [ "$_srcn" -ge 2 ] || {
            log "REBALANCE SKIP $c: dial$d is last client on online egress (floor guard)"
            continue
        }

        sed -i "s/^${c} ${d} /${c} ${_t} /" "$STATE/assign.work"
        mark_move "$c"
        bump_rate "$_t" "$_b"
        log "REBALANCE $c ($_b B) dial$d -> dial$_t (rates busy=$max idle=$min, client=$_crate/s target=$_tload)"
        moved=$((moved+1))
    done < "$STATE/move.cand"
    rm -f "$STATE/move.cand"
    if [ "$moved" -eq 0 ]; then
        # All candidates were gain-checked out.  Refresh the cooldown so we do
        # not re-run the whole scan every minute while the imbalance is simply
        # not solvable by moving whole clients.
        echo "$now" > "$STATE/rb_last"
        rm -f "$STATE/assign.work"
        return 0
    fi
    mv "$STATE/assign.work" "$STATE/assign.map"
    apply_assign "$N"
    touch "$STATE/ua_dirty"
    echo "$now" > "$STATE/rb_last"
    log "REBALANCE batch moved $moved clients (ONE apply, ONE UA reload)"
}

# ---------------------------------------------------------------------------
# START
create_dial() {
    # Create ONE egress: a macvlan on its physical uplink plus its own DHCP
    # identity (so the campus network sees a different device per egress).
    _cd_i=$1
    _cd_dev=$(link_for "$_cd_i"); _cd_mac=$(mac_for "$_cd_i")
    _cd_p=$(wan_for_dial "$_cd_i")
    ip link del "$_cd_dev" 2>/dev/null
    ip link add link "$_cd_p" name "$_cd_dev" type macvlan mode bridge 2>/dev/null
    ip link set "$_cd_dev" address "$_cd_mac" 2>/dev/null
    ip link set "$_cd_dev" up 2>/dev/null
    rm -f "$(ip_file "$_cd_i")" "$(gw_file "$_cd_i")"
    if [ "$(cfg_dhcpid)" = "1" ]; then
        # Client-ID / hostname derived from the (random, persisted) MAC so the
        # DHCP fingerprint matches the device identity instead of exposing a
        # sequential pattern. RFC 4369 type 1 = 01 + 6-byte Ethernet MAC.
        _cd_mac_nocolon=$(printf '%s' "$_cd_mac" | tr -d ':')
        _cd_hid="PC-${_cd_mac_nocolon}"
        _cd_cid="01${_cd_mac_nocolon}"
        udhcpc -i "$_cd_dev" -s "$STATE/dhcp.sh" -f -t 0 -A 10 \
               -p "$STATE/udhcpc$_cd_i.pid" -x hostname:"$_cd_hid" \
               -x 0x3d:"$_cd_cid" -V "MSFT 5.0" \
               > "$STATE/udhcpc$_cd_i.log" 2>&1 &
    else
        udhcpc -i "$_cd_dev" -s "$STATE/dhcp.sh" -f -t 0 -A 10 \
               -p "$STATE/udhcpc$_cd_i.pid" -x hostname:KwrtDial \
               > "$STATE/udhcpc$_cd_i.log" 2>&1 &
    fi
    echo $! > "$STATE/pid$_cd_i"
    log "dial$_cd_i: created $_cd_dev mac=$_cd_mac parent=$_cd_p"
}

# Add ONE more egress to the running set (used by auto-scale). On failure
# the half-created egress is removed again so no zombie dial is left behind.
add_dial() {
    _ad_i=$1
    _ad_cur=$(cat "$STATE/count" 2>/dev/null || echo 0)
    [ "$_ad_i" -le "$_ad_cur" ] && return 1
    create_dial "$_ad_i"
    _ad_k=0
    while [ "$_ad_k" -lt 25 ]; do
        [ -s "$(ip_file "$_ad_i")" ] && break
        sleep 1; _ad_k=$((_ad_k+1))
    done
    if [ -s "$(ip_file "$_ad_i")" ]; then
        do_route "$_ad_i"
        if auth_dial "$_ad_i"; then
            echo "$_ad_i" > "$STATE/count"
            install_nat
            apply_assign "$_ad_i"
            # publish the health state right away so the new egress is
            # considered by failover / rebalance before the next probe.
            # The row has to be OVERWRITTEN, not merely appended: a previous
            # auto-shrink leaves "<id> RETIRED" in dial_state, and a plain
            # "grep -q || echo" then refuses to add the row, so a re-added
            # egress would stay retired until the next 120 s probe.
            if grep -q "^$_ad_i " "$STATE/dial_state" 2>/dev/null; then
                sed -i "s/^$_ad_i .*/$_ad_i UP/" "$STATE/dial_state"
            else
                echo "$_ad_i UP" >> "$STATE/dial_state"
            fi
            # Reset the uptime clock: this egress just came ONLINE. Without
            # this, online_since.<id> is missing and the API falls back to the
            # engine start time (18 h ago), so a fresh dial shows a fake
            # "uptime 17 h". revive_dial/probe_dials already do this; add_dial
            # (auto-scale / LAT-isolate / manual add) was missing it.
            dial_mark_online "$_ad_i"
            log "add_dial: dial$_ad_i ONLINE, count=$(cat "$STATE/count")"
            # Put traffic onto the new egress immediately.
            seed_new_egress "$_ad_i"
            return 0
        fi
    fi
    log "add_dial: dial$_ad_i FAILED (no lease or auth failed), rolled back"
    ip link del "$(link_for "$_ad_i")" 2>/dev/null
    rm -f "$(ip_file "$_ad_i")" "$(gw_file "$_ad_i")"
    return 1
}

# A freshly added egress starts out empty. Without this step it would sit
# idle until the next periodic rebalance (up to rebalance_cooldown seconds
# later) because min_hold blocks recently-moved clients. Moving the heaviest
# client off the busiest egress straight away is what actually relieves the
# saturation that triggered the expansion. This is an event-driven move, so
# like failover it is allowed to bypass min_hold.
seed_new_egress() {
    _sn_id=$1
    _sn_N=$(cat "$STATE/count" 2>/dev/null || echo 0)
    [ "$_sn_id" -ge 2 ] || return 0
    [ -s "$STATE/assign.map" ] || return 0
    [ "$(dial_up "$_sn_id")" = "UP" ] || return 0
    _sn_capin=$(cfg_ca_pin)
    # Heaviest client that is allowed to move.  The first version only looked
    # at the clients of the busiest egress; when that egress carried an
    # aggregation client (whose flows are spread by fwmark, so its own pin
    # has no bytes) the seeding silently did nothing and the fresh egress
    # stayed empty until the next rebalance.  Now EVERY online egress is
    # considered, ranked by the client's live conntrack bytes, and the parent
    # egress rate only breaks ties (so a quiet egress is relieved last).
    _sn_c=""; _sn_b=0; _sn_from=0; _sn_fr=0
    while read -r _sn_ip _sn_d _sn_tag; do
        [ -n "$_sn_ip" ] || continue
        [ "$_sn_d" = "$_sn_id" ] && continue
        [ "$(dial_up "$_sn_d")" = "UP" ] || continue
        [ "$_sn_tag" = "LAT" ] && continue
        [ "$_sn_capin" = "1" ] && [ "$_sn_tag" = "CA" ] && continue
        _sn_cb=$(client_bytes "$_sn_ip")
        _sn_dr=$(dial_rate "$_sn_d")
        if [ -z "$_sn_c" ] || [ "$_sn_cb" -gt "$_sn_b" ] || \
           { [ "$_sn_cb" -eq "$_sn_b" ] && [ "$_sn_dr" -gt "$_sn_fr" ]; }; then
            _sn_c=$_sn_ip; _sn_b=$_sn_cb; _sn_from=$_sn_d; _sn_fr=$_sn_dr
        fi
    done < "$STATE/assign.map"
    [ -n "$_sn_c" ] || return 0
    sed -i "s/^${_sn_c} ${_sn_from} /${_sn_c} ${_sn_id} /" "$STATE/assign.map"
    mark_move "$_sn_c"
    apply_assign "$_sn_N"
    log "SEED: moved $_sn_c (${_sn_b} B) dial$_sn_from -> new dial$_sn_id"
    return 0
}

# ---------------------------------------------------------------------------
# Event-driven redistribution used by the auto-scale logic.
#
# Moves the heavy clients off the egresses that are at/over the load
# threshold onto the least loaded online egresses.  Unlike the periodic
# rebalance this bypasses min_hold and the rebalance cooldown (it is an
# event, not a scheduled sweep), but it still performs ONE batch apply and
# marks the UA rules dirty so the caller reloads them only once per tick.
# ---------------------------------------------------------------------------
scale_rebalance() {
    _sq_N=$1
    _sq_pct=$2
    # Exit code: 0 = the load was actually relieved (clients moved), 1 = the
    # redistribution did NOT help.  The caller MUST know this: a failed
    # redistribution must not swallow the expansion trigger, otherwise a hot
    # egress would keep the trigger "handled" forever without ever adding an
    # egress.
    [ "$(cfg_balance)" = "traffic" ] || return 1
    [ -s "$STATE/assign.map" ] || return 1
    [ -s "$STATE/rates" ] || return 1
    # Do not shuffle the clients on every tick: the redistribution shares the
    # cooldown of the expansion, otherwise the assignment map would be
    # rewritten minute after minute.
    _sq_cool=$(cfg_scale_cool)
    case "$_sq_cool" in ''|*[!0-9]*) _sq_cool=300 ;; esac
    _sq_last=$(cat "$STATE/scale_rb_last" 2>/dev/null || echo 0)
    if [ $(( $(date +%s) - _sq_last )) -lt "$_sq_cool" ]; then
        log "SCALE-REBALANCE: cooling down (${_sq_cool}s), skipping"
        return 1
    fi
    _sq_online=$(online_list "$_sq_N")
    [ -n "$_sq_online" ] || return 1

    # Egresses that are at/over the threshold, and the egresses that could
    # take over their traffic.
    _sq_hot=""; _sq_targets=""
    for _sq_d in $_sq_online; do
        if [ "$(dial_load_pct "$_sq_d")" -ge "$_sq_pct" ]; then
            _sq_hot="$_sq_hot $_sq_d"
        else
            _sq_targets="$_sq_targets $_sq_d"
        fi
    done
    [ -n "$_sq_hot" ] || return 1
    _sq_targets=$(plain_safe_targets "$_sq_targets")
    [ -n "$_sq_targets" ] || return 1

    _sq_capin=$(cfg_ca_pin)
    : > "$STATE/move.cand"
    for _sq_h in $_sq_hot; do
        while read -r c d tag; do
            [ -n "$c" ] || continue
            [ "$d" = "$_sq_h" ] || continue
            [ "$tag" = "LAT" ] && continue
            [ "$_sq_capin" = "1" ] && [ "$tag" = "CA" ] && continue
            _sq_b=$(client_bytes "$c")
            printf '%s %s %s\n' "$_sq_b" "$c" "$d" >> "$STATE/move.cand"
        done < "$STATE/assign.map"
    done
    [ -s "$STATE/move.cand" ] || { rm -f "$STATE/move.cand"; return 1; }
    sort -rn "$STATE/move.cand" > "$STATE/move.cand.tmp" && mv "$STATE/move.cand.tmp" "$STATE/move.cand"

    _sq_batch=$(cfg_batch)
    case "$_sq_batch" in ''|*[!0-9]*) _sq_batch=3 ;; esac
    [ "$_sq_batch" -ge 1 ] || _sq_batch=1
    _sq_moved=0
    cp "$STATE/assign.map" "$STATE/assign.work"
    while read -r _b c d; do
        [ "$_sq_moved" -lt "$_sq_batch" ] || break
        _sq_t=$(pick_target "$_sq_targets" 0)
        [ -n "$_sq_t" ] || break
        [ "$_sq_t" = "$d" ] && continue
        sed -i "s/^${c} ${d} /${c} ${_sq_t} /" "$STATE/assign.work"
        mark_move "$c"
        bump_rate "$_sq_t" "$_b"
        log "SCALE-REBALANCE $c ($_b B) dial$d -> dial$_sq_t (target load $(dial_load_pct "$_sq_t")%)"
        _sq_moved=$((_sq_moved+1))
    done < "$STATE/move.cand"
    rm -f "$STATE/move.cand"
    [ "$_sq_moved" -gt 0 ] || { rm -f "$STATE/assign.work"; return 1; }
    mv "$STATE/assign.work" "$STATE/assign.map"
    apply_assign "$_sq_N"
    touch "$STATE/ua_dirty"
    echo "$(date +%s)" > "$STATE/scale_rb_last"
    log "SCALE-REBALANCE moved $_sq_moved clients off the loaded egresses (ONE apply)"
    return 0
}

# ---------------------------------------------------------------------------
# Auto-scale: add egresses when the running set gets too loaded.
#
# This campus network allows roughly 100M down / 200M up per session, so the
# "full load" of one egress defaults to 12 MB/s down / 22 MB/s up.  Three
# trigger modes are available:
#
#   rate  : one egress hits the absolute full-load rate (original behaviour)
#   total : the WHOLE set runs at the load threshold; the number of egresses
#           is computed from the aggregate throughput so that the aggregate
#           load comes back to the threshold
#   peak  : one new egress per egress that reached the load threshold
#
# In every mode the idle egresses are used FIRST: if the current traffic can
# be redistributed over the existing egresses without pushing any of them
# over the threshold, the traffic is redistributed instead of adding an
# egress.  Only when the redistribution would still exceed the threshold the
# egresses are added.
# ---------------------------------------------------------------------------
auto_scale() {
    if [ "$(cfg_auto_scale)" != "1" ]; then
        # Without auto-scaling there is no expanded set to shrink back, so
        # a dead egress is always re-authenticated.
        retire_flag_set off
        cold_mark off
        return 0
    fi
    _as_cur=$(cat "$STATE/count" 2>/dev/null || echo 0)
    [ "$_as_cur" -ge 1 ] || return 0
    # Upper bound = configured max, then the account budget, then the
    # physical capacity (uplinks x per-uplink limit). The smallest wins.
    _as_max=$(cfg_scale_max)
    case "$_as_max" in ''|*[!0-9]*) _as_max=8 ;; esac
    _as_acc=$(acct_max_total)
    if [ "$_as_acc" -gt 0 ] && [ "$_as_acc" -lt "$_as_max" ]; then _as_max=$_as_acc; fi
    _as_wan=$(wan_list | wc -w)
    _as_lim=$(cfg_wan_limit)
    case "$_as_lim" in ''|*[!0-9]*) _as_lim=8 ;; esac
    [ "$_as_lim" -ge 1 ] || _as_lim=1
    _as_cap=$(( _as_wan * _as_lim ))
    if [ "$_as_cap" -lt "$_as_max" ]; then _as_max=$_as_cap; fi

    _as_trig=$(cfg_scale_trigger)
    _as_pct=$(cfg_load_pct);    case "$_as_pct" in ''|*[!0-9]*) _as_pct=85 ;; esac
    _as_tlo=$(cfg_tol_lo);      case "$_as_tlo" in ''|*[!0-9]*) _as_tlo=15 ;; esac
    _as_thi=$(cfg_tol_hi);      case "$_as_thi" in ''|*[!0-9]*) _as_thi=5 ;; esac
    _as_rbf=$(cfg_rb_first)
    # The load level the redistribution has to bring the egresses back under.
    # In rate mode that is the full-load rate itself (100%), in the load modes
    # it is the configured load threshold.
    _as_rb_pct=100
    # The load snapshot globals.  They are filled by load_snapshot() below, but
    # the "rate" mode never calls it - and with `set -u` an unset variable
    # aborts the whole script right in the middle of the expansion.  Seed them
    # here so every mode can report them safely.
    LOAD_N_UP=0; LOAD_DN_PCT=0; LOAD_UP_PCT=0; LOAD_TOT=0; LOAD_HOT=0

    _as_k=0
    _as_dir=""
    case "$_as_trig" in
    total|peak)
        load_snapshot "$_as_cur" "$_as_pct" || return 0
        _as_lo=$(( _as_pct - _as_tlo )); [ "$_as_lo" -lt 0 ] && _as_lo=0
        _as_hi=$(( _as_pct + _as_thi ))
        _as_rb_pct=$_as_pct
        # Which direction drove the load over the threshold?  The down and the
        # up load are counted separately, so either one can be the trigger.
        _as_dn_hits=0; _as_up_hits=0
        _as_j=1
        while [ "$_as_j" -le "$_as_cur" ]; do
            if [ "$(dial_up "$_as_j")" = "UP" ]; then
                [ "$(dial_dn_pct "$_as_j")" -ge "$_as_pct" ] && _as_dn_hits=$(( _as_dn_hits + 1 ))
                [ "$(dial_up_pct "$_as_j")" -ge "$_as_pct" ] && _as_up_hits=$(( _as_up_hits + 1 ))
            fi
            _as_j=$((_as_j+1))
        done
        _as_dir=$(dir_label "$_as_dn_hits" "$_as_up_hits")
        ;;
    esac

    case "$_as_trig" in
    total)
        # The whole set runs at the threshold -> add egresses until the
        # aggregate load is back at the threshold.
        if [ "$LOAD_TOT" -lt "$_as_pct" ]; then
            # The load dropped below the trigger -> the expanded set may
            # shrink back, so a dead egress is retired instead of re-authed.
            retire_flag_set on
            cold_mark on
            return 0
        fi
        _as_k=$(scale_needed "$LOAD_N_UP" "$_as_pct" "$_as_lo" "$_as_hi")
        ;;
    peak)
        # One new egress per egress that reached the threshold.
        if [ "$LOAD_HOT" -lt 1 ]; then
            retire_flag_set on
            cold_mark on
            return 0
        fi
        _as_k=$LOAD_HOT
        _as_need=$(scale_needed "$LOAD_N_UP" "$_as_pct" "$_as_lo" "$_as_hi")
        [ "$_as_need" -gt "$_as_k" ] && _as_k=$_as_need
        ;;
    *)
        # Which egress is saturated?  The down and the up direction are
        # checked SEPARATELY: either one reaching its threshold is enough.
        _as_dn=$(full_down_bps)
        _as_up=$(full_up_bps)
        _as_i=1; _as_hit=""; _as_dir=""
        while [ "$_as_i" -le "$_as_cur" ]; do
            if [ "$(dial_up "$_as_i")" = "UP" ]; then
                if egress_saturated_bps "$_as_i" "$_as_dn" "$_as_up"; then
                    _as_hit=$_as_i; _as_dir="$HOT_DIR"; break
                fi
            fi
            _as_i=$((_as_i+1))
        done
        if [ -z "$_as_hit" ]; then
            # No egress is saturated any more -> the expanded set may shrink
            # back, so a dead egress is retired instead of re-authenticated.
            retire_flag_set on
            cold_mark on
            return 0
        fi
        # Fill the load snapshot as well, so the log and the status page show
        # the real aggregate load instead of a placeholder.
        load_snapshot "$_as_cur" "$_as_pct" || true
        _as_k=1
        ;;
    esac
    [ "$_as_k" -ge 1 ] || return 0
    # The trigger fired: the set is NOT cold any more, so restart the shrink
    # hold timer instead of letting it run while the load is high.
    cold_mark off

    # ---- redistribute first, scale only when that is not enough ------------
    if [ "$_as_rbf" = "1" ]; then
        load_snapshot "$_as_cur" "$_as_rb_pct" || return 0
        if redistributable "$_as_rb_pct"; then
            # The redistribution can only help if it really moves traffic off
            # the saturated egress.  When it cannot (every client on it is
            # pinned/latency-bound, or it is cooling down) the expansion must
            # still happen - otherwise the trigger stays "handled" forever and
            # the saturated egress never gets a companion.
            if scale_rebalance "$_as_cur" "$_as_rb_pct"; then
                log "AUTO SCALE: total load ${LOAD_TOT}% (threshold ${_as_rb_pct}%, hot=$LOAD_HOT/$LOAD_N_UP) fits into the existing egresses -> redistributed instead of adding an egress"
                scale_info "rebalance" "$_as_trig" "$_as_pct" "$LOAD_TOT" "$LOAD_HOT" 0 "redistributed over $LOAD_N_UP egresses" "$_as_dir"
                # The trigger IS met (an egress is saturated), it is just handled
                # by redistribution -> keep every egress alive.
                retire_flag_set off
                return 0
            fi
            log "AUTO SCALE: the load fits in theory but the redistribution could not relieve the saturated egress -> adding an egress"
        else
            log "AUTO SCALE: total load ${LOAD_TOT}% exceeds what $LOAD_N_UP egresses can carry at ${_as_rb_pct}% -> adding egresses"
        fi
    fi

    # ---- cooldown between two expansions -----------------------------------
    _as_cool=$(cfg_scale_cool)
    case "$_as_cool" in ''|*[!0-9]*) _as_cool=300 ;; esac
    _as_last=$(cat "$STATE/scale_last" 2>/dev/null || echo 0)
    if [ $(( $(date +%s) - _as_last )) -lt "$_as_cool" ]; then
        log "AUTO SCALE: cooling down ($_as_cool s since the last expansion), not expanding yet"
        # An expansion is still wanted, it is only deferred -> keep every
        # egress alive.
        retire_flag_set off
        return 0
    fi

    # ---- cap the number of new egresses ------------------------------------
    _as_room=$(( _as_max - _as_cur ))
    if [ "$_as_room" -lt 1 ]; then
        log "AUTO SCALE: at the cap ($_as_cur/$_as_max), cannot expand"
        scale_info "capped" "$_as_trig" "$_as_pct" "$LOAD_TOT" "$LOAD_HOT" 0 "at cap $_as_cur/$_as_max" "$_as_dir"
        # The load still asks for more egresses -> keep every egress alive.
        retire_flag_set off
        return 0
    fi
    [ "$_as_k" -gt "$_as_room" ] && _as_k=$_as_room

    log "AUTO SCALE: trigger=$_as_trig threshold=${_as_pct}% total=${LOAD_TOT:-0}% hot=${LOAD_HOT:-0}/${LOAD_N_UP:-0} direction=${_as_dir:-none} -> adding $_as_k egress(es) (now $_as_cur, cap $_as_max)"
    date +%s > "$STATE/scale_last"
    _as_added=0
    _as_next=$_as_cur
    while [ "$_as_added" -lt "$_as_k" ]; do
        # A retired egress is revived first: the pool does not grow when an
        # egress that was shed earlier is needed again.
        _as_reuse=""
        for _as_r in $(retired_ids); do
            _as_reuse=$_as_r; break
        done
        if [ -n "$_as_reuse" ]; then
            if revive_dial "$_as_reuse"; then
                _as_added=$(( _as_added + 1 ))
                log "AUTO SCALE: revived retired egress dial$_as_reuse (pool stays at $_as_cur)"
                apply_assign "$_as_cur"
                seed_new_egress "$_as_reuse"
                continue
            fi
            continue
        fi
        _as_next=$(( _as_next + 1 ))
        if add_dial "$_as_next"; then
            _as_added=$(( _as_added + 1 ))
        else
            log "AUTO SCALE: add_dial $_as_next failed, stopped after $_as_added new egress(es)"
            break
        fi
    done
    scale_info "scaled" "$_as_trig" "$_as_pct" "$LOAD_TOT" "$LOAD_HOT" "$_as_added" "now $(cat "$STATE/count" 2>/dev/null)" "$_as_dir"
    # The set was expanded -> the expansion is wanted, so a dead egress must
    # be re-authenticated instead of being retired.
    retire_flag_set off
    [ "$_as_added" -ge 1 ] || return 1
    # The caller (do_tick) re-reads the egress count and runs assign_clients /
    # rebalance / flush_ua once for the whole set, so we must NOT repeat them
    # here -- a second flush_ua would reload the UA3F rules twice per tick.
    return 0
}

# Move EVERY client off egress $1 onto the remaining ONLINE egresses, so the
# egress can be taken offline without dropping a session.
#
# Move order (least disruptive first):
#   * plain low-traffic clients -> they barely notice a re-pin
#   * plain heavy clients       -> same batch, but later
#   * CA (pinned) clients       -> kept on their group while possible
#   * latency-sensitive clients  -> last of all ("延迟敏感设备尽量不要转移")
# Returns 0 when the egress is empty afterwards, 1 when it is not.
shrink_migrate() {
    _sm_v=$1
    _sm_N=$(cat "$STATE/count" 2>/dev/null || echo 0)
    [ -s "$STATE/assign.map" ] || return 0
    _sm_left=$(awk -v v="$_sm_v" '$2==v {n++} END{print n+0}' "$STATE/assign.map")
    [ "$_sm_left" -gt 0 ] || return 0
    _sm_targets=""
    _sm_i=1
    while [ "$_sm_i" -le "$_sm_N" ]; do
        if [ "$_sm_i" != "$_sm_v" ] && [ "$(dial_up "$_sm_i")" = "UP" ]; then
            _sm_targets="$_sm_targets $_sm_i"
        fi
        _sm_i=$((_sm_i+1))
    done
    if [ -z "$_sm_targets" ]; then
        log "SHRINK: dial$_sm_v is the only online egress, refusing to migrate"
        return 1
    fi
    # BusyBox "sort" supports neither -k nor -t (only [-nru] on the whole
    # line), so the move order is built one rank at a time and each block is
    # sorted NUMERICALLY by the client's byte count.
    _sm_srt="$STATE/shrink.srt.$$"
    : > "$_sm_srt"
    for _sm_r in 0 1 2; do
        _sm_f="$STATE/shrink.r$_sm_r.$$"
        : > "$_sm_f"
        while read -r _sm_c _sm_d _sm_tag; do
            [ "$_sm_d" = "$_sm_v" ] || continue
            _sm_rank=0
            [ "$_sm_tag" = "CA" ] && _sm_rank=1
            [ "$_sm_tag" = "LAT" ] && _sm_rank=2
            [ "$_sm_rank" = "$_sm_r" ] || continue
            printf '%s %s %s\n' "$(client_bytes "$_sm_c")" "$_sm_rank" "$_sm_c" >> "$_sm_f"
        done < "$STATE/assign.map"
        [ -s "$_sm_f" ] && sort -n "$_sm_f" >> "$_sm_srt"
        rm -f "$_sm_f"
    done
    _sm_moved=0
    while read -r _sm_b _sm_rank _sm_c; do
        [ -n "$_sm_c" ] || continue
        _sm_t=""
        [ "$_sm_rank" = "2" ] && _sm_t=$(pick_clean_lat "$_sm_targets")
        [ -n "$_sm_t" ] || _sm_t=$(pick_target "$_sm_targets" 0)
        if [ -z "$_sm_t" ]; then
            log "SHRINK: no target available for $_sm_c, aborting the migration"
            rm -f "$_sm_srt"
            return 1
        fi
        sed -i "s/^${_sm_c} ${_sm_v} /${_sm_c} ${_sm_t} /" "$STATE/assign.map"
        mark_move "$_sm_c"
        bump_rate "$_sm_t" "$_sm_b"
        _sm_moved=$(( _sm_moved + 1 ))
    done < "$_sm_srt"
    rm -f "$_sm_srt"
    _sm_left=$(awk -v v="$_sm_v" '$2==v {n++} END{print n+0}' "$STATE/assign.map")
    if [ "$_sm_left" -gt 0 ]; then
        log "SHRINK: dial$_sm_v still holds $_sm_left client(s), migration incomplete"
        return 1
    fi
    log "SHRINK: migrated $_sm_moved client(s) off dial$_sm_v"
    return 0
}

# ---------------------------------------------------------------------------
# Auto shrink: undo an automatic expansion once the trigger has been un-met
# for cfg_shrink_hold() seconds.
#
# Invariants (all hard requirements):
#   1. the remaining set never goes below the configured egress count
#      (base_count) - "缩容后的出口数量要大于等于设定的多播出口数量";
#   2. it must still carry the CURRENT traffic with cfg_shrink_head() percent
#      headroom, so the set is never cut so deep that it has to expand again
#      right away - the number of egresses to drop is computed UP FRONT;
#   3. clients are always migrated off an egress BEFORE it is taken offline;
#   4. the idlest egress goes first and a busy expanded egress is kept; an
#      egress hosting a latency-sensitive device (or pinned CA clients) is
#      only used as a last resort.
# ---------------------------------------------------------------------------
auto_shrink() {
    if [ "$(cfg_auto_scale)" != "1" ]; then
        cold_mark off
        return 0
    fi
    _sk_N=$(cat "$STATE/count" 2>/dev/null || echo 0)
    case "$_sk_N" in ''|*[!0-9]*) return 0 ;; esac
    _sk_base=$(base_count)
    [ "$_sk_N" -gt "$_sk_base" ] || return 0

    # 1) hold timer: the expansion trigger has to stay un-met for the period
    _sk_hold=$(cfg_shrink_hold)
    case "$_sk_hold" in ''|*[!0-9]*) _sk_hold=3600 ;; esac
    [ "$_sk_hold" -ge 30 ] || _sk_hold=30
    _sk_age=$(cold_age)
    [ "$_sk_age" -ge "$_sk_hold" ] || return 0

    # 2) cooldown between two shrink rounds (shared with the expansion one)
    _sk_cool=$(cfg_scale_cool)
    case "$_sk_cool" in ''|*[!0-9]*) _sk_cool=300 ;; esac
    _sk_last=$(cat "$STATE/shrink_last" 2>/dev/null || echo 0)
    case "$_sk_last" in ''|*[!0-9]*) _sk_last=0 ;; esac
    [ $(( $(date +%s) - _sk_last )) -ge "$_sk_cool" ] || return 0

    # 3) how many egresses can go?  Derive the set size the CURRENT traffic
    #    needs (with headroom) instead of blindly dropping back to the base.
    _sk_dn=0; _sk_up=0; _sk_on=0
    _sk_i=1
    while [ "$_sk_i" -le "$_sk_N" ]; do
        if [ "$(dial_up "$_sk_i")" = "UP" ]; then
            _sk_dn=$(( _sk_dn + $(dial_rx_rate "$_sk_i") ))
            _sk_up=$(( _sk_up + $(dial_tx_rate "$_sk_i") ))
            _sk_on=$(( _sk_on + 1 ))
        fi
        _sk_i=$((_sk_i+1))
    done
    [ "$_sk_on" -gt "$_sk_base" ] || return 0
    _sk_head=$(cfg_shrink_head)
    case "$_sk_head" in ''|*[!0-9]*) _sk_head=25 ;; esac
    _sk_fd=$(full_down_bps); _sk_fu=$(full_up_bps)
    # Work in KiB so the intermediate product never overflows 32 bit:
    #   need = ceil( traffic * (100 + headroom) / (full * 100) )
    _sk_fdk=$(( _sk_fd / 1024 )); [ "$_sk_fdk" -ge 1 ] || _sk_fdk=1
    _sk_fuk=$(( _sk_fu / 1024 )); [ "$_sk_fuk" -ge 1 ] || _sk_fuk=1
    _sk_need=$_sk_base
    _sk_nd=$(( ( (_sk_dn / 1024) * (100 + _sk_head) + _sk_fdk * 100 - 1 ) / ( _sk_fdk * 100 ) ))
    _sk_nu=$(( ( (_sk_up / 1024) * (100 + _sk_head) + _sk_fuk * 100 - 1 ) / ( _sk_fuk * 100 ) ))
    [ "$_sk_nd" -gt "$_sk_need" ] && _sk_need=$_sk_nd
    [ "$_sk_nu" -gt "$_sk_need" ] && _sk_need=$_sk_nu
    [ "$_sk_need" -ge "$_sk_base" ] || _sk_need=$_sk_base
    if [ "$_sk_need" -ge "$_sk_on" ]; then
        log "SHRINK: cooled down ${_sk_age}s but the traffic still needs $_sk_need/$_sk_on egresses, keeping the set"
        return 0
    fi
    _sk_k=$(( _sk_on - _sk_need ))
    [ "$_sk_k" -ge 1 ] || return 0

    # 4) rank the candidates: class first (plain < CA-hosting < LAT-hosting),
    #    then the quietest, and on a tie the EXPANDED egress (higher id) goes
    #    first. The candidate list is kept as "id,class,rate" triples and the
    #    best one is picked by hand - BusyBox "sort" has no -k support at all,
    #    so sorting by field would silently keep the input order.
    _sk_capin=$(cfg_ca_pin)
    _sk_pool=""
    _sk_i=1
    while [ "$_sk_i" -le "$_sk_N" ]; do
        if [ "$(dial_up "$_sk_i")" = "UP" ]; then
            _sk_r=$(dial_rate "$_sk_i")
            _sk_lat=$(egress_has_lat "$_sk_i")
            _sk_ca=0
            if [ "$_sk_capin" = "1" ]; then
                _sk_ca=$(awk -v d="$_sk_i" '$2==d && $3=="CA" {f=1; exit} END{print f+0}' \
                         "$STATE/assign.map" 2>/dev/null)
            fi
            _sk_cls=$(( _sk_ca + _sk_lat * 2 ))
            _sk_pool="$_sk_pool $_sk_i,$_sk_cls,$_sk_r"
        fi
        _sk_i=$((_sk_i+1))
    done

    log "SHRINK: trigger un-met for ${_sk_age}s (hold ${_sk_hold}s), need=$_sk_need online=$_sk_on -> dropping up to $_sk_k egress(es) (baseline $_sk_base, traffic down=$((${_sk_dn}/1024))KB/s up=$((${_sk_up}/1024))KB/s)"
    _sk_done=0
    while [ "$_sk_done" -lt "$_sk_k" ] && [ -n "$_sk_pool" ]; do
        _sk_onnow=$(online_count "$_sk_N")
        [ "$_sk_onnow" -gt "$_sk_need" ] || break
        # ---- pick the best remaining candidate ----
        _sk_best=""; _sk_bid=0; _sk_bcls=0; _sk_brate=0
        for _sk_e in $_sk_pool; do
            _sk_eid=${_sk_e%%,*}
            _sk_erest=${_sk_e#*,}
            _sk_ecls=${_sk_erest%%,*}
            _sk_erate=${_sk_erest#*,}
            if [ -z "$_sk_best" ]; then
                _sk_best=$_sk_e; _sk_bid=$_sk_eid; _sk_bcls=$_sk_ecls; _sk_brate=$_sk_erate
                continue
            fi
            if [ "$_sk_ecls" -lt "$_sk_bcls" ] || \
               { [ "$_sk_ecls" -eq "$_sk_bcls" ] && [ "$_sk_erate" -lt "$_sk_brate" ]; } || \
               { [ "$_sk_ecls" -eq "$_sk_bcls" ] && [ "$_sk_erate" -eq "$_sk_brate" ] && [ "$_sk_eid" -gt "$_sk_bid" ]; }; then
                _sk_best=$_sk_e; _sk_bid=$_sk_eid; _sk_bcls=$_sk_ecls; _sk_brate=$_sk_erate
            fi
        done
        [ -n "$_sk_best" ] || break
        _sk_np=""
        for _sk_e in $_sk_pool; do
            [ "$_sk_e" = "$_sk_best" ] || _sk_np="$_sk_np $_sk_e"
        done
        _sk_pool=$_sk_np
        # ---- drain it, then take it down ----
        if ! shrink_migrate "$_sk_bid"; then
            log "SHRINK: dial$_sk_bid cannot be drained, skipping it"
            continue
        fi
        apply_assign "$_sk_N"
        shutdown_dial "$_sk_bid"
        _sk_done=$(( _sk_done + 1 ))
    done
    if [ "$_sk_done" -lt 1 ]; then
        log "SHRINK: no egress could be drained this round"
        return 0
    fi

    date +%s > "$STATE/shrink_last"
    # Restart the hold timer: the next shrink has to justify itself again.
    date +%s > "$STATE/cold_since"
    # Trail-trim the count so the dashboard does not show phantom egresses
    # for ids that are completely gone.
    _sk_c=$(cat "$STATE/count" 2>/dev/null || echo "$_sk_N")
    while [ "$_sk_c" -gt "$_sk_base" ] && is_retired "$_sk_c" && [ ! -s "$(ip_file "$_sk_c")" ]; do
        sed -i "/^${_sk_c}$/d" "$STATE/retired" 2>/dev/null
        _sk_c=$(( _sk_c - 1 ))
    done
    if [ "$_sk_c" != "$_sk_N" ]; then echo "$_sk_c" > "$STATE/count"; fi
    install_nat
    touch "$STATE/ua_dirty"
    log "SHRINK: took $_sk_done egress(es) offline, count=$_sk_c (baseline $_sk_base, traffic needs $_sk_need)"
    scale_info "shrunk" "$(cfg_scale_trigger)" "$(cfg_load_pct)" "" "" "" \
        "在线 $(online_count "$_sk_c") / 池 $_sk_c（基线 $_sk_base）" "" "$_sk_done"
    return 0
}

# Clamp a requested egress count to what the accounts and the physical
# uplinks can actually carry:
#   * the account budget (sum of the per-account session limits)
#   * the uplink capacity (number of uplinks x per-uplink dial limit)
cap_count() {
    _cc_n=$1
    _cc_acc=$(acct_max_total)
    if [ "$_cc_acc" -gt 0 ] && [ "$_cc_acc" -lt "$_cc_n" ]; then _cc_n=$_cc_acc; fi
    _cc_wan=$(wan_list | wc -w)
    _cc_lim=$(cfg_wan_limit)
    case "$_cc_lim" in ''|*[!0-9]*) _cc_lim=8 ;; esac
    [ "$_cc_lim" -ge 1 ] || _cc_lim=1
    _cc_cap=$(( _cc_wan * _cc_lim ))
    if [ "$_cc_cap" -lt "$_cc_n" ]; then _cc_n=$_cc_cap; fi
    echo "$_cc_n"
}

do_start() {
    # Atomic lock: at boot both the init script and the cron tick may try to
    # start the engine. Expire a stale lock after 5 minutes.
    if [ -d "$STATE/start.lock" ]; then
        _lk=$(stat -c %Y "$STATE/start.lock" 2>/dev/null || echo 0)
        [ $(( $(date +%s) - _lk )) -gt 300 ] && rmdir "$STATE/start.lock" 2>/dev/null
    fi
    mkdir "$STATE/start.lock" 2>/dev/null || { log "start: already running (lock), skipping"; return 0; }
    N=$(cfg_count)
    case "$N" in ''|*[!0-9]*) N=5 ;; esac
    [ "$N" -ge 1 ] && [ "$N" -le 16 ] || N=5
    parent=$(cfg_parent)
    mode=$(cfg_mode)
    gw=$(gw_of)
    [ -n "$gw" ] || { log "FATAL: no default gateway"; rmdir "$STATE/start.lock" 2>/dev/null; return 1; }
    log "=== START count=$N mode=$mode parent=$parent balance=$(cfg_balance) ==="
    do_stop_quiet
    # do_stop_quiet reads the OLD count file and overwrites the global N;
    # re-read the (possibly changed) UCI value before publishing the state.
    N=$(cfg_count)
    case "$N" in ''|*[!0-9]*) N=5 ;; esac
    [ "$N" -ge 1 ] && [ "$N" -le 16 ] || N=5
    # Never start more egresses than the accounts allow or the physical
    # uplinks can carry.
    N=$(cap_count "$N")
    [ "$N" -ge 1 ] || N=1
    echo "$N" > "$STATE/count"
    # The configured baseline: the set BEFORE any auto-scaling. The engine
    # never lets the number of online egresses drop below it.
    echo "$N" > "$STATE/baseline"
    write_dhcp_script

    i=1
    while [ "$i" -le "$N" ]; do
        create_dial "$i"
        i=$((i+1))
    done

    # wait for leases
    k=0
    while [ "$k" -lt 25 ]; do
        got=0; i=1
        while [ "$i" -le "$N" ]; do
            [ -s "$(ip_file "$i")" ] && got=$((got+1)); i=$((i+1))
        done
        [ "$got" -eq "$N" ] && break
        sleep 1; k=$((k+1))
    done

    i=1; ok=0
    while [ "$i" -le "$N" ]; do
        # Stagger ePortal logins by a random 1.0~2.0s so boot does not fire
        # every dial at the same instant (looks more like real devices).
        auth_jitter
        [ -s "$(ip_file "$i")" ] && { do_route "$i"; auth_dial "$i" && ok=$((ok+1)); } || log "dial$i: NO DHCP LEASE"
        i=$((i+1))
    done
    install_nat
    # Seed egress-health / rate state so the first tick never sees an empty
    # dial_state (which would otherwise look like "all egresses down").
    i=1; : > "$STATE/dial_state"; : > "$STATE/rx_prev"; : > "$STATE/tx_prev"; : > "$STATE/rates"
    while [ "$i" -le "$N" ]; do
        echo "$i UP" >> "$STATE/dial_state"
        echo 0 >> "$STATE/rates"
        dial_rx "$i" >> "$STATE/rx_prev"
        dial_tx "$i" >> "$STATE/tx_prev"
        dial_mark_online "$i"
        i=$((i+1))
    done
    assign_clients "$N"
    flush_ua
    date +%s > "$STATE/started"
    rmdir "$STATE/start.lock" 2>/dev/null
    log "=== START DONE ($ok/$N authenticated) ==="
    return 0
}

do_stop_quiet() {
    N=$(cat "$STATE/count" 2>/dev/null); N=${N:-$(cfg_count)}
    tbl=$(cfg_tbl)
    for p in $(ip rule 2>/dev/null | sed -n 's/^\([12][0-9][0-9][0-9]\):.*/\1/p'); do
        ip rule del pref "$p" 2>/dev/null
    done
    i=1
    while [ "$i" -le "$N" ]; do
        t=$((tbl + i - 1))
        ip route flush table "$t" 2>/dev/null
        v=$(head -1 "$(ip_file "$i")" 2>/dev/null)
        [ -n "$v" ] && ip rule del from "$v"/32 table "$t" 2>/dev/null
        dev=$(link_for "$i")
        [ -s "$STATE/pid$i" ] && kill "$(cat "$STATE/pid$i")" 2>/dev/null
        [ -s "$STATE/udhcpc$i.pid" ] && kill "$(cat "$STATE/udhcpc$i.pid")" 2>/dev/null
        ip addr flush dev "$dev" 2>/dev/null
        ip link set "$dev" down 2>/dev/null
        ip link del "$dev" 2>/dev/null
        rm -f "$(ip_file "$i")" "$(gw_file "$i")" "$STATE/pid$i" "$STATE/udhcpc$i.pid"
        i=$((i+1))
    done
    remove_nat
    rm -f "$STATE/count" "$STATE/assign.map" "$STATE/rx_prev" "$STATE/tx_prev" \
          "$STATE/rates" "$STATE/rb_last" "$STATE/ua_last" "$STATE/started" \
          "$STATE/dial_state" "$STATE/dial_state.prev" "$STATE/ua_dirty" \
          "$STATE/failover_ts" "$STATE/assign.work" "$STATE/move.cand" \
          "$STATE/ck_last" "$STATE/rates.new" "$STATE/retired" "$STATE/retire_flag" \
          "$STATE/baseline"
    rm -f "$STATE"/last_move.* "$STATE"/lat_seen.* "$STATE"/lat_placed.* \
    rm -f "$STATE"/heavy_since.* "$STATE"/heavy_freeze.* \
          "$STATE"/down_count.* "$STATE"/dial_state.new.* \
          "$STATE"/online_since.* 2>/dev/null
}

do_stop() {
    log "=== STOP ==="
    do_stop_quiet
    restore_ua_conf
    log "=== STOP DONE; main route: $(ip route 2>/dev/null | grep '^default' | head -1) ==="
}

# ---------------------------------------------------------------------------
# STATUS
do_status() {
    N=$(cat "$STATE/count" 2>/dev/null || cfg_count)
    echo "enabled=$(uci_get enabled)  count_config=$(cfg_count)  count_running=${N:-0}  mode=$(cfg_mode)  balance=$(cfg_balance)"
    echo "ua3f_rewrite_mode=$(uci -q get ua3f.main.rewrite_mode)  ua_sync=$(cfg_uasync)  ua3f_procs=$(pidof ua3f | wc -w)"
    echo "https_mode=$(cfg_https_mode)  ua3f_mitm=$(uci -q get ua3f.main.mitm_enabled)  ca_mitm=$(uci -q get campus_auth.mitm.enabled)  443_redirect=$(iptables -t nat -S PREROUTING 2>/dev/null | grep -c 'dport 443')"
    echo "ca_group=$(cfg_ca_grp)  ca_pin=$(cfg_ca_pin)  https_mitm_selfheal=on"
    echo "egress_health: $(tr '\n' ' ' < "$STATE/dial_state" 2>/dev/null)"
    echo "egress_life: baseline=$(base_count) online=$(online_count "${N:-0}") retired=[$(retired_ids | tr '\n' ' ')] retire_mode=$(retire_flag_on && echo on || echo off)"
    echo "stability: min_hold=$(cfg_hold)s batch=$(cfg_batch) failover=$(cfg_failover) trigger=$(cfg_pct)% cooldown=$(cfg_cool)s"
    echo "autoscale: enabled=$(cfg_auto_scale) now=$(cat "$STATE/count" 2>/dev/null) cap=$(cap_count "$(cfg_scale_max)") trigger=down $(cfg_scale_down)MB/s up $(cfg_scale_up)MB/s cool=$(cfg_scale_cool)s"
    echo "autoscale: mode=$(cfg_scale_trigger) load_pct=$(cfg_load_pct)% band=-$(cfg_tol_lo)/+$(cfg_tol_hi) rb_first=$(cfg_rb_first)"
    echo "wan placement: limit=$(cfg_wan_limit) dist=$(cfg_wan_dist) uplinks=[$(wan_list | tr '\n' ' ')]"
    echo "latency_tagged=$(awk '$3=="LAT" {n++} END{print n+0}' "$STATE/assign.map" 2>/dev/null)  recent_migrations=$(tail -30 "$LOG" 2>/dev/null | grep -c REBALANCE)"
    echo "main_default=$(ip route 2>/dev/null | grep '^default' | head -1)"
    echo "lan_subnet=$(lan_subnet)"
    echo "--- dials ---"
    i=1
    while [ "$i" -le "${N:-0}" ]; do
        v=$(head -1 "$(ip_file "$i")" 2>/dev/null)
        dev=$(link_for "$i"); t=$(table_for "$i")
        rx=$(dial_rx "$i"); tx=$(dial_tx "$i")
        # Use the health verdict already produced by the tick probe (2x
        # confirmation, debounced). Doing 5 live curls here blocked the LuCI
        # page for 10-30s because example.com has a stalling A record.
        st=$(dial_up "$i"); code=-
        if [ -z "$v" ]; then
            st=DOWN
        elif [ "$st" = "UP" ]; then
            st=ONLINE; code=200
        else
            st=DOWN
        fi
        rt=$(ip route show table "$t" 2>/dev/null | grep '^default' | head -1)
        ua=$(ua_for "$i")
        printf 'dial%-2s %-16s mac=%-17s table=%-4s %-12s egress=%s  rx=%s tx=%s\n' \
            "$i" "${v:-NO_LEASE}" "$(mac_for "$i")" "$t" "$st" "$code" "$rx" "$tx"
        echo "      route: ${rt:-<none>}"
        echo "      UA   : ${ua:0:90}"
        i=$((i+1))
    done
    echo "--- client assignment (ip rule pref 2000+) ---"
    [ -s "$STATE/assign.map" ] && cat "$STATE/assign.map" || echo "<none>"
    echo "--- NAT ---"
    nft list chain ip "$NFT_TABLE" "$NFT_CHAIN" 2>/dev/null | sed -n '3,20p'
    echo "--- last log ---"
    tail -12 "$LOG" 2>/dev/null
}

# ---------------------------------------------------------------------------
# TICK (cron, every minute): egress health -> failover -> batch rebalance
# ---------------------------------------------------------------------------
do_tick() {
    [ "$(uci_get enabled)" = "1" ] || exit 0
    if [ ! -s "$STATE/count" ]; then log "tick: not running, starting"; do_start; exit 0; fi
    N=$(cat "$STATE/count")
    now=$(date +%s)
    changed=0
    lastck=$(cat "$STATE/ck_last" 2>/dev/null || echo 0)
    if [ $(( now - lastck )) -ge 120 ]; then
        cp "$STATE/dial_state" "$STATE/dial_state.prev" 2>/dev/null
        probe_dials "$N"
        if ! cmp -s "$STATE/dial_state.prev" "$STATE/dial_state" 2>/dev/null; then
            changed=1
            log "EGRESS STATE CHANGE: $(tr '\n' ' ' < "$STATE/dial_state")"
        fi
        # Down egresses: retire them (no re-auth) while the auto-scale
        # trigger is not met, otherwise re-authenticate them. When the set
        # drops below the configured baseline the missing egresses are
        # restored ("fill the gap"). MAC rotation is reserved for a
        # shared-internet BAN and is handled by monitor.sh, never here.
        handle_down_egresses "$N"
        echo "$now" > "$STATE/ck_last"
    fi
    sample_rates "$N"
    # Per-client throughput for LAT egress isolation (delta over the window).
    _tick_win=$(cat "$STATE/rate_window" 2>/dev/null || echo 0)
    sample_client_rates "$_tick_win"
    track_heavy_devices
    discover_clients
    # DNS 证据: 读 dnsmasq 查询日志的新增行, 给延迟敏感判定提供域名级证据
    # (顺带把那份无轮转的 tmpfs 日志限流, 见 lat_dns_scan 注释)
    lat_dns_scan
    # GAME FREEZE: mark devices that queried a game domain; can_move() then
    # skips rebalancing them for cfg_game_ttl() seconds. Runs before failover
    # but failover ignores can_move(), so DOWN-egress eviction is unaffected.
    game_dns_scan
    failover "$N"
    # Auto-scale may raise the egress count; re-read it before assigning
    # clients so the fresh egress is included in this very tick.
    auto_scale
    # Auto-shrink may lower it again after the trigger has been un-met for
    # cfg_shrink_hold() seconds. It migrates the clients off every egress it
    # drops, so the assignment below already works on the smaller set.
    auto_shrink
    N=$(cat "$STATE/count" 2>/dev/null || echo "$N")
    assign_clients "$N"
    # Re-pack lonely LAT devices onto shared LAT egresses so bulk traffic has
    # clean egresses; bounded by per-egress cap / reserve / min_hold.
    lat_consolidate "$N"
    # LAT isolation: keep latency devices on clean egresses, evict heavy
    # plain traffic that crowds them (expand when no clean egress is free).
    lat_isolate "$N"
    # Even out device/connection counts even when all egresses are low-traffic.
    rebalance_load "$N"
    N=$(cat "$STATE/count" 2>/dev/null || echo "$N")
    rebalance "$N" "$changed"
    # At most ONE UA3F reload per tick, no matter how many assignments changed.
    flush_ua
    # Periodic drift self-heal: https_mode + antishare's GLOBAL reset.
    do_uasync
    _rmode=$(uci -q get ua3f.main.rewrite_mode 2>/dev/null)
    if [ "$(cfg_uasync)" = "1" ] && [ "$_rmode" != "RULE" ]; then
        log "tick: UA3F rewrite_mode reset to $_rmode, force re-applying"
        do_uasync 1
    fi
}

# All mutating operations are serialised; read-only ones are not.
case "${1:-status}" in
    start|stop|restart|tick|balance|failover|reauth|auth|route|uasync|uasync_force|scale|shrink|add)
        op_lock || { log "another multidial operation is running, skipping"; echo "another multidial operation is running, skipping" >&2; exit 0; }
        ;;
esac

case "${1:-status}" in
    start)      do_start ;;
    stop)       do_stop ;;
    restart)    do_stop; do_start ;;
    status)     do_status ;;
    tick)       do_tick ;;
    balance)    N=$(cat "$STATE/count" 2>/dev/null || cfg_count); sample_rates "$N"; assign_clients "$N"; rebalance "$N" 1; flush_ua ;;
    scale)      N=$(cat "$STATE/count" 2>/dev/null || cfg_count); sample_rates "$N"; auto_scale
                N=$(cat "$STATE/count" 2>/dev/null || echo "$N")
                load_snapshot "$N" "$(cfg_load_pct)" >/dev/null 2>&1 || true
                echo "autoscale: now=$N cap=$(cap_count "$(cfg_scale_max)") mode=$(cfg_scale_trigger) threshold=$(cfg_load_pct)% band=-$(cfg_tol_lo)/+$(cfg_tol_hi) rb_first=$(cfg_rb_first)"
                echo "autoscale: full=down $(cfg_scale_down)MB/s up $(cfg_scale_up)MB/s total_load=${LOAD_TOT:-0}% hot=${LOAD_HOT:-0}/${LOAD_N_UP:-0}"
                [ -s "$STATE/scale_info" ] && cat "$STATE/scale_info" ;;
    shrink)     # Run the auto-shrink pass by hand (it still honours the
                # hold timer, the cooldown and the baseline/capacity guards).
                N=$(cat "$STATE/count" 2>/dev/null || cfg_count)
                sample_rates "$N"
                auto_shrink
                N=$(cat "$STATE/count" 2>/dev/null || echo "$N")
                echo "shrink: now=$N online=$(online_count "$N") baseline=$(base_count) cold_age=$(cold_age)s hold=$(cfg_shrink_hold)s headroom=$(cfg_shrink_head)%"
                [ -s "$STATE/scale_info" ] && cat "$STATE/scale_info" ;;
    shrink-reset)  # Clear the hold timer so the next tick shrinks immediately.
                rm -f "$STATE/cold_since" "$STATE/shrink_last"
                echo "shrink hold timer cleared" ;;
    add)        # Manually append ONE egress to the running set.
                # A retired egress is revived FIRST (exactly like auto_scale
                # does): auto-shrink leaves holes in the id space, and blindly
                # appending count+1 would grow the pool by one id per
                # shrink/expand cycle until scale_max is exhausted.
                _an=$(cat "$STATE/count" 2>/dev/null || cfg_count)
                case "$_an" in ''|*[!0-9]*) _an=0 ;; esac
                _an_rev=""
                for _an_r in $(retired_ids); do _an_rev=$_an_r; break; done
                if [ -n "$_an_rev" ]; then
                    # Never fall through to count+1 here: a failed revive must
                    # not silently grow the pool by a brand new id.
                    if revive_dial "$_an_rev"; then
                        apply_assign "$_an"
                        seed_new_egress "$_an_rev"
                        echo "revived dial$_an_rev, count=$(cat "$STATE/count" 2>/dev/null)"
                    else
                        echo "FAILED to revive dial$_an_rev (no DHCP lease or authentication rejected)" >&2
                        exit 1
                    fi
                elif add_dial "$(( _an + 1 ))"; then
                    echo "added dial$(( _an + 1 )), count=$(cat "$STATE/count" 2>/dev/null)"
                else
                    echo "FAILED to add dial$(( _an + 1 )) (no DHCP lease or authentication rejected)" >&2
                    exit 1
                fi ;;
    failover)   N=$(cat "$STATE/count" 2>/dev/null || cfg_count); sample_rates "$N"; failover "$N"; flush_ua ;;
    reauth)     N=$(cat "$STATE/count" 2>/dev/null || cfg_count); i=1
                while [ "$i" -le "$N" ]; do auth_jitter; auth_dial "$i"; i=$((i+1)); done ;;
    dryrun)     N=$(cat "$STATE/count" 2>/dev/null || cfg_count)
                echo "egress_health: $(tr '\n' ' ' < "$STATE/dial_state" 2>/dev/null)"
                echo "rates:         $(tr '\n' ' ' < "$STATE/rates" 2>/dev/null)"
                echo "down/up B/s:   $(paste -sd' ' "$STATE/rx_rates" "$STATE/tx_rates" 2>/dev/null | tr '\t' '/' | tr '\n' ' ')"
                echo "policy:        min_hold=$(cfg_hold)s batch=$(cfg_batch) trigger=$(cfg_pct)% cooldown=$(cfg_cool)s failover=$(cfg_failover)"
                echo "autoscale:     $(cfg_auto_scale)=$(cfg_auto_scale) now=$N cap=$(cap_count "$(cfg_scale_max)") trigger=down $(cfg_scale_down)MB/s up $(cfg_scale_up)MB/s cool=$(cfg_scale_cool)s"
                echo "autoscale:     mode=$(cfg_scale_trigger) load_pct=$(cfg_load_pct)% band=-$(cfg_tol_lo)/+$(cfg_tol_hi) rb_first=$(cfg_rb_first)"
                echo "autoshrink:    hold=$(cfg_shrink_hold)s headroom=$(cfg_shrink_head)% cold_age=$(cold_age)s baseline=$(base_count) last=$(cat "$STATE/shrink_last" 2>/dev/null || echo 0)"
                load_snapshot "$N" "$(cfg_load_pct)" >/dev/null 2>&1 || true
                echo "loads:         total=${LOAD_TOT:-0}% hot=${LOAD_HOT:-0}/${LOAD_N_UP:-0} | $(_ld=; _li=1; while [ "$_li" -le "$N" ]; do _ld="$_ld dial$_li:$(dial_load_pct "$_li")%"; _li=$((_li+1)); done; echo "$_ld")"
                [ -s "$STATE/scale_info" ] && echo "last scale:    $(tr '\n' ' ' < "$STATE/scale_info")"
                echo "wan placement: limit=$(cfg_wan_limit) dist=$(cfg_wan_dist) uplinks=[$(wan_list | tr '\n' ' ')] -> $(_wp=; _wi=1; while [ "$_wi" -le "$N" ]; do _wp="$_wp dial$_wi:$(wan_for_dial $_wi)"; _wi=$((_wi+1)); done; echo "$_wp")"
                echo "accounts:      $(_accts=; for s in $(acct_sections); do _accts="$_accts $s(max=$(uci -q get campus_auth.$s.max_dials),user=$(uci -q get campus_auth.$s.username))"; done; echo "${_accts:-default campus_auth.auth}")"
                echo "latency_marks: $(ls "$STATE"/lat_seen.* 2>/dev/null | wc -l)"
                echo "assignment:"; cat "$STATE/assign.map" 2>/dev/null
                echo "recent log:"; tail -8 "$LOG" 2>/dev/null ;;
    fastassign)
        [ "$(uci_get enabled)" = "1" ] || exit 0
        [ -s "$STATE/count" ] || exit 0
        N=$(cat "$STATE/count")
        # NEW-DEVICE INSTANT PATH [2026-12-09]: DHCP hotplug passes the new
        # lease IP as $2. Put it on a healthy online egress and apply the
        # per-egress UA rule now, BEFORE the slower discover/rebalance, so the
        # device's captive-portal probe uses the campus-auth UA from packet 1.
        _newip="${2:-}"
        case "$_newip" in
            172.31.255.*)
                if ! awk -v ip="$_newip" '$1==ip {f=1} END{exit !f}' "$STATE/assign.map" 2>/dev/null; then
                    _fi_best=""; _fi_bestn=999; _fi_d=1
                    while [ "$_fi_d" -le "$N" ]; do
                        [ "$(dial_up "$_fi_d")" = "UP" ] || { _fi_d=$((_fi_d+1)); continue; }
                        _fi_n=$(awk -v d="$_fi_d" '$2==d {n++} END{print n+0}' "$STATE/assign.map" 2>/dev/null)
                        _fi_n=${_fi_n:-0}
                        if [ "$_fi_n" -lt "$_fi_bestn" ]; then _fi_bestn=$_fi_n; _fi_best=$_fi_d; fi
                        _fi_d=$((_fi_d+1))
                    done
                    if [ -n "$_fi_best" ]; then
                        printf '%s %s PLAIN\n' "$_newip" "$_fi_best" >> "$STATE/assign.map"
                        apply_assign "$N"
                        do_uasync 1
                        log "instant-assign $_newip -> dial$_fi_best (UA applied at DHCP hotplug)"
                    fi
                fi
                ;;
        esac
        discover_clients
        assign_clients "$N"
        flush_ua
        ;;
    route)      do_route "${2:-1}" ;;
    uasync)     do_uasync ;;
    uasync_force) do_uasync 1 ;;
    auth)       if [ -n "${2:-}" ]; then auth_dial "$2"; else
                    N=$(cat "$STATE/count" 2>/dev/null || cfg_count); i=1
                    while [ "$i" -le "$N" ]; do auth_jitter; auth_dial "$i"; i=$((i+1)); done
                fi ;;
    regen-ident|regen-id) regen_identities ;;
    install)    "$0" enable_cron ;;
    uninstall)  "$0" disable_cron ;;
    enable_cron)
        sed -i '/multidial\.sh tick/d' /etc/crontabs/root 2>/dev/null
        echo '* * * * * /usr/libexec/campus-auth/multidial.sh tick' >> /etc/crontabs/root
        /etc/init.d/cron restart >/dev/null 2>&1
        cat > /etc/init.d/campus-multidial <<'EOS'
#!/bin/sh /etc/rc.common
START=99
STOP=10
start() {
    [ "$(uci -q get campus_auth.multidial.enabled)" = "1" ] || return 0
    /usr/libexec/campus-auth/multidial.sh start
}
stop() { /usr/libexec/campus-auth/multidial.sh stop; }
restart() { stop; start; }
EOS
        chmod +x /etc/init.d/campus-multidial
        /etc/init.d/campus-multidial enable
        echo "installed cron + boot service"
        ;;
    disable_cron)
        sed -i '/multidial\.sh tick/d' /etc/crontabs/root 2>/dev/null
        /etc/init.d/campus-multidial disable 2>/dev/null
        /etc/init.d/cron restart >/dev/null 2>&1
        echo "removed cron + boot service"
        ;;
    *) echo "usage: $0 start|stop|restart|status|tick|balance|failover|reauth|dryrun|route N|auth [N]|add|uasync|regen-ident|install|uninstall"; exit 1 ;;
esac
