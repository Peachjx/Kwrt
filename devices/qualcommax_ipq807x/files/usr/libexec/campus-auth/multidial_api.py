#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
campus_auth / multidial dashboard data provider (READ ONLY).

Aggregates:
  * /tmp/multidial/*            dial state, leases, client assignment, UA rules
  * /proc/net/dev               real per-egress byte counters (used for rates)
  * nft ip multidial srcnat     SNAT packet/byte counters
  * network.device (ubus)       link / carrier / mtu  -> "network" plugin linkage
  * luci.bandix (ubus)          per-device rates, hostnames, MAC, ranking
                                -> "bandix" plugin linkage
  * multidial.log               event timeline

Prints ONE JSON document to stdout. Never modifies network state; the only
file it writes is its own rate history (/tmp/multidial/ui_history.json).
"""
import os
import sys
import time

# NOTE: `json`, `re` and `subprocess` are deliberately NOT imported here.
# They cost ~0.22s of interpreter start-up on this box, and a cache-hit
# request does not need any of them.  They are imported further down, AFTER
# the cache fast-path, so that a cache hit never pays for them.

STATE = "/tmp/multidial"
HIST = os.path.join(STATE, "ui_history.json")
CACHE = os.path.join(STATE, "ui_cache.json")
CACHE_S = 3
# Per-device memory: the interface a device used last, its traffic counters
# and the time the counters last moved.  Needed because a WiFi client that
# disconnects disappears from the hostapd station dump but stays in the DHCP
# lease file - without a memory those offline devices looked like wired ones.
DEVMEM = os.path.join(STATE, "ui_devmem.json")
LOG = "/tmp/log/campus-auth/multidial.log"
CFG = "campus_auth.multidial"
# The persisted per-egress identity (MAC + spoofed User-Agent) written by
# multidial.sh.  This is the AUTHORITATIVE source for the UA an egress
# impersonates -- it is fixed for the lifetime of the egress and does NOT
# depend on whether any client is currently attached to it.
IDENT = "/etc/ua3f/multidial-identities"
MAX_HIST = 60
# Minimum seconds between two /proc/net/dev samples.  The one-shot path
# keeps the classic 5 s window; the resident daemon lowers it to its own
# sampling interval so the throughput figures visibly move.
RATE_MIN_DT = 5.0
# Cache for phys_ifaces(); filled on first use.
_PHYS_CACHE = None

LINKS = {
    "multidial": "/cgi-bin/luci/admin/services/campus_auth/multidial",
    "dashboard": "/cgi-bin/luci/admin/services/campus_auth/status",
    "config_page": "/cgi-bin/luci/admin/services/campus_auth/multidial",
    "config": "/cgi-bin/luci/admin/services/campus_auth/auth",
    "status": "/cgi-bin/luci/admin/services/campus_auth/status",
    "antishare": "/cgi-bin/luci/admin/services/campus_auth/antishare",
    "bandix": "/cgi-bin/luci/admin/network/bandix/index",
    "bandix_connection": "/cgi-bin/luci/admin/network/bandix/connection",
    "bandix_dns": "/cgi-bin/luci/admin/network/bandix/dns",
    "network": "/cgi-bin/luci/admin/network/network",
}


def sh(cmd, timeout=3):
    """Run a fixed shell command; return stripped stdout or '' on any failure."""
    try:
        p = subprocess.run(["/bin/sh", "-c", cmd], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=timeout)
        return p.stdout.decode("utf-8", "replace").strip()
    except Exception:
        return ""


def rd(path, default=""):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read().strip()
    except Exception:
        return default


def autoscale_info(dials=None):
    """Auto dial-scaling configuration + live state."""
    def g(key, default=""):
        return uci_raw("campus_auth.mdscale.%s" % key, default)

    accounts = []
    try:
        # Use the shared UCI snapshot instead of another `uci -q show`: the
        # campus_auth package is already cached by uci_snapshot(), so this
        # costs nothing extra.
        snap = uci_snapshot("campus_auth")
        for path in snap:
            m = re.match(r"^campus_auth\.(mdacct[0-9]+)=mdacct$", path)
            if not m:
                continue
            sec = m.group(1)
            if uci_raw("campus_auth.%s.enabled" % sec, "1") == "0":
                continue
            accounts.append({
                "section": sec,
                "username": uci_raw("campus_auth.%s.username" % sec, ""),
                "max_dials": toint(uci_raw("campus_auth.%s.max_dials" % sec, "0")),
            })
    except Exception:
        pass
    budget = sum(a["max_dials"] for a in accounts if a["max_dials"] > 0)
    try:
        mode = uci_raw("campus_auth.multidial.mode", "single")
        ifaces = (uci_raw("campus_auth.multidial.base_ifaces", "") if mode == "multi"
                  else "") or uci_raw("campus_auth.multidial.base_iface", "wan")
        uplinks = [x for x in ifaces.split() if x]
    except Exception:
        uplinks = ["wan"]
    if not uplinks:
        uplinks = ["wan"]
    limit = toint(g("wan_limit", "8"), 8) or 8
    maxs = toint(g("scale_max", "8"), 8) or 8
    capacity = len(uplinks) * limit
    eff = min(maxs, capacity)
    if budget > 0:
        eff = min(eff, budget)
    try:
        now = toint(rd("/tmp/multidial/count"), 0)
    except Exception:
        now = 0

    down_mbps = toint(g("scale_down_mbps", "12"), 12)
    up_mbps = toint(g("scale_up_mbps", "22"), 22)
    trigger = g("scale_trigger", "rate")
    load_pct = toint(g("scale_load_pct", "85"), 85)
    tol_lo = toint(g("scale_tol_lo", "15"), 15)
    tol_hi = toint(g("scale_tol_hi", "5"), 5)
    rb_first = g("scale_rebalance_first", "1") != "0"

    # Live load model - mirrors the shell engine exactly:
    #   egress load% = max(down / full_down, up / full_up) * 100
    #   total load%   = average egress load% of the online egresses
    # The two directions are evaluated SEPARATELY: either one reaching the
    # threshold is enough to trigger the expansion.
    full_dn = max(1, down_mbps) * 1024 * 1024
    full_up = max(1, up_mbps) * 1024 * 1024
    dn_unit = full_dn // 100 or 1
    up_unit = full_up // 100 or 1
    loads = []
    n_up = 0
    hot = 0
    sum_dn = 0
    sum_up = 0
    hot_dn = 0
    hot_up = 0
    for d in (dials or []):
        if str(d.get("state", "")).upper() != "UP":
            continue
        n_up += 1
        dp = toint(d.get("rx_rate")) // dn_unit
        upp = toint(d.get("tx_rate")) // up_unit
        p = max(dp, upp)
        # Which direction(s) of THIS egress reached the threshold.
        sat = []
        if dp >= load_pct:
            sat.append("down")
        if upp >= load_pct:
            sat.append("up")
        if sat:
            hot += 1
            if "down" in sat:
                hot_dn += 1
            if "up" in sat:
                hot_up += 1
        loads.append({"id": d.get("id"), "load": p, "down": dp, "up": upp,
                      "saturated": "+".join(sat)})
        sum_dn += dp
        sum_up += upp
    total_load = 0
    if n_up:
        total_load = max(sum_dn // n_up, sum_up // n_up)

    # Which direction drove the load over the threshold (down/up/both).
    if hot_dn > 0 and hot_up > 0:
        hot_dir = "both"
    elif hot_dn > 0:
        hot_dir = "down"
    elif hot_up > 0:
        hot_dir = "up"
    else:
        hot_dir = ""

    # Last decision of the engine (action / reason / how many were added).
    sinfo = {}
    try:
        for line in rd(os.path.join(STATE, "scale_info")).splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                sinfo[k.strip()] = v.strip()
    except Exception:
        pass

    # Hold timer of the auto-shrink: cold_since marks the moment the
    # expansion trigger stopped being met; 0 when the timer is not running.
    _cold = toint(rd(os.path.join(STATE, "cold_since")), 0)
    _cold_age = max(0, int(time.time()) - _cold) if _cold > 0 else 0

    return {
        "enabled": g("auto_scale", "0") == "1",
        "down_mbps": down_mbps,
        "up_mbps": up_mbps,
        "max": maxs,
        "cooldown": toint(g("scale_cooldown", "300"), 300),
        "wan_limit": limit,
        "wan_distribute": g("wan_distribute", "sequential"),
        "uplinks": uplinks,
        "account_budget": budget,
        "accounts": accounts,
        "capacity": capacity,
        "effective_max": eff,
        "now": now,
        "last_scale": toint(rd("/tmp/multidial/scale_last"), 0),
        # load based triggering
        "trigger": trigger,
        "load_pct": load_pct,
        "tol_lo": tol_lo,
        "tol_hi": tol_hi,
        "rebalance_first": rb_first,
        # auto-shrink knobs (the engine falls back to the same defaults)
        "shrink_hold": toint(g("scale_shrink_hold", "3600"), 3600),
        "shrink_head": toint(g("scale_shrink_headroom", "25"), 25),
        # how long the expansion trigger has already been un-met (0 = it is
        # met right now, so the hold timer is not running)
        "shrink_cold_age": _cold_age,
        "total_load": total_load,
        "hot": hot,
        "hot_dir": hot_dir,
        "hot_down": hot_dn,
        "hot_up": hot_up,
        "online": n_up,
        "loads": loads,
        "last_decision": sinfo,
    }


# ---------------------------------------------------------------------------
# TTL cache for the SLOW collectors
#
# The status page aggregates data from very different places with very
# different costs:
#
#   cheap & fast   /proc/net/dev, /sys/class/net, state files   (~1 ms)
#   moderate       nft list table (65 ms), ip route show (60 ms)
#   expensive      ubus luci.bandix getStatus (130 .. 1240 ms!)
#
# The expensive ones describe things that change slowly: which devices are
# on the LAN, their hostnames, how many connections UA3F holds.  Sampling
# them on every browser refresh (which the user asked to shorten to 0.5 s)
# is what pushed the router to 96 % CPU.
#
# So the collectors below are wrapped in a TTL cache.  The TTL is chosen per
# source so that:
#   * the expensive bandix snapshot is reused for a few seconds
#   * the moderate ones are reused for a second or two
#   * the cheap ones are never cached at all
#
# When the API runs as a one-shot process (no daemon) the cache is a no-op
# beyond the lifetime of that single request, so behaviour is unchanged.
# ---------------------------------------------------------------------------

_TTL_CACHE = {}          # key -> (expires_at, value)


def ttl_cache(key, ttl, producer):
    """Return `producer()`, reusing the previous result while it is fresh.

    A ttl of 0 disables caching entirely (always recompute), which is what
    the one-shot code path wants for the "立即刷新" button.
    """
    if ttl <= 0:
        return producer()
    now = time.time()
    hit = _TTL_CACHE.get(key)
    if hit is not None and now < hit[0]:
        return hit[1]
    val = producer()
    _TTL_CACHE[key] = (now + ttl, val)
    return val


# TTLs (seconds).  Overridden by the daemon via --ttl-* flags.
TTL_BANDIX = 4.0        # ubus luci.bandix -- the single most expensive call
TTL_NFT = 2.0           # nft list table ip multidial
TTL_ROUTE = 5.0         # ip route show table N
TTL_SYS = 5.0           # ip -j addr / ip -j route
TTL_CENSUS = 2.0        # /proc/<pid>/fd + /proc/net/tcp -- the UA3F sockets


# ---------------------------------------------------------------------------
# UCI access
#
# Every `uci -q get` is a fork+exec (~9 ms on this box).  The dashboard used
# to issue ~25 of them per request, which alone accounted for ~250 ms of the
# ~1.9 s response time.  Instead we take ONE snapshot per package with
# `uci -q show <pkg>` and answer every lookup from that dictionary.
#
# The snapshot is refreshed automatically when it gets older than
# UCI_TTL seconds, so a long-running daemon still picks up configuration
# changes made from the LuCI settings page.
# ---------------------------------------------------------------------------

UCI_TTL = 5.0
_UCI_CACHE = {}          # pkg -> {"t": timestamp, "d": {path: value}}
_UCI_LOCK = None


def _uci_parse_show(raw):
    """Parse the output of `uci -q show <pkg>` into {full.path: value}.

    The format is one `path=value` or `path='value'` per line.  Values are
    single-quoted by uci; embedded single quotes are escaped as '\\''.
    """
    out = {}
    for line in (raw or "").splitlines():
        if "=" not in line:
            continue
        path, _, val = line.partition("=")
        path = path.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
            val = val[1:-1].replace("'\\''", "'")
        out[path] = val
    return out


def uci_snapshot(pkg):
    """Return {path: value} for a UCI package, cached for UCI_TTL seconds."""
    now = time.time()
    ent = _UCI_CACHE.get(pkg)
    if ent is not None and (now - ent["t"]) < UCI_TTL:
        return ent["d"]
    raw = sh("uci -q show %s 2>/dev/null" % pkg, 4)
    data = _uci_parse_show(raw)
    _UCI_CACHE[pkg] = {"t": now, "d": data}
    return data


def uci_lookup(path, default=""):
    """Look up a fully-qualified UCI path from the snapshot."""
    pkg = path.split(".", 1)[0]
    v = uci_snapshot(pkg).get(path)
    return v if v is not None else default


def uci(key, section="multidial", default=""):
    return uci_lookup("campus_auth.%s.%s" % (section, key), default)


def uci_raw(path, default=""):
    return uci_lookup(path, default)


def uci_section(pkg, section):
    """Return {option: value} for one section of a package."""
    out = {}
    prefix = "%s.%s." % (pkg, section)
    for path, val in uci_snapshot(pkg).items():
        if path.startswith(prefix):
            out[path[len(prefix):]] = val
    return out



def toint(v, default=0):
    try:
        return int(str(v).strip())
    except Exception:
        return default


def net_dev():
    """Return {iface: {rx, tx, rx_pkts, tx_pkts}} from /proc/net/dev."""
    out = {}
    try:
        with open("/proc/net/dev", "r", errors="replace") as f:
            for line in f:
                if ":" not in line:
                    continue
                name, rest = line.split(":", 1)
                p = rest.split()
                if len(p) < 16:
                    continue
                out[name.strip()] = {
                    "rx": toint(p[0]), "rx_pkts": toint(p[1]),
                    "tx": toint(p[8]), "tx_pkts": toint(p[9]),
                }
    except Exception:
        pass
    return out


def uplink_list():
    """Physical uplinks that carry the multi-dial egresses.

    In "single" mode that is the parent interface (usually "wan"); in "multi"
    mode it is the configured base_ifaces list.  Every vdialN is a macvlan
    CHILD of one of these, which is why the parent's byte counters also
    contain the children's traffic.
    """
    try:
        mode = uci_raw("campus_auth.multidial.mode", "single")
        if mode == "multi":
            raw = uci_raw("campus_auth.multidial.base_ifaces", "")
        else:
            raw = uci_raw("campus_auth.multidial.base_iface", "wan")
        out = [x for x in raw.split() if x]
        return out or ["wan"]
    except Exception:
        return ["wan"]


def phys_ifaces():
    """Cached list of the physical uplinks.

    rate_history() touches this on every request, and each uci lookup is a
    shell round-trip, so the answer is cached for the lifetime of the
    process.
    """
    global _PHYS_CACHE
    if _PHYS_CACHE is None:
        try:
            _PHYS_CACHE = uplink_list()
        except Exception:
            _PHYS_CACHE = ["wan"]
    return _PHYS_CACHE


def link_speed_mbps(iface):
    """Negotiated link speed of an interface in Mbit/s (0 when unknown)."""
    try:
        with open("/sys/class/net/%s/speed" % iface, "r") as f:
            v = int(f.read().strip())
        return v if v > 0 else 0
    except Exception:
        return 0


def _split_host_port(addr):
    """Split a netstat address into (host, port), normalising IPv4-mapped v6.

    BusyBox netstat prints the REDIRECT listener as ``::ffff:172.31.255.1:1080``
    and the dial sockets as plain ``10.60.225.80:54321``.  Without
    normalisation the former never matches any known IP and ends up in the
    misleading "other" bucket.
    """
    addr = (addr or "").strip()
    if addr.startswith("["):              # [::1]:1080
        host, _, rest = addr[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = addr.rpartition(":")
    if host.startswith("::ffff:"):
        host = host[7:]
    return host, port


def _hex_to_ip(h):
    """Convert a /proc/net/tcp hex address field to dotted-quad.

    The kernel stores the address as 8 hex chars in HOST byte order
    (little-endian on every platform OpenWrt runs on), so the bytes have to
    be reversed before they are printed.

    /proc/net/tcp6 uses 32 hex chars (16 bytes).  Most of the sockets that
    matter here are IPv4-mapped IPv6 addresses -- the kernel stores them as
    ::ffff:a.b.c.d, i.e. the last 4 bytes hold the IPv4 address in the SAME
    little-endian order -- so those are unpacked back into dotted-quad.
    A native IPv6 address has no IPv4 equivalent and yields "".
    """
    try:
        b = bytes.fromhex(h)
    except ValueError:
        return ""
    if len(b) == 4:
        return "%d.%d.%d.%d" % (b[3], b[2], b[1], b[0])
    if len(b) == 16:
        # IPv4-mapped (::ffff:a.b.c.d) or IPv4-compatible (::a.b.c.d).
        if b[:10] == b"\x00" * 10 and b[10:12] == b"\xff\xff":
            q = b[12:16]
            return "%d.%d.%d.%d" % (q[3], q[2], q[1], q[0])
        if b[:12] == b"\x00" * 12:
            q = b[12:16]
            return "%d.%d.%d.%d" % (q[3], q[2], q[1], q[0])
        return ""
    return ""


# /proc/net/tcp state codes -> the names `netstat -tnp` used to print.
_TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
    "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
    "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK",
    "0A": "LISTEN", "0B": "CLOSING",
}


_UA3F_PID_CACHE = {"t": 0.0, "pids": []}


def _ua3f_pids(max_age=5.0):
    """PIDs of every running ua3f process.

    Scanning /proc for the process name costs ~57 ms (there are ~150
    processes and each one needs its comm file opened), and ua3f is a
    long-lived daemon that is restarted only when it is reconfigured.  So
    the answer is cached for a few seconds -- if ua3f really does restart,
    the census is wrong for at most that long.
    """
    now = time.time()
    ent = _UA3F_PID_CACHE
    if ent["pids"] and (now - ent["t"]) < max_age:
        return ent["pids"]
    pids = []
    try:
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            try:
                with open("/proc/%s/comm" % name) as f:
                    if f.read().strip() == "ua3f":
                        pids.append(name)
            except Exception:
                continue
    except Exception:
        pass
    ent["t"] = now
    ent["pids"] = pids
    return pids


def _ua3f_socket_inodes():
    """Inodes of every socket owned by the ua3f process.

    `netstat -tnp` had to be told the process name and the shell had to grep
    for it; on this box that single pipeline costs ~230 ms because BusyBox
    netstat forks and walks every socket.  Reading /proc/<pid>/fd for the
    ua3f pid and collecting the "socket:[<inode>]" links is pure Python and
    needs no subprocess at all.

    os.scandir is used instead of glob + os.listdir: it hands out the
    directory entries while it is already iterating them, which measured
    ~37 ms instead of ~106 ms on this box (ua3f holds ~800 sockets).
    """
    inodes = set()
    for pid in _ua3f_pids():
        fd_dir = "/proc/%s/fd" % pid
        try:
            with os.scandir(fd_dir) as it:
                for entry in it:
                    try:
                        link = os.readlink(entry.path)
                    except Exception:
                        continue
                    if link.startswith("socket:["):
                        inodes.add(link[8:-1])
        except Exception:
            continue
    return inodes


def _parse_proc_net_tcp(inodes):
    """Parse /proc/net/tcp (+tcp6) and yield the rows owned by `inodes`.

    Returns a list of (local_host, local_port, remote_host, remote_port,
    state_name).  Reading the two proc files directly costs ~18 ms versus
    ~230 ms for `netstat -tnp | grep ua3f`.

    Both tables are needed and they carry DIFFERENT kinds of socket:

      * /proc/net/tcp  -- the upstream legs.  Their local address is the
        dial IP (10.60.225.9x) or the primary WAN IP, which is exactly what
        the egress classification needs.
      * /proc/net/tcp6 -- the proxy's client-facing listener.  These sockets
        were hijacked by REDIRECT, so the kernel keeps only the wildcard
        address (::) for them: there is no meaningful local IP to report.
        They are recognised by their local PORT (the proxy port), not by
        their address.

    So the local host is allowed to be empty -- the caller classifies by
    port first and only then looks at the address.
    """
    rows = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, "r", errors="replace") as f:
                next(f, None)                      # skip the header line
                for line in f:
                    p = line.split()
                    if len(p) < 10:
                        continue
                    if p[9] not in inodes:
                        continue
                    lh, _, lp = p[1].partition(":")
                    rh, _, rp = p[2].partition(":")
                    lhost = _hex_to_ip(lh)
                    rhost = _hex_to_ip(rh)
                    try:
                        lport = int(lp, 16)
                    except ValueError:
                        lport = 0
                    try:
                        rport = int(rp, 16)
                    except ValueError:
                        rport = 0
                    rows.append((lhost, lport, rhost, rport,
                                 _TCP_STATES.get(p[3], p[3])))
        except Exception:
            continue
    return rows


def _ua3f_socket_rows():
    """The raw socket table of the ua3f process, cached briefly.

    Enumerating the process' sockets means reading ~800 /proc/<pid>/fd
    symlinks and then parsing /proc/net/tcp + /proc/net/tcp6 -- about
    190 ms on this box.  The socket table itself changes slowly enough
    that a two-second cache is invisible, while the CLASSIFICATION (which
    exit a connection belongs to) is recomputed on every call, because
    that part is pure arithmetic over the cached rows.
    """
    def _collect():
        return _parse_proc_net_tcp(_ua3f_socket_inodes())
    return ttl_cache("ua3f_rows", TTL_CENSUS, _collect)


def ua3f_upstream_census(dial_ips=None, uplink_ips=None, proxy_port=None):
    """Classify UA3F sockets into *client-facing* and *upstream* legs.

    UA3F runs in REDIRECT mode.  Every proxied connection has TWO sockets
    owned by the same process:

      1. inbound  : LAN client -> router:<proxy_port> (1080), local address is
                    the br-lan IP.  This is NOT an egress and must be excluded
                    from any "which exit does the proxy use" statistic.
      2. upstream : router:<random port> -> Internet, local address decides
                    which egress the campus sees (dial IP vs primary WAN IP).

    The old implementation counted both legs and ignored the port, so the
    ~250 inbound sockets on 1080 were reported as "other", which is why
    "dial + uplink" never added up to "total".  It also passed
    ``state established`` to a BusyBox netstat that silently ignores it, so
    SYN_SENT / CLOSE_WAIT sockets were mixed in without being labelled.

    ``dial_ips`` may be a set of IPs or an ``{ip: dial_id}`` mapping (the
    latter enables the per-egress breakdown).
    """
    dial_ips = dial_ips or {}
    uplink_ips = uplink_ips or set()
    if not proxy_port:
        try:
            proxy_port = toint(uci_raw("ua3f.main.port", "1080"), 1080) or 1080
        except Exception:
            proxy_port = 1080
    proxy_port = str(proxy_port)

    res = {"total": 0, "inbound": 0, "upstream": 0, "upstream_est": 0,
           "dial": 0, "uplink": 0, "other": 0,
           "states": {}, "by_dial": {}, "examples": [], "proxy_port": proxy_port}
    for lhost, lport, rhost, rport, state in _ua3f_socket_rows():
        res["total"] += 1
        res["states"][state] = res["states"].get(state, 0) + 1

        # Port 1080 is the proxy's client-facing REDIRECT listener.  Its local
        # address is the LAN IP, so counting it as an "upstream egress" is
        # exactly the bug that inflated the old "other" bucket.
        if str(lport) == proxy_port:
            res["inbound"] += 1
            continue

        res["upstream"] += 1
        if state == "ESTABLISHED":
            res["upstream_est"] += 1
        if isinstance(dial_ips, dict) and lhost in dial_ips:
            res["dial"] += 1
            key = str(dial_ips[lhost])
            res["by_dial"][key] = res["by_dial"].get(key, 0) + 1
        elif lhost in dial_ips:
            res["dial"] += 1
        elif lhost in uplink_ips:
            res["uplink"] += 1
        else:
            res["other"] += 1
            if len(res["examples"]) < 4:
                res["examples"].append("%s:%d -> %s:%d %s" %
                                       (lhost, lport, rhost, rport, state))
    # Invariants the UI relies on; cheap to assert here.
    res["consistent"] = (res["total"] == res["inbound"] + res["upstream"] and
                         res["upstream"] == res["dial"] + res["uplink"] + res["other"])
    return res


def _netsnapshot_raw():
    """One-shot snapshot of the whole network configuration.

    The dashboard used to ask `ip` for the same information over and over:
    `ip -br link` (once), `ip route show table N` (once per egress, so five
    times with five exits), `ip -br -4 addr show dev X` (once per uplink),
    `ip -br addr show dev br-lan`, `ip -br addr show dev wan`,
    `ip -br link show dev wan` and `ip route | grep default`.  That is ten
    process spawns, ~600 ms of the ~1.9 s response, and the numbers are
    identical every time.

    iproute2 on this box supports the JSON output (-j), so TWO calls can
    deliver all of it:
        ip -j addr show           -> addresses of every interface
        ip -j route show table all -> every routing table, including the
                                      per-egress policy tables 231+
    The MAC addresses are not in `ip -j addr` output, but they are read
    straight from sysfs by link_info() anyway -- one file read each, no
    process spawn.
    """
    out = {"addrs": {}, "routes": {}, "default_route": "",
           "wan_mac": "", "lan_subnet": ""}
    # ---- addresses -----------------------------------------------------
    raw = sh("ip -j -4 addr show 2>/dev/null", 3)
    if raw:
        try:
            for e in json.loads(raw):
                name = str(e.get("ifname", ""))
                if not name:
                    continue
                addrs = []
                for ai in (e.get("addr_info") or []):
                    if ai.get("family") != "inet":
                        continue
                    loc = str(ai.get("local", ""))
                    plen = ai.get("prefixlen")
                    addrs.append("%s/%s" % (loc, plen) if plen is not None else loc)
                out["addrs"][name] = addrs
        except Exception:
            pass
    # ---- routes (all tables) -------------------------------------------
    raw = sh("ip -j route show table all 2>/dev/null", 3)
    if raw:
        try:
            for r in json.loads(raw):
                tbl = r.get("table")
                # The main table is reported without a table id (null); the
                # policy tables come back as their numeric id.
                key = str(tbl) if tbl is not None else "main"
                dst = str(r.get("dst", ""))
                dev = str(r.get("dev", ""))
                gw = str(r.get("gateway", ""))
                # Human-readable one-liner, mirroring the old
                # `ip route show table N | head -1` output.
                line = dst
                if gw:
                    line += " via " + gw
                if dev:
                    line += (" dev " + dev) if line else ("dev " + dev)
                if r.get("prefsrc"):
                    line += " src " + str(r.get("prefsrc"))
                # The main table's default route is reported separately.
                if key == "main" and dst == "default" and not out["default_route"]:
                    out["default_route"] = line
                out["routes"].setdefault(key, []).append(line)
        except Exception:
            pass
    # The uplink's MAC comes from sysfs (same source link_info() uses).
    try:
        with open("/sys/class/net/wan/address") as f:
            out["wan_mac"] = f.read().strip()
    except Exception:
        pass
    lan = out["addrs"].get("br-lan") or []
    out["lan_subnet"] = lan[0] if lan else ""
    return out


def netsnapshot():
    """Cached network snapshot (addresses / routes / link layer)."""
    return ttl_cache("netsnap", TTL_SYS, _netsnapshot_raw)


def _route_for_table(table):
    """First route line of a policy table, from the cached snapshot."""
    snap = netsnapshot()
    rows = snap.get("routes", {}).get(str(table)) or []
    return rows[0] if rows else ""


def _iface_addrs(iface):
    """IPv4 addresses of one interface, from the cached snapshot."""
    snap = netsnapshot()
    return snap.get("addrs", {}).get(iface) or []


def link_info():
    """MAC / operstate of every vdialN, read straight from sysfs.

    `ip -br link` costs a fork+exec (~60 ms) and only ever describes the
    vdial interfaces, all of which live in /sys/class/net.  Reading the
    three files per interface is ~1 ms in total.
    """
    info = {}
    try:
        names = os.listdir("/sys/class/net")
    except Exception:
        return info
    for name in names:
        if not name.startswith("vdial"):
            continue
        digits = name[5:]
        if not digits.isdigit():
            continue
        base = "/sys/class/net/%s/" % name
        try:
            with open(base + "address") as f:
                mac = f.read().strip()
        except Exception:
            mac = ""
        oper = ""
        try:
            with open(base + "operstate") as f:
                oper = f.read().strip()
        except Exception:
            pass
        flags = ""
        try:
            with open(base + "flags") as f:
                flags = "0x%s" % f.read().strip()
        except Exception:
            pass
        info[int(digits)] = {"oper": oper.upper(), "mac": mac, "flags": flags}
    return info


def _snat_info_raw():
    out = {}
    txt = sh("nft list table ip multidial 2>/dev/null")
    for m in re.finditer(r'oifname "vdial(\d+)" counter packets (\d+) bytes (\d+) snat to ([\d.]+)', txt):
        out[int(m.group(1))] = {"packets": int(m.group(2)), "bytes": int(m.group(3)),
                                "snat_ip": m.group(4)}
    return out


def snat_info():
    """Per-egress SNAT counters, cached for TTL_NFT seconds.

    The counters themselves live inside the nft ruleset, so `nft list table`
    is unavoidable -- but it forks a process (~65 ms).  SNAT packet counts
    move slowly enough that a 2-second cache is invisible.
    """
    return ttl_cache("snat", TTL_NFT, _snat_info_raw)


def ua_map():
    """UA3F RULE mode: one SRC-IP rule per LAN client -> its User-Agent."""
    out = {}
    raw = uci_raw("ua3f.main.header_rewrite")
    if not raw:
        return out
    try:
        rules = json.loads(raw)
        for r in rules:
            if r.get("type") == "SRC-IP" and r.get("rewrite_header") == "User-Agent":
                out[str(r.get("match_value", ""))] = str(r.get("rewrite_value", ""))
    except Exception:
        pass
    return out


def ua_brief(ua):
    m = re.search(r"(Chrome|Edg|Firefox|Safari)/(\d+)", ua or "")
    if m:
        return "%s/%s" % (m.group(1), m.group(2))
    return (ua or "-")[:24]


def ident_map():
    """Read the persisted egress identities: {dial_id: {"mac":..., "ua":...}}.

    Written by multidial.sh as one "N|MAC|UA" line per egress.  The UA is
    the one the campus sees for every client routed through that egress, so
    it is an egress property -- not a per-client one.
    """
    out = {}
    for ln in rd(IDENT).splitlines():
        ln = ln.strip()
        if not ln or "|" not in ln:
            continue
        parts = ln.split("|", 2)
        if len(parts) < 3 or not parts[0].strip().isdigit():
            continue
        out[int(parts[0].strip())] = {"mac": parts[1].strip(), "ua": parts[2].strip()}
    return out


def _bandix_status_raw():
    """Return (devices_by_ip, ranking_by_ip, available, raw_count)."""
    devices, ranking, available, cnt = {}, {}, False, 0
    raw = sh("ubus -S call luci.bandix getStatus '{}' 2>/dev/null", timeout=4)
    if raw:
        try:
            data = json.loads(raw)
            for d in data.get("d", []):
                ip = str(d.get("ip4", "")).strip()
                if not ip:
                    continue
                devices[ip] = d
            available = True
            cnt = len(devices)
        except Exception:
            pass
    rraw = sh("ubus -S call luci.bandix getTrafficUsageRanking '{}' 2>/dev/null", timeout=4)
    if rraw:
        try:
            for r in json.loads(rraw).get("r", []):
                ip = str(r.get("ip4", "")).strip()
                if ip:
                    ranking[ip] = r
        except Exception:
            pass
    return devices, ranking, available, cnt


def bandix_status():
    """Bandix snapshot, cached for TTL_BANDIX seconds.

    These two ubus calls are the most expensive part of the whole
    aggregation (130 - 1240 ms measured, and they hit the SAME rpcd object
    that Bandix's own page queries).  The data they return -- which devices
    are on the LAN, their hostnames, their traffic ranking -- changes on a
    timescale of many seconds, so caching it for a few seconds is
    indistinguishable to the user but removes the dominant cost of a
    0.5 s refresh.
    """
    return ttl_cache("bandix", TTL_BANDIX, _bandix_status_raw)


def network_device(iface):
    """Link state of one interface, read straight from sysfs.

    The old implementation asked netifd over ubus for every single vdial,
    which cost one process spawn per egress (~9 ms each).  sysfs carries
    the very same information (admin up, carrier, MTU) and costs nothing
    beyond a file read.
    """
    base = "/sys/class/net/%s" % iface
    out = {}
    try:
        with open(base + "/operstate") as f:
            oper = f.read().strip()
        with open(base + "/carrier") as f:
            carrier = f.read().strip()
        with open(base + "/mtu") as f:
            mtu = toint(f.read().strip(), 0)
        out = {"up": oper != "down", "carrier": carrier == "1",
               "mtu": mtu, "present": True}
    except Exception:
        pass
    return out



def dial_state_map():
    out = {}
    for line in rd(os.path.join(STATE, "dial_state")).splitlines():
        p = line.split()
        if len(p) >= 2:
            out[toint(p[0])] = p[1]
    return out


def rate_history(dev, dials):
    """Keep a rolling per-egress throughput series derived from /proc/net/dev.

    Throughput is tracked per direction -- rx (download from the campus
    network) and tx (upload) -- as well as combined, because the load
    distribution panel and the auto-scale thresholds both need the two
    directions separately: a 12 MB/s down / 22 MB/s up ceiling is NOT the
    same as "24 MB/s of traffic".

    The physical uplinks (usually "wan") are tracked in the SAME history
    under the "phys:<iface>" key.  They have to be tracked here rather
    than read live because the parent counter of a macvlan parent contains
    the children's traffic: comparing a parent's instantaneous rate with
    the sum of the children only makes sense over the SAME window.
    """
    now = int(time.time())
    hist = {"ts": [], "dials": {}, "dials_rx": {}, "dials_tx": {},
            "phys": {}, "phys_rx": {}, "phys_tx": {},
            "last_ts": 0, "counters": {}}
    try:
        with open(HIST, "r", errors="replace") as f:
            old = json.load(f)
        if isinstance(old, dict):
            hist.update({k: old[k] for k in ("ts", "dials", "dials_rx", "dials_tx",
                                             "phys", "phys_rx", "phys_tx",
                                             "last_ts", "counters")
                         if k in old})
    except Exception:
        pass

    prev = hist.get("counters") or {}
    last_ts = toint(hist.get("last_ts"))
    dt = now - last_ts
    rates, rates_rx, rates_tx = {}, {}, {}
    phys_rates, phys_rx, phys_tx = {}, {}, {}

    # Sample at most once every RATE_MIN_DT seconds so manual refreshes do
    # not flood.  On a fast refresh we keep the previous sample: advancing
    # the byte counters without advancing the timestamp would under-report
    # the rate.
    #
    # The one-shot code path keeps the historical 5 s window (a short window
    # on a busy link produces very noisy numbers).  The resident daemon sets
    # it to its own sampling interval, so the numbers on screen move at the
    # rate the user actually asked for instead of appearing frozen.
    if dt < RATE_MIN_DT:
        for i in dials:
            series = (hist.get("dials") or {}).get(str(i)) or []
            rates[i] = series[-1] if series else 0
            srx = (hist.get("dials_rx") or {}).get(str(i)) or []
            stx = (hist.get("dials_tx") or {}).get(str(i)) or []
            rates_rx[i] = srx[-1] if srx else 0
            rates_tx[i] = stx[-1] if stx else 0
        for u in phys_ifaces():
            srx = (hist.get("phys_rx") or {}).get(u) or []
            stx = (hist.get("phys_tx") or {}).get(u) or []
            phys_rx[u] = srx[-1] if srx else 0
            phys_tx[u] = stx[-1] if stx else 0
            phys_rates[u] = phys_rx[u] + phys_tx[u]
        return rates, rates_rx, rates_tx, hist, phys_rates, phys_rx, phys_tx

    def _delta(iface, key):
        """Return the per-second rate of one interface, or 0."""
        cur = dev.get(iface, {})
        now_b = toint(cur.get(key))
        p = prev.get(iface) or {}
        old_b = toint(p.get(key), now_b)
        if 0 < dt <= 600 and now_b >= old_b:
            return max(0, now_b - old_b) // dt
        return 0

    for i in dials:
        iface = "vdial%d" % i
        cur = dev.get(iface, {})
        rx, tx = toint(cur.get("rx")), toint(cur.get("tx"))
        p = prev.get(iface) or {}
        prx, ptx = toint(p.get("rx"), rx), toint(p.get("tx"), tx)
        if 0 < dt <= 600 and rx >= prx and tx >= ptx:
            rates_rx[i] = max(0, rx - prx) // dt
            rates_tx[i] = max(0, tx - ptx) // dt
        else:
            rates_rx[i] = 0
            rates_tx[i] = 0
        rates[i] = rates_rx[i] + rates_tx[i]
        prev[iface] = {"rx": rx, "tx": tx}
    # The physical uplinks.  Their rx counter includes the traffic that was
    # handed to the macvlan children, so this is the aggregate the campus
    # sees -- NOT an independent third stream.
    for u in phys_ifaces():
        cur = dev.get(u, {})
        rx, tx = toint(cur.get("rx")), toint(cur.get("tx"))
        p = prev.get(u) or {}
        prx, ptx = toint(p.get("rx"), rx), toint(p.get("tx"), tx)
        if 0 < dt <= 600 and rx >= prx and tx >= ptx:
            phys_rx[u] = max(0, rx - prx) // dt
            phys_tx[u] = max(0, tx - ptx) // dt
        else:
            phys_rx[u] = 0
            phys_tx[u] = 0
        phys_rates[u] = phys_rx[u] + phys_tx[u]
        prev[u] = {"rx": rx, "tx": tx}
    hist["counters"] = prev
    hist["last_ts"] = now

    hist["ts"].append(now)
    for i in dials:
        hist["dials"].setdefault(str(i), []).append(rates[i])
        hist["dials_rx"].setdefault(str(i), []).append(rates_rx[i])
        hist["dials_tx"].setdefault(str(i), []).append(rates_tx[i])
    for u in phys_ifaces():
        hist["phys"].setdefault(u, []).append(phys_rates[u])
        hist["phys_rx"].setdefault(u, []).append(phys_rx[u])
        hist["phys_tx"].setdefault(u, []).append(phys_tx[u])
    hist["ts"] = hist["ts"][-MAX_HIST:]
    for _k in ("dials", "dials_rx", "dials_tx", "phys", "phys_rx", "phys_tx"):
        for key in list(hist[_k]):
            hist[_k][key] = hist[_k][key][-MAX_HIST:]

    try:
        tmp = HIST + ".tmp"
        with open(tmp, "w") as f:
            json.dump(hist, f, separators=(",", ":"))
        os.replace(tmp, HIST)
    except Exception:
        pass
    return rates, rates_rx, rates_tx, hist, phys_rates, phys_rx, phys_tx


def events():
    out = []
    txt = rd(LOG)
    for line in txt.splitlines()[-40:]:
        m = re.match(r"\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s*(.*)", line)
        if not m:
            continue
        ts, msg = m.group(1), m.group(2)
        low = msg.lower()
        if any(k in low for k in ("fatal", "fail", "down", "offline", "ban")):
            kind = "danger"
        elif "failover" in low or "egress state" in low:
            kind = "warn"
        elif "rebalance" in low or "moved" in low:
            kind = "move"
        elif "auth" in low or "success" in low:
            kind = "ok"
        elif "ua3f" in low or "ua rules" in low:
            kind = "ua"
        else:
            kind = "info"
        out.append({"ts": ts, "kind": kind, "text": msg})
    return list(reversed(out))[:24]


# ---------------------------------------------------------------------------
# Router status / device list / device actions  (campus_auth/status panels)
# ---------------------------------------------------------------------------
CACHE_ROUTER = os.path.join(STATE, "ui_cache_router.json")
CACHE_DEVICES = os.path.join(STATE, "ui_cache_devices.json")
CACHE_SCAN = os.path.join(STATE, "ui_cache_scan.json")
CPU_PREV = os.path.join(STATE, "cpu_prev.json")

# ---------------------------------------------------------------------------
# Fast path: answer a cache-hit request without paying the heavy import cost
# ---------------------------------------------------------------------------
# Measured on this router:
#   bare `python3 -c pass` .............. ~0.13s
#   + json + re + subprocess ............ ~0.35s   (import cost we can skip)
#   full cache-hit request via LuCI ..... ~0.58s
#   full fresh aggregation (router) ..... ~1.06s
#   full fresh aggregation (devices) .... ~1.73s
#
# Because a cache-hit request (~0.58s) is SLOWER than the 0.5s refresh
# interval the page offers, the 0.5s / 1s options could never actually hit
# the cache: the entry had already expired by the time the next request
# arrived.  Serving the cache before importing json/re/subprocess brings a
# cache hit down to ~0.15-0.20s, which
#   * makes the 0.5s / 1s refresh options genuinely effective, and
#   * cuts the CPU burned per poll (the router's main goal).
#
# Semantics are unchanged: the TTL is still exactly the requested refresh
# interval, and `--fresh` (立即刷新) always bypasses the cache.
def _fast_arg(name, default=None):
    try:
        return sys.argv[sys.argv.index(name) + 1]
    except (ValueError, IndexError):
        return default


def _fast_serve():
    """Try to answer the request from the on-disk cache using only os/sys/time.
    Returns True when the request has been fully answered."""
    if "--fresh" in sys.argv:
        return False                      # 立即刷新 must always re-aggregate
    mode = ""
    if "--mode" in sys.argv:
        mode = _fast_arg("--mode", "") or ""
    try:
        ms = int(_fast_arg("--iv", "0"))
    except (TypeError, ValueError):
        ms = 0
    if ms <= 0:
        return False                      # no usable interval -> normal path
    ttl = ms / 1000.0
    if mode == "router":
        path = CACHE_ROUTER
    elif mode == "devices":
        path = CACHE_DEVICES
    elif mode == "scan":
        path = CACHE_SCAN
        ttl = 15.0                        # nearby-AP scan keeps its own TTL
    elif mode == "":
        path = CACHE                      # default dashboard payload
    else:
        return False                      # e.g. --mode action has side effects
    try:
        age = time.time() - os.path.getmtime(path)
    except OSError:
        return False
    if not (0 <= age < ttl):
        return False
    try:
        with open(path, "r", errors="replace") as f:
            data = f.read()
    except OSError:
        return False
    if not data:
        return False
    sys.stdout.write(data)
    sys.stdout.flush()                    # never truncate the JSON response
    return True


try:
    if _fast_serve():
        sys.exit(0)
except SystemExit:
    raise
except Exception:
    pass                                 # never let the fast path break the API

# Heavy imports -- only reached when the cache could NOT answer the request.
import json
import re
import subprocess


# Compact OUI -> vendor map (first 3 octets). Hostname keyword fallback below.
OUI = {
    "AC:BC:32": "Apple", "3C:22:FB": "Apple", "F0:18:98": "Apple", "D0:23:DB": "Apple",
    "BC:EC:5D": "Apple", "8C:53:C3": "路由器(OEM)", "9C:C7:D3": "小米/Redmi",
    "02:FF:49": "小米/Redmi", "9A:2A:06": "小米/Redmi", "02:FD:78": "OPPO",
    "32:75:20": "华为/Huawei", "B2:E5:9F": "华为/Huawei", "E2:09:F5": "华为/Huawei",
    "6E:81:47": "vivo", "50:2E:91": "未知", "66:9D:AA": "未知", "76:01:96": "未知",
    "FA:C1:4A": "未知", "F6:40:C8": "未知",
}
HOST_VENDOR = [
    ("vivo", "vivo"), ("redmi", "小米/Redmi"), ("xiaomi", "小米/Redmi"),
    ("mi ", "小米/Redmi"), ("huawei", "华为/Huawei"), ("honor", "华为/Honor"),
    ("oppo", "OPPO"), ("oneplus", "一加/OPPO"), ("samsung", "三星/Samsung"),
    ("galaxy", "三星/Samsung"), ("iphone", "Apple"), ("ipad", "Apple"),
    ("macbook", "Apple"), ("huawei", "华为/Huawei"), ("clients", "华为/Huawei"),
    ("realme", "realme"), ("lenovo", "联想/Lenovo"), ("mi", "小米/Redmi"),
]


def vendor_of(mac, name=""):
    oui = (mac or "").upper()[0:8]
    v = OUI.get(oui)
    if v:
        return v
    low = (name or "").lower()
    for kw, vv in HOST_VENDOR:
        if kw in low:
            return vv
    return "未知"


def _cpu_snap():
    """Return (overall_idle, overall_total, {core_index:(idle,total)})."""
    overall = None
    cores = {}
    with open("/proc/stat") as fh:
        for line in fh:
            if line.startswith("cpu "):
                v = [toint(x) for x in line.split()[1:]]
                idle = v[3] + (v[4] if len(v) > 4 else 0)
                overall = (idle, sum(v))
            elif line.startswith("cpu") and len(line) > 4 and line[3].isdigit():
                n = line.split()[0][3:]
                v = [toint(x) for x in line.split()[1:]]
                idle = v[3] + (v[4] if len(v) > 4 else 0)
                cores[n] = (idle, sum(v))
    return overall[0], overall[1], cores


def cpu_percent():
    """Overall CPU usage % from /proc/stat, delta vs last sample (persisted).
    Avoids a blocking sleep on normal frequent polls; only resamples with a
    short 0.25s gap when no recent sample exists (first call / after idle)."""
    idle, total, cores = _cpu_snap()
    cur = {"idle": idle, "total": total, "ts": time.time(),
           "cores": {n: {"idle": c[0], "total": c[1]} for n, c in cores.items()}}
    pct = None
    try:
        with open(CPU_PREV) as fh:
            prev = json.load(fh)
        dt = total - toint(prev.get("total"), total)
        di = idle - toint(prev.get("idle"), idle)
        if dt > 0:
            pct = max(0, min(100, 100 * (dt - di) / dt))
        elif time.time() - toint(prev.get("ts"), 0) > 10:
            raise ValueError("stale")
    except Exception:
        time.sleep(0.25)
        idle2, total2, cores2 = _cpu_snap()
        dt = total2 - total
        di = idle2 - idle
        if dt > 0:
            pct = max(0, min(100, 100 * (dt - di) / dt))
        cur = {"idle": idle2, "total": total2, "ts": time.time(),
               "cores": {n: {"idle": c[0], "total": c[1]} for n, c in cores2.items()}}
    try:
        with open(CPU_PREV, "w") as fh:
            json.dump(cur, fh)
    except Exception:
        pass
    return round(pct, 1) if pct is not None else 0.0


def cpu_cores():
    """Per-core CPU % via a short SELF-CONTAINED sample (0.15s apart).

    Do NOT read CPU_PREV here: cpu_percent() overwrites it on every call, and
    the LuCI panel cache can be refreshed from any process, so a cross-call
    delta is unreliable (often all zeros). Sampling twice inside this call is
    robust and costs only 150ms on a 10s panel refresh.
    """
    try:
        _, _, s1 = _cpu_snap()
        time.sleep(0.15)
        _, _, s2 = _cpu_snap()
        out = []
        for n in sorted(s2.keys(), key=lambda x: toint(x, 0)):
            a = s1.get(n, s2[n])
            dt = s2[n][1] - a[1]
            di = s2[n][0] - a[0]
            pct = max(0, min(100, 100 * (dt - di) / dt)) if dt > 0 else 0.0
            out.append({"id": toint(n, 0), "pct": round(pct, 1)})
        return out
    except Exception:
        return []


def mem_info():
    m = {}
    for line in rd("/proc/meminfo").splitlines():
        p = line.split(":")
        if len(p) == 2:
            m[p[0].strip()] = toint(p[1].replace("kB", "").strip())
    total = m.get("MemTotal", 0)
    free = m.get("MemFree", 0)
    avail = m.get("MemAvailable", 0) or (free + m.get("Buffers", 0) + m.get("Cached", 0))
    used = max(0, total - avail)
    return {
        "total_kb": total, "free_kb": free, "avail_kb": avail, "used_kb": used,
        "cached_kb": m.get("Cached", 0), "buffers_kb": m.get("Buffers", 0),
        "used_pct": round(100 * used / total, 1) if total else 0,
    }


def load_avg():
    p = rd("/proc/loadavg").split()
    if len(p) >= 3:
        return {"m1": float(p[0]), "m5": float(p[1]), "m15": float(p[2])}
    return {"m1": 0.0, "m5": 0.0, "m15": 0.0}


def temps():
    out = {"cpu": None, "wifi": [], "nss": [], "raw": []}
    try:
        for z in os.listdir("/sys/class/thermal"):
            if not z.startswith("thermal_zone"):
                continue
            base = "/sys/class/thermal/" + z
            t = rd(os.path.join(base, "temp"))
            typ = rd(os.path.join(base, "type"))
            try:
                val = int(t) / 1000.0
            except Exception:
                continue
            out["raw"].append({"type": typ, "temp": round(val, 1)})
            if typ.startswith("cpu") or typ == "cluster-thermal":
                out["cpu"] = max(out["cpu"] or -999, val)
            elif typ.startswith("wcss"):
                out["wifi"].append({"type": typ, "temp": round(val, 1)})
            elif typ.startswith("nss"):
                out["nss"].append({"type": typ, "temp": round(val, 1)})
    except Exception:
        pass
    if out["cpu"] is not None and out["cpu"] < -100:
        out["cpu"] = None
    out["wifi_temp"] = round(max((w["temp"] for w in out["wifi"]), default=0.0), 1)
    out["nss_temp"] = round(max((w["temp"] for w in out["nss"]), default=0.0), 1)
    return out


def top_procs(n=8):
    out = []
    # busybox top -b -n1 columns: PID PPID USER STAT VSZ %VSZ %CPU COMMAND
    txt = sh("top -b -n1 2>/dev/null")
    for line in txt.splitlines():
        m = re.match(r"\s*(\d+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\d+(?:\.\d+)?)%\s+(.*)$", line)
        if not m:
            continue
        pid, cpu, cmd = m.group(1), float(m.group(2)), m.group(3).strip()
        if len(cmd) > 54:
            cmd = cmd[:51] + "..."
        out.append({"pid": pid, "cpu": cpu, "cmd": cmd})
    out.sort(key=lambda x: x["cpu"], reverse=True)
    return out[:n]


def _iw_dev_info():
    """Parse `iw dev` into {ifname: {"ch","txpower","has_ssid","up"}}.

    An AP interface that is actually running always reports a `channel` line
    and a non-empty multicast TXQ.  A radio that is configured but inactive
    (e.g. radio0 with band=2g but channel=36 -- an invalid combination for
    2.4GHz) reports neither, so iwinfo then yields signal=0 dBm / no bitrate.
    Surfacing that verbatim would look like a live-but-dead radio, so the
    state is captured here and shown as 未启用 instead."""
    raw = sh("iw dev 2>/dev/null", timeout=3)
    out = {}
    cur = None
    for line in raw.splitlines():
        m = re.match(r"^\s*Interface\s+(\S+)", line)
        if m:
            cur = m.group(1)
            out[cur] = {"ch": "", "txpower": None, "has_ssid": False, "up": False}
            continue
        if cur is None:
            continue
        d = out[cur]
        if re.match(r"^\s*ssid\s+\S", line):
            d["has_ssid"] = True
        m = re.match(r"^\s*channel\s+(\d+)\s*\(", line)
        if m:
            d["ch"] = m.group(1)
            d["up"] = True
        m = re.match(r"^\s*txpower\s+([\d.]+)\s*dBm", line)
        if m:
            d["txpower"] = float(m.group(1))
    return out


def wifi_status():
    """Enumerate AP interfaces with metadata + live iwinfo info."""
    out = []
    raw = sh("ubus -S call network.wireless status 2>/dev/null", timeout=4)
    LIVE = _iw_dev_info()
    ifaces = []
    if raw:
        try:
            data = json.loads(raw)
            for radio, rinfo in data.items():
                rcfg = rinfo.get("config", {})
                band = rcfg.get("band", "")
                for itf in rinfo.get("interfaces", []):
                    icfg = itf.get("config", {})
                    ifaces.append({
                        "ifname": itf.get("ifname", ""),
                        "section": itf.get("section", ""),
                        "band": band,
                        "ssid": icfg.get("ssid", ""),
                        "mode": icfg.get("mode", ""),
                        "encryption": icfg.get("encryption", ""),
                        "macfilter": icfg.get("macfilter", ""),
                        "maclist": icfg.get("maclist", []) or [],
                        "channel_cfg": str(rcfg.get("channel", "")),
                        "country": rcfg.get("country", ""),
                        "htmode": rcfg.get("htmode", ""),
                        "txpower_cfg": toint(rcfg.get("txpower"), 0),
                    })
        except Exception:
            pass
    for itf in ifaces:
        info = sh("iwinfo %s info 2>/dev/null" % itf["ifname"], timeout=3)
        d = dict(itf)
        d["bssid"] = ""
        d["signal"] = None
        d["noise"] = None
        d["lq"] = None
        d["bitrate"] = None
        d["txpower"] = itf.get("txpower_cfg") or None
        live = LIVE.get(itf["ifname"], {})
        d["up"] = bool(live.get("up"))
        d["ch_live"] = live.get("ch", "")
        if live.get("txpower") is not None:
            d["txpower"] = int(round(live["txpower"]))
        m = re.search(r"Access Point:\s*([0-9A-Fa-f:]{17})", info)
        if m:
            d["bssid"] = m.group(1).upper()
        m = re.search(r"Channel:\s*\d+\s*\(([\d.]+)\s*GHz\)", info)
        d["freq_ghz"] = m.group(1) if m else ("5" if itf["band"] == "5g" else "2.4")
        m = re.search(r"Tx-Power:\s*(\d+)\s*dBm", info)
        if m:
            d["txpower"] = int(m.group(1))
        m = re.search(r"Link Quality:\s*(\d+)/(\d+)", info)
        if m:
            d["lq"] = int(m.group(1))
            d["lq_max"] = int(m.group(2))
        m = re.search(r"Signal:\s*(-?\d+)\s*dBm", info)
        if m:
            d["signal"] = int(m.group(1))
        m = re.search(r"Noise:\s*(-?\d+)\s*dBm", info)
        if m:
            d["noise"] = int(m.group(1))
        m = re.search(r"Bit Rate:\s*([\d.]+)\s*MBit/s", info)
        if m:
            d["bitrate"] = float(m.group(1))
        if d["signal"] is not None and d["noise"] is not None:
            d["snr"] = d["signal"] - d["noise"]
        else:
            d["snr"] = None
        if not d["up"]:
            # Radio is configured but not running: iwinfo reports 0 dBm and no
            # bitrate, which would read as a live-but-silent radio.  Clear the
            # bogus values and let the UI show the state instead.
            d["signal"] = None
            d["noise"] = None
            d["lq"] = None
            d["bitrate"] = None
            d["txpower"] = None
            d["snr"] = None
            d["bssid"] = ""
        out.append(d)
    return out


def parse_rate(s):
    s = s or ""
    m = re.search(r"([\d.]+)\s*MBit/s", s)
    rate = float(m.group(1)) if m else 0.0
    if "HE-" in s or "HE " in s or "HE-MCS" in s:
        proto = "Wi‑Fi 6 (802.11ax)"
    elif "VHT" in s:
        proto = "Wi‑Fi 5 (802.11ac)"
    elif "HT" in s:
        proto = "Wi‑Fi 4 (802.11n)"
    elif "802.11a" in s:
        proto = "802.11a"
    elif "802.11b" in s:
        proto = "802.11b"
    elif "802.11g" in s:
        proto = "802.11g"
    else:
        proto = "Legacy"
    wm = re.search(r"(\d+)MHz", s)
    width = int(wm.group(1)) if wm else 0
    nm = re.search(r"NSS\s*(\d+)", s)
    nss = int(nm.group(1)) if nm else 0
    mm = re.search(r"MCS\s*(\d+)", s)
    mcs = int(mm.group(1)) if mm else 0
    return {"rate": rate, "proto": proto, "width": width, "nss": nss, "mcs": mcs}


def _station_dump(ifname):
    out = {}
    txt = sh("iw dev %s station dump 2>/dev/null" % ifname, timeout=4)
    cur = None
    for line in txt.splitlines():
        line = line.rstrip()
        if line.startswith("Station "):
            mm = re.match(r"Station\s+([0-9A-Fa-f:]{17})", line)
            if mm:
                cur = mm.group(1).upper()
                out[cur] = {"iface": ifname}
            else:
                cur = None
            continue
        if cur is None:
            continue
        kv = line.strip()
        def _rgx(pat, _s=kv, _d=0):
            _m = re.search(pat, _s)
            return toint(_m.group()) if _m else _d
        if kv.startswith("signal avg:"):
            out[cur]["signal_avg"] = _rgx(r"-?\d+")
        elif kv.startswith("signal:"):
            out[cur]["signal"] = _rgx(r"-?\d+")
        elif kv.startswith("rx bytes:"):
            out[cur]["rx_bytes"] = _rgx(r"\d+")
        elif kv.startswith("tx bytes:"):
            out[cur]["tx_bytes"] = _rgx(r"\d+")
        elif kv.startswith("rx packets:"):
            out[cur]["rx_pkts"] = _rgx(r"\d+")
        elif kv.startswith("tx packets:"):
            out[cur]["tx_pkts"] = _rgx(r"\d+")
        elif kv.startswith("inactive time:"):
            out[cur]["inactive_ms"] = _rgx(r"\d+")
        elif kv.startswith("connected time:"):
            out[cur]["connected_s"] = _rgx(r"\d+")
        elif kv.startswith("associated at:"):
            mm = re.search(r"(\d+)\s*ms", kv)
            if mm:
                out[cur]["associated_at_ms"] = int(mm.group(1))
        elif kv.startswith("tx bitrate:"):
            out[cur]["tx_rate_str"] = kv.split(":", 1)[1].strip()
        elif kv.startswith("rx bitrate:"):
            out[cur]["rx_rate_str"] = kv.split(":", 1)[1].strip()
    return out


def _assoc_list(ifname):
    out = {}
    txt = sh("iwinfo %s assoclist 2>/dev/null" % ifname, timeout=4)
    cur = None
    for line in txt.splitlines():
        m = re.match(r"([0-9A-Fa-f:]{17})\s+(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm\s*\(SNR\s*(\d+)\)", line)
        if m:
            cur = m.group(1).upper()
            out[cur] = {
                "iface": ifname, "signal": int(m.group(2)), "noise": int(m.group(3)),
                "snr": int(m.group(4)),
            }
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("RX:"):
            out[cur]["rx_rate"] = toint(re.search(r"([\d.]+)\s*MBit", s).group(1)) if re.search(r"([\d.]+)\s*MBit", s) else 0
        elif s.startswith("TX:"):
            out[cur]["tx_rate"] = toint(re.search(r"([\d.]+)\s*MBit", s).group(1)) if re.search(r"([\d.]+)\s*MBit", s) else 0
        elif s.startswith("expected throughput:"):
            _m = re.search(r"([\d.]+)", s)
            out[cur]["exp_thr"] = toint(_m.group(1)) if _m else 0
    return out


def _load_json(path, default):
    try:
        with open(path, "r", errors="replace") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else default
    except Exception:
        return default


def _save_json(path, d):
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", errors="replace") as f:
            json.dump(d, f)
        os.replace(tmp, path)
    except Exception:
        pass


def bandix_rate_update(mem, bx_by_mac, now):
    """Refresh the cached per-device rates from the Bandix byte counters.

    Bandix's own `t_rx_r` field is a coarse estimate that lags reality
    badly (measured: a device moving 200 KB/s reported as 40 B/s).  The
    authoritative instantaneous rate is the delta of the CUMULATIVE byte
    counters, which is what this computes.

    The result is cached in DEVMEM on purpose: the dashboard and the device
    table are two separate API processes, so without a shared cache they
    would each derive their own number and the SAME page would show two
    different rates for the SAME device.

    `mem` is updated in place; the caller saves it.
    """
    rates = {}
    for mac, b in bx_by_mac.items():
        s = mem.get(mac) or {}
        tot_rx = toint(b.get("t_rx_b"))
        tot_tx = toint(b.get("t_tx_b"))
        prx = toint(s.get("rx"))
        ptx = toint(s.get("tx"))
        if prx or ptx:
            if tot_rx != prx or tot_tx != ptx:
                dt = now - toint(s.get("chg_ts", now))
                if dt < 1:
                    dt = 1
                s["rate_rx"] = round(max(0, tot_rx - prx) / float(dt), 1)
                s["rate_tx"] = round(max(0, tot_tx - ptx) / float(dt), 1)
                s["chg_ts"] = now
        s["rx"] = tot_rx
        s["tx"] = tot_tx
        s["chg_ts"] = toint(s.get("chg_ts", now))
        mem[mac] = s
        rates[mac] = (float(s.get("rate_rx", 0) or 0),
                      float(s.get("rate_tx", 0) or 0))
    return rates


def _read_kv(path):
    """Read a state file whose first token is the value we care about."""
    try:
        with open(path, "r", errors="replace") as f:
            return f.read().strip()
    except Exception:
        return ""


def _domain_label(domain):
    """Return the human label of a domain using longest-suffix match.

    [2026-12-10] The label table holds roots (pvp.qq.com -> 王者荣耀) while
    DNS queries are subdomains (pvp.ingame.qq.com).  Match the full name first,
    then progressively strip the leftmost label, longest suffix wins.
    """
    if not domain or not isinstance(domain, str):
        return ""
    table = {}
    try:
        label_path = uci_raw("campus_auth.multidial.domain_labels", "") or \
            "/etc/campus-auth/domain_labels.txt"
        # User-maintained labels are read last so they override the weekly
        # subscribed table for the same key (hand edits survive CDN refresh).
        paths = [label_path, "/etc/campus-auth/domain_labels.user.txt"]
        for lp in paths:
            with open(lp, "r", errors="replace") as f:
                for line in f:
                    if line.lstrip().startswith("#"):
                        continue
                    p = line.rstrip("\n").split("\t")
                    if len(p) >= 2 and p[0] and p[1]:
                        table[p[0]] = p[1]
    except Exception:
        pass
    if not table:
        return ""
    parts = domain.split(".")
    # Rule 1: exact / parent-chain suffix (longest wins).
    for i in range(len(parts)):
        suffix = ".".join(parts[i:])
        if suffix in table:
            return table[suffix]
    # Rule 2: brand+root.  Game hosts are often <brand>.<sub>.<root>
    # (pvp.ingame.qq.com) while the table holds <brand>.<root> (pvp.qq.com).
    # Match when the table key's first label equals the query's first label
    # and the rest of the key is a suffix of the query.
    first = parts[0]
    for key, lab in table.items():
        kp = key.split(".")
        if len(kp) >= 2 and kp[0] == first:
            rest = ".".join(kp[1:])
            if domain == rest or domain.endswith("." + rest):
                return lab
    return ""


def classify_state():
    """Per-IP classification from multidial.sh state files.

    Returns {ip: {"tier":..., "egress":..., "reason":..., "detail":...,
                  "evidence":[...]}}.  Pure reads, no side effects.  Called
    once per device_list() so the UI can show WHY a device is LAT/game and
    which domain matched (never derived from ARP guesswork).
    """
    out = {}
    # egress + tier from assign.map: "<ip> <dialN> <TAG>"
    try:
        with open(os.path.join(STATE, "assign.map"), "r", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3:
                    out.setdefault(p[0], {})["egress"] = "dial" + p[1].lstrip("d")
                    out[p[0]]["tier"] = p[2]
    except Exception:
        pass
    now = int(time.time())
    # LAT evidence: lat_seen.<ip> = "<epoch> <src> <detail>"; lat_dns.<ip> =
    # "<epoch> <domain>".  lat_tier.<ip> = BIG|LIGHT.
    import glob as _glob
    for path in _glob.glob(os.path.join(STATE, "lat_seen.*")):
        ip = os.path.basename(path)[len("lat_seen."):]
        raw = _read_kv(path)
        parts = raw.split(None, 2)
        age = 0
        if parts and parts[0].isdigit():
            age = max(0, now - int(parts[0]))
        src = parts[1] if len(parts) > 1 else ""
        detail = parts[2] if len(parts) > 2 else ""
        dom = ""
        dn = _read_kv(os.path.join(STATE, "lat_dns." + ip)).split()
        if len(dn) >= 2:
            dom = dn[1]
        tier_file = _read_kv(os.path.join(STATE, "lat_tier." + ip)).strip()
        rec = out.setdefault(ip, {})
        rec["lat"] = True
        rec["lat_age"] = age
        rec["reason"] = ("手动指定" if src == "manual"
                         else "域名命中" if src == "dns"
                         else "实时流量" if src == "port" else src or "未知")
        ev = []
        if dom:
            _lab = _domain_label(dom)
            ev.append({"type": "域名", "value": dom,
                       "label": _lab} if _lab else {"type": "域名", "value": dom})
        elif detail and detail not in ("realtime-udp/tcp", "manual"):
            ev.append({"type": "依据", "value": detail})
        if src == "port":
            ev.append({"type": "依据", "value": "实时 UDP/TCP 端口特征"})
            # A port-classified LAT device may ALSO have matched a game/app
            # domain.  Surface that domain (with its real label) so the UI can
            # show which game/app the latency evidence belongs to, instead of
            # leaving the chip with just "realtime UDP/TCP" and no domain.
            _gdomains = []  # (domain, label)
            _gpath = os.path.join(STATE, "game_seen." + ip)
            _gp = _read_kv(_gpath).split(None, 3)
            if len(_gp) >= 3 and _gp[0].isdigit() and (now - int(_gp[0])) < 900:
                _gdom, _glab = _gp[2], (_gp[3] if len(_gp) > 3 else "")
                _lab = _domain_label(_gdom)
                if _lab and _lab != "游戏/平台域名":
                    _glab = _lab
                _gdomains.append((_gdom, _glab))
            # add any additional games this port-LAT device is running
            _gmpath = os.path.join(STATE, "game_seen_multi." + ip)
            try:
                with open(_gmpath, "r", errors="replace") as mf:
                    for mline in mf:
                        mp = mline.split()
                        if len(mp) < 3 or not mp[0].isdigit():
                            continue
                        if (now - int(mp[0])) >= 900:
                            continue
                        if any(mp[2] == d for d, _ in _gdomains):
                            continue
                        _gdomains.append((mp[2], _domain_label(mp[2]) or "游戏/平台域名"))
            except Exception:
                pass
            for _gdom, _glab in _gdomains:
                ev.append({"type": "关联域名", "value": _gdom,
                           "label": _glab} if _glab else
                          {"type": "关联域名", "value": _gdom})
        if tier_file:
            rec["lat_subtier"] = tier_file
        rec["evidence"] = ev
    # Game evidence: game_seen.<ip> = "<epoch> <tag> <domain> <label>"
    for path in _glob.glob(os.path.join(STATE, "game_seen.*")):
        ip = os.path.basename(path)[len("game_seen."):]
        parts = _read_kv(path).split(None, 3)
        if len(parts) < 3:
            continue
        age = max(0, now - int(parts[0])) if parts[0].isdigit() else 0
        tag = parts[1]
        dom = parts[2]
        label = parts[3] if len(parts) > 3 else ""
        rec = out.setdefault(ip, {})
        rec["game"] = True
        rec["game_age"] = age
        rec["game_kind"] = "DL" if tag == "DL" else "PLAY"
        rec["game_label"] = "游戏下载/更新" if tag == "DL" else "游戏进行中"
        # [2026-12-10] game_seen was written by an exact-only label lookup, so
        # subdomains fell back to "游戏/平台域名".  Re-resolve with longest
        # suffix match here so the UI shows the real game name.
        _lab = _domain_label(dom)
        if _lab and _lab != "游戏/平台域名":
            label = _lab
        elif not label:
            label = "游戏/平台域名"
        rec.setdefault("evidence", []).append(
            {"type": "游戏域名", "value": dom, "label": label})
        # MULTI-GAME: game_seen_multi.<ip> = one "<epoch> <tag> <domain>" per
        # line.  Surface every distinct game/app domain seen within TTL so a
        # device running several games at once shows all of them (with real
        # labels), not just the single top-ranked hit above.
        _mpath = os.path.join(STATE, "game_seen_multi." + ip)
        try:
            _seen_doms = {dom}
            with open(_mpath, "r", errors="replace") as mf:
                for mline in mf:
                    mp = mline.split()
                    if len(mp) < 3 or not mp[0].isdigit():
                        continue
                    if (now - int(mp[0])) >= 900:
                        continue
                    _mdom = mp[2]
                    if _mdom in _seen_doms:
                        continue
                    _seen_doms.add(_mdom)
                    _mlab = _domain_label(_mdom) or "游戏/平台域名"
                    rec.setdefault("evidence", []).append(
                        {"type": "游戏域名", "value": _mdom, "label": _mlab})
        except Exception:
            pass
    return out


def device_list():
    """Device list with a trustworthy connection state.

    The type of a device MUST NOT be derived from "is it in the ARP table":
    a WiFi client that disconnects disappears from the hostapd station dump
    but stays in the DHCP lease file and in the (stale) ARP table, so it used
    to be reported as "wired".  Bandix knows the truth:
      conn == "wifi"   -> associated with an AP right now
      conn == "wired"  -> connected with a cable right now
      conn == ""       -> offline (the entry is only a leftover)
      conn == "router" -> the router itself
    """
    devs = {}
    ifaces = wifi_status()
    iface_band = {i["ifname"]: i["band"] for i in ifaces}
    iface_section = {i["ifname"]: i["section"] for i in ifaces}
    deny = set()
    for i in ifaces:
        for mm in i.get("maclist", []) or []:
            if str(i.get("macfilter", "")).lower() == "deny":
                deny.add(str(mm).upper())

    # WiFi clients (hostapd station dump - the source for the radio details)
    for itf in [i["ifname"] for i in ifaces]:
        dump = _station_dump(itf)
        assoc = _assoc_list(itf)
        for mac, st in dump.items():
            d = devs.setdefault(mac, {"mac": mac})
            d.update(st)
            d["iface"] = itf
            d["assoc"] = True
            d["type"] = "wifi"
            d["band"] = iface_band.get(itf, "")
            a = assoc.get(mac, {})
            d.setdefault("signal", a.get("signal"))
            d.setdefault("noise", a.get("noise"))
            d.setdefault("snr", a.get("snr"))
            d["assoc_rx_rate"] = a.get("rx_rate")
            d["assoc_tx_rate"] = a.get("tx_rate")
            d["exp_thr"] = a.get("exp_thr")
            rxt = parse_rate(d.get("rx_rate_str", ""))
            txt = parse_rate(d.get("tx_rate_str", ""))
            d["proto"] = rxt["proto"] or txt["proto"]
            d["width"] = rxt["width"] or txt["width"]
            d["nss"] = rxt["nss"] or txt["nss"]
            d["mcs"] = rxt["mcs"] or txt["mcs"]
            d["is_blacklisted"] = mac in deny

    # ARP + DHCP leases -> ip / name
    leases = {}
    for line in rd("/tmp/dhcp.leases").splitlines():
        p = line.split()
        if len(p) >= 4:
            leases[p[1].upper()] = {"ip": p[2], "name": p[3] if p[3] != "*" else ""}
    arp = {}
    for line in rd("/proc/net/arp").splitlines():
        p = line.split()
        if len(p) >= 4 and p[0] != "IP":
            arp[p[3].upper()] = p[0]
    for mac, info in leases.items():
        d = devs.setdefault(mac, {"mac": mac})
        d.setdefault("ip", info.get("ip"))
        d.setdefault("name", info.get("name"))
    for mac, ip in arp.items():
        d = devs.setdefault(mac, {"mac": mac})
        d.setdefault("ip", ip)

    # ---- Bandix: the authoritative connection state ------------------------
    bx_devs, rank, bx_ok, bx_cnt = bandix_status()
    bx_by_mac = {}
    for _ip, b in bx_devs.items():
        _mac = str(b.get("mac", "")).upper()
        if _mac:
            bx_by_mac[_mac] = b
    # devices only Bandix knows (static IP -> no DHCP lease)
    for _mac, b in bx_by_mac.items():
        if _mac not in devs:
            d = devs.setdefault(_mac, {"mac": _mac})
            d.setdefault("ip", b.get("ip4", ""))

    mem = _load_json(DEVMEM, {})
    now = int(time.time())
    newmem = {}
    # One shared rate computation for every Bandix device.  The dashboard
    # reads the same cache, so both panels report identical numbers.
    rates = bandix_rate_update(mem, bx_by_mac, now)
    for mac, d in devs.items():
        s = mem.get(mac) or {}
        b = bx_by_mac.get(mac)
        conn = str(b.get("conn", "") or "") if b else ""
        d["conn"] = conn
        if b:
            d["uplink"] = b.get("uplink", "")
            d["last_ms"] = toint(b.get("last"))
            d["t_rx_b"] = toint(b.get("t_rx_b"))
            d["t_tx_b"] = toint(b.get("t_tx_b"))
            d["live_rx_b"] = toint(b.get("l_rx_b"))
            d["live_tx_b"] = toint(b.get("l_tx_b"))
            d["avg_rx_r"] = toint(b.get("t_rx_r"))
            d["avg_tx_r"] = toint(b.get("t_tx_r"))
            d["live_rx_r"] = toint(b.get("l_rx_r"))
            d["live_tx_r"] = toint(b.get("l_tx_r"))
            _w = toint(b.get("w_rx_b")) + toint(b.get("w_tx_b"))
            _t = d["t_rx_b"] + d["t_tx_b"]
            # how much of the lifetime traffic went through the radio - this
            # is the only hint left once a WiFi client has disconnected
            d["wifi_pct"] = round(100.0 * _w / _t, 1) if _t else 0
            if conn == "router":
                d["is_router"] = True
                newmem[mac] = s
                continue

        # ---- type + online state ------------------------------------------
        if conn == "wifi":
            d["type"] = "wifi"
            d["online"] = True
            if b.get("uplink"):
                d["iface"] = b["uplink"]
            s["type"] = "wifi"
            s["iface"] = d.get("iface", "")
            s["band"] = d.get("band", "")
        elif conn == "wired":
            d["type"] = "wired"
            d["online"] = True
            d["band"] = ""
            s["type"] = "wired"
        else:
            # offline: keep the way the device was connected the last time
            d["online"] = False
            if s.get("type") == "wifi":
                d["type"] = "wifi"
                d["iface"] = s.get("iface", "")
                d["band"] = s.get("band", "")
            elif s.get("type") == "wired":
                d["type"] = "wired"
            elif d.get("wifi_pct", 0) >= 50:
                # most of the lifetime traffic went through the radio
                d["type"] = "wifi"
            else:
                # no evidence at all - an ARP entry alone does not prove that
                # the device is a wired one, it may just be a stale entry
                d["type"] = "unknown"
            if d.get("type") != "wifi":
                d["band"] = ""
                d["iface"] = ""
        if not d.get("online") and d.get("type") == "wifi":
            # an offline WiFi client has no radio link any more, but with a
            # single AP it is still known which radio it belongs to
            d.setdefault("band", "")
            if not d.get("iface") and len(ifaces) == 1:
                d["iface"] = ifaces[0]["ifname"]

        # ---- traffic -------------------------------------------------------
        # Bandix counters are cumulative over the whole life of the device,
        # the hostapd ones restart on every re-association.
        tot_rx = toint(d.get("t_rx_b")) if b else toint(d.get("rx_bytes"))
        tot_tx = toint(d.get("t_tx_b")) if b else toint(d.get("tx_bytes"))
        d["rx_bytes"] = tot_rx
        d["tx_bytes"] = tot_tx
        # The instantaneous rate comes from the shared Bandix rate cache, so
        # the device table and the dashboard always agree.
        if b:
            rr, rt = rates.get(mac, (0.0, 0.0))
            d["rx_rate"] = rr
            d["tx_rate"] = rt
        else:
            d["rx_rate"] = round(float(s.get("rate_rx", 0) or 0), 1)
            d["tx_rate"] = round(float(s.get("rate_tx", 0) or 0), 1)
        s["rx"] = tot_rx
        s["tx"] = tot_tx
        s["chg_ts"] = toint(s.get("chg_ts", now))
        newmem[mac] = s
    _save_json(DEVMEM, newmem)

    # ---- Bandix traffic ranking (by IP) ----------------------------------
    for d in devs.values():
        r = rank.get(d.get("ip", ""), {})
        d["rank"] = toint(r.get("r"))
        d["rank_pct"] = round(float(r.get("pct", 0) or 0), 1)
        d["rank_bytes"] = toint(r.get("t_b"))
        d.setdefault("name", "")
        d.setdefault("ip", "")
        d["vendor"] = vendor_of(d.get("mac", ""), d.get("name", ""))
        if not d.get("name"):
            d["name"] = d.get("mac", "")
    # ---- classification / game & latency evidence ------------------------
    cls = classify_state()
    for d in devs.values():
        c = cls.get(d.get("ip", ""), {})
        if not c:
            continue
        d["tier"] = c.get("tier", "")
        d["egress"] = c.get("egress", "")
        if c.get("lat"):
            d["classify"] = "延迟敏感"
            d["classify_detail"] = c.get("reason", "")
            if c.get("lat_subtier"):
                d["classify_detail"] += " / " + c["lat_subtier"]
        if c.get("game"):
            d["classify"] = c.get("game_kind") == "DL" and "游戏下载" or "游戏中"
            g = c.get("game_label", "")
            if g:
                d["classify_detail"] = g
        d["evidence"] = c.get("evidence", [])
    lst = [x for x in devs.values() if not x.get("is_router")]
    # online devices first (wifi, then wired), offline at the bottom
    lst.sort(key=lambda x: (0 if x.get("online") else 1,
                            0 if x.get("type") == "wifi" else 1,
                            -(toint(x.get("rx_bytes")) + toint(x.get("tx_bytes")))))
    return {"ok": True, "ts": now,
            "ts_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
            "devices": lst, "ifaces": [{"ifname": i["ifname"], "section": i["section"],
                                        "band": i["band"], "ssid": i["ssid"]} for i in ifaces],
            "totals": {"wifi": sum(1 for x in lst if x.get("type") == "wifi"),
                       "wired": sum(1 for x in lst if x.get("type") == "wired"),
                       "online": sum(1 for x in lst if x.get("online")),
                       "offline": sum(1 for x in lst if not x.get("online")),
                       "blacklisted": sum(1 for x in lst if x.get("is_blacklisted"))}}


def router_status():
    import json as _json
    status = {
        "cpu": cpu_percent(),
        "cpu_cores": cpu_cores(),
        "mem": mem_info(),
        "load": load_avg(),
        "temps": temps(),
        "procs": top_procs(8),
        "wifis": wifi_status(),
        "uptime_s": toint(rd(os.path.join(STATE, "started")), 0),
        "ts": int(time.time()),
        "ts_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(time.time()))),
    }
    return status


def device_action():
    """Handle --mac/--iface/--act(kick|blacklist_add|blacklist_del)."""
    def arg(name):
        try:
            return sys.argv[sys.argv.index("--" + name) + 1]
        except (ValueError, IndexError):
            return ""
    mac = arg("mac").upper()
    iface = arg("iface")
    act = arg("act")
    if not re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", mac):
        return {"ok": False, "error": "非法 MAC 地址"}
    # resolve iface -> section if needed
    section = ""
    if iface:
        for itf in wifi_status():
            if itf["ifname"] == iface:
                section = itf["section"]
                break
    if act == "kick":
        if not iface:
            return {"ok": False, "error": "缺少接口参数"}
        r = sh("iw dev %s station del %s 2>&1" % (iface, mac), timeout=5)
        return {"ok": ("fail" not in r.lower()), "detail": r.strip() or "ok"}
    if act in ("blacklist_add", "blacklist_del"):
        if not section:
            return {"ok": False, "error": "找不到接口对应的 UCI 配置段"}
        if act == "blacklist_add":
            sh("uci -q add_list wireless.%s.maclist=%s" % (section, mac))
            sh("uci -q set wireless.%s.macfilter=deny" % section)
        else:
            sh("uci -q del_list wireless.%s.maclist=%s" % (section, mac))
        sh("uci commit wireless")
        sh("/sbin/wifi reload >/dev/null 2>&1", timeout=15)
        if act == "blacklist_add" and iface:
            sh("iw dev %s station del %s 2>/dev/null" % (iface, mac))
        return {"ok": True, "act": act, "mac": mac, "section": section}
    return {"ok": False, "error": "未知动作: %s" % act}


# ---------------------------------------------------------------------------
# Link aggregation (multi-path) policy configuration.
# Persisted to AGG_FILE.  NOTE: this is CONFIG ONLY -- the actual per-connection
# splitting engine is intentionally NOT wired in yet.  The UI/API stores the
# enabled flag, schedule and per-device overrides so it can be consumed later.
# ---------------------------------------------------------------------------
AGG_FILE = "/etc/campus_auth/aggregation.json"
AGG_DEFAULT = {"enabled": False, "start": "00:00", "end": "23:59",
               "days": "1111111", "rx": 0, "tx": 0, "all": False}
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def _agg_load():
    try:
        with open(AGG_FILE, "r") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            raise ValueError("bad config")
    except Exception:
        d = {}
    g = dict(AGG_DEFAULT)
    if isinstance(d.get("global"), dict):
        g.update({k: v for k, v in d["global"].items() if k in AGG_DEFAULT})
    devs = d.get("devices") if isinstance(d.get("devices"), dict) else {}
    inh = d.get("inherited") if isinstance(d.get("inherited"), dict) else {}
    return {"global": g, "devices": devs, "inherited": inh}


def _agg_save(d):
    os.makedirs(os.path.dirname(AGG_FILE), exist_ok=True)
    tmp = AGG_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, ensure_ascii=False, separators=(",", ":"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, AGG_FILE)


def _agg_rule(src):
    """Build a normalised rule dict from a JSON string argument."""
    r = dict(AGG_DEFAULT)
    if src.startswith("@"):
        try:
            with open(src[1:], "r") as f:
                src = f.read()
        except Exception:
            src = ""
    if src:
        try:
            obj = json.loads(src)
            if isinstance(obj, dict):
                for k in AGG_DEFAULT:
                    if k in obj:
                        r[k] = obj[k]
        except Exception:
            pass
    # normalise types
    for bk in ("enabled", "all"):
        r[bk] = bool(r[bk] if isinstance(r[bk], bool)
                     else str(r[bk]).lower() in ("1", "true", "on", "yes"))
    for k in ("start", "end"):
        r[k] = str(r[k])
        if not re.match(r"^\d{1,2}:\d{2}$", r[k]):
            r[k] = AGG_DEFAULT[k]
    r["days"] = str(r["days"])
    if not re.match(r"^[01]{7}$", r["days"]):
        r["days"] = AGG_DEFAULT["days"]
    for k in ("rx", "tx"):
        try:
            r[k] = max(0, int(r[k]))
        except Exception:
            r[k] = 0
    return r


def aggregation_action():
    """CRUD for link-aggregation policy. CLI args:
    --agg get
    --agg set_global --rule '<json>'
    --agg set_device --mac <mac> --rule '<json>'
    --agg set_batch --macs '<mac1,mac2,...>' --rule '<json>'
    --agg del_device --mac <mac>
    --agg set_enabled --value 0|1          (global master switch)
    """
    def arg(name):
        try:
            return sys.argv[sys.argv.index("--" + name) + 1]
        except (ValueError, IndexError):
            return ""

    op = arg("agg") or "get"
    d = _agg_load()

    if op == "get":
        return {"ok": True, **d}

    if op == "set_global":
        d["global"] = _agg_rule(arg("rule"))
        _agg_save(d)
        return {"ok": True, **d}

    if op == "set_enabled":
        d["global"]["enabled"] = arg("value").lower() in ("1", "true", "on", "yes")
        _agg_save(d)
        return {"ok": True, "enabled": d["global"]["enabled"]}

    if op in ("set_device", "set_batch"):
        rule = _agg_rule(arg("rule"))
        if op == "set_device":
            macs = [arg("mac").upper()]
        else:
            macs = [m.strip().upper() for m in arg("macs").split(",") if m.strip()]
        bad = [m for m in macs if not _MAC_RE.match(m)]
        if bad:
            return {"ok": False, "error": "非法 MAC: " + ",".join(bad)}
        for m in macs:
            d["devices"][m] = dict(rule)
        _agg_save(d)
        return {"ok": True, "updated": macs, "rule": rule}

    if op == "del_device":
        mac = arg("mac").upper()
        if not _MAC_RE.match(mac):
            return {"ok": False, "error": "非法 MAC"}
        d["devices"].pop(mac, None)
        _agg_save(d)
        return {"ok": True, "deleted": mac}

    return {"ok": False, "error": "未知聚合操作: %s" % op}


# ---------------------------------------------------------------------------
# Aggregation dataplane helpers
#
# The split engine itself is plain nftables + ip rule (see agg_apply.sh):
#   ct mark  = 1..5 (round-robin per NEW connection)
#   pkt mark = ct mark << 16  -> 0x10000..0x50000
#   ip rule fwmark 0xN0000 lookup 231..235  (priority 1101..1105)
# Fallback for unmarked traffic stays the existing per-device pin rule at 2000.
#
# This module only produces the active client list and mirrors the per-device
# rate limits into Bandix (which owns the actual shaper).  We only ever touch
# the Bandix schedule entries we created ourselves (id remembered in bx_id).
# ---------------------------------------------------------------------------
BANDIX_API = "http://127.0.0.1:8686"
AGG_TABLES = (231, 232, 233, 234, 235)


def _agg_days_list(s):
    """'1111100' (Mon..Sun) -> [1,2,3,4,5]"""
    s = str(s or "1111111")[:7].ljust(7, "1")
    return [i + 1 for i, c in enumerate(s) if c == "1"]


def _agg_mac_ip_map():
    """MAC(upper) -> IPv4 from the neighbour table plus dnsmasq leases."""
    m = {}
    try:
        raw = sh("cat /tmp/dhcp.leases 2>/dev/null", timeout=4)
        for line in raw.splitlines():
            p = line.split()
            if len(p) >= 3 and _MAC_RE.match(p[1]) and re.match(r"^\d+\.\d+\.\d+\.\d+$", p[2]):
                m[p[1].upper()] = p[2]
    except Exception:
        pass
    try:
        raw = sh("ip neigh show dev br-lan 2>/dev/null", timeout=4)
        for line in raw.splitlines():
            p = line.split()
            if len(p) >= 5 and "lladdr" in p and re.match(r"^\d+\.\d+\.\d+\.\d+$", p[0]):
                mac = p[p.index("lladdr") + 1].upper()
                if _MAC_RE.match(mac):
                    m.setdefault(mac, p[0])
    except Exception:
        pass
    return m


def agg_emit():
    """Active aggregation clients, one per line: 'ip mac rx tx'."""
    d = _agg_load()
    g = d["global"]
    if not g["enabled"]:
        return ""
    devs = d["devices"]
    ipmap = _agg_mac_ip_map()
    out = []
    for mac, rule in sorted(devs.items()):
        if not rule.get("enabled"):
            continue
        ip = ipmap.get(mac.upper())
        if not ip:
            continue
        out.append("%s %s %d %d" % (ip, mac, int(rule.get("rx") or 0),
                                    int(rule.get("tx") or 0)))
    # Global default (opt-in): every device without its own rule inherits it.
    if g.get("all"):
        for mac, ip in sorted(ipmap.items()):
            if mac in devs:
                continue
            out.append("%s %s %d %d" % (ip, mac, int(g.get("rx") or 0),
                                        int(g.get("tx") or 0)))
    return "\n".join(out) + ("\n" if out else "")


def _bandix(method, path, payload=None, timeout=6):
    """Minimal HTTP/1.1 client.

    urllib gets a hard 500 out of the Bandix listener (it dislikes some header
    it adds), while a hand-rolled request works, so keep this dumb and explicit.
    """
    import socket
    body = json.dumps(payload).encode() if payload is not None else b""
    head = ("%s %s HTTP/1.1\r\n"
            "Host: 127.0.0.1:8686\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: %d\r\n"
            "Connection: close\r\n\r\n") % (method, path, len(body))
    try:
        s = socket.create_connection(("127.0.0.1", 8686), timeout=timeout)
    except Exception as e:
        return {"status": "error", "message": str(e)}
    try:
        s.sendall(head.encode() + body)
        buf = b""
        while True:
            chunk = s.recv(8192)
            if not chunk:
                break
            buf += chunk
    except Exception as e:
        return {"status": "error", "message": str(e)}
    finally:
        try:
            s.close()
        except Exception:
            pass
    _, _, resp = buf.partition(b"\r\n\r\n")
    try:
        return json.loads(resp.decode("utf-8", "replace") or "{}")
    except Exception:
        return {"status": "error", "message": "unparsable response"}


def agg_sync_bandix():
    """Mirror per-device limits into Bandix scheduled limits (idempotent)."""
    d = _agg_load()
    want = {}
    if d["global"]["enabled"]:
        for mac, rule in d["devices"].items():
            if not rule.get("enabled"):
                continue
            rx = int(rule.get("rx") or 0)
            tx = int(rule.get("tx") or 0)
            if rx <= 0 and tx <= 0:
                continue
            spec = "%s|%s|%s|%d|%d" % (rule.get("start"), rule.get("end"),
                                       rule.get("days"), rx, tx)
            want[mac.upper()] = (rule, spec, rx, tx)

    changed = False
    for mac, rule in list(d["devices"].items()):
        bid = rule.get("bx_id")
        w = want.get(mac.upper())
        if not w:
            if bid:
                _bandix("DELETE", "/api/traffic/limits/schedule", {"id": bid})
                rule.pop("bx_id", None)
                rule.pop("bx_spec", None)
                changed = True
            continue
        r, spec, rx, tx = w
        if bid and rule.get("bx_spec") == spec:
            continue
        if bid:
            _bandix("DELETE", "/api/traffic/limits/schedule", {"id": bid})
        body = {"mac": mac.lower(),
                "time_slot": {"start": r["start"], "end": r["end"],
                              "days": _agg_days_list(r["days"])},
                "wan_rx_rate_limit": rx, "wan_tx_rate_limit": tx}
        res = _bandix("POST", "/api/traffic/limits/schedule", body)
        nid = (res.get("data") or {}).get("id") if isinstance(res.get("data"), dict) else None
        if nid:
            rule["bx_id"] = nid
            rule["bx_spec"] = spec
            changed = True
    # ---- global-default (inherited) devices -------------------------------
    inh = d.get("inherited")
    if not isinstance(inh, dict):
        inh = {}
    want_inh = {}
    g = d["global"]
    if g["enabled"] and g.get("all"):
        grx = int(g.get("rx") or 0)
        gtx = int(g.get("tx") or 0)
        if grx > 0 or gtx > 0:
            gspec = "%s|%s|%s|%d|%d" % (g.get("start"), g.get("end"),
                                        g.get("days"), grx, gtx)
            for mac in _agg_mac_ip_map():
                if mac in d["devices"]:
                    continue
                want_inh[mac] = (gspec, grx, gtx)

    for mac in list(inh.keys()):
        if mac not in want_inh:
            if inh[mac].get("bx_id"):
                _bandix("DELETE", "/api/traffic/limits/schedule",
                        {"id": inh[mac]["bx_id"]})
            inh.pop(mac, None)
            changed = True

    for mac, (gspec, grx, gtx) in want_inh.items():
        cur = inh.get(mac) or {}
        if cur.get("bx_id") and cur.get("bx_spec") == gspec:
            continue
        if cur.get("bx_id"):
            _bandix("DELETE", "/api/traffic/limits/schedule", {"id": cur["bx_id"]})
        res = _bandix("POST", "/api/traffic/limits/schedule",
                      {"mac": mac.lower(),
                       "time_slot": {"start": g["start"], "end": g["end"],
                                     "days": _agg_days_list(g["days"])},
                       "wan_rx_rate_limit": grx, "wan_tx_rate_limit": gtx})
        nid = (res.get("data") or {}).get("id") if isinstance(res.get("data"), dict) else None
        if nid:
            inh[mac] = {"bx_id": nid, "bx_spec": gspec}
            changed = True

    if inh or d.get("inherited"):
        d["inherited"] = inh
    if changed:
        _agg_save(d)
    return {"ok": True, "want": len(want), "inherited": len(want_inh),
            "changed": changed}


def _freq_to_chan(freq):
    if not freq:
        return None
    if 2412 <= freq <= 2484:
        return 1 + (freq - 2412) // 5
    if 4915 <= freq <= 4980:
        return (freq - 4915) // 5 + 183
    if 5035 <= freq <= 5980:
        return (freq - 5000) // 5
    return None


def wifi_scan(timeout=5):
    """On-demand nearby AP scan (each radio scanned once, dedup by BSSID)."""
    out = []
    seen = {}
    raw = sh("iw dev 2>/dev/null", timeout=3)
    phy_of = {}
    for m in re.finditer(r"phy#(\d+)(?:\n\s+Interface\s+(\S+))+", raw, re.S):
        phy = m.group(1)
        for itf in re.findall(r"Interface\s+(\S+)", m.group(0)):
            phy_of[itf] = phy
    scanned = set()
    for itf, phy in phy_of.items():
        if phy in scanned:
            continue
        scanned.add(phy)
        txt = sh("iw dev %s scan 2>/dev/null" % itf, timeout=timeout)
        for blk in re.split(r"(?=BSS )", txt):
            bss = re.search(r"BSS\s+([0-9A-Fa-f:]{17})", blk)
            if not bss:
                continue
            bssid = bss.group(1).upper()
            if bssid in seen:
                continue
            freq = int(re.search(r"freq:\s*(\d+)", blk).group(1)) if re.search(r"freq:\s*(\d+)", blk) else 0
            band = "5g" if freq > 5000 else ("2.4g" if freq >= 2400 and freq < 2500 else "other")
            ssid_m = re.search(r"SSID:\s*(.*)", blk)
            ssid = ssid_m.group(1).strip() if ssid_m else ""
            sig_m = re.search(r"signal:\s*(-?\d+)\.?\d*\s*dBm", blk)
            signal = int(float(sig_m.group(1))) if sig_m else None
            ch_m = re.search(r"primary channel:\s*(\d+)", blk)
            chan = int(ch_m.group(1)) if ch_m else _freq_to_chan(freq)
            enc = "open"
            if "RSN:" in blk:
                enc = "WPA2/WPA3"
            elif "WPA:" in blk:
                enc = "WPA"
            mode = ""
            if "HE capabilities" in blk or "HE:" in blk:
                mode = "Wi‑Fi 6"
            elif "VHT capabilities" in blk or "VHT:" in blk:
                mode = "Wi‑Fi 5"
            elif "HT capabilities" in blk or "HT:" in blk:
                mode = "Wi‑Fi 4"
            # Per-AP transmit power as reported by the scan ("txpower: 20.00 dBm").
            # Noise / bitrate / country are properties of the LOCAL radio, not of
            # a neighbouring AP, so they are surfaced separately as reference
            # values instead of being faked per-AP.
            tx_m = re.search(r"txpower:\s*(-?\d+(?:\.\d+)?)", blk)
            txpower = float(tx_m.group(1)) if tx_m else None
            ap = {"bssid": bssid, "ssid": ssid, "signal": signal, "channel": chan,
                  "freq": freq, "band": band, "encryption": enc, "mode": mode,
                  "txpower": txpower}
            seen[bssid] = ap
            out.append(ap)
    out.sort(key=lambda x: (x["band"] != "2.4g", -(x["signal"] or -999)))
    return {"scanned": len(scanned), "aps": out,
            "ts": int(time.time()),
            "ts_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(time.time())))}


def _parse_iv():
    """Read `--iv <ms>` (auto-refresh interval requested by the browser) and
    return the cache TTL in seconds. The TTL equals the refresh interval
    exactly (no clamp), so the router aggregation frequency is synchronized
    with the page's refresh frequency: pick 0.5s -> aggregate every 0.5s,
    pick 10s -> aggregate every 10s. `fresh=1` (立即刷新) always bypasses the
    cache regardless. iv<=0 (暂停 + manual refresh) falls back to CACHE_S so a
    manual refresh while paused does not hammer the box."""
    try:
        i = sys.argv.index("--iv") + 1
        ms = int(sys.argv[i])
    except (ValueError, IndexError):
        return CACHE_S
    if ms <= 0:
        return CACHE_S
    return ms / 1000.0


def build_dashboard():
    """Aggregate the full dashboard payload and return it as a JSON string.

    Split out of dashboard() so the resident daemon can reuse exactly the
    same aggregation code without the stdout/cache plumbing.
    """
    now = int(time.time())
    dev = net_dev()
    links = link_info()
    snat = snat_info()
    uas = ua_map()
    states = dial_state_map()
    bx, rank, bx_ok, bx_cnt = bandix_status()

    # Shared Bandix rate cache.  The dashboard and the device table are
    # separate API processes; without this shared cache each would derive
    # its own rate and the same page would show two different numbers for
    # the same device.
    _bx_by_mac = {}
    for _ip, _b in bx.items():
        _m = str(_b.get("mac", "")).upper()
        if _m:
            _bx_by_mac[_m] = _b
    _mem = _load_json(DEVMEM, {})
    _rates_by_mac = bandix_rate_update(_mem, _bx_by_mac, now)
    _save_json(DEVMEM, _mem)
    # map the rates back onto the IPs so the client list can use them
    rate_by_ip = {}
    for _ip, _b in bx.items():
        _m = str(_b.get("mac", "")).upper()
        if _m and _m in _rates_by_mac:
            rate_by_ip[_ip] = _rates_by_mac[_m]

    count_cfg = toint(uci("count", default="5"), 5)
    running = toint(rd(os.path.join(STATE, "count"), "0"), 0)
    n = max(0, min(16, running or count_cfg))

    # Per-client connection counts (bandix eBPF, collected once per tick by
    # the shell engine into conn_per_ip) and LAT tier classification. Reading
    # these two small files costs nothing; no extra ubus/conntrack scan.
    conn_by_ip = {}
    for _ln in rd(os.path.join(STATE, "conn_per_ip")).splitlines():
        _p = _ln.split()
        if len(_p) >= 2:
            conn_by_ip[_p[0]] = toint(_p[1])
    tier_by_ip = {}
    for _ln in rd(os.path.join(STATE, "tier.map")).splitlines():
        _p = _ln.split()
        if len(_p) >= 2:
            tier_by_ip[_p[0]] = _p[1]

    # client assignment
    clients = []
    for line in rd(os.path.join(STATE, "assign.map")).splitlines():
        p = line.split()
        if len(p) < 2:
            continue
        ip, dial = p[0], toint(p[1])
        tag = p[2] if len(p) > 2 else "PLAIN"
        b = bx.get(ip, {})
        r = rank.get(ip, {})
        mv = toint(rd(os.path.join(STATE, "last_move." + ip)), 0)
        # Use the shared rate cache so the dashboard and the device table
        # show the same number for the same device.
        rr, rt = rate_by_ip.get(ip, (None, None))
        if rr is None:
            rr, rt = toint(b.get("t_rx_r")), toint(b.get("t_tx_r"))
        clients.append({
            "ip": ip, "dial": dial, "tag": tag,
            "host": str(b.get("host", "") or ""), "mac": str(b.get("mac", "") or ""),
            "conn": str(b.get("conn", "") or ""), "uplink": str(b.get("uplink", "") or ""),
            "rx_rate": rr, "tx_rate": rt,
            "rx_bytes": toint(b.get("t_rx_b")), "tx_bytes": toint(b.get("t_tx_b")),
            "wan_rx_bytes": toint(b.get("w_rx_b")), "wan_tx_bytes": toint(b.get("w_tx_b")),
            "last_seen": toint(b.get("last")),
            "rank": toint(r.get("r")), "rank_pct": round(float(r.get("pct", 0) or 0), 1),
            "rank_bytes": toint(r.get("t_b")),
            "bandix": ip in bx, "ua": uas.get(ip, ""), "ua_short": ua_brief(uas.get(ip, "")),
            "ca": tag == "CA", "latency": tag == "LAT",
            "lat_tier": tier_by_ip.get(ip, "BIG" if tag == "LAT" else ""),
            "conns": conn_by_ip.get(ip, 0),
            "last_move": mv,
        })
    clients.sort(key=lambda x: (x["dial"], -(x["rx_rate"] + x["tx_rate"])))

    dials_list = list(range(1, n + 1)) if n else []
    rates, rates_rx, rates_tx, hist, phys_rates, phys_rx, phys_tx = rate_history(dev, dials_list)

    dials = []
    # Egresses that were retired (dropped from the running set after the
    # auto-scale trigger was no longer met) and the configured baseline --
    # the number of egresses the user configured, i.e. the set BEFORE any
    # auto-scaling. The engine never lets the online count drop below it.
    retired_ids = set()
    for _ln in rd(os.path.join(STATE, "retired")).splitlines():
        _ln = _ln.strip()
        if _ln.isdigit():
            retired_ids.add(int(_ln))
    baseline = toint(rd(os.path.join(STATE, "baseline")), 0) or count_cfg
    retire_mode = 1 if os.path.exists(os.path.join(STATE, "retire_flag")) else 0
    idents = ident_map()
    for i in dials_list:
        iface = "vdial%d" % i
        c = dev.get(iface, {})
        li = links.get(i, {})
        sn = snat.get(i, {})
        nd = network_device(iface)
        members = [x for x in clients if x["dial"] == i]
        # The spoofed UA belongs to the EGRESS, not to the clients attached
        # to it.  Take it from the persisted identity so it stays visible
        # even when no client is currently bound to this egress; fall back
        # to whatever the attached clients report.
        ident = idents.get(i) or {}
        ua = ident.get("ua", "")
        if not ua:
            for x in members:
                if x["ua"]:
                    ua = x["ua"]
                    break
        st = states.get(i, "UNKNOWN")
        # Uptime = how long this egress has been continuously usable. The
        # clock restarts on every DOWN -> UP transition.
        _since = toint(rd(os.path.join(STATE, "online_since.%d" % i)), 0)
        if not _since and st == "UP":
            # Old per-egress uptime file missing (e.g. an egress added before
            # add_dial started calling dial_mark_online).  Do NOT fall back to
            # engine_started: that reports a freshly added egress as having
            # been online since the engine booted hours ago, which is wrong.
            # Leave _since=0 -> uptime_s=0 -> UI shows "—" until the next
            # DOWN->UP transition stamps a real value.
            _since = 0
        _uptime = max(0, now - _since) if (_since and st == "UP") else 0
        dials.append({
            "id": i, "iface": iface,
            "ip": rd(os.path.join(STATE, "ip%d" % i)),
            "gw": rd(os.path.join(STATE, "gw%d" % i)) or uci("gateway", default=""),
            "mac": li.get("mac", ""), "oper": li.get("oper", ""),
            "table": toint(uci("table_base", default="231"), 231) + i - 1,
            "state": st, "down_count": toint(rd(os.path.join(STATE, "down_count.%d" % i)), 0),
            "retired": i in retired_ids,
            "uptime_s": _uptime, "online_since": _since,
            "link_up": nd.get("up"), "carrier": nd.get("carrier"), "mtu": nd.get("mtu", 0),
            "network_ok": bool(nd.get("present")),
            "rx_bytes": toint(c.get("rx")), "tx_bytes": toint(c.get("tx")),
            "rx_pkts": toint(c.get("rx_pkts")), "tx_pkts": toint(c.get("tx_pkts")),
            "rate": rates.get(i, 0),
            "rx_rate": rates_rx.get(i, 0),
            "tx_rate": rates_tx.get(i, 0),
            "client_rx_rate": sum(x["rx_rate"] for x in members),
            "client_tx_rate": sum(x["tx_rate"] for x in members),
            "window_rate": 0,
            "snat_packets": toint(sn.get("packets")), "snat_bytes": toint(sn.get("bytes")),
            "ua": ua, "ua_short": ua_brief(ua),
            "route": _route_for_table(toint(uci("table_base", default="231"), 231) + i - 1),
            "client_count": len(members), "clients": [x["ip"] for x in members],
            "ca_count": sum(1 for x in members if x["ca"]),
            "lat_count": sum(1 for x in members if x["latency"]),
            "lat_big": sum(1 for x in members if x["latency"] and x["lat_tier"] == "BIG"),
            "lat_light": sum(1 for x in members if x["latency"] and x["lat_tier"] == "LIGHT"),
            "conn_count": sum(x["conns"] for x in members),
        })
    rates_file = rd(os.path.join(STATE, "rates")).splitlines()
    for i, d in enumerate(dials):
        if i < len(rates_file):
            d["window_rate"] = toint(rates_file[i])

    ca_ips = [x for x in rd(os.path.join(STATE, "ca_ips")).splitlines() if x]
    log_txt = rd(LOG)
    migrations = len(re.findall(r"REBALANCE.*->", log_txt))
    started = toint(rd(os.path.join(STATE, "started")), 0)

    # ---- layer 3: the physical uplink(s) ---------------------------------
    # The vdials are macvlan CHILDREN of these interfaces, so their rx
    # counters already contain the children's traffic.  The parent therefore
    # is NOT an independent stream: it is the sum of the exits plus
    # whatever the UA3F proxy sends out with the primary address.
    phys = []
    for u in phys_ifaces():
        c = dev.get(u, {})
        phys.append({
            "iface": u,
            "rx_rate": phys_rx.get(u, 0), "tx_rate": phys_tx.get(u, 0),
            "rate": phys_rates.get(u, 0),
            "rx_bytes": toint(c.get("rx")), "tx_bytes": toint(c.get("tx")),
            "speed_mbps": link_speed_mbps(u),
        })
    phys_rx_total = sum(p["rx_rate"] for p in phys)
    phys_tx_total = sum(p["tx_rate"] for p in phys)
    dial_rx_total = sum(d["rx_rate"] for d in dials)
    dial_tx_total = sum(d["tx_rate"] for d in dials)
    # Traffic that entered on the physical NIC but did NOT travel through
    # one of the exits: this is what the UA3F proxy tunnels out with the
    # primary WAN address, plus anything the router itself originates.
    phys_residual_rx = phys_rx_total - dial_rx_total
    phys_residual_tx = phys_tx_total - dial_tx_total

    # ---- how does the UA3F proxy leave the box? --------------------------
    dial_ips = dict((d["ip"], d["id"]) for d in dials if d.get("ip"))
    uplink_ips = set()
    for u in phys_ifaces():
        for tok in _iface_addrs(u):
            uplink_ips.add(tok.split("/")[0])
    ua3f_census = ua3f_upstream_census(dial_ips, uplink_ips,
                                      uci_raw("ua3f.main.port", "1080"))

    _snap = netsnapshot()
    _wan_addrs = _snap.get("addrs", {}).get("wan") or []
    meta = {
        "enabled": toint(uci("enabled"), 0), "count": count_cfg, "running": running,
        "mode": uci("mode", default="single"), "balance": uci("balance", default="traffic"),
        "started": started, "uptime_s": max(0, now - started) if started else 0,
        "lan_subnet": _snap.get("lan_subnet", ""),
        "wan_ip": _wan_addrs[0] if _wan_addrs else "",
        "wan_mac": _snap.get("wan_mac", ""),
        "main_default": _snap.get("default_route", ""),
        "ua3f_procs": len(_ua3f_pids()),
        "ua3f_mode": uci_raw("ua3f.main.rewrite_mode", "GLOBAL"),
        "ua3f_port": uci_raw("ua3f.main.port", "1080"),
        "https_mode": uci("https_mode", default="proxy"),
        "ua3f_mitm": toint(uci_raw("ua3f.main.mitm_enabled", "0")),
        "ca_mitm": toint(uci_raw("campus_auth.mitm.enabled", "0")),
        "ca_group": toint(uci("ca_group", default="1"), 1),
        "ca_pin": toint(uci("ca_pin", default="1"), 1),
        "failover": toint(uci("failover", default="1"), 1),
        "min_hold": toint(uci("min_hold", default="1800"), 1800),
        "batch_moves": toint(uci("batch_moves", default="3"), 3),
        "pct": toint(uci("rebalance_pct", default="35"), 35),
        "cooldown": toint(uci("rebalance_cooldown", default="900"), 900),
        "probe_url": uci("probe_url", default="http://www.baidu.com/"),
        "probe_fails": toint(uci("probe_fails", default="2"), 2),
        "dhcp_identity": toint(uci("dhcp_identity", default="1"), 1),
        "mac_prefix": uci("mac_prefix", default="02:67:0b:ad:78:"),
        "baseline_count": baseline,
        "retire_mode": retire_mode,
        "retired_ids": sorted(retired_ids),
    }

    cfg = {
        "offline_fails": toint(uci("offline_fails", "recover", "2"), 2),
        "max_fails": toint(uci("max_fails", "recover", "3"), 3),
        "retry_cooldown": toint(uci("retry_cooldown", "recover", "300"), 300),
        "ban_cooldown": toint(uci("ban_cooldown", "recover", "600"), 600),
        "reauth_dials": toint(uci("reauth_dials", "recover", "1"), 1),
        "manual_pause": toint(uci("manual_pause", "recover", "0"), 0),
        "macrand_enabled": toint(uci_raw("campus_auth.macrand.enabled", "0")),
        "macrand_mode": uci_raw("campus_auth.macrand.mode", "off"),
        "degraded": toint(uci_raw("campus_auth.auth.degraded", "0")),
    }

    totals = {
        "clients": len(clients), "dials": len(dials),
        "dials_up": sum(1 for d in dials if d["state"] == "UP"),
        "dials_retired": len(retired_ids),
        "baseline": baseline,
        "retire_mode": retire_mode,
        "ca": len(ca_ips), "latency": sum(1 for x in clients if x["latency"]),
        "lat_big": sum(1 for x in clients if x["latency"] and x["lat_tier"] == "BIG"),
        "lat_light": sum(1 for x in clients if x["latency"] and x["lat_tier"] == "LIGHT"),
        "conn_total": sum(x["conns"] for x in clients),
        "conn_max": toint(uci("conn_max", default="2000"), 2000),
        # Layer 2 -- what the exits actually carried (vdialN counters).
        # rx_rate/tx_rate are the DIRECTIONAL split (not "rx + tx").  Keeping
        # tx_rate at a hard-coded 0 used to make any generic consumer think
        # the router had no upload at all.
        "rx_rate": dial_rx_total,
        "tx_rate": dial_tx_total,
        "combined_rate": dial_rx_total + dial_tx_total,
        "dial_rx_rate": dial_rx_total,
        "dial_tx_rate": dial_tx_total,
        # Layer 1 -- what the devices on the LAN side consumed (Bandix).
        "client_rx_rate": sum(x["rx_rate"] for x in clients),
        "client_tx_rate": sum(x["tx_rate"] for x in clients),
        # Layer 3 -- the physical uplink.  NOT independent of layer 2: it
        # contains the exits' traffic plus the proxy's own egress.
        "phys_rx_rate": phys_rx_total,
        "phys_tx_rate": phys_tx_total,
        "phys_residual_rx_rate": phys_residual_rx,
        "phys_residual_tx_rate": phys_residual_tx,
        "phys_speed_mbps": sum(p["speed_mbps"] for p in phys),
        "rx_bytes": sum(d["rx_bytes"] for d in dials),
        "tx_bytes": sum(d["tx_bytes"] for d in dials),
        "dial_rx_bytes": sum(d["rx_bytes"] for d in dials),
        "dial_tx_bytes": sum(d["tx_bytes"] for d in dials),
        "phys_rx_bytes": sum(p["rx_bytes"] for p in phys),
        "phys_tx_bytes": sum(p["tx_bytes"] for p in phys),
        "migrations": migrations,
        "bandix_devices": bx_cnt,
    }

    # The three layers are different MEASUREMENT POINTS, not three
    # independent streams.  Keeping them apart in the payload is what stops
    # the dashboard from showing numbers that look contradictory:
    #   layer 1  br-lan, per device      -> what the user experiences
    #   layer 2  vdialN                  -> what an exit actually carried
    #   layer 3  wan (parent of vdialN) -> the aggregate the campus sees
    # Since every vdialN is a macvlan child of wan, layer 3 >= layer 2 and
    # the difference is the proxy's own traffic.
    traffic_layers = {
        "device": {
            "label": "设备侧流量", "source": "luci.bandix 逐设备（br-lan）",
            "rx_rate": totals["client_rx_rate"], "tx_rate": totals["client_tx_rate"],
            "note": "客户端在 LAN 口实际收发；含重传与代理回程，反映用户体验",
        },
        "egress": {
            "label": "出口实际流量", "source": "/proc/net/dev vdialN 差分",
            "rx_rate": dial_rx_total, "tx_rate": dial_tx_total,
            "note": "真正经由某个多拨出口（vdialN）转发的字节",
        },
        "physical": {
            "label": "物理口总量", "source": "/proc/net/dev wan 差分",
            "rx_rate": phys_rx_total, "tx_rate": phys_tx_total,
            "note": "物理网卡收发的全部字节；wan 是各 vdialN 的 macvlan 父接口，故它包含出口流量",
        },
        "residual": {
            "label": "主 WAN 直发", "source": "物理口总量 − Σ 各出口（同一采样窗口）",
            "rx_rate": phys_residual_rx, "tx_rate": phys_residual_tx,
            "note": ("未进入任何 vdialN 的部分：路由器自身发起的连接（DNS/NTP/探测/重认证）、"
                     "仍绑定主 WAN 的 UA3F 上游连接，以及广播/组播。不能简单等同于“UA3F 代理流量”。"),
        },
        "ua3f": ua3f_census,
        "phys": phys,
    }

    # The single source of truth for the dashboard's hover explanations.
    # The UI reads these strings verbatim so the wording can never drift away
    # from the way the numbers are actually computed here.
    metric_dict = {
        "online": {
            "name": "在线出口", "kind": "count",
            "source": "dial_state + /tmp/multidial/{count,baseline,retired,retire_flag}",
            "desc": "当前处于 UP 状态的出口数，分母是「扩容前的基线」——即用户原本设置的多拨出口数量。"
                    "自动扩容会扩大出口池；负载回落到扩容触发条件以下后，掉线的出口会被「退役」："
                    "它退出运行集合、不再自动认证上线，其上的设备被迁移到其它空闲的在线出口；"
                    "在在线数量还够基线之前不会补回，一旦低于基线就缺多少补多少。",
            "formula": "在线 = count(dial_state == UP) ；基线 = baseline ；已退役 = retired 列表长度",
            "caveat": "出口 UP 只代表链路与认证正常，不代表该出口此刻有流量。退役的出口仍占一个池位，"
                      "负载再次升高时会被优先复用而不是新建。",
        },
        "uptime": {
            "name": "出口在线时长", "kind": "count",
            "source": "/tmp/multidial/online_since.<N>",
            "desc": "该出口连续保持可用的时长。健康探测判定掉线又恢复（DOWN → UP）后重新计时；"
                    "被退役的出口不计时。",
            "formula": "uptime = now − online_since.<N>（DOWN → UP 或重新认证成功时重置）",
            "caveat": "计时由健康探测驱动（每 120 秒探测一次），因此精度约为分钟级。",
        },
        "egress_conn": {
            "name": "出口连接数", "kind": "count",
            "source": "bandix eBPF /api/connection/devices → /tmp/multidial/conn_per_ip（每 tick 采一次）",
            "desc": "该出口上所有设备的 TCP+UDP 连接总数。分配新设备时，连接数已达上限的出口会被跳过；"
                    "连接数/设备数失衡时会自动把轻量设备匀到空闲出口。",
            "formula": "出口连接数 = Σ 该出口每台设备的 bandix total；软上限 = conn_max（默认 2000）",
            "caveat": "bandix 只统计 LAN 设备连接，不含路由器自身；数据来自 eBPF 零成本采集，不扫 conntrack，不会增加 CPU 负载。",
        },
        "load": {
            "name": "出口会话负载", "kind": "rate",
            "source": "/proc/net/dev vdialN 差分 ÷ 单会话容量",
            "desc": "该出口当前占用的校园网单会话带宽百分比。下行与上行分别计算，"
                    "任一方向达到阈值就会触发自动扩容。",
            "formula": "下行% = 下行速率 ÷ (单出口下行满载阈值) × 100；"
                       "上行% = 上行速率 ÷ (单出口上行满载阈值) × 100",
            "caveat": "校园网按认证会话计费，因此一个出口的下行和上行是两条独立的配额；"
                      "上行打满和下行打满同样需要新增出口。",
        },
        "clients": {
            "name": "局域网设备", "kind": "count",
            "source": "luci.bandix + DHCP 租约 + /tmp/multidial/ui_devmem.json",
            "desc": "当前被识别到的同网段客户端数量。带持久记忆，WiFi 客户端断开后不会因残留租约被误判为有线设备。",
            "caveat": "统计范围是 br-lan 所在网段；未拿到 DHCP 租约的静态地址设备可能缺失。",
        },
        "egress": {
            "name": "出口吞吐", "kind": "rate",
            "source": "/proc/net/dev  vdial1..N  5 秒窗口差分",
            "down": "校园网 → 路由器（rx）", "up": "路由器 → 校园网（tx）",
            "desc": "所有多拨出口实际转发的字节速率，是「真正走了多拨」的部分。下行与上行分别统计，互不稀释。",
            "formula": "Σ (vdialN.rx 增量) ÷ Δt ；Σ (vdialN.tx 增量) ÷ Δt",
            "caveat": "快于 5 秒的手动刷新会沿用上一个采样值，避免把计数器增量摊到过短的时间窗而虚高。",
        },
        "physical": {
            "name": "物理口吞吐", "kind": "rate",
            "source": "/proc/net/dev  wan（或 multi 模式的各 base_iface）5 秒窗口差分",
            "down": "校园网 → 路由器（rx）", "up": "路由器 → 校园网（tx）",
            "desc": "物理网卡的总收发速率。因为每个 vdialN 都是它的 macvlan 子接口，这个数天然包含所有出口流量，不是与出口并列的第三路流量。",
            "formula": "Σ (wan.rx 增量) ÷ Δt ；Σ (wan.tx 增量) ÷ Δt",
            "caveat": "它是父接口计数，永远 ≥ 出口吞吐；两者之差才是「没走多拨」的部分。",
        },
        "residual": {
            "name": "主 WAN 直发", "kind": "rate",
            "source": "物理口吞吐 − 出口吞吐（同一 5 秒采样窗口）",
            "down": "校园网 → 路由器（rx）", "up": "路由器 → 校园网（tx）",
            "desc": "在物理网卡上出现、却没有经过任何 vdialN 的流量。典型来源是路由器自身发起的连接（DNS、NTP、健康检查、重认证）、仍绑定主 WAN 地址的 UA3F 上游连接，以及广播/组播。",
            "formula": "wan.rx 速率 − Σ vdialN.rx 速率（上行同理）",
            "caveat": "父接口包含子接口，所以这个差值是有效的；但它不等于「UA3F 流量」，还混有路由器自身流量。UA3F 究竟走哪条出口，请看「UA3F 上游连接」。",
        },
        "device": {
            "name": "设备侧流量", "kind": "rate",
            "source": "luci.bandix  getStatus / getTrafficUsageRanking（br-lan）",
            "down": "路由器 → 客户端（LAN 口 rx）", "up": "客户端 → 路由器（LAN 口 tx）",
            "desc": "每台 LAN 客户端实际收发的速率之和，是用户在设备上感受到的流量。与出口侧统计点不同：一个在 LAN 口，一个在 WAN 侧出口。",
            "caveat": "含 TCP 重传与代理回程，且采样时刻与内核计数器不同步，因此不会和出口吞吐逐字节相等。",
        },
        "ua3f": {
            "name": "UA3F 上游连接", "kind": "conn",
            "source": "netstat -tnp | grep ua3f，按本地端口与本地地址分类",
            "desc": "UA3F 采用 REDIRECT 模式，每条代理连接有两段 socket：客户端接入段（本地端口 1080，走 br-lan）与真正的上游段（随机端口）。这里只统计上游段，并按其绑定的源 IP 判断落在哪个出口。",
            "formula": "上游连接 = 多拨出口 + 主 WAN + 其他；全部 socket = 上游 + 客户端接入",
            "caveat": "本地端口 1080 的 socket 是客户端接入段，绝不能算作出口。旧版本把它们计入「其他」，导致分类数量对不上。netstat 的连接状态（ESTABLISHED/SYN_SENT/CLOSE_WAIT…）一并列出，不做隐藏。",
        },
        "cumulative": {
            "name": "出口累计转发", "kind": "bytes",
            "source": "/proc/net/dev  vdial1..N  开机以来累计计数器",
            "down": "累计下行（rx）", "up": "累计上行（tx）",
            "desc": "各出口自接口创建以来转发的总字节数，分下行与上行累计，重启或重新建口后归零。",
            "formula": "Σ vdialN.rx_bytes ；Σ vdialN.tx_bytes",
            "caveat": "这是累计数，不是速率；接口重建（如扩容后重建 macvlan）会重置计数。",
        },
    }

    result = {
        "ok": True, "ts": now,
        "ts_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "meta": meta, "config": cfg, "dials": dials, "clients": clients,
        "totals": totals, "events": events(),
        "traffic_layers": traffic_layers, "metric_dict": metric_dict,
        "bandix": {"available": bx_ok, "device_count": bx_cnt,
                   "ranking_available": bool(rank), "iface": uci_raw("bandix.general.iface", "br-lan"),
                   "version": ttl_cache("bandix_ver", 300.0,
                                        lambda: sh("ubus -S call luci.bandix getVersion '{}' 2>/dev/null", 2)[:80])},
        "history": {"ts": hist.get("ts", [])[-MAX_HIST:],
                    "dials": {k: v[-MAX_HIST:] for k, v in (hist.get("dials") or {}).items()},
                    "dials_rx": {k: v[-MAX_HIST:] for k, v in (hist.get("dials_rx") or {}).items()},
                    "dials_tx": {k: v[-MAX_HIST:] for k, v in (hist.get("dials_tx") or {}).items()},
                    "phys": {k: v[-MAX_HIST:] for k, v in (hist.get("phys") or {}).items()},
                    "phys_rx": {k: v[-MAX_HIST:] for k, v in (hist.get("phys_rx") or {}).items()},
                    "phys_tx": {k: v[-MAX_HIST:] for k, v in (hist.get("phys_tx") or {}).items()}},
        "autoscale": autoscale_info(dials),
        "links": LINKS,
    }
    payload = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
    return payload


def dashboard():
    """Serve the dashboard payload, using the on-disk cache when it is fresh.

    The cache TTL follows the browser's requested refresh interval, so the
    aggregation frequency is synchronised with what the page actually shows.
    `--fresh` (the "立即刷新" button) always re-aggregates.
    """
    now = int(time.time())
    fresh = "--fresh" in sys.argv
    ttl = _parse_iv()
    if not fresh and os.path.exists(CACHE):
        try:
            age = now - int(os.path.getmtime(CACHE))
            if 0 <= age < ttl:
                with open(CACHE, "r", errors="replace") as f:
                    sys.stdout.write(f.read())
                return
        except Exception:
            pass
    payload = build_dashboard()
    _write_cache(CACHE, payload)
    sys.stdout.write(payload)


def _serve_cache(path, ttl, fresh):
    if fresh:
        return None
    try:
        if 0 <= (int(time.time()) - int(os.path.getmtime(path))) < ttl:
            with open(path, "r", errors="replace") as f:
                return f.read()
    except Exception:
        pass
    return None


def _write_cache(path, data):
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp, path)
    except Exception:
        pass


def _write_stamp(path, ts=None):
    """Write the unix timestamp of a cache file next to it.

    The LuCI controller cannot use os.stat() (it is not available in the
    CGI's Lua sandbox) and depending on nixio.fs for a single timestamp is
    more fragile than it needs to be.  So the daemon writes the timestamp
    into a tiny plain-text companion file, and the controller reads that
    with nothing but io.open().
    """
    if ts is None:
        ts = int(time.time())
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("%d\n" % ts)
        os.replace(tmp, path)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Resident collector daemon
#
# WHY THIS EXISTS
#
# The status page used to run the whole aggregation inside the CGI request.
# Every browser refresh therefore started a fresh Python interpreter
# (~180 ms) which then spawned ~40 child processes (netstat, nft, ip, ubus,
# ...) -- ~1.7 to 2.0 s per request.  With the page set to refresh every
# 0.5 s that pinned the router at ~96 % CPU, which is why the whole router
# (including https://amj73.com) became slow to reach.
#
# The daemon inverts the model:
#
#   * ONE long-lived process does the sampling, on its own fixed rhythm.
#   * It writes the result to an atomically-replaced JSON file.
#   * The LuCI endpoint just READS that file -- no fork, no interpreter
#     start-up, a couple of milliseconds at most.
#
# The sampling rhythm is deliberately independent of how often the browser
# polls.  Asking for a 0.5 s refresh therefore no longer costs more CPU:
# the daemon already refreshed the data, the browser just re-reads it.
#
# The slow collectors (bandix ubus, nft, ip) are additionally cached with
# their own TTLs inside the daemon, so even the daemon does not hammer the
# box.
# ---------------------------------------------------------------------------

DAEMON_PID = os.path.join(STATE, "api_daemon.pid")
DAEMON_LOG = "/tmp/log/campus-auth/api_daemon.log"
# The "立即刷新" button used to run the whole aggregation inside the CGI
# request, which cost ~1 s of router CPU per click.  Instead the endpoint
# drops a "kick" file and the daemon picks it up on its next tick (within
# one second), after which the endpoint serves the fresh cache.
DAEMON_KICK = os.path.join(STATE, "api_daemon.kick")


def daemon_request_refresh():
    """Ask the resident daemon to re-aggregate right now.

    Returns True when the kick was delivered.  The daemon polls for this
    file once per tick, so the refreshed data is available within one
    sampling interval.
    """
    try:
        with open(DAEMON_KICK, "w") as f:
            f.write("%d\n" % int(time.time()))
        return True
    except Exception:
        return False


def _daemon_kick_pending():
    """True when a refresh was requested but not yet served."""
    try:
        return os.path.exists(DAEMON_KICK)
    except Exception:
        return False


def _daemon_write_all(payloads):
    """Write every cached payload atomically, newest content last.

    Atomic replace (write to .tmp, then rename) means a reader can never see
    a half-written file, no matter how the timing lines up.

    Each payload also gets a companion ".stamp" file holding the unix time
    it was produced, so the LuCI controller can tell a fresh cache from a
    stale one without needing os.stat().
    """
    ts = int(time.time())
    for path, data in payloads:
        _write_cache(path, data)
        _write_stamp(path + ".stamp", ts)


def daemon_loop(interval=1.0, ttl_bandix=4.0, ttl_nft=2.0, ttl_sys=5.0,
                ttl_route=5.0, ttl_census=2.0, full_every=10):
    """Run the resident collector forever.

    ``interval``   how often the fast data is re-aggregated (seconds)
    ``full_every`` how often the expensive router/device panels are rebuilt
                   (in intervals); they are much less time-critical than the
                   egress counters, so refreshing them every ~10 s is plenty.
    """
    global TTL_BANDIX, TTL_NFT, TTL_SYS, TTL_ROUTE, TTL_CENSUS, RATE_MIN_DT
    TTL_BANDIX = ttl_bandix
    TTL_NFT = ttl_nft
    TTL_SYS = ttl_sys
    TTL_ROUTE = ttl_route
    TTL_CENSUS = ttl_census
    # Sample the byte counters at the daemon's own cadence, but never more
    # often than once a second -- sub-second windows on a busy link are
    # pure noise.
    RATE_MIN_DT = max(1.0, interval)

    try:
        with open(DAEMON_PID, "w") as f:
            f.write("%d\n" % os.getpid())
    except Exception:
        pass

    tick = 0
    last_full = -1
    while True:
        tick += 1
        t0 = time.time()
        # A "立即刷新" request bypasses the per-source TTLs for this one
        # round, so the user really sees the current state.
        kicked = _daemon_kick_pending()
        if kicked:
            _TTL_CACHE.clear()
            try:
                os.remove(DAEMON_KICK)
            except Exception:
                pass
        try:
            payloads = []

            # ---- the main dashboard payload --------------------------------
            payload = build_dashboard()
            payloads.append((CACHE, payload))

            # ---- the router / device panels -------------------------------
            # These two walk the wifi station tables and the DHCP leases, so
            # they are noticeably more expensive than the egress counters.
            # They get their own, slower rhythm.
            if kicked or last_full < 0 or (tick - last_full) >= full_every:
                last_full = tick
                try:
                    payloads.append((CACHE_ROUTER,
                                     json.dumps(router_status(),
                                                ensure_ascii=False,
                                                separators=(",", ":"))))
                except Exception:
                    pass
                try:
                    payloads.append((CACHE_DEVICES,
                                     json.dumps(device_list(),
                                                ensure_ascii=False,
                                                separators=(",", ":"))))
                except Exception:
                    pass

            _daemon_write_all(payloads)
        except Exception as exc:
            try:
                with open(DAEMON_LOG, "a") as f:
                    f.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), exc))
            except Exception:
                pass

        # Sleep for the remainder of the interval, so the cadence stays
        # stable even when the aggregation itself takes a while.
        elapsed = time.time() - t0
        nap = interval - elapsed
        if nap > 0:
            try:
                time.sleep(nap)
            except KeyboardInterrupt:
                raise
            except Exception:
                time.sleep(interval)


def daemon_main():
    """Entry point for `--mode daemon`."""
    interval = 1.0
    try:
        if "--interval" in sys.argv:
            interval = float(sys.argv[sys.argv.index("--interval") + 1])
    except (ValueError, IndexError):
        interval = 1.0
    if interval < 0.2:
        interval = 0.2

    def _f(name, default):
        try:
            if "--" + name in sys.argv:
                return float(sys.argv[sys.argv.index("--" + name) + 1])
        except (ValueError, IndexError):
            pass
        return default

    try:
        os.makedirs(STATE, exist_ok=True)
    except Exception:
        pass
    try:
        daemon_loop(interval=interval,
                    ttl_bandix=_f("ttl-bandix", 4.0),
                    ttl_nft=_f("ttl-nft", 2.0),
                    ttl_sys=_f("ttl-sys", 5.0),
                    ttl_route=_f("ttl-route", 5.0),
                    ttl_census=_f("ttl-census", 2.0),
                    full_every=int(_f("full-every", 10)))
    except KeyboardInterrupt:
        pass
    finally:
        try:
            os.remove(DAEMON_PID)
        except Exception:
            pass


def main():
    mode = ""
    if "--mode" in sys.argv:
        try:
            mode = sys.argv[sys.argv.index("--mode") + 1]
        except (ValueError, IndexError):
            mode = ""
    fresh = "--fresh" in sys.argv
    ttl = _parse_iv()

    if mode == "daemon":
        daemon_main()
        return
    if mode == "router":
        data = _serve_cache(CACHE_ROUTER, ttl, fresh)
        if data is None:
            data = json.dumps(router_status(), ensure_ascii=False, separators=(",", ":"))
            _write_cache(CACHE_ROUTER, data)
        sys.stdout.write(data)
        return
    if mode == "devices":
        data = _serve_cache(CACHE_DEVICES, ttl, fresh)
        if data is None:
            data = json.dumps(device_list(), ensure_ascii=False, separators=(",", ":"))
            _write_cache(CACHE_DEVICES, data)
        sys.stdout.write(data)
        return
    if mode == "action":
        sys.stdout.write(json.dumps(device_action(), ensure_ascii=False))
        return
    if mode == "agg":
        sys.stdout.write(json.dumps(aggregation_action(), ensure_ascii=False))
        return
    if mode == "agg_emit":
        sys.stdout.write(agg_emit())
        return
    if mode == "agg_sync":
        sys.stdout.write(json.dumps(agg_sync_bandix(), ensure_ascii=False))
        return
    if mode == "scan":
        data = _serve_cache(CACHE_SCAN, 15, fresh)
        if data is None:
            data = json.dumps(wifi_scan(), ensure_ascii=False, separators=(",", ":"))
            _write_cache(CACHE_SCAN, data)
        sys.stdout.write(data)
        return
    dashboard()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc),
                                     "ts": int(time.time())}, ensure_ascii=False))
