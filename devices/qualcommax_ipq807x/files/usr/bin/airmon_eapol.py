#!/usr/bin/env python3
"""802.11 monitor-mode EAPOL-Key sniffer (no tcpdump/tshark on device).

Captures raw 802.11 frames via AF_PACKET on a monitor interface, parses
radiotap + MAC header + LLC/SNAP + EAPOL-Key, and logs each EAPOL-Key frame
with direction (AP->STA / STA->AP) and handshake message type (1/4..4/4).

Goal: prove whether the client's 2/4 is ever transmitted over the air.
  - air has 2/4 but cfg80211_rx_control_port=0  -> driver/MAC drops uplink
  - air has NO 2/4                              -> client never sent it
"""
import socket
import struct
import sys
import time

IFACE = sys.argv[1] if len(sys.argv) > 1 else "wlanmon0"
LOG = sys.argv[2] if len(sys.argv) > 2 else "/overlay/log/airmon_eapol.log"

ETH_P_ALL = 0x0003
# EAPOL ethertype in SNAP = 0x888e
SNAP_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"


def mac(b):
    return ":".join("%02x" % x for x in b)


def eapol_key_info(payload):
    """Return (msg_label, key_info) if this is an EAPOL-Key frame.

    payload starts at the EAPOL header (LLC/SNAP ethertype already stripped):
      version(1) type(1) length(2) descriptor(1) key_info(2) ...
    """
    if len(payload) < 10:
        return None, 0
    version, etype2 = payload[0], payload[1]
    if version != 2 or etype2 != 3:  # EAPOL v2, EAPOL-Key
        return None, 0
    desc = payload[4]
    if desc not in (1, 2, 3):
        return None, 0
    key_info = struct.unpack_from(">H", payload, 5)[0]
    ack = bool(key_info & 0x0800)
    install = bool(key_info & 0x0400)
    mic = bool(key_info & 0x0100)
    pairwise = bool(key_info & 0x0008)  # bit3: 1=pairwise(4-way HS), 0=group key
    if not pairwise:
        # Group/GTK rekey: msg1 (Ack) / msg2 (MIC) — never confuse with 2/4
        msg = "grp1" if ack else "grp2"
    elif ack and not install:
        msg = "1/4"
    elif (not ack) and mic and (not install):
        msg = "2/4"
    elif ack and install:
        msg = "3/4"
    elif (not ack) and install and mic:
        msg = "4/4"
    else:
        msg = "key?"
    return msg, key_info


def parse_frame(pkt):
    """Return (msg, src, dst, to_ds, from_ds, subtype) for EAPOL-Key data frames."""
    if len(pkt) < 8:
        return None
    # radiotap: version(1) pad(1) len(2 LE)
    rt_len = struct.unpack_from("<H", pkt, 2)[0]
    if rt_len < 8 or rt_len > len(pkt):
        return None
    off = rt_len
    if len(pkt) < off + 24:
        return None
    fc = struct.unpack_from("<H", pkt, off)[0]
    ftype = (fc >> 2) & 0x3
    subtype = (fc >> 4) & 0xF
    if ftype != 2:  # data only
        return None
    to_ds = bool(fc & 0x0100)
    from_ds = bool(fc & 0x0200)
    addr1 = pkt[off + 4:off + 10]   # receiver
    addr2 = pkt[off + 10:off + 16]  # transmitter
    addr3 = pkt[off + 16:off + 22]  # BSSID / other
    hdr = 24
    if to_ds and from_ds:
        hdr = 30
    # QoS data
    if subtype & 0x08:
        hdr += 2
    p = off + hdr
    if len(pkt) < p + 8:
        return None
    # skip optional 802.11n HT control (order bit)
    if fc & 0x8000:
        p += 4
    # LLC/SNAP
    if len(pkt) >= p + 8 and pkt[p:p + 8] == SNAP_EAPOL:
        # LLC/SNAP carries the 0x888e ethertype; strip it, EAPOL header follows
        payload = pkt[p + 8:]
    elif len(pkt) >= p + 2 and struct.unpack_from(">H", pkt, p)[0] == 0x888E:
        # raw ethertype without SNAP: strip the 2-byte ethertype too
        payload = pkt[p + 2:]
    else:
        return None
    msg, ki = eapol_key_info(payload)
    if msg is None:
        return None
    return msg, mac(addr2), mac(addr1), to_ds, from_ds, subtype, ki, mac(addr3)


def main():
    with open(LOG, "a", buffering=1) as f:
        f.write("%s START iface=%s\n" % (time.strftime("%F %T"), IFACE))
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            s.bind((IFACE, 0))
            # enlarge rx buffer to reduce drops
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except Exception as e:
            f.write("%s BIND_FAIL %r\n" % (time.strftime("%F %T"), e))
            return 1
        counts = {}
        total = 0
        last_stat = time.time()
        f.write("%s READY\n" % time.strftime("%F %T"))
        while True:
            try:
                pkt = s.recv(8192)
            except Exception as e:
                f.write("%s RECV_ERR %r\n" % (time.strftime("%F %T"), e))
                continue
            total += 1
            r = parse_frame(pkt)
            if not r:
                # periodic stat line every 10s so we know it is alive
                now = time.time()
                if now - last_stat >= 10:
                    f.write("%s STAT total_frames=%d %s\n" % (
                        time.strftime("%F %T"), total, dict(counts)))
                    last_stat = now
                continue
            msg, src, dst, to_ds, from_ds, subtype, ki, addr3 = r
            direction = "STA->AP" if to_ds else ("AP->STA" if from_ds else "?")
            counts["%s_%s" % (msg, direction)] = counts.get("%s_%s" % (msg, direction), 0) + 1
            f.write("%s.%03d %s ta=%s ra=%s a3=%s tods=%d fromds=%d sub=%d ki=0x%04x\n" % (
                time.strftime("%F %T"), (time.time() % 1) * 1000,
                msg, src, dst, addr3, to_ds, from_ds, subtype, ki))
        return 0


if __name__ == "__main__":
    sys.exit(main())
