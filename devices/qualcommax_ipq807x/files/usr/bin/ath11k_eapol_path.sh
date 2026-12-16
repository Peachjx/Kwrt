#!/bin/sh
# EAPOL control-port path forensics (hostapd -> cfg80211 -> ath11k -> firmware)
# v2: fixed trace field format. Kernel prints "proto: 0x888e" (colon),
#     "netdev:phy7-ap0(25)", and a bare dest MAC — NOT "proto=.../name=/dest=".
# Independent ftrace instance; 5s windows. Answers: on storm, does hostapd's
# "sending 1/4" reach cfg80211 (rdev_tx_control_port), does STA's 2/4 come back
# (cfg80211_rx_control_port), and do mgmt frames get ACKed.
# Three-way split:
#   syslog sending1/4 up + txcp=0  -> hostapd failed to hand frame to kernel
#   txcp up + rxcp=0               -> 1/4 delivered but STA 2/4 never reached driver
#   txcp up + rxcp up + done4=0    -> handshake frames OK, breaks above driver

BASE=/sys/kernel/debug/tracing/instances/eapolcap
OUT=/overlay/log/ath11k_eapol_path.log
mkdir -p "$(dirname "$OUT")"
[ -d "$BASE" ] || mkdir -p "$BASE" 2>/dev/null

setup() {
  [ -w "$BASE/tracing_on" ] || return 1
  echo 0 > "$BASE/tracing_on" 2>/dev/null
  > "$BASE/trace" 2>/dev/null
  for ev in cfg80211/rdev_tx_control_port cfg80211/cfg80211_rx_control_port \
            cfg80211/cfg80211_mgmt_tx_status cfg80211/cfg80211_tx_mgmt_expired; do
    echo 1 > "$BASE/events/$ev/enable" 2>/dev/null
  done
  echo 1 > "$BASE/tracing_on"
  return 0
}

setup || { echo "$(date '+%F %T') SETUP_FAILED (tracefs not writable)" >> "$OUT"; exit 1; }

while :; do
  sleep 5
  echo 0 > "$BASE/tracing_on" 2>/dev/null
  SNAP=$(cat "$BASE/trace" 2>/dev/null)
  > "$BASE/trace" 2>/dev/null
  echo 1 > "$BASE/tracing_on" 2>/dev/null

  # counts by event (match the event name as printed in trace)
  txcp=$(printf '%s\n' "$SNAP" | awk '/rdev_tx_control_port:/{c++} END{print c+0}')
  rxcp=$(printf '%s\n' "$SNAP" | awk '/cfg80211_rx_control_port:/{c++} END{print c+0}')
  mgok=$(printf '%s\n' "$SNAP" | awk '/mgmt_tx_status:.*ack=1/{c++} END{print c+0}')
  mgno=$(printf '%s\n' "$SNAP" | awk '/mgmt_tx_status:.*ack=0/{c++} END{print c+0}')
  txexp=$(printf '%s\n' "$SNAP" | awk '/tx_mgmt_expired:/{c++} END{print c+0}')

  # EAPOL (proto: 0x888e) subset
  txep=$(printf '%s\n' "$SNAP" | awk '/rdev_tx_control_port:/ && /proto: 0x888e/{c++} END{print c+0}')
  rxep=$(printf '%s\n' "$SNAP" | awk '/cfg80211_rx_control_port:/ && /proto: 0x888e/{c++} END{print c+0}')
  # which netdev emitted/received the EAPOL (detect stale netdev / wrong BSS)
  txif=$(printf '%s\n' "$SNAP" | awk '/rdev_tx_control_port:/ && /proto: 0x888e/{for(i=1;i<=NF;i++)if($i~/^netdev:/){print $i;break}}' | sort | uniq -c | tr '\n' ',')
  rxif=$(printf '%s\n' "$SNAP" | awk '/cfg80211_rx_control_port:/ && /proto: 0x888e/{for(i=1;i<=NF;i++)if($i~/^netdev:/){print $i;break}}' | sort | uniq -c | tr '\n' ',')
  # dest MACs of EAPOL 1/4/3/4 TX (bare 17-char MAC printed after netdev)
  txdest=$(printf '%s\n' "$SNAP" | awk '/rdev_tx_control_port:/ && /proto: 0x888e/{for(i=1;i<=NF;i++)if(length($i)==17 && $i~/^[0-9a-f][0-9a-f]:/){print $i;break}}' | sort | uniq -c | sort -rn | head -3 | tr '\n' ',')

  echo "$(date '+%F %T') txcp=$txcp txep=$txep rxcp=$rxcp rxep=$rxep mg_ack=$mgok mg_noack=$mgno tx_expired=$txexp txif=[$txif] rxif=[$rxif] txdest=[$txdest]" >> "$OUT"
  # keep log bounded (~4000 lines)
  lines=$(wc -l < "$OUT" 2>/dev/null || echo 0)
  if [ "$lines" -gt 4000 ]; then tail -2000 "$OUT" > "$OUT.tmp" && mv "$OUT.tmp" "$OUT"; fi
done
