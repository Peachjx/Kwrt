#!/bin/sh
# ath11k driver-level forensics sampler for AX3600 (kernel 6.12.121).
#
# WHY: the EAPOL 4-way handshake storm root cause can only be pinned at the
# FIRMWARE/DATAPATH layer, not syslog. ath11k exposes HTT stats via debugfs:
#   type 8  HTT_TX_DE_EAPOL_PACKETS_STATS_TLV -> m1/m2/m3/m4_packets
#           (m1=AP sends 1/4, m2=STA's 2/4 seen by FW, m3=AP sends 3/4,
#            m4=STA's 4/4 seen by FW). If m1 rises but m2 flat => 2/4 never
#           reaches FW (RX path); if m2 rises but m3 flat => TXQ scheduling
#           stall; if m3 rises but m4 flat => final ACK/4/4 lost.
#   type 1  HTT_TX_PDEV_STATS_CMN_TLV -> seq_failed_queueing / tx_xretry /
#           mpdus_ack_failed / hw_paused / hw_flush / mpdus_seq_hw_retry
#   type 4  HTT_TX_PDEV_STATS_SCHED_PER_TXQ_TLV -> sched_cmds_pending /
#           qstats_update_pending / ring_full / cmd_post_failure
#   type 2  RX drop -> fw_ring_mpdu_drop / ring empty counters
# Plus AQL pending time per PHY and hostapd-side EAPOL syslog counters.
#
# All counters are CUMULATIVE; each line carries both absolute value and the
# delta vs the previous sample, so a burst is visible without external tooling.
#
# v2 (2026-12-16): DYNAMIC PHY discovery. The old version hardcoded phy1/phy2,
#   but after flashing the real ath11k wiphys are phy5(5G)/phy6(2.4G), and the
#   number DRIFTS whenever the watchdog restarts WiFi (phy3->4->5->6...).
#   We now discover every wiphy that has an ath11k debugfs dir at sample time,
#   emit ONE line per PHY tagged "phy=<name>", and key deltas per-PHY.
#   NOTE: writing htt_stats_type=0 is IGNORED by this ath11k build (it keeps
#   the last value), so we do NOT try to "restore 0"; we simply always pin an
#   explicit valid type immediately before each read.
#
# LOG: /overlay/log/ath11k_drv_forensics.log  (PERSISTENT across watchdog reboot)
# STATE: /tmp/ath11k_drv_state  (deltas; resets on reboot, marked BOOT)
# MODE: 'once' = one sample, 'daemon' = loop every 5s (init.d service).

LOG=/overlay/log/ath11k_drv_forensics.log
STATE=/tmp/ath11k_drv_state
STATE_NEW=/tmp/ath11k_drv_state.new
BASE=/sys/kernel/debug/ieee80211
MAXLINES=4000
INTERVAL=5
mkdir -p "$(dirname "$LOG")" "$(dirname "$STATE")"

# discover_phys(): print each wiphy name that exposes ath11k debugfs.
discover_phys() {
  local p
  for p in "$BASE"/phy*; do
    [ -d "$p/ath11k" ] || continue
    basename "$p"
  done
}

# read_htt <phy> <type>: pin explicit type (0 is ignored by this build) then cat.
read_htt() {
  local hs="$BASE/$1/ath11k/htt_stats"
  local tt="$BASE/$1/ath11k/htt_stats_type"
  echo "$2" > "$tt" 2>/dev/null
  cat "$hs" 2>/dev/null
}

# extract integer field from a stats blob (format: "key = value")
gv() { echo "$1" | awk -v k="$2" '$1==k {print $3; exit}'; }
# sum all occurrences of a field (type4 has per-txq repeats)
gvs() { echo "$1" | awk -v k="$2" '$1==k {s+=$3} END{print s+0}'; }

sample_phy() {
  local phy="$1" up ts boot=""
  up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
  ts=$(date '+%m-%d %H:%M:%S')

  local prev_up
  prev_up=$(awk -F= '/^up=/{print $2}' "$STATE" 2>/dev/null)
  case "$prev_up" in ''|*[!0-9]*) prev_up=0 ;; esac
  [ "$up" -lt "$prev_up" ] && boot="BOOT(prev_up=$prev_up)"

  # --- read all four stats types for THIS phy ---
  local T8 T1 T4 T2
  T8=$(read_htt "$phy" 8)
  T1=$(read_htt "$phy" 1)
  T4=$(read_htt "$phy" 4)
  T2=$(read_htt "$phy" 2)

  # EAPOL handshake (type 8)
  local m1 m2 m3 m4 g1 g2 tcl2fw
  m1=$(gv "$T8" m1_packets);   m2=$(gv "$T8" m2_packets)
  m3=$(gv "$T8" m3_packets);   m4=$(gv "$T8" m4_packets)
  g1=$(gv "$T8" g1_packets);   g2=$(gv "$T8" g2_packets)
  tcl2fw=$(gv "$T8" tcl2fw_entry_count)

  # TX failure chain (type 1)
  local hwq hwreap hwpause hwflush xretry ackfail seqfail seqretry swflush coexab
  hwq=$(gv "$T1" hw_queued);       hwreap=$(gv "$T1" hw_reaped)
  hwpause=$(gv "$T1" hw_paused);   hwflush=$(gv "$T1" hw_flush)
  xretry=$(gv "$T1" tx_xretry);    ackfail=$(gv "$T1" mpdus_ack_failed)
  seqfail=$(gv "$T1" seq_failed_queueing)
  seqretry=$(gv "$T1" mpdus_seq_hw_retry)
  swflush=$(gv "$T1" mpdus_sw_flush)
  coexab=$(gv "$T1" coex_abort_mpdu_cnt)

  # TXQ scheduler (type 4, sum across txq)
  local spend qpend ringfull cmdpostfail tqmfull tqmsched notify sidereg
  spend=$(gvs "$T4" sched_cmds_pending)
  qpend=$(gvs "$T4" qstats_update_pending)
  ringfull=$(gvs "$T4" sched_2_tac_ring_full)
  cmdpostfail=$(gvs "$T4" sched_cmd_post_failure)
  tqmfull=$(gvs "$T4" num_tqm_cmdq_full)
  tqmsched=$(gvs "$T4" num_tqm_sched_algo_trigger)
  notify=$(gvs "$T4" notify_sched)
  sidereg=$(gvs "$T4" num_tid_register)

  # RX drop (type 2)
  local rxdrop mpduerr
  rxdrop=$(gv "$T2" fw_ring_mpdu_drop)
  mpduerr=$(gv "$T2" mpdu_cnt_fcs_err)

  # AQL pending for THIS phy
  local aql
  aql=$(awk '/^total / {print $2}' "$BASE/$phy/aql_pending" 2>/dev/null)

  # hostapd-side EAPOL counters (global; same value on each PHY line)
  local assoc done4
  assoc=$(logread 2>/dev/null | grep -c 'associated (aid')
  done4=$(logread 2>/dev/null | grep -c 'EAPOL-4WAY-HS-COMPLETED')

  # Currently associated stations on this phy's AP netdev
  local netdev="${phy}-ap0" sta
  sta=$(iwinfo "$netdev" assoclist 2>/dev/null | grep -c dBm)

  # --- deltas vs previous sample (keyed per-phy) ---
  local keys="m1 m2 m3 m4 xretry ackfail seqfail seqretry swflush coexab spend qpend ringfull cmdpostfail tqmsched rxdrop mpduerr assoc done4"
  local pk pv cur delta pairline=""
  for pk in $keys; do
    pv=$(awk -F= -v k="${phy}_$pk" '$1==k {print $2}' "$STATE" 2>/dev/null)
    case "$pv" in ''|*[!0-9-]*) pv=0 ;; esac
    eval cur=\$$pk
    case "$cur" in ''|*[!0-9-]*) cur=0 ;; esac
    delta=$((cur - pv)); [ "$delta" -lt 0 ] && delta=0
    pairline="$pairline $pk=$cur/$delta"
    printf '%s=%s\n' "${phy}_$pk" "$cur" >> "$STATE_NEW"
  done

  # --- write ONE line per PHY ---
  printf '%s up=%ss%s phy=%s%s g1=%s g2=%s tcl2fw=%s hwq=%s reap=%s pause=%s flush=%s swflush=%s coexab=%s tqmfull=%s notify=%s sreg=%s aql=%s sta=%s assoc=%s done4=%s\n' \
    "$ts" "$up" "$boot" "$phy" "$pairline" \
    "$g1" "$g2" "$tcl2fw" "$hwq" "$hwreap" "$hwpause" "$hwflush" \
    "$swflush" "$coexab" "$tqmfull" "$notify" "$sidereg" "$aql" "$sta" "$assoc" "$done4" >> "$LOG"
}

sample_once() {
  local up
  up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
  : > "$STATE_NEW"
  printf 'up=%s\n' "$up" >> "$STATE_NEW"
  local phys
  phys=$(discover_phys)
  if [ -z "$phys" ]; then
    printf '%s NO_ATH11K_PHY_FOUND\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG"
  else
    local p
    for p in $phys; do sample_phy "$p"; done
  fi
  mv "$STATE_NEW" "$STATE" 2>/dev/null

  local lc
  lc=$(wc -l < "$LOG" 2>/dev/null || echo 0)
  case "$lc" in ''|*[!0-9]*) lc=0 ;; esac
  if [ "$lc" -gt "$MAXLINES" ]; then
    tail -n "$((MAXLINES - 400))" "$LOG" > "$LOG.rot" && mv "$LOG.rot" "$LOG"
  fi
}

case "$1" in
  daemon)
    echo "ath11k_drv_forensics v2 daemon start interval=${INTERVAL}s" >> "$LOG"
    while true; do sample_once; sleep "$INTERVAL"; done
    ;;
  once|"")
    sample_once
    ;;
  *)
    echo "usage: $0 [once|daemon]" >&2
    exit 1
    ;;
esac
