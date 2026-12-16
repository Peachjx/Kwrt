#!/bin/sh
# ath11k ftrace event-window capture (companion to ath11k_drv_forensics.sh).
# Uses a DEDICATED ftrace instance so it never disturbs the main tracing buffer
# or the CONFIRMED dump. Counts low-volume mac80211 driver events per sample
# window, then clears the buffer. These are the SMOKING-GUN events for the
# EAPOL 4-way-handshake soft-lockup:
#   stop_queue  reason/refcount : TX queue stopped; refcount climbing and never
#                                 waking => the STA's EAPOL 1/4/3/4 frames are
#                                 stuck in a stopped queue (TX backlog).
#   wake_queue  reason/refcount : matching wake; a stop/wake imbalance means a
#                                 permanently stopped queue.
#   drv_flush_sta                : driver flushing a STA mid-handshake.
#   drv_sta_state old->new       : 3(NOT_AUTH)->4(AUTH)->2(ASSOC) transitions;
#                                 repeated 2->3 or 3->2 = assoc bounce storm.
#
# LOG: /overlay/log/ath11k_ftrace_capture.log (PERSISTENT)
# MODE: 'once' (single window) | 'daemon' (loop every INTERVAL).
# Non-invasive: tracepoints are cheap nop->jump; instance isolated from main.

FT=/sys/kernel/debug/tracing/instances/ath11kfx
LOG=/overlay/log/ath11k_ftrace_capture.log
INTERVAL=5
MAXLINES=3000
mkdir -p "$(dirname "$LOG")"

init_ftrace() {
  [ -d "$FT" ] || mkdir -p "$FT" 2>/dev/null || return 1
  echo 64 > "$FT/buffer_size_kb" 2>/dev/null
  for ev in stop_queue wake_queue drv_flush_sta drv_sta_state; do
    echo 1 > "$FT/events/mac80211/$ev/enable" 2>/dev/null
  done
}

count_lines() { # $1 = grep pattern -> int
  grep -c "$1" "$FT/trace" 2>/dev/null || echo 0
}

capture_once() {
  [ -d "$FT" ] || init_ftrace || return 1
  local ts up
  ts=$(date '+%m-%d %H:%M:%S')
  up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)

  # snapshot the window buffer
  local SNAP=/tmp/ath11kfx_snap
  cat "$FT/trace" > "$SNAP" 2>/dev/null
  : > "$FT/trace" 2>/dev/null   # clear window (ftrace supports write-to-clear)

  # grep -c always prints a count (0 if none) but exits 1 on no-match, so the
  # old "|| echo 0" produced "0\n0" and split each sample across lines. Use
  # awk END{print c+0} instead -> always exactly one integer.
  local sq wq flush sts
  sq=$(awk '/mac80211:stop_queue:/{c++} END{print c+0}' "$SNAP" 2>/dev/null)
  wq=$(awk '/mac80211:wake_queue:/{c++} END{print c+0}' "$SNAP" 2>/dev/null)
  flush=$(awk '/mac80211:drv_flush_sta:/{c++} END{print c+0}' "$SNAP" 2>/dev/null)
  sts=$(awk '/mac80211:drv_sta_state:/{c++} END{print c+0}' "$SNAP" 2>/dev/null)

  # reason histogram for stop/wake (top reasons + counts)
  local sqr wqr
  sqr=$(grep 'mac80211:stop_queue:' "$SNAP" 2>/dev/null | sed -n 's/.*reason:\([0-9]*\).*/\1/p' | sort -n | uniq -c | sort -rn | head -6 | tr '\n' ',' | sed 's/,$//')
  wqr=$(grep 'mac80211:wake_queue:' "$SNAP" 2>/dev/null | sed -n 's/.*reason:\([0-9]*\).*/\1/p' | sort -n | uniq -c | sort -rn | head -6 | tr '\n' ',' | sed 's/,$//')

  # max refcount seen on stop_queue in this window (climbing refcount = stuck)
  local sqmax
  sqmax=$(grep 'mac80211:stop_queue:' "$SNAP" 2>/dev/null | sed -n 's/.*refcount: *\([0-9-]*\).*/\1/p' | sort -rn | head -1)
  [ -z "$sqmax" ] && sqmax=0

  # sta_state transition histogram (old->new), top 8
  local stst
  stst=$(grep 'mac80211:drv_sta_state:' "$SNAP" 2>/dev/null | sed -n 's/.*state: *\([0-9]*->[0-9]*\).*/\1/p' | sort | uniq -c | sort -rn | head -8 | tr '\n' ',' | sed 's/,$//')

  printf '%s up=%ss sq=%s wq=%s flush=%s sts=%s sqrefmax=%s sqr[%s] wqr[%s] stst[%s]\n' \
    "$ts" "$up" "$sq" "$wq" "$flush" "$sts" "$sqmax" "$sqr" "$wqr" "$stst" >> "$LOG"

  rm -f "$SNAP"
  local lc
  lc=$(wc -l < "$LOG" 2>/dev/null || echo 0)
  case "$lc" in ''|*[!0-9]*) lc=0 ;; esac
  [ "$lc" -gt "$MAXLINES" ] && { tail -n "$((MAXLINES - 400))" "$LOG" > "$LOG.rot" && mv "$LOG.rot" "$LOG"; }
}

case "$1" in
  daemon)
    init_ftrace || exit 1
    echo "ath11k_ftrace daemon start interval=${INTERVAL}s" >> "$LOG"
    while true; do capture_once; sleep "$INTERVAL"; done
    ;;
  once|"")
    capture_once
    ;;
  *) echo "usage: $0 [once|daemon]" >&2; exit 1 ;;
esac
