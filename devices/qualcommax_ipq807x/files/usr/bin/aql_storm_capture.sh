#!/bin/ash
# AQL storm high-frequency sampler (busybox ash compatible).
# Samples every 2s: AQL pending per AC, TCL ring-full, EAPOL timeout rate, stations.
# Ring buffer keeps last ~90 samples. Trigger on EAPOL burst or aql_pending spike,
# then dump ring + full AQL/DP snapshot + 60s post-sampling to persistent log.
# Does NOT reset WiFi - only captures evidence (watchdog owns recovery).

RING=/tmp/aql_storm_ring.log
CAP=/overlay/log/aql_storm_capture.log
INTERVAL=2
TRIG_EAPOL=6
TRIG_AQL=20000
COOLDOWN=300
RING_KEEP=90

mkdir -p /overlay/log

ts() { date '+%Y-%m-%d %H:%M:%S'; }

eapol_count() { logread 2>/dev/null | grep -c 'EAPOL-Key timeout' | head -1; }

aql_total() {
    cat /sys/kernel/debug/ieee80211/$1/aql_pending 2>/dev/null | awk '/^total/{print $2+0; exit}'
}

tcl_ringfull() {
    cat /sys/kernel/debug/ath11k/ahb-c000000.wifi/soc_dp_stats 2>/dev/null | \
      awk '/TCL Ring Full Failures/{f=1;next} f&&/^ring[0-9]+:/{s+=$3} END{print s+0}'
}

sta_count() {
    iw dev 2>/dev/null | grep Interface | awk '{print $2}' | while read i; do
        iw dev "$i" station 2>/dev/null | grep -c Station
    done | awk '{s+=$1} END{print s+0}'
}

sample_line() {  # $1=ts $2=ep $3=delta $4=a3 $5=a4 $6=rf $7=st
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$6" "$7"
}

snapshot() {
    local tag="$1"
    {
        echo "=== SNAPSHOT $tag @ $(ts) ==="
        echo "--- uptime / boot_id ---"; uptime; cat /proc/sys/kernel/random/boot_id
        echo "--- eapol timeout total ---"; eapol_count
        echo "--- storm MACs log ---"; cat /overlay/log/ath11k_storm_macs.log 2>/dev/null
        echo "--- probe tail (5) ---"; tail -5 /overlay/log/ath11k_probe.log 2>/dev/null
        echo "--- hostapd events (30) ---"
        logread 2>/dev/null | grep -iE 'EAPOL-Key timeout|4-Way Handshake|associated|deauthenticating|EAPOL-4WAY-HS-COMPLETED' | tail -30
        for phy in phy3 phy4; do
            [ -d /sys/kernel/debug/ieee80211/$phy ] || continue
            echo "=== PHY $phy ==="
            printf 'aql_enable='; cat /sys/kernel/debug/ieee80211/$phy/aql_enable 2>/dev/null
            printf 'airtime_flags='; cat /sys/kernel/debug/ieee80211/$phy/airtime_flags 2>/dev/null | tr '\n' ' '; echo
            printf 'aql_threshold='; cat /sys/kernel/debug/ieee80211/$phy/aql_threshold 2>/dev/null
            echo "--- aql_txq_limit ---"; cat /sys/kernel/debug/ieee80211/$phy/aql_txq_limit 2>/dev/null
            echo "--- aql_pending ---"; cat /sys/kernel/debug/ieee80211/$phy/aql_pending 2>/dev/null
            echo "--- phy aqm ---"; cat /sys/kernel/debug/ieee80211/$phy/aqm 2>/dev/null
            for d in /sys/kernel/debug/ieee80211/$phy/netdev:*/stations/*; do
                [ -d "$d" ] || continue
                echo "--- STA $(basename $d) ---"
                printf 'aql: '; cat "$d/aql" 2>/dev/null | tr '\n' ' '; echo
                printf 'airtime: '; cat "$d/airtime" 2>/dev/null | tr '\n' ' '; echo
                printf 'aqm: '; cat "$d/aqm" 2>/dev/null | tr '\n' ' '; echo
                printf 'buffered_tids: '; cat "$d/driver_buffered_tids" 2>/dev/null | tr '\n' ' '; echo
            done
        done
        echo "=== ath11k soc_dp_stats ==="
        cat /sys/kernel/debug/ath11k/ahb-c000000.wifi/soc_dp_stats 2>/dev/null
        echo "=== ath11k ext_tx_stats mac0/mac1 ==="
        cat /sys/kernel/debug/ath11k/ahb-c000000.wifi/mac0/ext_tx_stats 2>/dev/null
        cat /sys/kernel/debug/ath11k/ahb-c000000.wifi/mac1/ext_tx_stats 2>/dev/null
        echo "=== TX flush / pending dmesg ==="
        dmesg 2>/dev/null | grep -iE 'failed to flush transmit queue|data pkts pending|tx queue.*pending' | tail -15
        echo "=== oom/mem ==="
        dmesg 2>/dev/null | grep -iE 'out of memory|oom-kill|killed process' | tail -10
        free -m 2>/dev/null | head -3
        echo "=== END SNAPSHOT $tag ==="
    } >> "$CAP" 2>/dev/null
}

last_cap=0
prev_eapol=$(eapol_count)

printf '%s CAPTURE DAEMON START interval=%ss trig_eapol=%s trig_aql=%sus\n' \
    "$(ts)" "$INTERVAL" "$TRIG_EAPOL" "$TRIG_AQL" >> "$CAP"

while :; do
    now=$(date +%s)
    ts_s=$(ts)
    ep=$(eapol_count)
    ep_delta=$((ep - prev_eapol)); [ "$ep_delta" -lt 0 ] && ep_delta=0
    a3=$(aql_total phy3); a4=$(aql_total phy4)
    rf=$(tcl_ringfull); st=$(sta_count)

    sample_line "$ts_s" "$ep" "$ep_delta" "$a3" "$a4" "$rf" "$st" >> "$RING"

    aql_max=$a3
    [ "$a4" -gt "$aql_max" ] 2>/dev/null && aql_max=$a4
    [ -z "$aql_max" ] && aql_max=0

    triggered=0; reason=""
    [ "$ep_delta" -ge "$TRIG_EAPOL" ] 2>/dev/null && { triggered=1; reason="EAPOL_BURST delta=$ep_delta"; }
    [ "$aql_max" -gt "$TRIG_AQL" ] 2>/dev/null && { triggered=1; reason="AQL_PENDING max=$aql_max us"; }

    if [ "$triggered" = "1" ] && [ $((now - last_cap)) -ge "$COOLDOWN" ]; then
        last_cap=$now
        {
            echo ""
            echo "############ TRIGGER $(ts) reason=[$reason] ############"
            echo "--- pre-trigger ring (last $RING_KEEP samples: ts|ep|delta|a3|a4|ringfull|stations) ---"
            tail -n "$RING_KEEP" "$RING" 2>/dev/null
        } >> "$CAP" 2>/dev/null
        snapshot "TRIGGER"
        j=0
        while [ "$j" -lt 30 ]; do
            sleep "$INTERVAL"
            j=$((j+1))
            sample_line "$(ts)" "$(eapol_count)" "-" "$(aql_total phy3)" "$(aql_total phy4)" "$(tcl_ringfull)" "$(sta_count)" >> "$CAP" 2>/dev/null
        done
        snapshot "POST_60S"
        echo "############ END TRIGGER $(ts) ############" >> "$CAP" 2>/dev/null
    fi

    prev_eapol=$ep
    lines=$(wc -l < "$RING" 2>/dev/null)
    [ "${lines:-0}" -gt "$RING_KEEP" ] && tail -n "$RING_KEEP" "$RING" > "$RING.tmp" && mv "$RING.tmp" "$RING"
    sleep "$INTERVAL"
done
