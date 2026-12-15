#!/bin/sh
# ath11k WiFi-only reset: clear firmware handshake lockup WITHOUT rebooting.
# Unloads ath11k modules (forces firmware reload), then brings WiFi back.
# LAN/wan are untouched. Called by wifi_hs_watchdog.sh on CONFIRMED storm.
# Returns 0 on success (AP interfaces up), 1 on failure.
LOG=/overlay/log/ath11k_wifi_reset.log
mkdir -p "$(dirname "$LOG")"
TS() { date '+%F %T'; }
log() { echo "$(TS) $*" >> "$LOG"; }

log "=== WIFI-RESET BEGIN uptime=$(awk '{print int($1)}' /proc/uptime)s ==="

wifi down >/dev/null 2>&1
sleep 2

rmmod ath11k_ahb >/dev/null 2>&1
rmmod ath11k_pci >/dev/null 2>&1
rmmod ath11k >/dev/null 2>&1
sleep 2
if grep -q '^ath11k ' /proc/modules; then
    log "FAIL: ath11k still loaded after rmmod (refcount busy)"
    wifi up >/dev/null 2>&1
    log "=== WIFI-RESET FAIL (rmmod) ==="
    exit 1
fi
log "rmmod OK (ath11k unloaded)"

# --- memfrag hardening (2026-12-15) ---
# ath11k DP setup needs order-9 (2MB) contiguous DMA pages. Repeated
# rmmod/insmod cycles fragment the DMA zone; without compaction insmod
# fails with "failed to init DP: -12" and no AP interfaces come back.
# Compact BEFORE reload so the reset cannot be defeated by fragmentation.
sync
echo 3 > /proc/sys/vm/drop_caches 2>/dev/null
for _c in 1 2 3; do echo 1 > /proc/sys/vm/compact_memory 2>/dev/null; sleep 1; done
log "DMA buddy after compact: $(cat /proc/buddyinfo | grep DMA)"


modprobe ath11k >/dev/null 2>&1
modprobe ath11k_ahb >/dev/null 2>&1
modprobe ath11k_pci >/dev/null 2>&1
sleep 3
if ! grep -q '^ath11k ' /proc/modules; then
    log "FAIL: ath11k did not reload"
    log "=== WIFI-RESET FAIL (insmod) ==="
    exit 1
fi
log "insmod OK (ath11k reloaded)"

wifi up >/dev/null 2>&1
ok=0
n=0
for i in 1 2 3 4 5 6 7 8 9 10; do
    sleep 3
    n=$(iw dev 2>/dev/null | grep -c 'Interface')
    if [ "$n" -ge 2 ]; then ok=1; break; fi
done
if [ "$ok" = "1" ]; then
    log "OK: WiFi restored, $n AP interfaces, uptime=$(awk '{print int($1)}' /proc/uptime)s"
    log "=== WIFI-RESET SUCCESS ==="
    exit 0
else
    log "FAIL: no AP interfaces after 30s"
    log "=== WIFI-RESET FAIL (no-iface) ==="
    exit 1
fi
