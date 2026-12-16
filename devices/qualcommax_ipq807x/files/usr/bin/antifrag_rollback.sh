#!/bin/sh
# Rollback for ath11k anti-fragmentation runtime tuning (方案 A)
# Restores sysctl.conf and crontab from backups, applies immediately.
echo "[antifrag rollback 1/4] restore /etc/sysctl.conf"
if [ -f /etc/sysctl.conf.bak-antifrag-20261216 ]; then
    cp -f /etc/sysctl.conf.bak-antifrag-20261216 /etc/sysctl.conf && echo "  sysctl.conf restored"
else
    echo "  NO BACKUP - removing tagged lines manually"
    sed -i '/# antifrag-20261216/d' /etc/sysctl.conf
fi
echo "[antifrag rollback 2/4] restore crontab"
if [ -f /overlay/log/crontab.bak-antifrag-20261216 ]; then
    crontab /overlay/log/crontab.bak-antifrag-20261216 && echo "  crontab restored"
else
    echo "  NO CRONTAB BACKUP - removing tagged line manually"
    crontab -l 2>/dev/null | sed '/antifrag-compact/d' | crontab -
fi
echo "[antifrag rollback 3/4] apply sysctl (revert to kernel defaults where absent)"
sysctl -p /etc/sysctl.conf >/dev/null 2>&1
# 显式恢复内核默认值（参数从 sysctl.conf 移除后不会自动回落）
sysctl -w vm.compaction_proactiveness=20 >/dev/null 2>&1
sysctl -w vm.extfrag_threshold=500 >/dev/null 2>&1
# min_free_kbytes 由内核按内存自动计算，回滚后重算：写0无效，用原值16384
sysctl -w vm.min_free_kbytes=16384 >/dev/null 2>&1
echo "[antifrag rollback 4/4] current values"
echo "  compaction_proactiveness=$(cat /proc/sys/vm/compaction_proactiveness)"
echo "  extfrag_threshold=$(cat /proc/sys/vm/extfrag_threshold)"
echo "  min_free_kbytes=$(cat /proc/sys/vm/min_free_kbytes)"
echo "ROLLBACK_DONE"
