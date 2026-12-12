#!/bin/bash
# ============================================================================
# AX3600 "full restore" build - diy.sh
# 基于 LiBwrt 25.12-nss + kernel 6.12.121 + backports 6.18.x
# 目标：刷机后即拥有当前路由器的全部功能插件 + 运行时修复。
#
# 定制文件走 OpenWrt 标准 files/ 覆盖目录（仓库根目录 files/，编译时自动
# 复制进 rootfs）；本脚本只负责把 ath11k 驱动补丁注入 mac80211 包。
# ============================================================================
shopt -s extglob

# --- 1) 用 LiBwrt 25.12-nss 替换内核/无线驱动相关树（与 v8 基线一致） ---
rm -rf package/boot package/firmware/ipq-wifi target/linux/generic target/linux/qualcommax \
       package/firmware/ath11k-firmware package/kernel/mac80211 package/kernel/nat46
git_clone_path 25.12-nss https://github.com/LiBwrt/openwrt-6.x \
    target/linux/generic target/linux/qualcommax package/boot \
    package/firmware/ipq-wifi package/firmware/ath11k-firmware \
    package/kernel/mac80211 package/kernel/nat46

wget -N https://github.com/LiBwrt/LibWrt/raw/refs/heads/25.12-nss/include/image-commands.mk -P include/
wget -N https://github.com/LiBwrt/LibWrt/raw/refs/heads/25.12-nss/config/Config-ipq.in -P config/
wget -N https://github.com/LiBwrt/LibWrt/raw/refs/heads/25.12-nss/Config.in -P ./

rm -rf feeds/kiddin9/shortcut-fe
git clone https://github.com/laipeng668/nss-packages.git -b NSS-LibWrt package/nss-packages
git clone https://github.com/qosmio/sqm-scripts-nss.git package/sqm-scripts-nss
sed -i "/ECM_INTERFACE_RAWIP_ENABLE/d" package/nss-packages/qca-nss-ecm/Makefile
rm -rf package/nss-packages/nss-userspace-oss
sed -i "s/luci uboot-envtools wpad-openssl/luci uboot-envtools wpad-mbedtls/" target/linux/qualcommax/Makefile

# --- 2) ath11k 补丁注入 ---
# LiBwrt 原生补丁链保留不动（923/950/199-002 NSS 依赖）。
# 编号 99xx 保证最后应用，fuzz 放宽到 F3。
mkdir -p package/kernel/mac80211/patches/nss/ath11k
PD="devices/qualcommax_ipq807x/patches"

# 2a) 已验证的 A（当前固件在用）。
# 注意：v8 实测 B_rx_uaf(9B) 改的 ath11k_dp_rx_msdu_coalesce 被 LiBwrt 原生
# NSS 补丁大幅重写(Hunk#2/#3 FAILED)；9C_firmware_recovery 与原生 CRASH_FLUSH
# 逻辑重复且 Hunk#5 FAILED。两者 v8 本就不 stage，本次保持一致(run 49011530706
# 权威 dry-run 确认)。当前固件实际 = 原生 + 901(A) + 951。
cp "$PD/9A_ptk_replace.patch"   package/kernel/mac80211/patches/nss/ath11k/9901-ath11k-ptk-replace.patch

# 2a2) 继承 v8 的 951-crash-irq（固件崩溃后 IRQ 恢复），当前系统即带此修复
[ -f "$PD/951-crash-irq.patch" ] && \
    cp "$PD/951-crash-irq.patch" package/kernel/mac80211/patches/nss/ath11k/9992-ath11k-crash-irq.patch

# 2b) PR #26161 的 firmware-crash recovery 系列（957-968，作者 AX3600 9/9 实测）
# 这些是未合主线的 RFC 补丁，编入以 hardened 固件崩溃后的恢复路径。
i=10
for p in "$PD"/recovery/95*.patch "$PD"/recovery/96*.patch; do
    [ -f "$p" ] || continue
    b=$(basename "$p")
    # 跳过 9692（PTK，已由 9901 提供等价 v2）
    # 跳过 958（与 9C/原生 CRASH_FLUSH 逻辑重叠，Hunk#1/#3 FAILED）
    # 跳过 960（clear CRASH_FLUSH，Hunk#3 在无 9C 的真实环境 FAILED）
    case "$b" in 9692-*|958-*|960-*) continue ;; esac
    cp "$p" "package/kernel/mac80211/patches/nss/ath11k/99${i}-${b}"
    i=$((i+1))
done

echo "ath11k full-restore: A+B+C + recovery series staged ($i patches)"

# --- 3) 清掉 devices 下的源补丁，避免 workflow 的 Apply-patches 步骤
#     把它们误应用到 openwrt 根目录（ath11k 驱动路径不存在 -> exit 123）。
#     这一步是 v8 编译成功的必要逻辑，fullrestore 首次编译时遗漏导致 exit 123。
rm -f "$PD"/9A_ptk_replace.patch "$PD"/9B_rx_uaf.patch "$PD"/9C_firmware_recovery.patch
# 9B 也不再 stage（与 LiBwrt 原生冲突），源一并删除
# v8 遗留/被污染的顶层 ath11k 补丁：901/902 已有等价物(9901/9902)，950 为
# LiBwrt 原生 idempotent 重复，955 为测试残留，951 已 stage 为 9992。
rm -f "$PD"/901-A_ptk_replace.patch "$PD"/902-B_rx_uaf.patch \
      "$PD"/950-ce-irq-ahb.patch "$PD"/951-crash-irq.patch "$PD"/955-shrink-rings.patch
# Config-images 在 target 下是被污染成 ath11k dp.h 的旧版本；删掉后由
# workflow 的 `cp -rn devices/common/patches` 用正确的 config 补丁填充。
rm -f "$PD"/Config-images.patch
rm -rf "$PD"/recovery

echo '=== full-restore diy.sh done ==='
