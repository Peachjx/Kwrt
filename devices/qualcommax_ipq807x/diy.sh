#!/bin/bash
# ============================================================================
# AX3600 "full restore" build - diy.sh  (2026-12-13 AQL+debug+faststart 版)
# 基于 LiBwrt 25.12-nss + kernel 6.12.121 + backports 6.18.x
# 目标：刷机后即拥有当前路由器的全部功能插件 + 运行时修复，
#       并加入 ath11k AQL/airtime-fairness TX 调度根本解、内核动态调试、5G 快速启动。
#
# 定制文件走 OpenWrt 标准 files/ 覆盖目录；本脚本负责：
#   1) 用 LiBwrt 25.12-nss 替换内核/无线驱动树
#   2) 注入 ath11k 补丁（A/951 既有修复 + 11 个 AQL 安全补丁）
#   3) 追加内核调试 config（DYNAMIC_DEBUG）
#   4) 5G 快速启动由 files/etc/uci-defaults/99-wifi-faststart 处理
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
mkdir -p package/kernel/mac80211/patches/subsys
PD="devices/qualcommax_ipq807x/patches"
AQ="$PD/aql"

# 2a) 既有 PTK-replace / 崩溃 IRQ 恢复：fork 基线分支已不含源补丁文件，
#     LiBwrt 25.12-nss 原生补丁链本身已含等价修复，无需重复 stage。
#     本分支仅新增 AQL 安全子集（下方 2b）。

# 2b) AQL / airtime fairness / TXQ 调度根本解（11 补丁安全子集）
#     本地已在重建的 LiBwrt NSS 树上验证 11/11 干净套用（fuzz=3, 无 .rej）。
#     subsys 补丁放 patches/subsys/，ath11k 补丁放 patches/nss/ath11k/。
echo "ath11k AQL: staging safe subset (flush_sta already in LiBwrt 25.12-nss base)"
for p in "$AQ"/99*.patch; do
    [ -f "$p" ] || continue
    bn=$(basename "$p")
    case "$bn" in
        9910-*|9911-*|9912-*|9932-*)
            cp "$p" "package/kernel/mac80211/patches/subsys/$bn" ;;
        *)
            cp "$p" "package/kernel/mac80211/patches/nss/ath11k/$bn" ;;
    esac
done

# --- 3) 内核调试 config ---
# 开 dyndbg 基础设施：平时不刷屏，storm 取证时可按需
#   echo 'module ath11k +p' > /sys/kernel/debug/dynamic_debug/control
# 不默认开 ath11k debug_mask（避免日志刷屏反而加重 TX 堵塞）。
# 追加到设备 .config（由 workflow 在 diy 之后 cat 进 .config）。
cat >> .config <<'CFGEOF'

# --- ath11k TX storm forensics: dynamic debug ---
CONFIG_KERNEL_DYNAMIC_DEBUG=y
CONFIG_DEVEL=y
CFGEOF

# --- 4) 清掉 devices 下的顶层源补丁，避免 workflow Apply-patches 把它们
#     误应用到 openwrt 根目录（ath11k 驱动路径不存在 -> exit 123）。
#     aql/ 子目录不会被 workflow 扫描（-maxdepth 1），无需处理。 ---
rm -f "$PD"/9A_ptk_replace.patch "$PD"/9B_rx_uaf.patch "$PD"/9C_firmware_recovery.patch
rm -f "$PD"/901-A_ptk_replace.patch "$PD"/902-B_rx_uaf.patch \
      "$PD"/950-ce-irq-ahb.patch "$PD"/951-crash-irq.patch "$PD"/955-shrink-rings.patch
rm -f "$PD"/Config-images.patch
rm -rf "$PD"/recovery

# --- 5) files/ override already carries argon theme + wallpaper + bandix ---
#     devices/qualcommax_ipq807x/files/ contains: www/luci-static/argon (wallpaper),
#     bandix binary/LuCI/rpcd/ACL/menu, etc/config/argon+bandix, and
#     etc/uci-defaults/99-restore-theme-bandix (firstboot theme+bandix activation).
echo "=== AQL + debug + faststart diy.sh done ==="
