#!/bin/bash
shopt -s extglob

rm -rf package/boot package/firmware/ipq-wifi target/linux/generic target/linux/qualcommax package/firmware/ath11k-firmware package/kernel/mac80211 package/kernel/nat46

git_clone_path 25.12-nss https://github.com/LiBwrt/openwrt-6.x target/linux/generic target/linux/qualcommax package/boot package/firmware/ipq-wifi package/firmware/ath11k-firmware package/kernel/mac80211 package/kernel/nat46

wget -N https://github.com/LiBwrt/LibWrt/raw/refs/heads/25.12-nss/include/image-commands.mk -P include/
wget -N https://github.com/LiBwrt/LibWrt/raw/refs/heads/25.12-nss/config/Config-ipq.in -P config/
wget -N https://github.com/LiBwrt/LibWrt/raw/refs/heads/25.12-nss/Config.in -P ./

rm -rf feeds/kiddin9/shortcut-fe

git clone https://github.com/laipeng668/nss-packages.git -b NSS-LibWrt package/nss-packages
git clone https://github.com/qosmio/sqm-scripts-nss.git package/sqm-scripts-nss

sed -i "/ECM_INTERFACE_RAWIP_ENABLE/d"  package/nss-packages/qca-nss-ecm/Makefile
rm -rf package/nss-packages/nss-userspace-oss

sed -i "s/luci uboot-envtools wpad-openssl/luci uboot-envtools wpad-mbedtls/" target/linux/qualcommax/Makefile


# === v4: DO NOT pin backports. LiBwrt 25.12-nss native = 6.18.67.
# NSS patches (patches/nss/subsys/199-001,146,...) are authored for 6.18.67 tx.c.
# Pinning to 6.18.55 (v2/v3) made those hunks fail (tx.c offset -43..-143).
# Our A/B/C/D patches dry-run clean on Linux 6.18 (fuzz<=2), so keep native 6.18.67.
# === ath11k fixes v2: install into mac80211 patch dir (backports-relative paths) ===
# CRITICAL: LiBwrt mac80211 clone brings its own 900+ ath11k patches (incl. the
# incompatible 950-idempotent and 950-CE-IRQ). Wipe them all so ONLY our 5 remain.
rm -rf package/kernel/mac80211/patches/ath11k
mkdir -p package/kernel/mac80211/patches/ath11k
# A: PTK rekey in-place. Keep existing 6.18-adapted version (= upstream 992 adapted;
#    992 raw is for 7.2 and drops the keylen field that 6.18.55 still needs).
cp devices/qualcommax_ipq807x/patches/901-A_ptk_replace.patch package/kernel/mac80211/patches/ath11k/901-ath11k-ptk-replace.patch
# B: RX use-after-free fix
cp devices/qualcommax_ipq807x/patches/902-B_rx_uaf.patch package/kernel/mac80211/patches/ath11k/902-ath11k-rx-uaf.patch
# C: upstream firmware-crash IRQ handling (Bairaktaris series, upstream-reviewed)
cp devices/qualcommax_ipq807x/patches/950-ce-irq-ahb.patch package/kernel/mac80211/patches/ath11k/950-ath11k-ce-irq-ahb.patch
cp devices/qualcommax_ipq807x/patches/951-crash-irq.patch package/kernel/mac80211/patches/ath11k/951-ath11k-crash-irq.patch
# D: RX buffer OOM mitigation - halve RX/monitor rings for 406MB AX3600 (enspect)
cp devices/qualcommax_ipq807x/patches/955-shrink-rings.patch package/kernel/mac80211/patches/ath11k/955-ath11k-shrink-rings.patch
# remove from top-level so workflow Apply patches does not try them on the openwrt tree
rm -f devices/qualcommax_ipq807x/patches/901-A_ptk_replace.patch
rm -f devices/qualcommax_ipq807x/patches/902-B_rx_uaf.patch
rm -f devices/qualcommax_ipq807x/patches/950-ce-irq-ahb.patch
rm -f devices/qualcommax_ipq807x/patches/951-crash-irq.patch
rm -f devices/qualcommax_ipq807x/patches/955-shrink-rings.patch
echo 'ath11k v2 patches staged: A(992-adapted)+B+C(950+951 upstream)+D(shrink rings)'
