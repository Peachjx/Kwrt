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

# === LOCK BACKPORTS 6.18.55 (match running firmware, for A+B+C patches) ===
sed -i 's/^PKG_VERSION:=.*/PKG_VERSION:=6.18.55/' package/kernel/mac80211/Makefile
sed -i 's|^PKG_SOURCE_URL:=.*|PKG_SOURCE_URL:=https://github.com/openwrt/backports/releases/download/backports-v$(PKG_VERSION)|' package/kernel/mac80211/Makefile
sed -i 's/^PKG_HASH:=.*/PKG_HASH:=ca3666d1b89a0399747fb9b9fd7b0a4d0a1568548198d800acaf7ca0e8659979/' package/kernel/mac80211/Makefile


# === A+B+C ath11k fixes: install into mac80211 patch dir (backports-relative paths) ===
# Top-level Apply patches cannot touch ath11k sources (unpacked only at build time).
# mac80211 build auto-applies patches/ath11k/*.patch after unpacking backports 6.18.55.
mkdir -p package/kernel/mac80211/patches/ath11k
cp devices/qualcommax_ipq807x/patches/901-A_ptk_replace.patch package/kernel/mac80211/patches/ath11k/901-ath11k-ptk-replace.patch
cp devices/qualcommax_ipq807x/patches/902-B_rx_uaf.patch package/kernel/mac80211/patches/ath11k/902-ath11k-rx-uaf.patch
cp devices/qualcommax_ipq807x/patches/903-C_firmware_recovery.patch package/kernel/mac80211/patches/ath11k/903-ath11k-firmware-recovery.patch
# 954: kmalloc-backed rx ring buffers (PR#24713 essence on top of LiBwrt 951); mitigates SUnreclaim growth / DP init -12
cp devices/qualcommax_ipq807x/patches/954-kmalloc-rx-ring.patch package/kernel/mac80211/patches/ath11k/954-kmalloc-rx-ring-buffers.patch
# remove from top-level so workflow Apply patches does not try to apply them to openwrt tree
rm -f devices/qualcommax_ipq807x/patches/901-A_ptk_replace.patch
rm -f devices/qualcommax_ipq807x/patches/902-B_rx_uaf.patch
rm -f devices/qualcommax_ipq807x/patches/903-C_firmware_recovery.patch
rm -f devices/qualcommax_ipq807x/patches/954-kmalloc-rx-ring.patch
echo 'A+B+C+954 patches staged into package/kernel/mac80211/patches/ath11k/'
