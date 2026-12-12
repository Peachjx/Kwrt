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


# === v5: keep LiBwrt native ath11k patch chain INTACT (923, 950-idempotent,...) ===
# LiBwrt 25.12-nss is a buildable release: its native patches include 923 (hif.h
# pre-req for NSS 199-002) and 950-idempotent. v3/v4 wiped patches/ath11k which
# broke 199-002 (hif.h Hunk#1 needs config_static_window from 923). Do NOT wipe.
# Also DO NOT pin backports: native 6.18.67 matches all NSS patches (199-001 tx.c).
# v6 fix: put them in nss/ath11k (not ath11k/) - in v5 our 955 dp.h:217 broke native 207 dp.h:224.
mkdir -p package/kernel/mac80211/patches/ath11k
cp devices/qualcommax_ipq807x/patches/901-A_ptk_replace.patch package/kernel/mac80211/patches/nss/ath11k/9991-ath11k-ptk-replace.patch
cp devices/qualcommax_ipq807x/patches/902-B_rx_uaf.patch package/kernel/mac80211/patches/nss/ath11k/9992-ath11k-rx-uaf.patch
cp devices/qualcommax_ipq807x/patches/950-ce-irq-ahb.patch package/kernel/mac80211/patches/nss/ath11k/9993-ath11k-ce-irq-ahb.patch
cp devices/qualcommax_ipq807x/patches/951-crash-irq.patch package/kernel/mac80211/patches/nss/ath11k/9994-ath11k-crash-irq.patch
cp devices/qualcommax_ipq807x/patches/955-shrink-rings.patch package/kernel/mac80211/patches/nss/ath11k/9995-ath11k-shrink-rings.patch
rm -f devices/qualcommax_ipq807x/patches/901-A_ptk_replace.patch
rm -f devices/qualcommax_ipq807x/patches/902-B_rx_uaf.patch
rm -f devices/qualcommax_ipq807x/patches/950-ce-irq-ahb.patch
rm -f devices/qualcommax_ipq807x/patches/951-crash-irq.patch
rm -f devices/qualcommax_ipq807x/patches/955-shrink-rings.patch
echo 'ath11k v6: 5 fixes appended to nss/ath11k as 9991-9995 (after native chain)'
