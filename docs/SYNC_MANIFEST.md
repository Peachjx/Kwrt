# AX3600 Full-Restore 固件同步清单

> 生成时间：见 manifest.json　来源路由器：172.31.255.1（Xiaomi AX3600 / IPQ8074）
> 目标分支：`25.12-fullrestore`（基于 `25.12-ath11k-v8`）

## 这个分支是什么

把当前路由器上**所有运行时修复、功能脚本、Dashboard 主页、编译补丁**固化进固件，
做到"刷机后即等同当前系统"，无需后期逐项复原。

## 基线

| 项 | 值 |
|---|---|
| 源码 | LiBwrt 25.12-nss（openwrt-6.x） |
| 内核 | 6.12.121（已含 CVE-2026-139763 ath11k 整机重启修复） |
| backports | 6.18.x（LiBwrt 原生 68 个 ath11k 补丁链） |
| ath11k 固件 | WLAN.HK.2.12-01460（fw memory mode 1 / 512MB 档） |
| workflow | `448365451` Build OpenWrt |

## 包含内容

### 1. 运行时定制（`devices/qualcommax_ipq807x/files/` → 镜像 rootfs，109 个文件）
- **Dashboard 主页**：Vantage 全套（67 静态资源 + luci.vantage RPC + menu json + overview.js）
- **WiFi 信号修复**：`60_wifi.js` / `wireless.js` 注入 ACK_SIGNAL_AVG 回退（解决 ath11k signal=0 假值）
- **ath11k 探针**：router_probe / ath11k_probe / ath11k_confirmed_dump / wifi_hs_watchdog / wifi_stability_watch / mem_guard / mem_trace
- **多拨与聚合**：multidial.sh / multidial_api.py / agg_apply.sh / fallback_egress.sh / monitor.sh（含新设备 WAN 兜底、出口绑定、自动扩缩容）
- **UA3F**：config/init.d/multidial-ua.json + 443/游戏端口 passthru 自愈（dpi_bypass.sh）
- **校园网认证**：mitm.lua（500 修复）/ ua3f controller+model / domain_labels 全套
- **其它 cron 脚本**：ensure_default_route / gomem_monitor / https_time_sync / cpu_affinity_services / game_domains_update / dnsquery_rotate / web_isolate
- **UCI 配置**：campus_auth / ua3f / mem_guard / luci 主题（Vantage 已注册，默认仍是 Argon）
- **crontab**：17 项定时任务（含 6:00 重启、探针、watchdog）

### 2. ath11k 驱动补丁（`devices/qualcommax_ipq807x/patches/` → mac80211 包）
当前固件已验证：
- `9A_ptk_replace.patch` — PTK rekey 原地替换（消除 5 秒全局 flush / 掉线）
- `9C_firmware_recovery.patch` — AHB 崩溃恢复编译适配

本次新增：
- `9B_rx_uaf.patch` — RX msdu_coalesce use-after-free（之前 v8 误判为重复删除，实为内存泄漏最强候选，LiBwrt 原生链未含）
- `recovery/95xx-96xx`（8 个）— OpenWrt PR #26161 的 firmware-crash recovery 系列，作者在 AX3600 上 9/9 受控崩溃全部恢复、双射频回线。**未合主线，属 RFC**，编入以 hardened 恢复路径。

### 3. 编译脚本
- `devices/qualcommax_ipq807x/diy.sh` — 基于 v8，注入上述补丁到 mac80211 包

## 刷机后待办（⚠️ 重要）

1. **重新填写校园网账号密码**：同步包已脱敏，以下字段是占位符 `__SET_ME_*__`：
   - `campus_auth.auth.username` / `password_plain`（或 `password_enc`）
   - `campus_auth.multidial.password_enc`
   - `campus_auth.mdacct1.username` / `password_enc`
   - `campus_auth.auth.query_string`（ePortal 认证串，变了需重新抓）
   - `mentohust` 账号（如使用）
   - 刷机后从当前路由器导出 `uci show campus_auth` / `uci show mentohust` 参考填写。

2. **核对 WAN/MAC 绑定**：多拨 MAC（`wan_mac`、`macvlan`）已固化，确认与运营商绑定一致。

3. **确认 Dashboard**：访问 `/admin/dashboard`（Vantage Dashboard，p3 那版）。`/admin/status/dashboard` 404 属预期（factory 本就无该 view）。

4. **强刷确认信号**：LuCI 改过 JS，浏览器 `Ctrl+F5` 强刷后看设备列表信号值。

5. **观察 ath11k**：`cat /tmp/hs_watchdog.log` 看握手风暴是否还触发；`router_probe.sh report 3` 看重启账本。

## 回滚

每个被修改的运行时文件在路由器上都有 `.bak-*` 备份；GitHub 上本分支之前是 `25.12-ath11k-v8`（当前生产的基线），可随时切回。
