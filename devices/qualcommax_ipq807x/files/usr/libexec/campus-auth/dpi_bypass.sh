#!/bin/sh
# /usr/libexec/campus-auth/dpi_bypass.sh
#
# 校园网 DPI 干扰绕行守护
# ---------------------------------------------------------------------------
# 背景
#   校园网对部分境外影视站的 TLS SNI 做主动 RST。本机用 zapret 做 DPI 分片
#   绕行（tpws，prerouting -101）。但 UA3F 的透明代理链
#   （inet UA3F / PREROUTING，nat hook，priority -120）优先级更早，一旦命中
#   `redirect to :1080`，流量就被交给 UA3F 本地代理处理，zapret 的分片再也
#   拿不到这条连接 —— 这就是"Wi-Fi 直连快、经过路由器慢"的直接原因。
#
#   因此必须让受干扰网段的流量在 UA3F 链里"提前 return"，落到 zapret 的链上。
#   做法是往 UA3F 表的 PREROUTING 链首插入一条 return 规则。
#
# 为什么需要守护
#   UA3F 的 nft 表由 ua3f 进程自己创建（nftSetup/nftCleanup），进程重启或
#   崩溃 respawn 后整张表会被重建，手工插入的 set 与规则随之消失。
#   本脚本负责把规则重新写回，实现自愈。
#
# 死节点排除（为什么不用 dnsmasq 的 address=）
#   校园网 DNS 会把"死节点"（TCP 可通但 TLS 100% 失败）排在第一位，
#   客户端先试它必然超时。
#   方案 A：dnsmasq address=/domain/ip 固定解析。
#     问题一：会**覆盖**全部解析结果，只能保留少数几个 IP，节点变动需重写。
#     问题二：对 CNAME 域名（www.amj73.com → pool-ld-n99.movie09.com）
#             使用 address= 会让 dnsmasq 返回**空记录**，反而解析失败。
#   方案 B（本脚本采用）：dnsmasq --nftset 把受干扰域名的解析结果写入
#     一个 nft set，再在 nft 层只 **丢弃探测判定为死节点的 IP**。
#     优点：DNS 应答保持原样（CNAME 安全）；活节点照常返回；
#           死节点在 TCP 层被 drop，客户端秒切下一个节点，不用等 TLS 超时。
#
# 用法
#   dpi_bypass.sh apply     立即幂等应用 bypass + 死节点规则（幂等，可反复调用）
#   dpi_bypass.sh probe     立即做一次节点健康探测并刷新死节点集合
#   dpi_bypass.sh daemon    常驻守护（procd 管理）
#   dpi_bypass.sh status    打印当前状态
#
# 配置（UCI: campus_auth.dpi_bypass）
#   enabled         0/1        总开关，默认 1
#   bypass_cidrs    逗号分隔  需要绕开 UA3F 的网段，默认 178.98.30.0/24
#   probe_domains   逗号分隔  需要做健康探测的域名，默认 amj10.com
#   probe_url       探测用的 URL 路径，默认 /
#   probe_interval  探测间隔（秒），默认 600
#   apply_interval  规则自愈间隔（秒），默认 15
#   min_valid_ips   至少保留多少个可用 IP，默认 1
#   max_valid_ips   最多保留多少个可用 IP，默认 4
#   static_pins     空格分隔的 "域名:ip1,ip2" 静态固定项，不参与健康探测，
#                   每轮重写 dnsmasq.conf 时无条件保留。用于 DNS 总是返回死节点、
#                   但已确认存在固定活节点的域名（如王者荣耀资源下载 CDN）。

. /lib/functions.sh

CFG="campus_auth.dpi_bypass"
STATE_DIR="/tmp/campus-auth"
LOG_TAG="campus-auth-dpi"

SET_NAME="UA3F_CAMPUS_BYPASS"
UA3F_TABLE="inet UA3F"
UA3F_CHAIN="PREROUTING"

# 死节点集合所在的表（独立表，与 UA3F / zapret 解耦）
DEAD_TABLE="inet campus_dpi"
DEAD_SET="dead_nodes"
DEAD_CHAIN="prerouting"

log() {
	logger -t "$LOG_TAG" "$*"
	echo "$(date '+%Y-%m-%d %H:%M:%S') [$LOG_TAG] $*"
}

cfg_get_str() {
	uci -q get "$CFG.$1" 2>/dev/null
}

is_enabled() {
	[ "$(cfg_get_str enabled)" != "0" ]
}

# 读出需要 bypass 的网段列表（换行分隔）
bypass_cidrs() {
	local v
	v="$(cfg_get_str bypass_cidrs)"
	[ -n "$v" ] || v="178.98.30.0/24"
	echo "$v" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$'
}

# 判断 UA3F 表是否已建立（ua3f 进程起来后才有）
ua3f_ready() {
	nft list table "$UA3F_TABLE" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# UA3F bypass 规则
# ---------------------------------------------------------------------------
apply_rules() {
	local cidrs cidr
	if ! ua3f_ready; then
		return 1
	fi

	# 1) 确保 set 存在并包含全部网段
	cidrs="$(bypass_cidrs)"
	if ! nft list set "$UA3F_TABLE" "$SET_NAME" >/dev/null 2>&1; then
		nft add set "$UA3F_TABLE" "$SET_NAME" \
			'{ type ipv4_addr; flags interval; auto-merge; }' 2>/dev/null || {
			log "failed to create set $SET_NAME"
			return 1
		}
		log "created set $SET_NAME"
	fi

	# 幂等写入网段（已存在会报 File exists，忽略）
	for cidr in $cidrs; do
		nft add element "$UA3F_TABLE" "$SET_NAME" "{ $cidr }" 2>/dev/null
	done

	# 清理 set 中不再需要的旧网段
	local old
	old="$(nft list set "$UA3F_TABLE" "$SET_NAME" 2>/dev/null \
		| grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' | sort -u)"
	for cidr in $old; do
		echo "$cidrs" | grep -qF "$cidr" || \
			nft delete element "$UA3F_TABLE" "$SET_NAME" "{ $cidr }" 2>/dev/null
	done

	# 2) 确保 PREROUTING 链首有 bypass 规则
	if ! nft list chain "$UA3F_TABLE" "$UA3F_CHAIN" 2>/dev/null \
		| grep -q "ip daddr @$SET_NAME return"; then
		nft insert rule "$UA3F_TABLE" "$UA3F_CHAIN" \
			ip daddr "@$SET_NAME" return 2>/dev/null || {
			log "failed to insert bypass rule"
			return 1
		}
		log "inserted bypass rule into $UA3F_TABLE/$UA3F_CHAIN"
	fi

	# 2b) 无需 UA 伪装的端口直接 return，不进 UA3F 用户态代理。
	#     header-rewrite 只作用于明文 HTTP(80)；HTTPS(443) 已加密、游戏/加速器为私有协议，
	#     都没有可改写的 User-Agent —— 走 REDIRECT :1080 纯属 CPU/内存开销 + 重启断流源。
	#     用命名 set 便于幂等 + 后续增删端口；UA3F 重建表后本段随 apply_rules 自愈。
	local PT_SET="UA3F_PASSTHRU_PORTS"
	if ! nft list set "$UA3F_TABLE" "$PT_SET" >/dev/null 2>&1; then
		nft add set "$UA3F_TABLE" "$PT_SET" \
			'{ type inet_service; flags interval; }' 2>/dev/null || {
			log "failed to create set $PT_SET"
			return 1
		}
		log "created set $PT_SET"
	fi
	# 443=HTTPS/CDN下载; 27000-27100=Steam 客户端/游戏 TCP
	for pt in 443 27000-27100; do
		nft add element "$UA3F_TABLE" "$PT_SET" "{ $pt }" 2>/dev/null
	done
	if ! nft list chain "$UA3F_TABLE" "$UA3F_CHAIN" 2>/dev/null \
		| grep -q "tcp dport @$PT_SET return"; then
		nft insert rule "$UA3F_TABLE" "$UA3F_CHAIN" \
			tcp dport "@$PT_SET" return 2>/dev/null || {
			log "failed to insert port passthru rule"
			return 1
		}
		log "inserted port passthru rule into $UA3F_TABLE/$UA3F_CHAIN"
	fi

	return 0
}

# ---------------------------------------------------------------------------
# 死节点集合（dnsmasq nftset + nft 层 drop）
# ---------------------------------------------------------------------------
# dnsmasq 会把 probe_domains 里域名的解析结果写进 DEAD_TABLE/resolved set，
# 这里再建一个 dead_nodes set 存放"探测判定为死"的 IP，并在 prerouting 里 drop。
dead_set_ready() {
	nft list set "$DEAD_TABLE" "$DEAD_SET" >/dev/null 2>&1
}

ensure_dead_rules() {
	# 1) 建表与 set
	if ! nft list table "$DEAD_TABLE" >/dev/null 2>&1; then
		nft add table "$DEAD_TABLE" 2>/dev/null || return 1
	fi
	# resolved：dnsmasq 写入的解析结果（带超时）
	if ! nft list set "$DEAD_TABLE" resolved >/dev/null 2>&1; then
		nft add set "$DEAD_TABLE" resolved \
			'{ type ipv4_addr; flags interval; timeout 1h; }' 2>/dev/null || return 1
	fi
	# dead_nodes：探测判定为死的 IP
	if ! dead_set_ready; then
		nft add set "$DEAD_TABLE" "$DEAD_SET" \
			'{ type ipv4_addr; flags interval; timeout 30m; }' 2>/dev/null || return 1
	fi
	# prerouting 链：丢弃去往死节点的 TCP
	if ! nft list chain "$DEAD_TABLE" "$DEAD_CHAIN" >/dev/null 2>&1; then
		nft add chain "$DEAD_TABLE" "$DEAD_CHAIN" \
			'{ type filter hook prerouting priority -150; policy accept; }' 2>/dev/null || return 1
	fi
	if ! nft list chain "$DEAD_TABLE" "$DEAD_CHAIN" 2>/dev/null \
		| grep -q "ip daddr @$DEAD_SET drop"; then
		nft insert rule "$DEAD_TABLE" "$DEAD_CHAIN" \
			ip daddr "@$DEAD_SET" drop 2>/dev/null || return 1
	fi
	return 0
}

# ---------------------------------------------------------------------------
# 节点健康探测
# ---------------------------------------------------------------------------
probe_domains() {
	local v
	v="$(cfg_get_str probe_domains)"
	[ -n "$v" ] || v="amj10.com"
	echo "$v" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$'
}

# 需要做 DNS 固定的域名列表（可与 probe_domains 不同）。
# 例如同一站点群的多个域名只需探测一次，但要分别固定解析。
pin_domains() {
	local v
	v="$(cfg_get_str pin_domains)"
	[ -n "$v" ] || v="$(cfg_get_str probe_domains)"
	[ -n "$v" ] || v="amj10.com"
	echo "$v" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$'
}

probe_url() {
	local v
	v="$(cfg_get_str probe_url)"
	[ -n "$v" ] || v="/"
	echo "$v"
}

# 用本地 dnsmasq 解析域名，取出全部 A 记录
resolve_ips() {
	local domain="$1"
	nslookup "$domain" 127.0.0.1 2>/dev/null \
		| grep -E "^Address: " \
		| sed -E 's/^Address: ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+).*/\1/' \
		| grep -v '^127\.' \
		| sort -u
}

# 探测单个 IP：TLS 握手成功 + HTTP 200 + 内容体量达标 => 可用
# 每个节点最多重试 2 次，规避瞬时抖动造成的误剔除
probe_one_ip() {
	local ip="$1" domain="$2"
	local out code size try
	for try in 1 2; do
		out="$(curl -s --max-time 5 --resolve "$domain:443:$ip" \
			-o /dev/null -w '%{http_code} %{size_download}' \
			"https://$domain$(probe_url)" 2>/dev/null)"
		code="$(echo "$out" | cut -d' ' -f1)"
		size="$(echo "$out" | cut -d' ' -f2)"
		[ "$code" = "200" ] || { sleep 1; continue; }
		# 内容体量下限：过滤"TLS 成功但返回空页面"的伪健康节点
		[ "${size:-0}" -ge 4000 ] && return 0
		sleep 1
	done
	return 1
}

# 探测所有候选 IP，输出两行：
#   GOOD <ip> ...   健康节点（该 IP 在**任一**受探测域名下可用）
#   DEAD <ip> ...   死节点（在**所有**受探测域名下都不可用）
#
# 注意：同一 IP 对不同域名的表现可能不同（虚拟主机）。
# 因此死节点判定必须是**全局**的：只有当某个 IP 在所有受探测域名下都失败，
# 才把它列入死集合。否则会出现"域名 A 判死、域名 B 又把它救回来"的抖动，
# 导致集合反复增删，死节点规则时灵时不灵。
probe_candidates() {
	local domain="$1"
	local ips ip resolved
	ips="$(current_pinned_ips "$domain")"
	ips="$ips $(probe_seed_ips)"
	resolved="$(resolve_ips "$domain")"
	ips="$ips $resolved"

	# 去重
	local uniq="" seen
	for ip in $ips; do
		case " $seen " in
			*" $ip "*) ;;
			*) seen="$seen $ip"; uniq="$uniq $ip" ;;
		esac
	done
	[ -n "$uniq" ] || return 1

	local good="" dead=""
	for ip in $uniq; do
		if probe_one_ip "$ip" "$domain"; then
			good="$good $ip"
		else
			dead="$dead $ip"
		fi
	done
	good="$(echo "$good" | sed 's/^ *//;s/ *$//')"
	dead="$(echo "$dead" | sed 's/^ *//;s/ *$//')"
	# 缓存探测结果，供同一轮内的其它调用方复用
	mkdir -p "$STATE_DIR"
	echo "$good" > "$STATE_DIR/probe_good.$domain"
	echo "$dead" > "$STATE_DIR/probe_dead.$domain"
	echo "GOOD $good"
	echo "DEAD $dead"
}

# 静态 DNS 固定项：空格分隔的 "domain:ip1,ip2" 列表。
# 输出 "<domain> <ip1> <ip2>" 行，供 refresh_dns_pin 无条件追加。
static_pins() {
    local v line dom ips ip
    v="$(cfg_get_str static_pins)"
    [ -n "$v" ] || return 0
    for line in $v; do
        dom="${line%%:*}"; ips="${line#*:}"
        [ -n "$dom" ] && [ -n "$ips" ] && [ "$ips" != "$dom" ] || continue
        for ip in $(echo "$ips" | tr ',' ' '); do
            [ -n "$ip" ] && echo "$dom $ip"
        done
    done
}

# 读取配置的候选 IP 池（探测种子）。
# 种子 IP 很关键：校园网的镜像节点会轮换，DNS 常常只返回其中一两个，
# 只靠 DNS 候选会导致可用节点冗余不足（一个节点抖动就整站失败）。
probe_seed_ips() {
	local v
	v="$(cfg_get_str probe_seeds)"
	[ -n "$v" ] || return 0
	echo "$v" | tr ',' '
' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$'
}

# 探测某域名的活节点，输出空格分隔的 IP 列表。
# 结果缓存到 $STATE_DIR/probe_good.<domain>，供同一轮内的多个调用方复用，
# 避免对同一批 IP 反复做 TLS 握手（探测是整个流程里最重的一步）。
probe_good_ips() {
	local domain="$1"
	local cache="$STATE_DIR/probe_good.$domain"
	mkdir -p "$STATE_DIR"
	if [ -f "$cache" ]; then
		cat "$cache"
		return 0
	fi
	# 缓存未命中才真正探测
	local res good
	res="$(probe_candidates "$domain")"
	good="$(echo "$res" | grep '^GOOD ' | sed 's/^GOOD //')"
	good="$(echo "$good" | sed 's/^ *//;s/ *$//')"
	echo "$good" > "$cache"
	echo "$good"
}

# 解析域名的 CNAME 目标（若有）。
# dnsmasq 的 address= 对 CNAME 域名会让解析变成空记录，
# 因此固定解析必须落在 CNAME 的最终主机名上。
resolve_cname() {
	local domain="$1"
	nslookup "$domain" 127.0.0.1 2>/dev/null 		| grep -oE "canonical name = [A-Za-z0-9._-]+" 		| head -1 | sed 's/canonical name = //'
}

# 该域名做 DNS 固定时应该用的名字：
# 有 CNAME 就用 CNAME 目标（并把域名->目标的映射写进 pin_targets），
# 没有就直接用域名本身。
pin_target_for() {
	local domain="$1" cname
	cname="$(resolve_cname "$domain")"
	if [ -n "$cname" ]; then
		echo "$cname"
	else
		echo "$domain"
	fi
}

# 从 dnsmasq 的 address= 规则里读出当前已固定的 IP（遗留兼容）
current_pinned_ips() {
	local dom="$1"
	if [ -n "$dom" ]; then
		grep -F "address=/$dom/" /etc/dnsmasq.conf 2>/dev/null \
			| grep -E "address=/[^/]+/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$" \
			| sed -E 's#.*/([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$#\1#' | sort -u
	else
		grep -E "^address=/[^/]+/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$" /etc/dnsmasq.conf 2>/dev/null \
			| sed -E 's#.*/([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$#\1#' | sort -u
	fi
}

# 清理探测缓存（每轮探测开始前调用）
clear_probe_cache() {
	rm -f "$STATE_DIR"/probe_good.* "$STATE_DIR"/probe_dead.* 2>/dev/null
}

# 刷新死节点集合
refresh_dead_nodes() {
	local minv maxv
	minv="$(cfg_get_str min_valid_ips)"; minv="${minv:-1}"
	maxv="$(cfg_get_str max_valid_ips)"; maxv="${maxv:-4}"

	ensure_dead_rules || { log "failed to ensure dead-node rules"; return 1; }

	# 全局聚合：
	#   good_any  = 在任一域名下探测成功的 IP
	#   true_dead = 在**所有**受探测域名下都失败的 IP
	# 只有 true_dead 才进死节点集合。否则会出现"域名 A 判死、域名 B 又把它
	# 救回来"的抖动，集合反复增删，死节点规则时灵时不灵。
	local domain res good dead
	local good_any="" dead_all="" ip

	for domain in $(probe_domains); do
		# 复用 probe_candidates 的缓存（探测是整个流程最重的一步）
		probe_candidates "$domain" >/dev/null
		good="$(cat "$STATE_DIR/probe_good.$domain" 2>/dev/null)"
		dead="$(cat "$STATE_DIR/probe_dead.$domain" 2>/dev/null)"
		good_any="$good_any $good"
		for ip in $dead; do
			case " $dead_all " in
				*" $ip "*) ;;
				*) dead_all="$dead_all $ip" ;;
			esac
		done
	done

	# 从 dead_all 中剔除"在其它域名下成功过"的 IP
	local true_dead=""
	for ip in $dead_all; do
		case " $good_any " in
			*" $ip "*) ;;   # 其它域名下可用 -> 不是死节点
			*) true_dead="$true_dead $ip" ;;
		esac
	done

	# 保护：健康节点太少时不更新，避免把全部节点判死导致全站不可达
	local gcount
	gcount="$(echo "$good_any" | grep -c '[0-9]' 2>/dev/null || echo 0)"
	if [ "$gcount" -lt "$minv" ]; then
		log "probe: only $gcount valid ip(s) overall, keeping current dead set"
		return 0
	fi

	# 写入死节点集合
	for ip in $true_dead; do
		nft add element "$DEAD_TABLE" "$DEAD_SET" "{ $ip }" 2>/dev/null
	done
	# 之前判死、这次恢复的 IP 移出集合
	local prev
	prev="$(nft list set "$DEAD_TABLE" "$DEAD_SET" 2>/dev/null 		| grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort -u)"
	for ip in $prev; do
		case " $true_dead " in
			*" $ip "*) ;;
			*) nft delete element "$DEAD_TABLE" "$DEAD_SET" "{ $ip }" 2>/dev/null ;;
		esac
	done

	local tcount
	tcount="$(echo "$true_dead" | grep -c '[0-9]' 2>/dev/null || echo 0)"
	if [ "$tcount" -gt 0 ]; then
		log "probe: dead=[$(echo $true_dead | tr '
' ' ')] good=[$(echo $good_any | tr '
' ' ')]"
	fi
	return 0
}
# ---------------------------------------------------------------------------
# DNS 固定解析（address=）
# ---------------------------------------------------------------------------
# 把探测通过的活节点写成 dnsmasq 的 address= 规则，提供多节点冗余。
# 与 nftset 死节点排除互补：
#   address=  -> 保证 DNS 一次返回多个**活**节点（抗单节点抖动）
#   nftset    -> 保证即使 DNS 返回了**死**节点也会被秒 drop（抗 TLS 超时）
#
# ⚠️ address= 只能用于非 CNAME 域名（对 CNAME 域名会让解析变空记录），
#    CNAME 域名要固定到它的最终主机名上（见 pin_target_for）。
refresh_dns_pin() {
	local maxv
	maxv="$(cfg_get_str max_valid_ips)"; maxv="${maxv:-4}"

	mkdir -p "$STATE_DIR"

	# 收集每个 pin 目标应该保留的活节点
	local domain target good
	local pinfile="/tmp/dpi_pin_targets.$$"
	: > "$pinfile"

	# 活节点候选（来自探测域名，代表整个站点群）
	local good
	good="$(probe_good_ips "$(probe_domains | head -1)")"
	[ -n "$good" ] || { rm -f "$pinfile"; return 0; }

	# 只校验前 maxv 个候选：镜像节点对各域名基本一致，
	# 全量验证会让探测耗时成倍增长（每域名 × 全部候选）。
	local candidates
	candidates="$(echo "$good" | tr ' ' '\n' | grep -v '^$' | head -n "$maxv" | tr '\n' ' ')"

	for domain in $(pin_domains); do
		# 每个域名独立校验候选节点：有的镜像节点可能只服务部分域名
		local ok_ips="" ip
		for ip in $candidates; do
			if probe_one_ip "$ip" "$domain"; then
				ok_ips="$ok_ips $ip"
			fi
		done
		[ -n "$ok_ips" ] || continue
		target="$(pin_target_for "$domain")"
		# 截断到上限
		ok_ips="$(echo "$ok_ips" | tr ' ' '\n' | grep -v '^$' | head -n "$maxv" | tr '\n' ' ')"
		echo "$target $ok_ips" >> "$pinfile"
	done

	[ -s "$pinfile" ] || { rm -f "$pinfile"; return 0; }

	# 重写 dnsmasq.conf：移除旧的 address= 行，追加新的
	local tmp="/tmp/dnsmasq.conf.pin.$$"
	grep -v "^address=/" /etc/dnsmasq.conf > "$tmp" 2>/dev/null
	local line tgt ip
	while read -r tgt ips; do
		[ -n "$tgt" ] || continue
		for ip in $ips; do
			echo "address=/$tgt/$ip" >> "$tmp"
		done
	done < "$pinfile"
	rm -f "$pinfile"

	# Static pins (confirmed-good nodes for domains whose DNS keeps returning
	# dead IPs). Appended unconditionally so they survive every rewrite.
	while read -r _sp_dom _sp_ip; do
		[ -n "$_sp_dom" ] && [ -n "$_sp_ip" ] && echo "address=/$_sp_dom/$_sp_ip" >> "$tmp"
	done <<EOF
$(static_pins)
EOF

	if ! cmp -s "$tmp" /etc/dnsmasq.conf; then
		# 语法预检：非法配置会让 dnsmasq 起不来 -> 全网 DNS 瘫痪
		if ! dnsmasq --test --conf-file="$tmp" >/dev/null 2>&1; then
			log "dns pin rejected: generated config failed dnsmasq --test"
			rm -f "$tmp"
			return 1
		fi
		cp /etc/dnsmasq.conf "$STATE_DIR/dnsmasq.conf.prev" 2>/dev/null
		cp "$tmp" /etc/dnsmasq.conf
		log "dns pin updated: $(grep '^address=/' /etc/dnsmasq.conf | tr '
' ' ')"
		# ⚠️ dnsmasq 的 reload 不会重新生成 /var/etc/dnsmasq.conf.cfgXXXX，
		# 必须 restart 才能让新的 address= 生效。
		/etc/init.d/dnsmasq restart >/dev/null 2>&1
		sleep 2
		if ! pidof dnsmasq >/dev/null 2>&1; then
			log "dnsmasq failed to restart, restoring previous config"
			cp "$STATE_DIR/dnsmasq.conf.prev" /etc/dnsmasq.conf 2>/dev/null
			/etc/init.d/dnsmasq restart >/dev/null 2>&1
		fi
	fi
	rm -f "$tmp"
	return 0
}

# ---------------------------------------------------------------------------
# dnsmasq nftset 配置
# ---------------------------------------------------------------------------
# 让 dnsmasq 把受干扰域名的解析结果写入 DEAD_TABLE/resolved set。
# 这是幂等的：先移除旧的 nftset= 行，再追加新的。
sync_dnsmasq_nftset() {
	local domains d line tmp changed=0
	domains="$(pin_domains | tr '\n' ' ')"
	[ -n "$domains" ] || return 0

	tmp="/tmp/dnsmasq.conf.nftset.$$"
	grep -v "^nftset=" /etc/dnsmasq.conf > "$tmp" 2>/dev/null
	for d in $domains; do
		echo "nftset=/$d/inet#campus_dpi#resolved" >> "$tmp"
	done

	if ! cmp -s "$tmp" /etc/dnsmasq.conf; then
		# 语法预检，非法配置会让 dnsmasq 起不来 → 全网 DNS 瘫痪
		if ! dnsmasq --test --conf-file="$tmp" >/dev/null 2>&1; then
			log "dnsmasq nftset sync rejected: config failed syntax check"
			rm -f "$tmp"
			return 1
		fi
		cp /etc/dnsmasq.conf "$STATE_DIR/dnsmasq.conf.prev" 2>/dev/null
		cp "$tmp" /etc/dnsmasq.conf
		changed=1
		log "dnsmasq nftset config updated: $(echo $domains)"
	fi
	rm -f "$tmp"

	if [ "$changed" = "1" ]; then
		# ⚠️ dnsmasq 的 reload 不会重新生成 /var/etc/dnsmasq.conf.cfgXXXX，
		# 必须 restart 才能让新的 nftset= 生效。
		/etc/init.d/dnsmasq restart >/dev/null 2>&1
		sleep 2
		if ! pidof dnsmasq >/dev/null 2>&1; then
			log "dnsmasq failed to restart, restoring previous config"
			cp "$STATE_DIR/dnsmasq.conf.prev" /etc/dnsmasq.conf 2>/dev/null
			/etc/init.d/dnsmasq restart >/dev/null 2>&1
		fi
	fi
	return 0
}

status() {
	echo "=== DPI bypass 状态 ==="
	echo "enabled : $(cfg_get_str enabled)"
	echo "cidrs   : $(bypass_cidrs | tr '\n' ' ')"
	echo "domains : $(probe_domains | tr '\n' ' ')"
	echo "--- UA3F 表 bypass 规则 ---"
	nft list chain "$UA3F_TABLE" "$UA3F_CHAIN" 2>/dev/null | grep -E "CAMPUS_BYPASS" || echo "  (未安装)"
	echo "--- bypass set ---"
	nft list set "$UA3F_TABLE" "$SET_NAME" 2>/dev/null | grep -E "elements" || echo "  (不存在)"
	echo "--- 死节点集合 ---"
	nft list set "$DEAD_TABLE" "$DEAD_SET" 2>/dev/null | grep -E "elements" || echo "  (不存在)"
	echo "--- dnsmasq resolved 集合（解析结果）---"
	nft list set "$DEAD_TABLE" resolved 2>/dev/null | grep -E "elements" || echo "  (不存在)"
	echo "--- dnsmasq nftset 配置 ---"
	grep "^nftset=" /etc/dnsmasq.conf 2>/dev/null || echo "  (未配置)"
}

daemon() {
	local interval apply_interval
	interval="$(cfg_get_str probe_interval)"; interval="${interval:-600}"
	apply_interval="$(cfg_get_str apply_interval)"; apply_interval="${apply_interval:-15}"
	mkdir -p "$STATE_DIR"

	# 开机时 UA3F 可能还没起来（ua3f 由 campus-auth 拉起），先等它建表
	local waited=0
	while [ "$waited" -lt 60 ] && ! ua3f_ready; do
		sleep 2
		waited=$((waited + 2))
	done

	# 首次启动：同步 dnsmasq nftset 配置
	sync_dnsmasq_nftset || true
	ensure_dead_rules || true

	local last_probe=0 now
	while true; do
		now="$(date +%s 2>/dev/null || echo 0)"
		if is_enabled; then
			# apply 很便宜（几条 nft 命令），高频跑以尽快自愈 UA3F 重建
			apply_rules || true
			ensure_dead_rules || true
			# 探测较重（每个节点最多 2 次 TLS 握手），低频跑
			if [ $(( now - last_probe )) -ge "$interval" ]; then
				clear_probe_cache
				refresh_dead_nodes || true
				refresh_dns_pin || true
				sync_dnsmasq_nftset || true
				last_probe="$now"
			fi
		fi
		sleep "$apply_interval"
	done
}

case "$1" in
	apply)  apply_rules; ensure_dead_rules ;;
	probe)  clear_probe_cache; refresh_dead_nodes; refresh_dns_pin; sync_dnsmasq_nftset ;;
	daemon) daemon ;;
	status) status ;;
	*)      echo "usage: $0 {apply|probe|daemon|status}" ; exit 1 ;;
esac
