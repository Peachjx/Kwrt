#!/bin/sh
# fallback_egress.sh - 动态选择"综合负载最低"的出口作为 LAN 兜底策略路由
# 综合评分 = 负载排名 + 设备数排名 + 连接数排名 (rank 0 = 最低)
# 三个维度量纲不同，用排名求和避免归一化偏差；并列时以负载更低者胜出。
# --apply : 更新兜底 ip rule (pref 2999)；默认只打印评分表 (dry-run)

STATE=/tmp/multidial
# pref 3000: 在 main(32766) 之前生效; 避开 multidial apply_assign 每分钟清理的 2000-2999 段
PREF=3000

WIN=$(cat "$STATE/rate_window" 2>/dev/null || echo 1)
case "$WIN" in ''|*[!0-9]*) WIN=1;; esac
[ "$WIN" -ge 1 ] || WIN=1

N=$(cat "$STATE/count" 2>/dev/null || echo 5)
case "$N" in ''|*[!0-9]*) N=5;; esac
[ "$N" -le 5 ] || N=5

UP=""
for i in $(seq 1 "$N"); do
    grep -qE "^${i}[[:space:]]+UP" "$STATE/dial_state" 2>/dev/null || continue
    RX=$(sed -n "${i}p" "$STATE/rx_rates" 2>/dev/null); case "$RX" in ''|*[!0-9]*) RX=0;; esac
    TX=$(sed -n "${i}p" "$STATE/tx_rates" 2>/dev/null); case "$TX" in ''|*[!0-9]*) TX=0;; esac
    if [ "$RX" -ge "$TX" ]; then LOAD=$((RX / WIN)); else LOAD=$((TX / WIN)); fi
    DEVS=$(awk -v d="$i" '$2==d{n++}END{print n+0}' "$STATE/assign.map" 2>/dev/null)
    CONNS=$(awk -v rf="$STATE/conn_per_ip" -v d="$i" \
        'FILENAME==rf{split($0,a," ");c[a[1]]=a[2]+0;next} $2==d{s+=c[$1]+0}END{print s+0}' \
        "$STATE/conn_per_ip" "$STATE/assign.map" 2>/dev/null)
    eval "load_$i=$LOAD; devs_$i=$DEVS; conns_$i=$CONNS"
    UP="$UP $i"
done

[ -n "$UP" ] || { echo "no UP egress"; exit 1; }

BEST=0; BEST_SCORE=999999; BEST_LOAD=0
echo "dial  load_Bps  devs  conns  rLoad  rDevs  rConns  score"
for i in $UP; do
    eval li=\$load_$i; eval di=\$devs_$i; eval ci=\$conns_$i
    rl=0; rd=0; rc=0
    for j in $UP; do
        [ "$j" = "$i" ] && continue
        eval lj=\$load_$j; eval dj=\$devs_$j; eval cj=\$conns_$j
        # rank = 比 i 更空闲的出口数 (值越小越空闲); 最高负载者 rank=N-1
        [ "$li" -gt "$lj" ] && rl=$((rl + 1))
        [ "$di" -gt "$dj" ] && rd=$((rd + 1))
        [ "$ci" -gt "$cj" ] && rc=$((rc + 1))
    done
    score=$((rl + rd + rc))
    printf "dial%s  %s  %s  %s  %s  %s  %s  %s\n" "$i" "$li" "$di" "$ci" "$rl" "$rd" "$rc" "$score"
    if [ "$score" -lt "$BEST_SCORE" ] || { [ "$score" -eq "$BEST_SCORE" ] && [ "$li" -lt "$BEST_LOAD" ]; }; then
        BEST=$i; BEST_SCORE=$score; BEST_LOAD=$li
    fi
done

TABLE=$((230 + BEST))
echo "WINNER=dial$BEST table=$TABLE score=$BEST_SCORE win=$(date '+%F %T')"

if [ "$1" = "--apply" ]; then
    # 幂等：当前已指向目标表则不动，避免每分钟 del/add 抖动
    CUR_TBL=$(ip rule 2>/dev/null | grep "^${PREF}:" | sed -n 's/.*lookup \([0-9][0-9]*\).*/\1/p' | head -1)
    if [ "$CUR_TBL" = "$TABLE" ]; then
        echo "UNCHANGED: pref $PREF already -> table $TABLE"
        exit 0
    fi
    # 先清掉旧兜底规则(按 pref 精确删，避免重复规则堆积)
    while ip rule 2>/dev/null | grep -q "^${PREF}:"; do
        ip rule del pref "$PREF" 2>/dev/null || break
    done
    # 表内已含 172.31.255.0/24 dev br-lan scope link，LAN 互访走直连不出外网
    ip rule add from 172.31.255.0/24 lookup "$TABLE" pref "$PREF"
    echo "APPLIED: ip rule add from 172.31.255.0/24 lookup $TABLE pref $PREF"
    ip rule 2>/dev/null | grep "^${PREF}:"
fi
