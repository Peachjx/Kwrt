#!/bin/sh
# Build game / platform domain lists for multidial's GAME FREEZE from the
# v2fly/domain-list-community dataset (CDN mirror, refreshed on demand).
#   game_domains.txt     -> in-match game server domains  (GAME-PLAY)
#   platform_domains.txt -> launcher / download / update  (GAME-DL)
#   domain_labels.txt    -> "<domain>\t<label>" for UI (what game/platform)
#   *.user.txt           -> hand-maintained, NEVER overwritten by this script
# Safe to re-run: writes temp files then atomically replaces on success.
# If a fetch fails, keeps the previous list for that category.

BASE="https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data"
DIR="/etc/campus-auth"
TMP="/tmp/game_domains_build.$$"
mkdir -p "$TMP"

# fetch <geosite-file> -> stdout (plain domain lines only)
fetch() {
    curl -fsSL --max-time 20 "$BASE/$1" 2>/dev/null | awk '
        { sub(/\r$/,""); sub(/#.*/,"") }
        /^[[:space:]]*$/ { next }
        /^include:/ { next }
        /^regexp:/  { next }
        /^full:/    { sub(/^full:/,""); print; next }
        /^[[:space:]]*[a-z0-9@!._-]+$/ { print $1 }
    '
}

# Generic (non-game) domains that must NEVER trigger a game freeze: mail,
# portals, cloud, OS update, common CDNs. Prevents false positives that would
# pin an office/mail device and block its rebalance for 10 minutes.
BROAD='^(163|126|yeah|netease|qq|weixin|wechat|tencent|weiyun|qcloud|myqcloud|aliyun|alibaba|taobao|tmall|jd|baidu|bilibili|github|gitlab|microsoft|live|outlook|office|windows|apple|icloud|google|gmail|sina|sohu|139|woa|lanhu|feishu|dingtalk|cloudflare|akamai|akamaized|edgesuite|edgekey|hwcdn|fastly|amazonaws|azure|discuz|phpwind)([.]|$)'

normalize() {
    tr 'A-Z' 'a-z' < "$1" | sed -e 's/^\.//' -e '/^#/d' -e '/^[[:space:]]*$/d' \
        -e '/[[:space:]]/d' -e '/^[0-9][0-9.]*$/d' | sort -u | \
    grep -Ev "$BROAD"
}

# fetch one geosite file, append domains to $1 (raw) and record label in $2.
# $3 = geosite file name, $4 = human label.
fetch_labeled() {
    fetch "$3" >> "$1"
    [ -n "$4" ] || return 0
    fetch "$3" | sed -e 's/#.*//' -e '/^[[:space:]]*$/d' | sort -u | \
        awk -v lbl="$4" '{print $0 "\t" lbl}' >> "$2"
}

: > "$TMP/play.raw"
: > "$TMP/dl.raw"
: > "$TMP/labels.raw"

# ---- GAME-PLAY: use only GAME-SPECIFIC geosites (no whole vendor lists) ----
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" category-games-cn  "国内游戏"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" mihoyo-cn         "米哈游"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" kurogames         "库洛游戏"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" hypergryph        "鹰角网络"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" bilibili-game     "B站游戏"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" seasun            "西山居"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" changyou          "畅游"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" tiancity          "天游/钛金"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" aligames          "阿里游戏"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" 4399              "4399"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" valorant          "无畏契约 VALORANT"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" riot              "拳头游戏 Riot"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" dota2             "DOTA2"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" minecraft         "我的世界 Minecraft"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" 2kgames           "2K Games"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" ubisoft           "育碧 Ubisoft"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" gog               "GOG"
fetch_labeled "$TMP/play.raw" "$TMP/labels.raw" garena            "Garena"

# ---- GAME-DL: launcher / CDN / download / update endpoints ----------------
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" steamcn            "Steam 中国"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" steam              "Steam"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" epicgames          "Epic Games"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" xbox               "Xbox"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" playstation        "PlayStation"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" nintendo           "Nintendo"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" rockstar           "R星 Rockstar"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" battlenet          "战网 Battle.net"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" blizzard           "暴雪 Blizzard"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" origin             "Origin"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" ea                 "EA"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" riot               "拳头游戏 Riot"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" vanguard           "Vanguard"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" wargaming          "Wargaming"
fetch_labeled "$TMP/dl.raw" "$TMP/labels.raw" wegame             "WeGame"

# Manual seeds (authoritative, always present even if CDN is down).
# Format for label seed: "domain<TAB>label"
cat >> "$TMP/play.raw" <<'EOF'
pvp.qq.com
gp.qq.com
agame.qq.com
lol.qq.com
dnf.qq.com
cf.qq.com
game.qq.com
yuanshen.com
hoyoverse.com
mihoyo.com
bhsr.com
juequling.com
riotgames.com
leagueoflegends.com
minecraft.net
mojang.com
xboxlive.com
playstation.com
battle.net
blizzard.com
roblox.com
EOF
cat >> "$TMP/play.labels" <<'EOF'
pvp.qq.com	王者荣耀
gp.qq.com	王者荣耀
agame.qq.com	腾讯游戏
lol.qq.com	英雄联盟 LOL
dnf.qq.com	地下城与勇士 DNF
cf.qq.com	穿越火线 CF
game.qq.com	腾讯游戏
yuanshen.com	原神
hoyoverse.com	米哈游 HoYoverse
mihoyo.com	米哈游
bhsr.com	崩坏：星穹铁道
juequling.com	绝区零
riotgames.com	拳头游戏 Riot
leagueoflegends.com	英雄联盟 LOL
minecraft.net	我的世界 Minecraft
mojang.com	我的世界 Minecraft
xboxlive.com	Xbox Live
playstation.com	PlayStation
battle.net	战网 Battle.net
blizzard.com	暴雪 Blizzard
roblox.com	Roblox
EOF
cat >> "$TMP/dl.raw" <<'EOF'
steamcommunity.com
steamstatic.com
steampowered.com
steamcontent.com
steamserver.net
steamcdn-a.akamaihd.net
wmsj.cn
steamchina.com
epicgames.com
epicgames.dev
xbox.com
rockstargames.com
epicgames-download.com
download.discord.com
discord.com
discordapp.net
cdn.cloudflare.steamstatic.com
launcher.leagueoflegends.com
updates.playstation.com
download.playstation.com
EOF
cat >> "$TMP/dl.labels" <<'EOF'
steamcommunity.com	Steam 社区
steamstatic.com	Steam 静态资源/下载
steampowered.com	Steam
steamcontent.com	Steam 内容下载
steamcdn-a.akamaihd.net	Steam CDN
steamchina.com	Steam 中国
epicgames.com	Epic Games
epicgames.dev	Epic Games
xbox.com	Xbox
rockstargames.com	R星 Rockstar
discord.com	Discord
discordapp.net	Discord
launcher.leagueoflegends.com	英雄联盟 客户端
EOF
cat "$TMP/play.labels" "$TMP/dl.labels" >> "$TMP/labels.raw" 2>/dev/null

# Only replace a list when we actually downloaded data (avoid wiping on outage)
if [ -s "$TMP/play.raw" ]; then
    normalize "$TMP/play.raw" > "$TMP/game_domains.txt"
    grep '\.' "$TMP/game_domains.txt" > "$TMP/game_domains.txt.f" || true
    mv "$TMP/game_domains.txt.f" "$TMP/game_domains.txt"
    if [ -s "$TMP/game_domains.txt" ]; then
        cp "$TMP/game_domains.txt" "$DIR/game_domains.txt"
        echo "game_domains.txt: $(wc -l < "$TMP/game_domains.txt") entries"
    fi
fi
if [ -s "$TMP/dl.raw" ]; then
    normalize "$TMP/dl.raw" > "$TMP/platform_domains.txt"
    grep '\.' "$TMP/platform_domains.txt" > "$TMP/platform_domains.txt.f" || true
    mv "$TMP/platform_domains.txt.f" "$TMP/platform_domains.txt"
    if [ -s "$TMP/platform_domains.txt" ]; then
        cp "$TMP/platform_domains.txt" "$DIR/platform_domains.txt"
        echo "platform_domains.txt: $(wc -l < "$TMP/platform_domains.txt") entries"
    fi
fi

# Build domain->label map. Labels from geosite files + manual seeds; drop
# generic domains with the same BROAD filter. Last label wins is fine.
if [ -s "$TMP/labels.raw" ]; then
    tr 'A-Z' 'a-z' < "$TMP/labels.raw" | \
        grep -Ev "$BROAD" | \
        grep '\.' | \
        sort -u -k1,1 > "$TMP/domain_labels.txt"
    cp "$TMP/domain_labels.txt" "$DIR/domain_labels.txt"
    echo "domain_labels.txt: $(wc -l < "$TMP/domain_labels.txt") entries"
fi

rm -rf "$TMP"
date +%s > "$DIR/.game_domains_updated"
echo "done $(date '+%F %T')"
