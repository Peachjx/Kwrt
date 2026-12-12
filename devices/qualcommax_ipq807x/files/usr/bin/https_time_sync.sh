#!/bin/sh
# https_time_sync.sh - 校园网封UDP123时的NTP替代：从HTTPS Date头取时间校准
# 走已认证vdial出口(绑定源IP)，cron每小时执行
# 日志: /root/https_time_sync.log
LOG=/root/https_time_sync.log
PY=/usr/bin/python3
[ -x "$PY" ] || PY=python3

$PY - "$@" <<'PYEOF'
import socket, ssl, email.utils, time, subprocess, sys

# 选一个当前UP的vdial源IP (优先dial3=10.60.225.121，逐个尝试)
SOURCES = ["10.60.225.121","10.60.225.119","10.60.225.120","10.60.225.122","10.60.225.123"]
SERVERS = ["www.baidu.com","connectivitycheck.gstatic.com","www.qq.com"]

def http_date(host, bind_ip):
    addr = socket.gethostbyname(host)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(6)
    s.bind((bind_ip, 0)); s.connect((addr, 443))
    ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    ss = ctx.wrap_socket(s, server_hostname=host)
    ss.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host).encode())
    buf=b""
    while b"\r\n\r\n" not in buf and len(buf)<4096:
        d=ss.recv(1024)
        if not d: break
        buf+=d
    ss.close()
    for line in buf.decode("latin1").split("\r\n"):
        if line.lower().startswith("date:"):
            dt = email.utils.parsedate_to_datetime(line.split(":",1)[1].strip())
            return dt.timestamp()
    return None

samples=[]
for host in SERVERS:
    for src in SOURCES:
        try:
            ts = http_date(host, src)
            if ts:
                samples.append((ts, host, src)); break
        except Exception:
            continue
    if len(samples)>=2: break

if not samples:
    print("FAIL: no HTTPS time source reachable")
    sys.exit(1)

# 取中位数样本(避免单源偏差)，用第一个成功源的服务器时间
samples.sort(key=lambda x:x[0])
ts = samples[len(samples)//2][0]
now = time.time()
drift = ts - now
stamp = time.strftime("%F %T", time.localtime(ts))
print("sample=%s drift=%.1fs set=%s" % (samples[0][1], drift, stamp))

if abs(drift) < 2:
    print("OK: drift < 2s, no change")
    sys.exit(0)

# BusyBox date -s 支持 "YYYY-MM-DD HH:MM:SS"
rc = subprocess.call(["date","-s",stamp])
print("date -s rc=%d" % rc)
sys.exit(rc)
PYEOF
rc=$?
echo "$(date '+%F %T') https_time_sync rc=$rc" >> "$LOG"
exit $rc
