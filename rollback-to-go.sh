#!/bin/bash
# 一键回滚到 Go 版 mosdns（v5.1.3）
#
# 注意：/etc/mosdns/config.yaml 里包含 mosdns-rs 专属扩展键，
#       原版 mosdns 用 ErrorUnused=true 解析 YAML，遇到未知键会启动失败。
#       本脚本会生成去掉 Rust 专属键的 /etc/mosdns/config-go.yaml 给 Go 版使用，
#       原 /etc/mosdns/config.yaml 保持不变，随时可以再切回 mosdns-rs。
set -euo pipefail

GO_BIN="${GO_BIN:-/usr/local/bin/mosdns-v5.1.3}"
SRC_CFG="/etc/mosdns/config.yaml"
GO_CFG="/etc/mosdns/config-go.yaml"
MONITOR_PID=""

cleanup() {
    if [[ -n "$MONITOR_PID" ]]; then
        kill -CONT "$MONITOR_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

if [[ ! -x "$GO_BIN" ]]; then
    echo "ERROR: Go 版二进制不存在或不可执行: $GO_BIN" >&2
    exit 1
fi

echo "[1/4] 暂停 monitor.sh 并停掉当前 mosdns-rs"
MONITOR_PID="$(pgrep -f '/root/monitor\.sh' | head -n1 || true)"
if [[ -n "$MONITOR_PID" ]]; then
    kill -STOP "$MONITOR_PID"
fi
pkill -x mosdns 2>/dev/null || true
pkill -x mosdns-rs 2>/dev/null || true
for _ in $(seq 1 30); do
    if ! pgrep -x mosdns >/dev/null 2>&1 && ! pgrep -x mosdns-rs >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done

echo "[2/4] 生成 Go 版可用配置（摘掉全部 mosdns-rs 专属键）"
sed -E \
    -e '/^[[:space:]]*(max_size_mb|keep|keep_files|fail_dir|fail_per_min|fail_keep_days|fail_max_mb|max_inflight):/d' \
    "$SRC_CFG" > "$GO_CFG"
sed -n '1,8p' "$GO_CFG"

echo "[3/4] 启动 Go 版: $GO_BIN"
cd /root && setsid -f "$GO_BIN" start -c "$GO_CFG" >/var/log/mosdns.out 2>&1 </dev/null
sleep 2

echo "[4/4] 检查"
ps -o pid,ppid,etime,rss,cmd -p "$(pgrep -x mosdns-v5.1.3 || pgrep -x mosdns || echo 0)" 2>/dev/null || true
ss -lntup | grep ':53 ' || true
dig @127.0.0.1 www.baidu.com A +short +time=3 | head -2 || true

echo
echo "回滚完成（原 $SRC_CFG 未被改动，Go 版使用 $GO_CFG）。"
