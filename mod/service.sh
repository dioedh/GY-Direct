#!/system/bin/sh
# gsnishaper 开机自启 + 看门狗
d="${0%/*}"; [ "$d" = "$0" ] && d="."
MODDIR=$(cd "$d" 2>/dev/null && pwd)
DATA=/data/adb/gsnishaper
BIN=$MODDIR/bin/gsnishaper
LOG=$DATA/log

# 等系统完全起来，避免与 netd/iptables 初始化抢跑
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ $i -lt 120 ]; do
  sleep 1
  i=$((i+1))
done
sleep 5

mkdir -p "$DATA/run" "$LOG"

# 单实例守卫：已有看门狗在跑就直接退出，多个看门狗会互抢端口并反复重启
if [ -f "$DATA/run/supervisor.pid" ]; then
  oldsp=$(cat "$DATA/run/supervisor.pid" 2>/dev/null)
  if [ -n "$oldsp" ] && kill -0 "$oldsp" 2>/dev/null; then
    exit 0
  fi
fi

# 首次安装写入配置；升级不清空用户改动
[ -f "$DATA/config.json" ] || cp -f "$MODDIR/config.json" "$DATA/config.json"

# 日志容量上限：超 256KB 先截断，防止长期运行撑爆 /data
if [ -f "$LOG/supervisor.log" ] && [ "$(stat -c %s "$LOG/supervisor.log" 2>/dev/null || echo 0)" -gt 262144 ]; then
  tail -c 65536 "$LOG/supervisor.log" > "$LOG/supervisor.log.tmp" 2>/dev/null
  mv -f "$LOG/supervisor.log.tmp" "$LOG/supervisor.log"
fi

# 已有实例先清掉，避免重复接管
if [ -f "$DATA/run/gsnishaper.pid" ]; then
  old=$(cat "$DATA/run/gsnishaper.pid" 2>/dev/null)
  [ -n "$old" ] && kill "$old" 2>/dev/null
  sleep 1
fi

# 看门狗：异常退出自动拉起；60 秒内连续失败 10 次则停手，避免耗电死循环
# 必须在前台循环写 pid：放进 ( ) & 子 shell 时 $$ 还是父 pid，守卫会失灵。
echo $$ > "$DATA/run/supervisor.pid"
fails=0
while true; do
  # 用户点了「停止」就退出，别把进程又拉回来
  [ -f "$DATA/run/stopped" ] && break
  start=$(date +%s)
  "$BIN" run >> "$LOG/supervisor.log" 2>&1
  now=$(date +%s)
  ran=$((now-start))
  if [ $ran -lt 30 ]; then
    fails=$((fails+1))
  else
    fails=0
  fi
  [ $fails -ge 10 ] && break
  sleep 3
done
rm -f "$DATA/run/supervisor.pid"
