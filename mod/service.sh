#!/system/bin/sh
# Google Accelerator 监督进程（Magisk/KSU late_start service）
# 职责：常驻拉起主进程、写心跳、响应停止标记。不做任何网络动作。

MODDIR=${0%/*}
DATA=/data/adb/googledirect
RUN=$DATA/run
LOG=$DATA/log
BIN=$MODDIR/bin/gdirect

mkdir -p "$RUN" "$LOG"

# 单实例：pid 文件 + 存活校验。进程被强杀后残留的 pid 不会挡住下次启动。
if [ -f "$RUN/service.pid" ]; then
  old=$(cat "$RUN/service.pid" 2>/dev/null)
  if [ -n "$old" ] && [ "$old" != "$$" ] && kill -0 "$old" 2>/dev/null; then
    exit 0
  fi
fi
echo $$ > "$RUN/service.pid"
rm -f "$RUN/stopped"

# 外层日志上限（主进程自己的日志由程序轮转，这里只兜 supervisor 自身的输出）
cap() {
  f=$1; max=$2
  [ -f "$f" ] || return 0
  s=$(wc -c < "$f" 2>/dev/null)
  [ -n "$s" ] && [ "$s" -gt "$max" ] && tail -c "$max" "$f" > "$f.tmp" && mv "$f.tmp" "$f"
}

while true; do
  [ -f "$RUN/stopped" ] && break
  if ! pidof gdirect >/dev/null 2>&1; then
    "$BIN" run >> "$LOG/daemon.out" 2>&1 &
    echo "$(date +%s) start daemon" >> "$LOG/supervisor.log"
  fi
  date +%s > "$RUN/supervisor.hb"
  cap "$LOG/daemon.out" 65536
  cap "$LOG/supervisor.log" 65536
  sleep 10
done

rm -f "$RUN/service.pid"
