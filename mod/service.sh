#!/system/bin/sh
# Google Accelerator 监督进程（Magisk/KSU late_start service）
# 职责：常驻拉起主进程、写心跳、响应停止标记。不做任何网络动作。

MODDIR=${0%/*}
DATA=/data/adb/googledirect
RUN=$DATA/run
LOG=$DATA/log
BIN=$MODDIR/bin/gdirect

mkdir -p "$RUN" "$LOG"

# 单实例：pid 文件 + 身份校验。
# 关键：不能只看 kill -0。重启后 PID 空间重置，旧 pid 文件里的号很可能被别的
# 进程占用，只看存活会误判"已在运行"直接退出，导致开机后永久不自启（实测踩过）。
# 用 /proc/<pid>/cmdline 校验确实是本脚本才算活着。
pid_is_sup() {
  [ -n "$1" ] || return 1
  [ -r "/proc/$1/cmdline" ] || return 1
  case "$(tr '\000' ' ' < "/proc/$1/cmdline" 2>/dev/null)" in
    *googledirect/service.sh*) return 0 ;;
  esac
  return 1
}

pid_is_guard() {
  [ -n "$1" ] || return 1
  [ -r "/proc/$1/cmdline" ] || return 1
  case "$(tr '\000' ' ' < "/proc/$1/cmdline" 2>/dev/null)" in
    *guard.sh*) return 0 ;;
  esac
  return 1
}

if [ -f "$RUN/service.pid" ]; then
  old=$(cat "$RUN/service.pid" 2>/dev/null)
  if [ "$old" != "$$" ] && pid_is_sup "$old"; then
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
  # 哨兵互保：guard 自己死掉后没人兜底（实测一次 guard 静默消失，之后就没人重启
  # 监督进程了）。这里顺手校验 guard.pid 身份，不在就拉起。
  if ! pid_is_guard "$(cat "$RUN/guard.pid" 2>/dev/null)"; then
    nohup sh "$MODDIR/guard.sh" >/dev/null 2>&1 &
  fi
  date +%s > "$RUN/supervisor.hb"
  cap "$LOG/daemon.out" 65536
  cap "$LOG/supervisor.log" 65536
  sleep 10
done

rm -f "$RUN/service.pid"
