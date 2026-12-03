#!/system/bin/sh
# Google Accelerator 外层哨兵（安装到 /data/adb/service.d/zz-gd-guard.sh）
# 每 60s 检查监督进程是否存活；不在就重新拉起。只做这一件事。

MODDIR=/data/adb/modules/googledirect
DATA=/data/adb/googledirect
RUN=$DATA/run
LOG=$DATA/log
mkdir -p "$RUN" "$LOG"

# 单实例：pid 文件 + 身份校验。被重复拉起时旧实例还活着就直接退出，
# 否则哨兵会随每次 fork 累积（实测曾堆到 50 个以上，白耗电）。
# 注意：必须校验 /proc/<pid>/cmdline，不能只看 kill -0——重启后 PID 空间重置，
# 旧 pid 号会被别的进程占用，只看存活会误判自己还活着而永不启动。
pid_is_guard() {
  [ -n "$1" ] || return 1
  [ -r "/proc/$1/cmdline" ] || return 1
  case "$(tr '\000' ' ' < "/proc/$1/cmdline" 2>/dev/null)" in
    *guard.sh*) return 0 ;;
  esac
  return 1
}

pid_is_sup() {
  [ -n "$1" ] || return 1
  [ -r "/proc/$1/cmdline" ] || return 1
  case "$(tr '\000' ' ' < "/proc/$1/cmdline" 2>/dev/null)" in
    *googledirect/service.sh*) return 0 ;;
  esac
  return 1
}

PIDF=$RUN/guard.pid
if [ -f "$PIDF" ]; then
  old=$(cat "$PIDF" 2>/dev/null)
  if [ "$old" != "$$" ] && pid_is_guard "$old"; then
    exit 0
  fi
fi
echo $$ > "$PIDF"

while true; do
  sleep 60
  [ -f "$RUN/stopped" ] && continue
  [ -x "$MODDIR/service.sh" ] || continue
  if pid_is_sup "$(cat "$RUN/service.pid" 2>/dev/null)"; then
    continue
  fi
  echo "$(date +%s) guard restart" >> "$LOG/guard.log"
  s=$(wc -c < "$LOG/guard.log" 2>/dev/null)
  [ -n "$s" ] && [ "$s" -gt 32768 ] && tail -c 32768 "$LOG/guard.log" > "$LOG/guard.tmp" && mv "$LOG/guard.tmp" "$LOG/guard.log"
  nohup sh "$MODDIR/service.sh" >/dev/null 2>&1 &
done