#!/system/bin/sh
# 统一入口：WebUI 与命令行都走这里
moddir() {
  d="${0%/*}"
  [ "$d" = "$0" ] && d="."
  (cd "$d" 2>/dev/null && pwd)
}
MODDIR=$(moddir)
MODDIR=${MODDIR%/bin}
DATA=/data/adb/gsnishaper
RUN=$DATA/run
export GSNISHAPER_CONFIG=${GSNISHAPER_CONFIG:-$DATA/config.json}
BIN=$MODDIR/bin/gsnishaper

supervisor_pid() {
  [ -f "$RUN/supervisor.pid" ] && cat "$RUN/supervisor.pid" 2>/dev/null
}

do_stop() {
  mkdir -p "$RUN"
  # 先立停止标记：看门狗看到它就退出，否则 3 秒后会把进程重新拉起（旧版停止按钮无效的根因）
  : > "$RUN/stopped"
  sp=$(supervisor_pid)
  [ -n "$sp" ] && kill -9 "$sp" 2>/dev/null
  "$BIN" ctl stop >/dev/null 2>&1
  sleep 2
  [ -f "$RUN/gsnishaper.pid" ] && kill -9 "$(cat "$RUN/gsnishaper.pid" 2>/dev/null)" 2>/dev/null
  # 规则必须同时撤掉：53 是全量劫持，端口一关但规则还在 = 全系统 DNS 断网
  "$BIN" rules down >/dev/null 2>&1
  rm -f "$RUN/supervisor.pid"
}

do_start() {
  mkdir -p "$RUN"
  rm -f "$RUN/stopped"
  sp=$(supervisor_pid)
  if [ -n "$sp" ] && kill -0 "$sp" 2>/dev/null; then
    echo '{"ok":true,"msg":"看门狗在运行，已确保拉起"}'
    return
  fi
  sh "$MODDIR/service.sh" >/dev/null 2>&1 &
  echo '{"ok":true,"msg":"已下发启动"}'
}

case "$1" in
  status|test|version)
    exec "$BIN" "$1"
    ;;
  frag)
    shift
    exec "$BIN" ctl frag "$@"
    ;;
  reload)
    exec "$BIN" ctl reload
    ;;
  cfg)
    shift
    exec "$BIN" cfg "$@"
    ;;
  stop)
    do_stop
    echo '{"ok":true,"msg":"已停止，接管规则已撤销"}'
    ;;
  start)
    do_start
    ;;
  restart)
    do_stop
    do_start
    ;;
  rulesup)
    exec "$BIN" rules up
    ;;
  rulesdown)
    exec "$BIN" rules down
    ;;
  *)
    echo "用法: ctl.sh <status|test|start|stop|restart|reload|frag|cfg|rulesup|rulesdown|version>"
    ;;
esac
