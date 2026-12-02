#!/system/bin/sh
# 便捷控制入口：ctl.sh status|start|stop|restart|reload|rules|log

BIN=/data/adb/modules/googledirect/bin/gdirect
RUN=/data/adb/googledirect/run

case "$1" in
  status)  "$BIN" status ;;
  start)   rm -f "$RUN/stopped"; pgrep -f "bin/gdirect run" >/dev/null || "$BIN" run & ;;
  stop)    touch "$RUN/stopped"; pkill -f "bin/gdirect run" ;;
  restart) "$0" stop; sleep 1; "$0" start ;;
  reload)  "$BIN" ctl reload ;;
  rules)   "$BIN" rules "${2:-up}" ;;
  log)     tail -n "${2:-60}" /data/adb/googledirect/log/gdirect.log ;;
  *) echo "用法: ctl.sh status|start|stop|restart|reload|rules|log" ;;
esac
