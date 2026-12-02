#!/system/bin/sh
# Magisk 模块「操作」按钮：显示状态并重启守护进程
MODDIR=${0%/*}
DATA=/data/adb/gsnishaper
echo "== GY Direct =="
GSNISHAPER_CONFIG=$DATA/config.json "$MODDIR/bin/gsnishaper" status
echo ""
echo "正在重启…"
"$MODDIR/bin/gsnishaper" ctl stop >/dev/null 2>&1
sleep 2
sh "$MODDIR/service.sh" >/dev/null 2>&1 &
