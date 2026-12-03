#!/system/bin/sh
# KSU/Magisk 模块动作按钮：打印一次当前状态。

MODDIR=${0%/*}
"$MODDIR/bin/gdirect" status
echo
echo "日志: /data/adb/googledirect/log/gdirect.log"
