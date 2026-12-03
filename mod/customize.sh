#!/system/bin/sh
# 安装收尾：权限、旧版残留清理。不做任何联网动作。

SKIPUNZIP=1
ui_print "- Google Accelerator 安装中"

unzip -o "$ZIPFILE" -x 'META-INF/*' -d "$MODPATH" >/dev/null 2>&1

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/guard.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/bin/gdirect" 0 0 0755
set_perm "$MODPATH/bin/ctl.sh" 0 0 0755

mkdir -p "$MODPATH/bin"
# 外层哨兵放到 service.d，模块目录被替换时依然能重新拉起。
mkdir -p /data/adb/service.d
cp -f "$MODPATH/guard.sh" /data/adb/service.d/zz-gd-guard.sh
chmod 0755 /data/adb/service.d/zz-gd-guard.sh

# 上一代可能留下的 webroot 与旧日志一并清理，避免 WebUI 入口残留。
rm -rf "$MODPATH/webroot"
mkdir -p /data/adb/googledirect/run /data/adb/googledirect/log
chmod 0755 /data/adb/googledirect /data/adb/googledirect/run /data/adb/googledirect/log

# 串联守护：dns-filter(mosdns) 与 gdirect 共存，保证单实例与 53 劫持稳定
cp -f "$MODPATH/bin/zz-dnsfilter.sh" /data/adb/service.d/zz-dnsfilter.sh
chmod 0755 /data/adb/service.d/zz-dnsfilter.sh
ui_print "- 安装完成，重启后自动生效"
