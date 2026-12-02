#!/system/bin/sh
# Magisk / KernelSU 安装钩子
SKIPUNZIP=0
ui_print "- 安装 GY Direct（谷歌与 YouTube 定向加速）"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/gsnishaper" 0 0 0755
set_perm "$MODPATH/bin/ctl.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
ui_print "- 保留已有配置（如有）"
