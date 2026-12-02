#!/system/bin/sh
# 卸载：先撤规则再删数据，避免残留劫持导致断网
MODDIR=${0%/*}
BIN=$MODDIR/bin/gsnishaper
DATA=/data/adb/gsnishaper
[ -x "$BIN" ] && GSNISHAPER_CONFIG=$DATA/config.json "$BIN" rules down >/dev/null 2>&1
[ -x "$BIN" ] && GSNISHAPER_CONFIG=$DATA/config.json "$BIN" ctl stop >/dev/null 2>&1
sleep 1
[ -f "$DATA/run/gsnishaper.pid" ] && kill "$(cat "$DATA/run/gsnishaper.pid" 2>/dev/null)" 2>/dev/null
pkill -f "gsnishaper run" 2>/dev/null
rm -rf "$DATA"
