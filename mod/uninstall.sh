#!/system/bin/sh
# 卸载清理：停进程、撤 iptables、删数据目录。不留残留。

pkill -f "bin/gdirect run" 2>/dev/null
pkill -f "googledirect/service.sh" 2>/dev/null

iptables -t nat -D OUTPUT -j GSNI_NAT 2>/dev/null
iptables -D OUTPUT -j GSNI_QUIC 2>/dev/null
iptables -t nat -F GSNI_NAT 2>/dev/null
iptables -t nat -X GSNI_NAT 2>/dev/null
iptables -F GSNI_QUIC 2>/dev/null
iptables -X GSNI_QUIC 2>/dev/null

ip6tables -D OUTPUT -j GSNI6_V6 2>/dev/null
ip6tables -F GSNI6_V6 2>/dev/null
ip6tables -X GSNI6_V6 2>/dev/null

rm -f /data/adb/service.d/zz-gd-guard.sh
rm -rf /data/adb/googledirect
