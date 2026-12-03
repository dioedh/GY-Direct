#!/system/bin/sh
# 卸载清理：停进程、撤 iptables、删数据目录。不留残留。

pkill -f "bin/gdirect run" 2>/dev/null
pkill -f "googledirect/service.sh" 2>/dev/null

# 必须撤掉插在 AdGuard 链里的 DNS 钩子。v1.2.4 起模块会把 53 劫持插到 ADGUARD 链首位，
# 若不撤，卸载后这些规则仍把 DNS 送到已无人监听的 15353，表现为「卸了模块全网都解析不了」。
while iptables -t nat -D ADGUARD -p udp -m udp --dport 53 -m owner ! --uid-owner 0 -j REDIRECT --to-ports 15353 2>/dev/null; do :; done
while iptables -t nat -D ADGUARD -p tcp -m tcp --dport 53 -m owner ! --uid-owner 0 -j REDIRECT --to-ports 15353 2>/dev/null; do :; done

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
rm -f /data/adb/service.d/zz-dnsfilter.sh
rm -rf /data/adb/googledirect
