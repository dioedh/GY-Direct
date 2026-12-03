#!/system/bin/sh
# dns-filter 配套守护：保证 mosdns 单实例 + 53 劫持稳定
# 链路：UDP53 -> mosdns5353(广告拦截) -> gdirect 15353(干净解析)
#       TCP53 -> gdirect 15353（OUTPUT 兜底，绕过 dns-filter 在 GSNI_NAT 里插的 RETURN）
# 说明：dns-filter 未安装时本脚本自动空转，不影响系统解析。
sleep 25
DATA=/data/adb/dns-filter
BIN=/data/adb/modules/dns-filter/bin/mosdns
LOG=$DATA/log/guard.log

log() {
  [ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt 262144 ] && mv -f "$LOG" "$LOG.1"
  echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG"
}

startmos() {
  cd "$DATA/run" || return 1
  setsid "$BIN" start -c config.runtime.yaml -d "$DATA/run" </dev/null >>"$DATA/log/mosdns.out" 2>&1 &
  sleep 2
}

while true; do
  # dns-filter 没装或被禁用：不干预
  if [ ! -x "$BIN" ] || [ -f /data/adb/modules/dns-filter/disable ]; then
    sleep 30
    continue
  fi

  n=$(pidof mosdns | wc -w)
  if [ "$n" -eq 0 ]; then
    log "mosdns 缺失，拉起"
    startmos
  elif [ "$n" -gt 1 ]; then
    log "mosdns 多实例($n)，清理重建"
    for p in $(pidof mosdns); do kill -9 "$p"; done
    sleep 2
    startmos
  fi

  # 日志限容：超 512K 保留尾部 256K
  for lf in "$DATA/log/dns-filter.log" "$DATA/log/mosdns.out"; do
    if [ -f "$lf" ] && [ "$(wc -c < "$lf" 2>/dev/null || echo 0)" -gt 524288 ]; then
      tail -c 262144 "$lf" > "$lf.tmp" && mv -f "$lf.tmp" "$lf"
    fi
  done

  # UDP53 走 mosdns（dns-filter 自愈会自己插，这里只做兜底）
  iptables -t nat -C GSNI_NAT -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || \
    iptables -t nat -I GSNI_NAT 1 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null

  # TCP53 兜底：dns-filter 会在 GSNI_NAT 里插 tcp RETURN 终止那条链，
  # 回到 OUTPUT 后由这条规则接管，保证 TCP 查询仍进 gdirect 而不是直连运营商
  iptables -t nat -C OUTPUT -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 15353 2>/dev/null || \
    iptables -t nat -A OUTPUT -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 15353 2>/dev/null

  sleep 10
done
