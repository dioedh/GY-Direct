// frag.go TLS 分片层。把首个 ClientHello 记录按 snishaper-core/tlsfrag 的算法
// 拆成多个 TLS 记录发送，绕开按明文 SNI 做的特征阻断；记录之后的字节原样透传。
package main

import (
	"errors"
	"net"
	"time"

	"github.com/SnishaperTeam/snishaper-core/tlsfrag"
)

// plan 一组分片参数。
type plan struct {
	records  int
	segments int
	interval int
	modMinor bool
	splitHdr bool
	altVer   bool
	name     string
}

// offPlan 「不分片」：一次把整个 ClientHello 发完。
// 本线路实测对谷歌域直发反而最通，所以它排在策略序列第一位。
var offPlan = plan{records: 1, segments: 1, name: "不分片"}

// plansFor 返回该域名的策略尝试顺序：先直发（最快），失败再逐级加碎。
func plansFor(s *settings) []plan {
	f := s.Frag
	cur := plan{f.Records, f.Segments, f.IntervalMs, f.ModMinorVer, f.HeaderSplit, f.AltRecordVer, "当前"}
	p8 := plan{8, f.Segments, 20, true, false, false, "8段20ms"}
	p16 := plan{16, f.Segments, 12, true, false, false, "16段12ms"}
	pHdr := plan{4, f.Segments, 60, true, true, false, "header拆分"}
	out := []plan{offPlan}
	if cur.records > 1 {
		out = append(out, cur)
	}
	return append(out, p8, p16, pHdr)
}

// sendPlan 在已连接的 conn 上按 plan 发送首个 TLS 记录。
// 返回 ClientHello 里的 SNI 位置（供上层判断），失败返回错误。
func sendPlan(conn net.Conn, record []byte, sniPos, sniLen int, p plan) error {
	if p.records <= 1 && p.segments <= 1 {
		_, err := conn.Write(record)
		return err
	}
	return tlsfrag.SendRecords(conn, record, sniPos, sniLen, p.records, p.segments,
		false, false, p.modMinor, p.splitHdr, p.altVer,
		time.Duration(p.interval)*time.Millisecond)
}

// fragConn 包装一个连接，只对首次写入的 ClientHello 做分片，之后全透传。
// DoH 与证书验证复用它，保证「验证时用的手法」和「真实连接时用的手法」一致。
type fragConn struct {
	net.Conn
	frag fragment
	done bool
}

func (f *fragConn) Write(b []byte) (int, error) {
	if f.done || len(b) < 6 || b[0] != tlsfrag.TlsHandshakeRecord {
		return f.Conn.Write(b)
	}
	f.done = true
	rec := append([]byte(nil), b...)
	_, sniPos, sniLen, _, err := tlsfrag.ParseClientHello(rec)
	if err != nil || sniPos <= 0 || sniLen <= 0 {
		return f.Conn.Write(b)
	}
	if err := tlsfrag.SendRecords(f.Conn, rec, sniPos, sniLen,
		f.frag.Records, f.frag.Segments, false, false,
		f.frag.ModMinorVer, f.frag.HeaderSplit, f.frag.AltRecordVer,
		time.Duration(f.frag.IntervalMs)*time.Millisecond); err != nil {
		return 0, errors.New("分片发送失败")
	}
	return len(b), nil
}

// plainFrag 「不分片」用的空参数。
var plainFrag = fragment{Records: 1, Segments: 1}
