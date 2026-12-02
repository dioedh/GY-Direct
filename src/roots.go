// roots.go: Android 上没有 /etc/ssl/certs，静态编译的 Go 拿不到系统 CA。
// 这里直接读 Android 的证书目录（含 APEX），并内置一份兜底，保证 DoH 的 TLS 校验可用。
package main

import (
	"crypto/x509"
	_ "embed"
	"os"
	"path/filepath"
	"sync"
)

//go:embed cacerts.pem
var builtinCAs []byte

var (
	rootOnce sync.Once
	rootPool *x509.CertPool
)

var caDirs = []string{
	"/apex/com.android.conscrypt/cacerts",
	"/system/etc/security/cacerts",
	"/data/misc/keychain/cacerts-added",
	"/etc/ssl/certs",
}

func loadRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(builtinCAs)
	for _, dir := range caDirs {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			pem, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			pool.AppendCertsFromPEM(pem)
		}
	}
	return pool
}

func rootCAs() *x509.CertPool {
	rootOnce.Do(func() { rootPool = loadRoots() })
	return rootPool
}
