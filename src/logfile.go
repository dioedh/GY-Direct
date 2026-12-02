// logfile.go 带容量上限的日志。模块常驻，日志必须自己管住体积，
// 否则长期运行会把 /data 撑爆。
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// rotatingWriter 单文件 + N 份轮转。超过 maxByte 立刻切分，最旧一份丢弃。
type rotatingWriter struct {
	mu      sync.Mutex
	path    string
	maxByte int64
	keep    int
	f       *os.File
	size    int64
}

func newRotatingWriter(path string, maxKB, keep int) (*rotatingWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	w := &rotatingWriter{path: path, maxByte: int64(maxKB) * 1024, keep: keep}
	if w.maxByte <= 0 {
		w.maxByte = 512 * 1024
	}
	if w.keep <= 0 {
		w.keep = 2
	}
	if fi, err := os.Stat(path); err == nil {
		w.size = fi.Size()
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	w.f = f
	return w, nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size+int64(len(p)) > w.maxByte {
		w.rotate()
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// rotate 把 path -> path.1 -> path.2 ... 依次后移，只保留 keep 份。
func (w *rotatingWriter) rotate() {
	_ = w.f.Close()
	for i := w.keep - 1; i >= 1; i-- {
		_ = os.Rename(w.path+"."+strconv.Itoa(i), w.path+"."+strconv.Itoa(i+1))
	}
	_ = os.Rename(w.path, w.path+".1")
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		// 打不开就退回追加，不能让写日志把自己写崩。
		f, _ = os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	}
	w.f = f
	w.size = 0
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		return w.f.Close()
	}
	return nil
}

// writeJSONAtomic 先写临时文件再 rename，避免读到半截 JSON。
func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
