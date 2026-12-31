package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func makeTarGz(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{
		Name:     name,
		Mode:     0o755,
		Size:     int64(len(data)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeZip(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestVersionCompareAndCache(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.6.0", "0.6.0", 0},
		{"0.10.0", "0.9.9", 1},
		{"0.5.0-slatekb", "0.6.0", -1},
		{"0.6.0-rc.1", "0.6.0", -1},
		{"0.6.0-rc.10", "0.6.0-rc.9", 1},
	}
	for _, tc := range cases {
		got, ok := VersionCmp(tc.a, tc.b)
		if !ok || got != tc.want {
			t.Fatalf("VersionCmp(%q,%q) = %d,%v want %d", tc.a, tc.b, got, ok, tc.want)
		}
	}
	for _, bad := range []string{"", "1.2", "v1.2.3", "1.2.3-", "1.2.x"} {
		if _, ok := VersionCmp(bad, "0.6.0"); ok {
			t.Fatalf("expected invalid version: %q", bad)
		}
	}

	c := ParseCache(`{"checked_ms":1000,"latest":"0.7.0"}`)
	if Notice(c, "0.6.0") != "Update available: kb 0.6.0 -> 0.7.0 - run 'kb update'" {
		t.Fatalf("unexpected notice: %q", Notice(c, "0.6.0"))
	}
	if !NoticeWanted([]string{"kb", "recall", "x"}, true, "") {
		t.Fatal("expected notice wanted on tty")
	}
	if NoticeWanted([]string{"kb", "recall", "x", "--json"}, true, "") {
		t.Fatal("expected no notice with --json")
	}
	if NoticeWanted([]string{"kb", "mcp"}, true, "") {
		t.Fatal("expected no notice for mcp")
	}
}

func TestUpdateRunEndToEndAndChecksumVerification(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test binary is unix-only")
	}
	dir := t.TempDir()
	binPath := filepath.Join(dir, "kb")
	oldScript := []byte("#!/bin/sh\necho 'kb 0.5.0 (old)'\n")
	newScript := []byte("#!/bin/sh\necho 'kb 0.6.0 (new)'\n")
	if err := os.WriteFile(binPath, oldScript, 0o755); err != nil {
		t.Fatal(err)
	}

	archiveName := fmt.Sprintf("kb_0.6.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	goodTar := makeTarGz(t, "kb", newScript)
	goodSum := shaHex(goodTar)
	sumsBody := fmt.Sprintf("%s  %s\n", goodSum, archiveName)
	serveTar := goodTar

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/checksums.txt":
			_, _ = w.Write([]byte(sumsBody))
		case "/" + archiveName:
			_, _ = w.Write(serveTar)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	cachePath := filepath.Join(dir, "cache", "update-check.json")
	at := Place{
		Base:   srv.URL,
		GOOS:   runtime.GOOS,
		GOARCH: runtime.GOARCH,
		Exe:    binPath,
		Cache:  cachePath,
	}

	// --check reports update and writes cache without modifying binary.
	msg, err := Run(Opts{Check: true}, at, HTTPFetch, "0.5.0", 5000)
	if err != nil || !strings.Contains(msg, "0.5.0 -> 0.6.0") {
		t.Fatalf("--check = %q, %v", msg, err)
	}
	if b, _ := os.ReadFile(binPath); string(b) != string(oldScript) {
		t.Fatal("--check modified binary")
	}

	// Corrupted archive fails SHA-256 verification and leaves old binary intact.
	serveTar = append([]byte("corrupt"), goodTar...)
	if _, err := Run(Opts{}, at, HTTPFetch, "0.5.0", 5000); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch, got %v", err)
	}
	if b, _ := os.ReadFile(binPath); string(b) != string(oldScript) {
		t.Fatal("bad checksum modified binary")
	}

	// Valid archive atomically replaces binary.
	serveTar = goodTar
	msg, err = Run(Opts{}, at, HTTPFetch, "0.5.0", 5000)
	if err != nil || !strings.Contains(msg, "Updated kb 0.5.0 -> 0.6.0") {
		t.Fatalf("update = %q, %v", msg, err)
	}
	if b, _ := os.ReadFile(binPath); string(b) != string(newScript) {
		t.Fatalf("binary not replaced: %q", string(b))
	}

	// Already up to date unless --force.
	msg, err = Run(Opts{}, at, HTTPFetch, "0.6.0", 6000)
	if err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("up to date = %q, %v", msg, err)
	}

	// Windows zip extraction test.
	z := makeZip(t, "kb.exe", []byte("MZ-test-binary"))
	gotBin, err := ExtractBinary(z, "windows")
	if err != nil || string(gotBin) != "MZ-test-binary" {
		t.Fatalf("ExtractBinary zip = %q, %v", string(gotBin), err)
	}

	// Plain HTTP to public host refused.
	if _, err := HTTPFetch("http://example.com/checksums.txt", FetchTimeout, MetaMaxBytes); err == nil {
		t.Fatal("expected plain http refusal")
	}
}
