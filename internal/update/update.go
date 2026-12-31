package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
)

const (
	DefaultReleasesURL = "https://github.com/slatekb/cli/releases/latest/download"
	FetchTimeout       = 15 * time.Second
	ArchiveTimeout     = 5 * time.Minute
	MetaMaxBytes       = 64 * 1024
	ArchiveMaxBytes    = 128 * 1024 * 1024
	UnpackMaxBytes     = 256 * 1024 * 1024
)

// Opts configures kb update.
type Opts struct {
	Check bool
	Force bool
}

// Place describes where releases are fetched from and where kb is installed.
type Place struct {
	Base   string
	GOOS   string
	GOARCH string
	Exe    string
	Cache  string
}

// FetchFunc downloads url into bytes, bounded by timeout and maxBytes.
type FetchFunc func(rawURL string, timeout time.Duration, maxBytes int64) ([]byte, error)

// ReleasesURL resolves SLATEKB_RELEASES_URL or returns DefaultReleasesURL.
func ReleasesURL(env config.EnvFunc) string {
	u := strings.TrimSpace(env("SLATEKB_RELEASES_URL"))
	if u == "" {
		u = DefaultReleasesURL
	}
	return strings.TrimRight(u, "/")
}

// HTTPFetch downloads rawURL over https (or http only on localhost/private hosts).
func HTTPFetch(rawURL string, timeout time.Duration, maxBytes int64) ([]byte, error) {
	isHTTPS := strings.HasPrefix(rawURL, "https://")
	isPrivateHTTP := strings.HasPrefix(rawURL, "http://") && config.IsPrivateHost(rawURL)
	if !isHTTPS && !isPrivateHTTP {
		return nil, fmt.Errorf("refusing %s: releases are read over https", rawURL)
	}
	hc := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			if isHTTPS && req.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect from https to %s", req.URL.Scheme)
			}
			return nil
		},
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", client.UserAgent())
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s answered HTTP %d", rawURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", rawURL, maxBytes)
	}
	return data, nil
}

// ReleaseArtifact describes the version, archive filename, and expected SHA-256.
type ReleaseArtifact struct {
	Version  string
	Filename string
	SHA256   string
}

func archiveExt(goos string) string {
	if goos == "windows" {
		return ".zip"
	}
	return ".tar.gz"
}

func binaryName(goos string) string {
	if goos == "windows" {
		return "kb.exe"
	}
	return "kb"
}

// ParseChecksumsEntry extracts the checksum (and version if GitHub release format) for target OS/arch.
func ParseChecksumsEntry(sums, goos, goarch string) (*ReleaseArtifact, error) {
	ext := archiveExt(goos)
	suffix := "_" + goos + "_" + goarch + ext
	var found *ReleaseArtifact

	for _, raw := range strings.Split(sums, "\n") {
		line := strings.TrimSpace(raw)
		if len(line) < 67 || line[64] != ' ' {
			continue
		}
		if line[65] != ' ' && line[65] != '*' {
			continue
		}
		hexPart := line[:64]
		name := line[66:]
		if !strings.HasPrefix(name, "kb_") || !strings.HasSuffix(name, suffix) {
			continue
		}
		ver := strings.TrimSuffix(strings.TrimPrefix(name, "kb_"), suffix)
		if _, ok := VersionCmp(ver, ver); !ok {
			continue
		}
		decoded, err := hex.DecodeString(hexPart)
		if err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("checksums.txt has no valid checksum for %s", name)
		}
		if found != nil {
			return nil, fmt.Errorf("checksums.txt lists %s_%s twice", goos, goarch)
		}
		found = &ReleaseArtifact{
			Version:  ver,
			Filename: name,
			SHA256:   hex.EncodeToString(decoded),
		}
	}
	if found == nil {
		return nil, fmt.Errorf("checksums.txt does not list a release for %s/%s", goos, goarch)
	}
	return found, nil
}

// ChecksumOf finds the exact single checksum for filename in sums.
func ChecksumOf(sums, name string) (string, error) {
	found := ""
	for _, raw := range strings.Split(sums, "\n") {
		line := strings.TrimSpace(raw)
		if len(line) < 67 || line[64] != ' ' {
			continue
		}
		if (line[65] != ' ' && line[65] != '*') || line[66:] != name {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("SHA256SUMS lists %s twice", name)
		}
		decoded, err := hex.DecodeString(line[:64])
		if err != nil || len(decoded) != 32 {
			return "", fmt.Errorf("SHA256SUMS has no valid checksum for %s", name)
		}
		found = hex.EncodeToString(decoded)
	}
	if found == "" {
		return "", fmt.Errorf("SHA256SUMS does not list %s", name)
	}
	return found, nil
}

// VerifySHA256 verifies that data matches want (64 lowercase hex characters).
func VerifySHA256(data []byte, want string) error {
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if len(want) != 64 || got != strings.ToLower(want) {
		return fmt.Errorf("checksum mismatch: expected %s, got %s; nothing was changed", want, got)
	}
	return nil
}

// FetchReleaseMeta resolves the latest release version and artifact checksum.
// It tries GitHub Releases checksums.txt first, falling back to latest.json + SHA256SUMS.
func FetchReleaseMeta(fetch FetchFunc, base, goos, goarch string, timeout time.Duration) (*ReleaseArtifact, error) {
	if sums, err := fetch(base+"/checksums.txt", timeout, MetaMaxBytes); err == nil {
		return ParseChecksumsEntry(string(sums), goos, goarch)
	}
	// Fallback for custom mirrors using latest.json + SHA256SUMS.
	rawLatest, err := fetch(base+"/latest.json", timeout, MetaMaxBytes)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(rawLatest, &doc); err != nil {
		return nil, fmt.Errorf("latest.json is not valid JSON")
	}
	if _, ok := VersionCmp(doc.Version, doc.Version); !ok {
		return nil, fmt.Errorf("latest.json names no valid version")
	}
	name := fmt.Sprintf("kb-%s-%s%s", goos, goarch, archiveExt(goos))
	sums, err := fetch(base+"/SHA256SUMS", timeout, MetaMaxBytes)
	if err != nil {
		return nil, err
	}
	sha, err := ChecksumOf(string(sums), name)
	if err != nil {
		return nil, err
	}
	return &ReleaseArtifact{
		Version:  doc.Version,
		Filename: name,
		SHA256:   sha,
	}, nil
}

// FetchLatestVersion resolves only the latest version string for background checks.
func FetchLatestVersion(fetch FetchFunc, base, goos, goarch string, timeout time.Duration) (string, error) {
	if sums, err := fetch(base+"/checksums.txt", timeout, MetaMaxBytes); err == nil {
		art, err := ParseChecksumsEntry(string(sums), goos, goarch)
		if err != nil {
			return "", err
		}
		return art.Version, nil
	}
	rawLatest, err := fetch(base+"/latest.json", timeout, MetaMaxBytes)
	if err != nil {
		return "", err
	}
	var doc struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(rawLatest, &doc); err != nil {
		return "", fmt.Errorf("latest.json is not valid JSON")
	}
	if _, ok := VersionCmp(doc.Version, doc.Version); !ok {
		return "", fmt.Errorf("latest.json names no valid version")
	}
	return doc.Version, nil
}

// ExtractBinary extracts the kb (or kb.exe) binary from a .tar.gz or .zip archive in memory.
func ExtractBinary(archiveBytes []byte, goos string) ([]byte, error) {
	want := binaryName(goos)
	if goos == "windows" {
		return extractZipBinary(archiveBytes, want)
	}
	return extractTarGzBinary(archiveBytes, want)
}

func extractTarGzBinary(tgz []byte, want string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("the release archive is not a valid gzip archive")
	}
	defer gz.Close()

	limited := io.LimitReader(gz, UnpackMaxBytes+1)
	tr := tar.NewReader(limited)
	var out []byte
	found := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the release archive is not a valid tar archive")
		}
		clean := strings.TrimPrefix(hdr.Name, "./")
		if clean != want {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the release archive member %s is not a regular file", want)
		}
		if hdr.Size <= 0 || hdr.Size > UnpackMaxBytes {
			return nil, fmt.Errorf("the release archive member %s has invalid size", want)
		}
		found++
		if found > 1 {
			return nil, fmt.Errorf("the release archive contains multiple %s files", want)
		}
		data, err := io.ReadAll(io.LimitReader(tr, UnpackMaxBytes+1))
		if err != nil || int64(len(data)) > UnpackMaxBytes {
			return nil, fmt.Errorf("could not read %s from release archive", want)
		}
		out = data
	}
	if found != 1 || len(out) == 0 {
		return nil, fmt.Errorf("the release archive does not hold %s", want)
	}
	return out, nil
}

func extractZipBinary(zipBytes []byte, want string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("the release archive is not a valid zip archive")
	}
	var out []byte
	found := 0
	for _, f := range zr.File {
		clean := strings.TrimPrefix(f.Name, "./")
		if clean != want {
			continue
		}
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("the release archive member %s is not a regular file", want)
		}
		found++
		if found > 1 {
			return nil, fmt.Errorf("the release archive contains multiple %s files", want)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, UnpackMaxBytes+1))
		_ = rc.Close()
		if err != nil || int64(len(data)) > UnpackMaxBytes {
			return nil, fmt.Errorf("could not read %s from zip archive", want)
		}
		out = data
	}
	if found != 1 || len(out) == 0 {
		return nil, fmt.Errorf("the release archive does not hold %s", want)
	}
	return out, nil
}

func runsAs(path, wantVersion string) error {
	cmd := exec.Command(path, "version")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("the downloaded kb does not run here as %s; nothing was changed", wantVersion)
	}
	got := strings.TrimSpace(string(out))
	want := "kb " + wantVersion
	if got != want && !strings.HasPrefix(got, want+" ") {
		return fmt.Errorf("the downloaded kb does not run here as %s; nothing was changed", wantVersion)
	}
	return nil
}

func replaceProgram(exe string, data []byte, ver string) error {
	dir := filepath.Dir(exe)
	staged := filepath.Join(dir, fmt.Sprintf(".kb-update-%d", os.Getpid()))
	if runtime.GOOS == "windows" {
		staged += ".exe"
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(staged)
		}
	}()
	if err := config.WriteFileAtomic(staged, data, 0o755); err != nil {
		return fmt.Errorf("cannot write to %s: %w. Run kb update as the owner of that directory", dir, err)
	}
	if err := runsAs(staged, ver); err != nil {
		return err
	}
	if err := os.Rename(staged, exe); err != nil {
		if runtime.GOOS == "windows" {
			old := exe + ".old"
			_ = os.Remove(old)
			if err2 := os.Rename(exe, old); err2 == nil {
				if err3 := os.Rename(staged, exe); err3 == nil {
					cleanup = false
					return nil
				}
				_ = os.Rename(old, exe)
			}
		}
		return err
	}
	cleanup = false
	return nil
}

// Run executes kb update and returns the user-facing status line.
func Run(o Opts, at Place, fetch FetchFunc, current string, nowMS int64) (string, error) {
	goos := at.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := at.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	art, err := FetchReleaseMeta(fetch, at.Base, goos, goarch, FetchTimeout)
	if err != nil {
		return "", err
	}
	if at.Cache != "" {
		_ = WriteCache(at.Cache, nowMS, art.Version)
	}
	newer := IsNewer(art.Version, current)
	if o.Check {
		if newer {
			return fmt.Sprintf("Update available: kb %s -> %s - run 'kb update'", current, art.Version), nil
		}
		return fmt.Sprintf("kb %s is up to date (latest release: %s)", current, art.Version), nil
	}
	if !newer && !o.Force {
		return fmt.Sprintf("kb %s is up to date (latest release: %s)", current, art.Version), nil
	}
	if at.Exe == "" || !filepath.IsAbs(at.Exe) || strings.HasSuffix(at.Exe, " (deleted)") {
		return "", fmt.Errorf("cannot tell where this kb is installed; run it again, or reinstall it")
	}
	archiveBytes, err := fetch(at.Base+"/"+art.Filename, ArchiveTimeout, ArchiveMaxBytes)
	if err != nil {
		return "", err
	}
	if err := VerifySHA256(archiveBytes, art.SHA256); err != nil {
		return "", err
	}
	program, err := ExtractBinary(archiveBytes, goos)
	if err != nil {
		return "", err
	}
	if err := replaceProgram(at.Exe, program, art.Version); err != nil {
		return "", err
	}
	return fmt.Sprintf("Updated kb %s -> %s (%s)", current, art.Version, at.Exe), nil
}
