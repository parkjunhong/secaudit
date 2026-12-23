// =======================================
// @author : parkjunhong77@gmail.com
// @title : Air-gapped 오프라인 취약점 DB 단위 및 성능 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package offlinedb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func seedSampleDB(t *testing.T, dir string, builtAt time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "ubuntu"), 0o755); err != nil {
		t.Fatal(err)
	}
	hashes := make(map[string]string)
	writeFile := func(rel string, v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		hashes[rel] = hex.EncodeToString(sum[:])
	}

	writeFile("kev.json", map[string]KEVEntry{
		"CVE-2024-5535": {CVEID: "CVE-2024-5535", DateAdded: "2024-07-01"},
	})
	writeFile("epss.json", map[string]EPSSEntry{
		"CVE-2024-5535": {EPSS: 0.91, Percentile: 0.99},
	})

	pkgs := make(map[string][]VendorFix)
	for i := 0; i < 1000; i++ {
		name := fmt.Sprintf("pkg-%04d", i)
		pkgs[name] = []VendorFix{
			{
				Advisory:     fmt.Sprintf("USN-%d-1", 7000+i),
				Package:      name,
				FixedVersion: "2.0.0-1ubuntu1",
				Severity:     "high",
				CVEs:         []string{fmt.Sprintf("CVE-2025-%04d", i)},
				Title:        "Sample vuln",
			},
		}
	}
	pkgs["openssl"] = []VendorFix{
		{
			Advisory:     "USN-6900-1",
			Package:      "openssl",
			FixedVersion: "3.0.13-0ubuntu3.4",
			Severity:     "critical",
			CVEs:         []string{"CVE-2024-5535"},
			Title:        "OpenSSL buffer overread",
		},
	}

	writeFile("ubuntu/noble.json", VendorDB{
		Distro:   "ubuntu",
		Release:  "noble",
		Updated:  builtAt,
		Packages: pkgs,
	})

	m := Manifest{
		SchemaVersion: SchemaVersion,
		BuiltAt:       builtAt,
		Sources:       []string{"cisa-kev", "first-epss", "ubuntu-noble"},
		SHA256Files:   hashes,
		RecordCounts:  map[string]int{"kev": 1, "epss": 1, "ubuntu": len(pkgs)},
	}
	mRaw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), mRaw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestExportImportAndTamperRollback(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src-db")
	dstDir := filepath.Join(tmp, "dst-db")
	bundle := filepath.Join(tmp, "secaudit-db.tar.gz")

	seedSampleDB(t, srcDir, time.Now().UTC().Truncate(time.Second))

	srcStore := NewStore(srcDir)
	sum, err := srcStore.ExportBundle(bundle)
	if err != nil || len(sum) != 64 {
		t.Fatalf("ExportBundle failed: sum=%s err=%v", sum, err)
	}

	dstStore := NewStore(dstDir)
	m, err := dstStore.ImportBundle(bundle)
	if err != nil {
		t.Fatalf("ImportBundle failed: %v", err)
	}
	if m.RecordCounts["kev"] != 1 {
		t.Fatalf("unexpected kev count: %+v", m.RecordCounts)
	}

	// 변조된 번들로 재반입 시도 시 거부 및 기존 DB 보존 확인
	tampered := filepath.Join(tmp, "tampered.tar.gz")
	data, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(tampered, data, 0o644); err != nil {
		t.Fatal(err)
	}
	sumOrig, err := os.ReadFile(bundle + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tampered+".sha256", sumOrig, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := dstStore.ImportBundle(tampered); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch, got %v", err)
	}
	// 기존 DB가 그대로 남아 있는지 확인
	if _, err := dstStore.LoadManifest(); err != nil {
		t.Fatalf("existing DB should remain intact after failed import: %v", err)
	}
}

func TestImportBlocksPathTraversal(t *testing.T) {
	tmp := t.TempDir()
	evilArchive := filepath.Join(tmp, "evil.tar.gz")
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	body := []byte("evil")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evilArchive, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	dstStore := NewStore(filepath.Join(tmp, "db"))
	if _, err := dstStore.ImportBundle(evilArchive); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected path traversal blocked with ErrIntegrityMismatch, got %v", err)
	}
}

func TestMatch1000PackagesUnder2SecondsAndStaleness(t *testing.T) {
	tmp := t.TempDir()
	oldTime := time.Now().UTC().Add(-20 * 24 * time.Hour)
	seedSampleDB(t, tmp, oldTime)

	store := NewStore(tmp)
	st := store.InspectStatus(time.Now().UTC(), 14)
	if !st.Available || !st.Stale || st.AgeDays < 20 {
		t.Fatalf("expected stale status, got %+v", st)
	}

	pkgs := make([]sysenv.PackageInfo, 0, 1001)
	for i := 0; i < 1000; i++ {
		ver := "1.5.0-1ubuntu1"
		if i%2 == 0 {
			ver = "2.1.0-1ubuntu1" // 이미 패치됨
		}
		pkgs = append(pkgs, sysenv.PackageInfo{
			Name:      fmt.Sprintf("pkg-%04d", i),
			Version:   ver,
			Installed: true,
		})
	}
	pkgs = append(pkgs, sysenv.PackageInfo{Name: "openssl", Version: "3.0.13-0ubuntu3.1", Installed: true})

	start := time.Now()
	matches, err := store.MatchPackages(sysenv.OSInfo{DistroID: "ubuntu", Codename: "noble", PkgMgr: "dpkg"}, pkgs)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("MatchPackages failed: %v", err)
	}
	if len(matches) != 501 {
		t.Fatalf("expected 501 vulnerable matches (500 + openssl), got %d", len(matches))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("matching 1001 packages took too long: %v", elapsed)
	}
}

func TestSyncFromMockHTTPServer(t *testing.T) {
	var epssGz bytes.Buffer
	gw := gzip.NewWriter(&epssGz)
	if _, err := gw.Write([]byte("#model_version:v2026\ncve,epss,percentile\nCVE-2024-5535,0.85,0.98\nCVE-2024-0001,0.001,0.05\n")); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch r.URL.Path {
		case "/kev.json":
			body = []byte(`{"vulnerabilities":[{"cveID":"CVE-2024-5535","vendorProject":"OpenSSL","product":"OpenSSL","dateAdded":"2024-07-01"}]}`)
		case "/epss.csv.gz":
			w.Header().Set("Content-Type", "application/gzip")
			body = epssGz.Bytes()
		case "/debian.json":
			body = []byte(`{"openssl":{"CVE-2024-5535":{"description":"overread","releases":{"bookworm":{"status":"open","fixed_version":"3.0.14-1","urgency":"high"}}}}}`)
		case "/arch.json":
			body = []byte(`[{"name":"AVG-1","packages":["openssl"],"status":"Fixed","severity":"High","fixed":"3.3.1-1","issues":["CVE-2024-5535"],"type":"dos"}]`)
		default:
			http.NotFound(w, r)
			return
		}
		if _, wErr := w.Write(body); wErr != nil {
			t.Errorf("mock server write failed: %v", wErr)
		}
	}))
	defer srv.Close()

	dbDir := filepath.Join(t.TempDir(), "synced-db")
	m, err := Sync(context.Background(), dbDir, SyncOptions{
		HTTP: srv.Client(),
		Endpoints: FeedEndpoints{
			CISAKEVURL:       srv.URL + "/kev.json",
			EPSSCSVGZURL:     srv.URL + "/epss.csv.gz",
			DebianTrackerURL: srv.URL + "/debian.json",
			ArchAVGURL:       srv.URL + "/arch.json",
		},
	})
	if err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	if m.RecordCounts["kev"] != 1 || m.RecordCounts["epss"] != 1 || m.RecordCounts["debian"] != 1 || m.RecordCounts["arch"] != 1 {
		t.Fatalf("unexpected sync counts: %+v", m.RecordCounts)
	}

	snap, err := NewStore(dbDir).LoadSnapshot()
	if err != nil {
		t.Fatalf("LoadSnapshot failed: %v", err)
	}
	if _, ok := snap.LookupKEV("CVE-2024-5535"); !ok {
		t.Fatalf("expected CVE-2024-5535 in KEV")
	}
	if _, ok := snap.LookupEPSS("CVE-2024-0001"); ok {
		t.Fatalf("expected low-score EPSS filtered out")
	}
}
