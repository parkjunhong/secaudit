// =======================================
// @author : parkjunhong77@gmail.com
// @title : Debian/RPM 체인지로그 블록 정밀 추출 Golden Fixture 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package changelog

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const debianGoldenFixture = `openssl (3.0.2-0ubuntu1.18) jammy-security; urgency=medium

  * SECURITY UPDATE: Denial of service in X.509 parsing
    - debian/patches/CVE-2024-5535.patch: validate ALPN length in ssl/ssl_lib.c.
    - CVE-2024-5535
  * SECURITY UPDATE: Unrelated notice
    - CVE-2024-9999

 -- Ubuntu Security Team <security@ubuntu.com>  Mon, 15 Jul 2024 10:00:00 +0000

openssl (3.0.2-0ubuntu1.15) jammy-security; urgency=medium

  * SECURITY UPDATE: Older fix
    - CVE-2024-0727

 -- Ubuntu Security Team <security@ubuntu.com>  Mon, 01 Apr 2024 10:00:00 +0000
`

const rpmGoldenFixture = `* Tue Jul 16 2024 Red Hat Security <secalert@redhat.com> - 3.0.7-28.el9
- Fix buffer overread in SSL_select_next_proto
  Resolves: CVE-2024-5535
- Fix unrelated memory leak
  Resolves: CVE-2024-1111

* Tue Jul 16 2024 Red Hat Security <secalert@redhat.com> - 3.0.7-28.el9
- Fix buffer overread in SSL_select_next_proto
  Resolves: CVE-2024-5535
`

func TestExtractBlocks_DebianGolden(t *testing.T) {
	got := ExtractBlocks(debianGoldenFixture, []string{"CVE-2024-5535"}, "dpkg")
	if !strings.Contains(got, "🔒 SECURITY UPDATE: Denial of service") {
		t.Fatalf("expected matched Debian block header, got:\n%s", got)
	}
	if !strings.Contains(got, "debian/patches/CVE-2024-5535.patch") {
		t.Fatalf("expected full Debian block context, got:\n%s", got)
	}
	if strings.Contains(got, "CVE-2024-9999") || strings.Contains(got, "CVE-2024-0727") {
		t.Fatalf("unrelated CVE leaked into extracted block:\n%s", got)
	}
}

func TestExtractBlocks_RPMGoldenAndDedup(t *testing.T) {
	blocks := ExtractBlocksList(rpmGoldenFixture, []string{"cve-2024-5535"}, "rpm")
	if len(blocks) != 1 {
		t.Fatalf("expected 1 deduplicated RPM block, got %d:\n%v", len(blocks), blocks)
	}
	if !strings.Contains(blocks[0], "🔒 Tue Jul 16 2024") {
		t.Errorf("unexpected RPM header: %s", blocks[0])
	}
	if strings.Contains(blocks[0], "CVE-2024-1111") {
		t.Errorf("unrelated RPM item leaked: %s", blocks[0])
	}
}

func TestFetchWithDocRoot_Gzip(t *testing.T) {
	root := t.TempDir()
	pkgDir := filepath.Join(root, "openssl")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	gzPath := filepath.Join(pkgDir, "changelog.Debian.gz")
	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatalf("create gz: %v", err)
	}
	w := gzip.NewWriter(f)
	if _, err := w.Write([]byte(debianGoldenFixture)); err != nil {
		t.Fatalf("write gz: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close gz: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close file: %v", err)
	}

	content, src := FetchWithDocRoot(context.Background(), nil, root, "openssl", "dpkg", false)
	if src != gzPath {
		t.Errorf("source = %q, want %q", src, gzPath)
	}
	if !strings.Contains(content, "CVE-2024-5535") {
		t.Errorf("gzipped changelog did not contain expected CVE")
	}
}
