// =======================================
// @author : parkjunhong77@gmail.com
// @title : FIM-Lite 파일 무결성 검증 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package fim

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
)

func TestParsePackageVerifyOutput(t *testing.T) {
	out := `??5??????   /usr/bin/sshd
??5?????? c /etc/ssh/sshd_config
......... c /etc/hosts
`
	items := ParsePackageVerifyOutput(out)
	if len(items) != 2 {
		t.Fatalf("expected 2 modified items, got %d (%+v)", len(items), items)
	}
	if items[0].Kind != "pkg_binary_modified" || items[0].Severity != advisory.SeverityCritical {
		t.Fatalf("expected critical binary modification, got %+v", items[0])
	}
	if items[1].Kind != "pkg_config_modified" || items[1].Severity != advisory.SeverityLow {
		t.Fatalf("expected low config modification, got %+v", items[1])
	}
}

func TestBaselineInitAndCheck(t *testing.T) {
	tmp := t.TempDir()
	watchDir := filepath.Join(tmp, "etc")
	if err := os.MkdirAll(watchDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f1 := filepath.Join(watchDir, "a.conf")
	f2 := filepath.Join(watchDir, "b.conf")
	if err := os.WriteFile(f1, []byte("orig"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	blPath := filepath.Join(tmp, "baseline.json")
	if _, err := InitBaseline(blPath, []string{watchDir}); err != nil {
		t.Fatalf("InitBaseline failed: %v", err)
	}

	// 변조 + 삭제 + 추가
	if err := os.WriteFile(f1, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(watchDir, "c.conf"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}

	items, err := CheckBaseline(blPath)
	if err != nil {
		t.Fatalf("CheckBaseline failed: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 findings (mod/del/add), got %d (%+v)", len(items), items)
	}
}
