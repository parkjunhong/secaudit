// =======================================
// @author : parkjunhong77@gmail.com
// @title : 애플리케이션 의존성 Lockfile 파서 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package lockfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanPathAll5Lockfiles(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":            "module example.com/app\n\nrequire (\n\tgithub.com/foo/bar v1.2.3 // indirect\n)\n",
		"package-lock.json": `{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.21"}}}`,
		"requirements.txt":  "# deps\nrequests==2.31.0\n",
		"pom.xml":           "<project><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.9</version></dependency></dependencies></project>",
		"Cargo.lock":        "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := ScanPath(dir)
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if len(pkgs) != 5 {
		t.Fatalf("expected 5 packages from 5 lockfiles, got %d (%+v)", len(pkgs), pkgs)
	}
}
