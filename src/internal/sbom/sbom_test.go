// =======================================
// @author : parkjunhong77@gmail.com
// @title : CycloneDX 1.5 / SPDX 2.3 SBOM 생성기 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package sbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func TestWriteCycloneDXAndSPDX(t *testing.T) {
	in := Input{
		ReportID:    "rep-sbom-1",
		Hostname:    "srv-01",
		ToolVersion: "v2.2.0",
		Timestamp:   time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC),
		OSInfo:      sysenv.OSInfo{DistroID: "ubuntu", PkgMgr: "dpkg"},
		Packages: []sysenv.PackageInfo{
			{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Installed: true},
			{Name: "github.com/example/lib", Version: "v1.2.3", Arch: "golang", Installed: true},
		},
	}

	var cdxBuf bytes.Buffer
	if err := WriteCycloneDX(&cdxBuf, in); err != nil {
		t.Fatalf("WriteCycloneDX failed: %v", err)
	}
	var cdx map[string]any
	if err := json.Unmarshal(cdxBuf.Bytes(), &cdx); err != nil {
		t.Fatal(err)
	}
	if cdx["bomFormat"] != "CycloneDX" || cdx["specVersion"] != "1.5" {
		t.Fatalf("unexpected CycloneDX header: %+v", cdx)
	}
	if !strings.Contains(cdxBuf.String(), "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4") ||
		!strings.Contains(cdxBuf.String(), "pkg:golang/github.com/example/lib@v1.2.3") {
		t.Fatalf("missing expected purls in CycloneDX: %s", cdxBuf.String())
	}

	var spdxBuf bytes.Buffer
	if err := WriteSPDX(&spdxBuf, in); err != nil {
		t.Fatalf("WriteSPDX failed: %v", err)
	}
	if !strings.Contains(spdxBuf.String(), `"spdxVersion": "SPDX-2.3"`) || !strings.Contains(spdxBuf.String(), "SPDXRef-Package-1") {
		t.Fatalf("unexpected SPDX output: %s", spdxBuf.String())
	}
}
