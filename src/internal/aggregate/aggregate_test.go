// =======================================
// @author : parkjunhong77@gmail.com
// @title : 다중 호스트 통합 분석(Fleet Aggregator) 단위 및 성능 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package aggregate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/risk"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func TestLoad100HostsUnder1SecondAndExport(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	for i := 0; i < 100; i++ {
		rep := &audit.AuditReport{
			Metadata: audit.ReportMetadata{
				ReportID:      fmt.Sprintf("rep-%03d", i),
				SchemaVersion: audit.SchemaVersion,
				ScannedAt:     now,
				Hostname:      fmt.Sprintf("host-%03d", i),
				OSInfo:        sysenv.OSInfo{OSDesc: "Ubuntu 24.04"},
			},
			Findings: []audit.Finding{
				{
					Module:   "patch",
					Advisory: "USN-6900-1",
					Package:  "openssl",
					Severity: advisory.SeverityCritical,
					Status:   advisory.StatusActionRequired,
					Risk:     &risk.Info{KEV: i%10 == 0, EffectiveScore: 95.0, Priority: "P0"},
				},
			},
		}
		if err := rep.SealIntegrity(); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("host-%03d.json", i)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	start := time.Now()
	fleet, err := LoadAndAggregate(dir, 10)
	if err != nil {
		t.Fatalf("LoadAndAggregate failed: %v", err)
	}
	var htmlBuf, csvBuf bytes.Buffer
	if err := Export(&htmlBuf, fleet, "html"); err != nil {
		t.Fatalf("export html failed: %v", err)
	}
	if err := Export(&csvBuf, fleet, "csv"); err != nil {
		t.Fatalf("export csv failed: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("aggregating & exporting 100 hosts exceeded 1s: %v", elapsed)
	}
	if fleet.TotalHosts != 100 || fleet.HostsWithKEV != 10 || len(fleet.TopCommonVuln) != 1 || fleet.TopCommonVuln[0].AffectedCount != 100 {
		t.Fatalf("unexpected fleet summary: hosts=%d kev=%d top=%+v", fleet.TotalHosts, fleet.HostsWithKEV, fleet.TopCommonVuln)
	}
	if !strings.Contains(htmlBuf.String(), "host-000") || !strings.Contains(csvBuf.String(), "host-000") {
		t.Fatalf("expected host-000 in html and csv exports")
	}
}
