// =======================================
// @author : parkjunhong77@gmail.com
// @title : 파일 기반 이력 저장소 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package history

import (
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
)

func TestStore_SaveLoadUpdateAndPrune(t *testing.T) {
	st := NewStore(t.TempDir())

	oldRep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:  "old-1111",
			ScannedAt: time.Now().UTC().AddDate(0, 0, -120),
			Hostname:  "srv-01",
		},
		Findings: []audit.Finding{
			{Advisory: "CVE-2024-0001", Status: advisory.StatusActionRequired, Severity: advisory.SeverityHigh},
		},
	}
	newRep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:  "new-2222",
			ScannedAt: time.Now().UTC(),
			Hostname:  "srv-01",
		},
		Findings: []audit.Finding{
			{Advisory: "CVE-2026-1234", Status: advisory.StatusActionRequired, Severity: advisory.SeverityCritical},
		},
	}

	if _, err := st.Save(oldRep); err != nil {
		t.Fatalf("save old: %v", err)
	}
	newPath, err := st.Save(newRep)
	if err != nil {
		t.Fatalf("save new: %v", err)
	}

	list, err := st.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("List = (%d, %v), want (2, nil)", len(list), err)
	}
	if list[0].ReportID != "new-2222" {
		t.Errorf("expected newest entry first, got %q", list[0].ReportID)
	}

	loaded, p, err := st.Load("new-2222")
	if err != nil || p != newPath {
		t.Fatalf("Load = (%q, %v), want (%q, nil)", p, err, newPath)
	}
	loaded.Findings[0].Status = advisory.StatusWaived
	loaded.Findings[0].Waiver = &audit.Waiver{Waived: true, AuditorNote: "내부망 격리 예외"}
	if err := st.Update(p, loaded); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	reloaded, _, err := st.Load(p)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	ok, err := reloaded.VerifyIntegrity()
	if err != nil || !ok {
		t.Fatalf("integrity after Update = (%v, %v), want (true, nil)", ok, err)
	}
	if reloaded.Summary.Waived != 1 {
		t.Errorf("Waived count = %d, want 1", reloaded.Summary.Waived)
	}

	pruned, err := st.Prune(90)
	if err != nil || pruned != 1 {
		t.Fatalf("Prune(90) = (%d, %v), want (1, nil)", pruned, err)
	}
}
