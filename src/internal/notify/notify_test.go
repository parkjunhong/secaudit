// =======================================
// @author : parkjunhong77@gmail.com
// @title : Prometheus Textfile Exporter 및 Webhook 중복 억제 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package notify

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/compliance"
	"github.com/parkjunhong/secaudit/src/internal/risk"
)

func sampleReport() *audit.AuditReport {
	rep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:  "rep-prom-1",
			Hostname:  "prod-01",
			ScannedAt: time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC),
		},
		Findings: []audit.Finding{
			{
				Advisory: "USN-6900-1",
				Severity: advisory.SeverityCritical,
				Status:   advisory.StatusActionRequired,
				Risk:     &risk.Info{KEV: true, EffectiveScore: 95, Priority: "P0"},
			},
		},
		ComplianceSummary: &compliance.Summary{OverallScore: 87.5, Grade: "B"},
	}
	rep.RecalculateSummary()
	return rep
}

func TestWritePrometheus(t *testing.T) {
	var buf bytes.Buffer
	if err := WritePrometheus(&buf, sampleReport()); err != nil {
		t.Fatalf("WritePrometheus failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`secaudit_findings_total{hostname="prod-01",severity="critical",status="action_required"} 1`,
		`secaudit_kev_open{hostname="prod-01"} 1`,
		`secaudit_compliance_score{hostname="prod-01"} 87.5`,
		`secaudit_reboot_required{hostname="prod-01"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prometheus output missing %q:\n%s", want, out)
		}
	}
}

func TestSendWebhookDeduplication(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "notify-state.json")
	opts := WebhookOptions{URL: srv.URL, StatePath: statePath, HTTP: srv.Client()}

	// 1회차: 전송 성공
	rep := sampleReport()
	res1, err := SendWebhook(context.Background(), rep, opts)
	if err != nil || !res1.Sent || res1.Suppressed {
		t.Fatalf("expected 1st webhook sent, got res=%+v err=%v", res1, err)
	}

	// 2회차: 동일 상태 -> 중복 억제
	res2, err := SendWebhook(context.Background(), rep, opts)
	if err != nil || res2.Sent || !res2.Suppressed {
		t.Fatalf("expected 2nd webhook suppressed, got res=%+v err=%v", res2, err)
	}

	// 3회차: 신규 취약점 추가 -> 재전송
	rep.Findings = append(rep.Findings, audit.Finding{
		Advisory: "CVE-2026-9999",
		Severity: advisory.SeverityCritical,
		Status:   advisory.StatusActionRequired,
	})
	rep.RecalculateSummary()
	res3, err := SendWebhook(context.Background(), rep, opts)
	if err != nil || !res3.Sent {
		t.Fatalf("expected 3rd webhook sent on new finding, got res=%+v err=%v", res3, err)
	}

	if hits.Load() != 2 {
		t.Fatalf("expected exactly 2 HTTP POSTs, got %d", hits.Load())
	}
}
