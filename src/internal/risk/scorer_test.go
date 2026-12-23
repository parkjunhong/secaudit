// =======================================
// @author : parkjunhong77@gmail.com
// @title : 실효 위험 점수(Effective Risk Score) 산출기 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package risk

import (
	"testing"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/offlinedb"
)

func TestEvaluateKEVClampedAndPriority(t *testing.T) {
	snap := &offlinedb.Snapshot{
		KEV: map[string]offlinedb.KEVEntry{
			"CVE-2024-5535": {
				CVEID:                      "CVE-2024-5535",
				DateAdded:                  "2024-07-01",
				DueDate:                    "2024-07-22",
				KnownRansomwareCampaignUse: "Known",
			},
		},
		EPSS: map[string]offlinedb.EPSSEntry{
			"CVE-2024-5535": {EPSS: 0.92, Percentile: 0.99},
		},
	}

	got := Evaluate(Input{
		Severity:       advisory.SeverityCritical,
		CVSS:           9.8,
		CVEs:           []string{"CVE-2024-5535"},
		RuntimeExposed: true,
	}, snap)

	if !got.KEV || !got.RansomwareKnown {
		t.Fatalf("expected KEV and ransomware flags true: %+v", got)
	}
	if got.EffectiveScore != 100 {
		t.Fatalf("expected score clamped to 100, got %.1f", got.EffectiveScore)
	}
	if got.Priority != "P0" {
		t.Fatalf("expected priority P0, got %s", got.Priority)
	}
}

func TestEvaluateLowSeverityDefaultFallback(t *testing.T) {
	got := Evaluate(Input{
		Severity: advisory.SeverityLow,
		CVEs:     []string{"CVE-2024-9999"},
	}, nil)

	if got.EffectiveScore != 18.0 {
		t.Fatalf("expected 3.0*6.0 = 18.0, got %.1f", got.EffectiveScore)
	}
	if got.Priority != "P3" {
		t.Fatalf("expected P3, got %s", got.Priority)
	}
}

func TestEvaluateKEVPromotesMediumToP0(t *testing.T) {
	snap := &offlinedb.Snapshot{
		KEV: map[string]offlinedb.KEVEntry{
			"CVE-2025-1111": {CVEID: "CVE-2025-1111", DateAdded: "2025-02-01"},
		},
	}
	got := Evaluate(Input{
		Severity: advisory.SeverityMedium,
		CVEs:     []string{"CVE-2025-1111"},
	}, snap)

	if got.EffectiveScore != 63.0 {
		t.Fatalf("expected 5.5*6.0 + 30 = 63.0, got %.1f", got.EffectiveScore)
	}
	if got.Priority != "P0" {
		t.Fatalf("expected KEV to force P0, got %s", got.Priority)
	}
}
