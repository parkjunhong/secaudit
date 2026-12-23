// =======================================
// @author : parkjunhong77@gmail.com
// @title : Policy-as-Code 정책 파서 및 평가 엔진 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package policy

import (
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
)

func TestParseYAMLAndEvaluateWaiverExpiry(t *testing.T) {
	yamlSrc := `
schema_version: 1
environment: prod # 운영 환경

fail_gates:
  kev_open: true
  max_age_days:
    critical: 7
    high: 30
  min_compliance_score: 80
  require_reboot_check: true

waivers:
  - id: "CVE-2024-5535"
    package: "openssl"
    reason: "격리망 #1 ACL 차단"
    ticket: "SEC-2026-412"
    approver: "security-lead"
    expires_at: "2026-12-20"
  - id: "CVE-2025-2222"
    package: "curl"
    reason: "내부 테스트 예외"
    ticket: "SEC-2026-500"
    expires_at: "2026-12-28"
`
	p, err := ParseYAML(yamlSrc)
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if p.Environment != "prod" || !p.FailGates.KEVOpen || p.FailGates.MaxAgeDays.Critical != 7 || len(p.Waivers) != 2 {
		t.Fatalf("unexpected parsed policy: %+v", p)
	}
	if p.Waivers[0].Reason != "격리망 #1 ACL 차단" {
		t.Fatalf("comment stripping corrupted quoted string: %q", p.Waivers[0].Reason)
	}

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	findings := []FindingInput{
		{
			Index:    0,
			Advisory: "USN-6900-1",
			Package:  "openssl",
			Severity: advisory.SeverityCritical,
			Status:   advisory.StatusWaived, // 만료되었으므로 action_required로 복원되어야 함
			CVEs:     []string{"CVE-2024-5535"},
			IsKEV:    true,
			AgeDays:  10,
		},
		{
			Index:    1,
			Advisory: "USN-7000-1",
			Package:  "curl",
			Severity: advisory.SeverityHigh,
			Status:   advisory.StatusActionRequired, // 유효 Waiver (5일 후 만료) -> waived 승격 + 경고
			CVEs:     []string{"CVE-2025-2222"},
			IsKEV:    true,
		},
	}

	res, actions := Evaluate(p, "policy.yaml", findings, true, now)
	if res.Passed {
		t.Fatalf("expected policy failure due to expired waiver KEV/SLA/reboot")
	}
	if res.ExpiredWaivers != 1 || res.AppliedWaivers != 1 {
		t.Fatalf("unexpected waiver counts: %+v", res)
	}
	if len(actions) != 2 {
		t.Fatalf("expected 2 waiver actions, got %+v", actions)
	}
	if !actions[0].Expired || actions[0].NewStatus != advisory.StatusActionRequired {
		t.Fatalf("expected expired waiver restored to action_required: %+v", actions[0])
	}
	if !actions[1].ExpiringSoon || actions[1].NewStatus != advisory.StatusWaived {
		t.Fatalf("expected active waiver expiring soon applied: %+v", actions[1])
	}
	if len(res.Violations) < 3 {
		t.Fatalf("expected KEV + SLA + reboot violations, got %v", res.Violations)
	}
}

func TestParseJSONValid(t *testing.T) {
	raw := []byte(`{"schema_version":1,"environment":"staging","fail_gates":{"kev_open":false}}`)
	p, err := ParseJSON(raw)
	if err != nil {
		t.Fatalf("ParseJSON failed: %v", err)
	}
	if p.Environment != "staging" || p.FailGates.KEVOpen {
		t.Fatalf("unexpected json policy: %+v", p)
	}
}
