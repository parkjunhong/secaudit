// =======================================
// @author : parkjunhong77@gmail.com
// @title : Policy-as-Code 보안 정책 파서(YAML/JSON) 및 게이트·Waiver 평가 엔진
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package policy는 선언적 보안 정책 파일(policy.yaml / policy.json)을 외부 의존성 없이 파싱하고,
// KEV/SLA/재부팅 차단 게이트와 중앙 예외(Waiver) 만료 승격을 평가합니다.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// MaxAgeDays는 심각도별 최대 허용 미조치 일수(SLA) 설정입니다.
type MaxAgeDays struct {
	Critical int `json:"critical,omitempty"`
	High     int `json:"high,omitempty"`
	Medium   int `json:"medium,omitempty"`
	Low      int `json:"low,omitempty"`
}

// FailGates는 정책 실패(종료 코드 2)를 유발하는 차단 임계치 규칙입니다.
type FailGates struct {
	KEVOpen            bool       `json:"kev_open,omitempty"`
	MaxAgeDays         MaxAgeDays `json:"max_age_days,omitempty"`
	MinComplianceScore int        `json:"min_compliance_score,omitempty"`
	RequireRebootCheck bool       `json:"require_reboot_check,omitempty"`
}

// WaiverRule은 중앙 정책 파일에 정의된 예외 승인(Waiver) 항목입니다.
type WaiverRule struct {
	ID        string `json:"id"`
	Package   string `json:"package,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Ticket    string `json:"ticket,omitempty"`
	Approver  string `json:"approver,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"` // YYYY-MM-DD
}

// Policy는 최상위 Policy-as-Code 설정 모델입니다.
type Policy struct {
	SchemaVersion int          `json:"schema_version"`
	Environment   string       `json:"environment,omitempty"`
	FailGates     FailGates    `json:"fail_gates"`
	Waivers       []WaiverRule `json:"waivers,omitempty"`
}

// FindingInput은 audit.Finding을 순환 참조 없이 policy 엔진으로 전달하기 위한 DTO입니다.
type FindingInput struct {
	Index    int
	Advisory string
	Package  string
	Severity advisory.Severity
	Status   advisory.FindingStatus
	CVEs     []string
	IsKEV    bool
	AgeDays  int
}

// WaiverAction은 정책 평가 결과 개별 Finding에 반영해야 할 Waiver 상태 변경 지시입니다.
type WaiverAction struct {
	FindingIndex int
	NewStatus    advisory.FindingStatus
	Rule         WaiverRule
	Expired      bool
	ExpiringSoon bool
	DaysLeft     int
}

// EvalResult는 보고서에 기록되는 정책 평가 결과 요약입니다.
type EvalResult struct {
	PolicyFile     string    `json:"policy_file,omitempty"`
	Environment    string    `json:"environment,omitempty"`
	EvaluatedAt    time.Time `json:"evaluated_at"`
	Passed         bool      `json:"passed"`
	AppliedWaivers int       `json:"applied_waivers,omitempty"`
	ExpiredWaivers int       `json:"expired_waivers,omitempty"`
	Violations     []string  `json:"violations,omitempty"`
	Warnings       []string  `json:"warnings,omitempty"`
}

// LoadFile은 지정된 YAML 또는 JSON 정책 파일을 로드합니다.
func LoadFile(path string) (*Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("정책 파일 읽기 실패 (%s): %w", path, err)
	}
	ext := strings.ToLower(filepath.Ext(path))
	var p *Policy
	if ext == ".json" {
		p, err = ParseJSON(raw)
	} else {
		p, err = ParseYAML(string(raw))
	}
	if err != nil {
		return nil, fmt.Errorf("정책 파일 파싱 실패 (%s): %w", path, err)
	}
	return p, nil
}

// ParseJSON은 JSON 형식 정책을 파싱합니다.
func ParseJSON(raw []byte) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if p.SchemaVersion == 0 {
		p.SchemaVersion = 1
	}
	return &p, nil
}

// ParseYAML은 외부 의존성 없이 설계서 규격의 구조화 YAML 서브셋을 파싱합니다.
func ParseYAML(src string) (*Policy, error) {
	p := &Policy{SchemaVersion: 1}
	section := ""
	subSection := ""
	var curWaiver *WaiverRule

	flushWaiver := func() {
		if curWaiver != nil && (curWaiver.ID != "" || curWaiver.Package != "") {
			p.Waivers = append(p.Waivers, *curWaiver)
		}
		curWaiver = nil
	}

	lines := strings.Split(src, "\n")
	for lineNo, rawLine := range lines {
		line := stripYAMLComment(rawLine)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countLeadingSpaces(line)

		if indent == 0 {
			flushWaiver()
			subSection = ""
			k, v, ok := splitKV(trimmed)
			if !ok {
				return nil, fmt.Errorf("line %d: 잘못된 YAML 구문 (%s)", lineNo+1, trimmed)
			}
			switch k {
			case "schema_version":
				n, err := strconv.Atoi(unquoteYAML(v))
				if err != nil {
					return nil, fmt.Errorf("line %d: schema_version 정수 오류: %w", lineNo+1, err)
				}
				p.SchemaVersion = n
				section = ""
			case "environment":
				p.Environment = unquoteYAML(v)
				section = ""
			case "fail_gates":
				section = "fail_gates"
			case "waivers":
				section = "waivers"
			default:
				section = ""
			}
			continue
		}

		switch section {
		case "fail_gates":
			k, v, ok := splitKV(trimmed)
			if !ok {
				return nil, fmt.Errorf("line %d: fail_gates 구문 오류 (%s)", lineNo+1, trimmed)
			}
			if indent >= 4 && subSection == "max_age_days" {
				n, err := strconv.Atoi(unquoteYAML(v))
				if err != nil {
					return nil, fmt.Errorf("line %d: max_age_days.%s 정수 오류: %w", lineNo+1, k, err)
				}
				switch k {
				case "critical":
					p.FailGates.MaxAgeDays.Critical = n
				case "high":
					p.FailGates.MaxAgeDays.High = n
				case "medium":
					p.FailGates.MaxAgeDays.Medium = n
				case "low":
					p.FailGates.MaxAgeDays.Low = n
				}
				continue
			}
			subSection = ""
			switch k {
			case "kev_open":
				b, err := parseYAMLBool(unquoteYAML(v))
				if err != nil {
					return nil, fmt.Errorf("line %d: kev_open 불리언 오류: %w", lineNo+1, err)
				}
				p.FailGates.KEVOpen = b
			case "require_reboot_check":
				b, err := parseYAMLBool(unquoteYAML(v))
				if err != nil {
					return nil, fmt.Errorf("line %d: require_reboot_check 불리언 오류: %w", lineNo+1, err)
				}
				p.FailGates.RequireRebootCheck = b
			case "min_compliance_score":
				n, err := strconv.Atoi(unquoteYAML(v))
				if err != nil {
					return nil, fmt.Errorf("line %d: min_compliance_score 정수 오류: %w", lineNo+1, err)
				}
				p.FailGates.MinComplianceScore = n
			case "max_age_days":
				subSection = "max_age_days"
			}
		case "waivers":
			if strings.HasPrefix(trimmed, "-") {
				flushWaiver()
				curWaiver = &WaiverRule{}
				rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
				if rest != "" {
					if k, v, ok := splitKV(rest); ok {
						assignWaiverField(curWaiver, k, unquoteYAML(v))
					}
				}
				continue
			}
			if curWaiver != nil {
				k, v, ok := splitKV(trimmed)
				if !ok {
					return nil, fmt.Errorf("line %d: waivers 구문 오류 (%s)", lineNo+1, trimmed)
				}
				assignWaiverField(curWaiver, k, unquoteYAML(v))
			}
		}
	}
	flushWaiver()
	return p, nil
}

func assignWaiverField(w *WaiverRule, k, v string) {
	switch k {
	case "id":
		w.ID = strings.TrimSpace(v)
	case "package":
		w.Package = strings.TrimSpace(v)
	case "reason":
		w.Reason = v
	case "ticket":
		w.Ticket = strings.TrimSpace(v)
	case "approver":
		w.Approver = strings.TrimSpace(v)
	case "expires_at":
		w.ExpiresAt = strings.TrimSpace(v)
	}
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func splitKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(s[:idx])
	v := strings.TrimSpace(s[idx+1:])
	return k, v, true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parseYAMLBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "on":
		return true, nil
	case "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("유효하지 않은 불리언 값: %s", s)
	}
}

// Evaluate는 주어진 정책과 Finding 목록, 재부팅 필요 여부를 평가하여 결과와 Waiver 적용 지시를 반환합니다.
func Evaluate(p *Policy, policyFile string, findings []FindingInput, rebootRequired bool, now time.Time) (*EvalResult, []WaiverAction) {
	return EvaluateWithScore(p, policyFile, findings, rebootRequired, -1, now)
}

// EvaluateWithScore는 컴플라이언스 종합 점수(0~100, 미실행 시 음수)까지 포함해 정책 게이트를 평가합니다.
func EvaluateWithScore(p *Policy, policyFile string, findings []FindingInput, rebootRequired bool, complianceScore float64, now time.Time) (*EvalResult, []WaiverAction) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)

	res := &EvalResult{
		PolicyFile:  policyFile,
		EvaluatedAt: now.UTC(),
		Passed:      true,
	}
	if p == nil {
		return res, nil
	}
	res.Environment = p.Environment

	var actions []WaiverAction

	for _, f := range findings {
		effectiveStatus := f.Status

		// 1) 중앙 Waiver 매칭 및 만료 검증
		if rule, matched := findMatchingWaiver(p.Waivers, f); matched {
			expired, expiringSoon, daysLeft := checkWaiverExpiry(rule.ExpiresAt, today)
			if expired {
				res.ExpiredWaivers++
				res.Warnings = append(res.Warnings, fmt.Sprintf("만료된 예외 승인(Waiver): %s (만료일: %s, 티켓: %s) → action_required로 자동 복원", f.Advisory, rule.ExpiresAt, rule.Ticket))
				if effectiveStatus == advisory.StatusWaived || effectiveStatus == advisory.StatusActionRequired {
					effectiveStatus = advisory.StatusActionRequired
				}
				actions = append(actions, WaiverAction{
					FindingIndex: f.Index,
					NewStatus:    advisory.StatusActionRequired,
					Rule:         rule,
					Expired:      true,
					DaysLeft:     daysLeft,
				})
			} else {
				res.AppliedWaivers++
				if expiringSoon {
					res.Warnings = append(res.Warnings, fmt.Sprintf("예외 승인(Waiver) 만료 임박: %s (%d일 남음, 만료일: %s)", f.Advisory, daysLeft, rule.ExpiresAt))
				}
				if effectiveStatus == advisory.StatusActionRequired {
					effectiveStatus = advisory.StatusWaived
					actions = append(actions, WaiverAction{
						FindingIndex: f.Index,
						NewStatus:    advisory.StatusWaived,
						Rule:         rule,
						ExpiringSoon: expiringSoon,
						DaysLeft:     daysLeft,
					})
				}
			}
		}

		// 2) 미조치 항목 대상 차단 게이트 평가
		if effectiveStatus != advisory.StatusActionRequired {
			continue
		}

		if p.FailGates.KEVOpen && f.IsKEV {
			res.Passed = false
			res.Violations = append(res.Violations, fmt.Sprintf("KEV 미조치 차단 위반: %s (%s)", f.Advisory, f.Package))
		}

		maxAge := maxAgeForSeverity(p.FailGates.MaxAgeDays, f.Severity)
		if maxAge > 0 && f.AgeDays > maxAge {
			res.Passed = false
			res.Violations = append(res.Violations, fmt.Sprintf("SLA 경과 위반 (%s): %s (%d일 경과 > 한도 %d일)", strings.ToUpper(string(f.Severity)), f.Advisory, f.AgeDays, maxAge))
		}
	}

	if p.FailGates.RequireRebootCheck && rebootRequired {
		res.Passed = false
		res.Violations = append(res.Violations, "커널 재부팅 필요 상태 차단 위반 (require_reboot_check=true)")
	}
	if p.FailGates.MinComplianceScore > 0 && complianceScore >= 0 && complianceScore < float64(p.FailGates.MinComplianceScore) {
		res.Passed = false
		res.Violations = append(res.Violations, fmt.Sprintf("컴플라이언스 종합 점수 미달 (현재: %.1f점 < 기준: %d점)", complianceScore, p.FailGates.MinComplianceScore))
	}

	return res, actions
}

func findMatchingWaiver(rules []WaiverRule, f FindingInput) (WaiverRule, bool) {
	for _, r := range rules {
		id := strings.ToUpper(strings.TrimSpace(r.ID))
		if id == "" {
			continue
		}
		if r.Package != "" && f.Package != "" && !strings.EqualFold(strings.TrimSpace(r.Package), strings.TrimSpace(f.Package)) {
			continue
		}
		if strings.EqualFold(f.Advisory, id) {
			return r, true
		}
		for _, cve := range f.CVEs {
			if strings.EqualFold(cve, id) {
				return r, true
			}
		}
	}
	return WaiverRule{}, false
}

func checkWaiverExpiry(expiresAt string, today time.Time) (expired, expiringSoon bool, daysLeft int) {
	s := strings.TrimSpace(expiresAt)
	if s == "" {
		return false, false, 9999
	}
	exp, err := time.Parse("2006-01-02", s)
	if err != nil {
		return false, false, 9999
	}
	expUTC := time.Date(exp.Year(), exp.Month(), exp.Day(), 0, 0, 0, 0, time.UTC)
	diff := int(expUTC.Sub(today).Hours() / 24)
	if diff < 0 {
		return true, false, diff
	}
	if diff <= 7 {
		return false, true, diff
	}
	return false, false, diff
}

func maxAgeForSeverity(m MaxAgeDays, sev advisory.Severity) int {
	switch advisory.NormalizeSeverity(string(sev)) {
	case advisory.SeverityCritical:
		return m.Critical
	case advisory.SeverityHigh:
		return m.High
	case advisory.SeverityMedium:
		return m.Medium
	case advisory.SeverityLow:
		return m.Low
	default:
		return 0
	}
}
