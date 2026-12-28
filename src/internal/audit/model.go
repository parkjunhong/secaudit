// =======================================
// @author : parkjunhong77@gmail.com
// @title : 표준 보안 감사 보고서(AuditReport v1) 도메인 스키마, 무결성 및 확장 모듈 인터페이스
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package audit은 secaudit의 핵심 도메인 모델(AuditReport v1), SHA-256 무결성 검증,
// 병렬 감사 오케스트레이터, 로컬 체인지로그 2차 교차 검증 및 시점 간 Diff 엔진을 제공합니다.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/compliance"
	"github.com/parkjunhong/secaudit/src/internal/offlinedb"
	"github.com/parkjunhong/secaudit/src/internal/policy"
	"github.com/parkjunhong/secaudit/src/internal/risk"
	"github.com/parkjunhong/secaudit/src/internal/runtimecheck"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.28.1"

// SchemaVersion은 AuditReport JSON 스키마 버전입니다 (v1.x / v2.0 보고서와 역방향 호환).
const SchemaVersion = "2.1"

// AuditModule은 향후 OS 보안 컴플라이언스(KISA/CIS 등) 점검 모듈을 플러그인으로 결합하기 위한 확장 인터페이스입니다.
type AuditModule interface {
	Name() string
	Description() string
	Run(ctx context.Context, osInfo sysenv.OSInfo, online bool) ([]Finding, error)
}

// ReportMetadata는 점검 시점, 호스트, 실행자, 실행 모드 등의 감사 증적 메타데이터입니다.
type ReportMetadata struct {
	ReportID       string                `json:"report_id"`
	SchemaVersion  string                `json:"schema_version"`
	ToolVersion    string                `json:"tool_version"`
	ScannedAt      time.Time             `json:"scanned_at"`
	Hostname       string                `json:"hostname"`
	OSInfo         sysenv.OSInfo         `json:"os_info"`
	Mode           string                `json:"mode"` // online | offline
	ScanType       string                `json:"scan_type"`
	TargetPackages []string              `json:"target_packages,omitempty"`
	OSSNumbers     []string              `json:"oss_numbers,omitempty"`
	DurationMS     int64                 `json:"duration_ms"`
	OfflineDB      *offlinedb.StatusMeta `json:"offline_db,omitempty"`
	Agent          *sysenv.AgentIdentity `json:"agent,omitempty"`
}

// ReportSummary는 판정 상태별 및 심각도별 집계 통계입니다.
type ReportSummary struct {
	Total              int `json:"total"`
	Resolved           int `json:"resolved"`
	ActionRequired     int `json:"action_required"`
	PendingVendor      int `json:"pending_vendor"`
	NotAffected        int `json:"not_affected"`
	CheckRequired      int `json:"check_required"`
	Waived             int `json:"waived"`
	PermissionRequired int `json:"permission_required,omitempty"`

	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`

	KEVCount       int  `json:"kev_count,omitempty"`
	P0Count        int  `json:"p0_count,omitempty"`
	RestartCount   int  `json:"restart_count,omitempty"`
	RebootRequired bool `json:"reboot_required,omitempty"`
}

// Waiver는 감사자 소견 및 예외 승인 정보를 저장합니다.
type Waiver struct {
	AuditorNote string `json:"auditor_note,omitempty"`
	Reason      string `json:"waiver_reason,omitempty"`
	Until       string `json:"waiver_until,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
	Waived      bool   `json:"waived,omitempty"`
}

// Finding은 단일 취약점/권고(또는 향후 컴플라이언스 점검 항목)의 상세 감사 결과입니다.
type Finding struct {
	Module           string                 `json:"module"` // patch | compliance 등
	Advisory         string                 `json:"advisory"`
	TitleShort       string                 `json:"title_short"`
	TitleFull        string                 `json:"title_full"`
	Status           advisory.FindingStatus `json:"status"`
	OriginalStatus   advisory.FindingStatus `json:"original_status,omitempty"`
	StatusText       string                 `json:"status_text"`
	Severity         advisory.Severity      `json:"severity"`
	CVSS             float64                `json:"cvss,omitempty"`
	Package          string                 `json:"package,omitempty"`
	InstalledVersion string                 `json:"installed_version,omitempty"`
	FixedVersion     string                 `json:"fixed_version,omitempty"`
	CVEs             []string               `json:"cves,omitempty"`
	Sources          []string               `json:"sources,omitempty"`
	ChangelogBlocks  []string               `json:"changelog_blocks,omitempty"`
	Remediation      string                 `json:"remediation,omitempty"`
	ReferenceURL     string                 `json:"reference_url,omitempty"`
	UnrelatedToPkg   bool                   `json:"unrelated_to_pkg,omitempty"`
	Waiver           *Waiver                `json:"waiver,omitempty"`
	Risk             *risk.Info             `json:"risk,omitempty"`
	Compliance       *compliance.RuleMeta   `json:"compliance,omitempty"`
}

// ChangelogEvidence는 패키지별 체인지로그 블록 추출 결과입니다.
type ChangelogEvidence struct {
	Package string   `json:"package"`
	Source  string   `json:"source,omitempty"`
	Found   bool     `json:"found"`
	Missing bool     `json:"missing,omitempty"`
	Blocks  []string `json:"blocks,omitempty"`
}

// ReportIntegrity는 보고서 본문 무결성 검증용 SHA-256 다이제스트 및 선택적 Ed25519 서명입니다.
type ReportIntegrity struct {
	Algorithm string `json:"algorithm"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	SignedAt  string `json:"signed_at,omitempty"`
}

// AuditReport는 secaudit의 최상위 표준 감사 보고서 모델입니다.
type AuditReport struct {
	Metadata          ReportMetadata       `json:"metadata"`
	Summary           ReportSummary        `json:"summary"`
	Packages          []sysenv.PackageInfo `json:"packages,omitempty"`
	Findings          []Finding            `json:"findings"`
	ChangelogEvidence []ChangelogEvidence  `json:"changelog_evidence,omitempty"`
	RestartStatus     *runtimecheck.Result `json:"restart_status,omitempty"`
	ComplianceSummary *compliance.Summary  `json:"compliance_summary,omitempty"`
	PolicyResult      *policy.EvalResult   `json:"policy_result,omitempty"`
	Integrity         ReportIntegrity      `json:"integrity"`
}

// RecalculateSummary는 현재 Findings 상태를 기준으로 Summary 집계를 재계산합니다.
func (r *AuditReport) RecalculateSummary() {
	var s ReportSummary
	s.Total = len(r.Findings)
	for _, f := range r.Findings {
		switch f.Status {
		case advisory.StatusResolved:
			s.Resolved++
		case advisory.StatusActionRequired:
			s.ActionRequired++
		case advisory.StatusPendingVendor:
			s.PendingVendor++
		case advisory.StatusNotAffected:
			s.NotAffected++
		case advisory.StatusWaived:
			s.Waived++
		case advisory.StatusPermissionRequired:
			s.PermissionRequired++
		default:
			s.CheckRequired++
		}

		switch f.Severity {
		case advisory.SeverityCritical:
			s.Critical++
		case advisory.SeverityHigh:
			s.High++
		case advisory.SeverityMedium:
			s.Medium++
		case advisory.SeverityLow:
			s.Low++
		default:
			s.Unknown++
		}

		if f.Risk != nil {
			if f.Risk.KEV {
				s.KEVCount++
			}
			if f.Risk.Priority == "P0" {
				s.P0Count++
			}
		}
	}
	if r.RestartStatus != nil {
		s.RestartCount = len(r.RestartStatus.Processes)
		s.RebootRequired = r.RestartStatus.Kernel.RebootRequired
	}
	r.Summary = s
}

// ComputeIntegritySHA256은 Integrity 필드를 제외한 보고서 정규 JSON 직렬화에 대한 SHA-256 해시를 계산합니다.
func ComputeIntegritySHA256(r *AuditReport) (string, error) {
	clone := *r
	clone.Integrity = ReportIntegrity{}
	raw, err := json.Marshal(clone)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SealIntegrity는 Summary를 최신화하고 SHA-256 무결성 다이제스트를 기록합니다.
func (r *AuditReport) SealIntegrity() error {
	r.RecalculateSummary()
	hash, err := ComputeIntegritySHA256(r)
	if err != nil {
		return err
	}
	r.Integrity = ReportIntegrity{
		Algorithm: "sha256",
		SHA256:    hash,
	}
	return nil
}

// VerifyIntegrity는 보고서에 기록된 SHA-256 해시가 실제 본문과 일치하는지 검증합니다.
func (r *AuditReport) VerifyIntegrity() (bool, error) {
	if r.Integrity.SHA256 == "" {
		return false, nil
	}
	got, err := ComputeIntegritySHA256(r)
	if err != nil {
		return false, err
	}
	return got == r.Integrity.SHA256, nil
}

// MatchesFailThreshold는 --fail-on 임계치(critical|high|medium|low|any)에 해당하는 미조치 항목 존재 여부를 판별합니다.
func (r *AuditReport) MatchesFailThreshold(threshold string) bool {
	if threshold == "" {
		return false
	}
	var minRank int
	switch threshold {
	case "critical":
		minRank = advisory.SeverityRank(advisory.SeverityCritical)
	case "high":
		minRank = advisory.SeverityRank(advisory.SeverityHigh)
	case "medium":
		minRank = advisory.SeverityRank(advisory.SeverityMedium)
	case "low":
		minRank = advisory.SeverityRank(advisory.SeverityLow)
	case "any":
		minRank = 0
	default:
		return false
	}
	for _, f := range r.Findings {
		if f.Status != advisory.StatusActionRequired {
			continue
		}
		if threshold == "any" || advisory.SeverityRank(f.Severity) >= minRank {
			return true
		}
	}
	return false
}
