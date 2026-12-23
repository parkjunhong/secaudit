// =======================================
// @author : parkjunhong77@gmail.com
// @title : KISA/CIS OS 보안 컴플라이언스 도메인 모델, ComplianceFS 추상화 및 점수 계산기
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package compliance는 KISA 주요정보통신기반시설(Linux) 및 CIS Benchmark 핵심 42개 OS 하드닝 항목을
// 100% Read-Only 및 Non-root 우아한 저하(permission_required) 원칙으로 진단하고 종합 보안 점수(0~100)를 산출합니다.
package compliance

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// Domain은 6대 OS 컴플라이언스 점검 도메인 코드입니다.
type Domain string

const (
	DomainACCT Domain = "ACCT"
	DomainSSH  Domain = "SSH"
	DomainFS   Domain = "FS"
	DomainNET  Domain = "NET"
	DomainSVC  Domain = "SVC"
	DomainLOG  Domain = "LOG"
)

type domainDef struct {
	Domain Domain
	Label  string
	Weight float64
}

var domainDefs = []domainDef{
	{DomainACCT, "계정 · 인증 · 권한 상승", 25},
	{DomainSSH, "SSH 원격 접속 하드닝", 20},
	{DomainFS, "파일 시스템 · 중요 권한", 20},
	{DomainNET, "네트워크 · 방화벽 · 커널", 15},
	{DomainSVC, "서비스 · 스케줄러", 10},
	{DomainLOG, "로깅 · 감사(auditd)", 10},
}

// ComplianceFS는 OS 파일시스템 및 환경변수 조회를 추상화하여 Golden Fixture 테스트를 지원합니다.
type ComplianceFS interface {
	ReadFile(path string) ([]byte, error)
	Stat(path string) (fs.FileInfo, error)
	ReadDir(path string) ([]fs.DirEntry, error)
	Getenv(key string) string
}

// OSFS는 실제 호스트 파일시스템을 Read-Only로 읽는 기본 ComplianceFS 구현체입니다.
type OSFS struct{}

func (OSFS) ReadFile(path string) ([]byte, error)       { return os.ReadFile(path) }
func (OSFS) Stat(path string) (fs.FileInfo, error)      { return os.Stat(path) }
func (OSFS) ReadDir(path string) ([]fs.DirEntry, error) { return os.ReadDir(path) }
func (OSFS) Getenv(key string) string                   { return os.Getenv(key) }

// RuleMeta는 AuditReport Finding에 부착되는 컴플라이언스 규칙 메타데이터입니다.
type RuleMeta struct {
	RuleID   string            `json:"rule_id"`
	Domain   Domain            `json:"domain"`
	KISACode string            `json:"kisa_code,omitempty"`
	CISCode  string            `json:"cis_code,omitempty"`
	Title    string            `json:"title"`
	Severity advisory.Severity `json:"severity"`
	Profiles []string          `json:"profiles,omitempty"`
}

// CheckResult는 단일 컴플라이언스 점검 규칙의 판정 결과입니다.
type CheckResult struct {
	Meta        RuleMeta               `json:"meta"`
	Status      advisory.FindingStatus `json:"status"` // resolved | action_required | permission_required
	Detail      string                 `json:"detail"`
	Remediation string                 `json:"remediation,omitempty"`
}

// DomainScore는 도메인별 가중치 및 통과 점수 집계입니다.
type DomainScore struct {
	Domain            Domain  `json:"domain"`
	Label             string  `json:"label"`
	Weight            float64 `json:"weight"`
	Passed            int     `json:"passed"`
	Failed            int     `json:"failed"`
	PermissionSkipped int     `json:"permission_skipped,omitempty"`
	Score             float64 `json:"score"`
}

// Summary는 컴플라이언스 전체 종합 점수(0~100) 및 등급(A+~F) 요약입니다.
type Summary struct {
	OverallScore      float64       `json:"overall_score"`
	Grade             string        `json:"grade"`
	TotalRules        int           `json:"total_rules"`
	Passed            int           `json:"passed"`
	Failed            int           `json:"failed"`
	PermissionSkipped int           `json:"permission_skipped,omitempty"`
	Domains           []DomainScore `json:"domains"`
	Notice            string        `json:"notice,omitempty"`
}

func isPermErr(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, fs.ErrPermission)
}

func passResult(meta RuleMeta, detail string) CheckResult {
	return CheckResult{Meta: meta, Status: advisory.StatusResolved, Detail: detail}
}

func failResult(meta RuleMeta, detail, remediation string) CheckResult {
	return CheckResult{Meta: meta, Status: advisory.StatusActionRequired, Detail: detail, Remediation: remediation}
}

func permResult(meta RuleMeta, target string) CheckResult {
	return CheckResult{
		Meta:        meta,
		Status:      advisory.StatusPermissionRequired,
		Detail:      fmt.Sprintf("권한 부족으로 %s 점검을 건너뛰었습니다 (sudo 실행 권장)", target),
		Remediation: "sudo secaudit --profile all 명령으로 재점검하세요.",
	}
}

func checkFilePermMax(cfs ComplianceFS, meta RuleMeta, path string, maxMode fs.FileMode) CheckResult {
	info, err := cfs.Stat(path)
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, path)
		}
		return passResult(meta, fmt.Sprintf("%s 파일이 존재하지 않아 해당 없음", path))
	}
	perm := info.Mode().Perm()
	if perm&^maxMode != 0 {
		return failResult(meta,
			fmt.Sprintf("%s 권한이 과도합니다 (현재: %04o, 권장 최대: %04o)", path, perm, maxMode),
			fmt.Sprintf("sudo chown root:root %s && sudo chmod %04o %s", path, maxMode, path))
	}
	return passResult(meta, fmt.Sprintf("%s 권한 양호 (%04o)", path, perm))
}

// ComputeSummary는 실행된 CheckResult 집합으로부터 도메인별 점수, 종합 보안 점수 및 등급을 산출합니다.
func ComputeSummary(results []CheckResult) *Summary {
	sum := &Summary{TotalRules: len(results)}
	byDomain := make(map[Domain]*DomainScore, len(domainDefs))
	for _, dd := range domainDefs {
		byDomain[dd.Domain] = &DomainScore{
			Domain: dd.Domain,
			Label:  dd.Label,
			Weight: dd.Weight,
		}
	}

	for _, r := range results {
		ds := byDomain[r.Meta.Domain]
		if ds == nil {
			continue
		}
		switch r.Status {
		case advisory.StatusResolved:
			ds.Passed++
			sum.Passed++
		case advisory.StatusActionRequired:
			ds.Failed++
			sum.Failed++
		case advisory.StatusPermissionRequired:
			ds.PermissionSkipped++
			sum.PermissionSkipped++
		}
	}

	var weightedSum, activeWeight float64
	for _, dd := range domainDefs {
		ds := byDomain[dd.Domain]
		denom := ds.Passed + ds.Failed
		if denom > 0 {
			ds.Score = math.Round((float64(ds.Passed)/float64(denom))*1000) / 10
			weightedSum += ds.Score * dd.Weight
			activeWeight += dd.Weight
		}
		sum.Domains = append(sum.Domains, *ds)
	}

	if activeWeight > 0 {
		sum.OverallScore = math.Round((weightedSum/activeWeight)*10) / 10
	}
	sum.Grade = scoreToGrade(sum.OverallScore)
	if sum.PermissionSkipped > 0 {
		sum.Notice = fmt.Sprintf("미점검(권한 필요): %d건 — 전체 정밀 점검은 sudo secaudit --profile all로 실행하세요.", sum.PermissionSkipped)
	}
	return sum
}

func scoreToGrade(score float64) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func matchesAnyProfile(ruleProfiles, selected []string) bool {
	if len(selected) == 0 {
		return false
	}
	for _, s := range selected {
		sl := strings.ToLower(strings.TrimSpace(s))
		if sl == "all" || sl == "compliance" {
			return true
		}
		for _, rp := range ruleProfiles {
			if strings.EqualFold(rp, sl) {
				return true
			}
		}
	}
	return false
}
