// =======================================
// @author : parkjunhong77@gmail.com
// @title : Air-gapped 오프라인 취약점 DB 스키마 및 메타데이터 모델
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package offlinedb는 폐쇄망(Air-gapped) 환경을 위한 오프라인 취약점 DB 번들(.tar.gz),
// CISA KEV / FIRST EPSS 스냅샷, 벤더 권고 샤딩 인덱스 및 SHA-256 무결성 기반 원자적 반입/반출 기능을 제공합니다.
package offlinedb

import (
	"time"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// SchemaVersion은 오프라인 DB 번들 manifest 스키마 버전입니다.
const SchemaVersion = 1

// DefaultStaleDays는 DB 신선도 경고 기본 임계 일수입니다.
const DefaultStaleDays = 14

// Manifest는 오프라인 DB 번들 최상위 메타데이터 및 파일별 SHA-256 검증 목록입니다.
type Manifest struct {
	SchemaVersion int               `json:"schema_version"`
	BuiltAt       time.Time         `json:"built_at"`
	Sources       []string          `json:"sources"`
	SHA256Files   map[string]string `json:"sha256_files"`
	RecordCounts  map[string]int    `json:"record_counts"`
	Warnings      []string          `json:"warnings,omitempty"`
}

// KEVEntry는 CISA KEV(Known Exploited Vulnerabilities) 단일 항목입니다.
type KEVEntry struct {
	CVEID                      string `json:"cve_id"`
	VendorProject              string `json:"vendor_project,omitempty"`
	Product                    string `json:"product,omitempty"`
	VulnerabilityName          string `json:"vulnerability_name,omitempty"`
	DateAdded                  string `json:"date_added,omitempty"`
	DueDate                    string `json:"due_date,omitempty"`
	KnownRansomwareCampaignUse string `json:"known_ransomware_campaign_use,omitempty"`
}

// EPSSEntry는 FIRST EPSS(Exploit Prediction Scoring System) 단일 항목입니다.
type EPSSEntry struct {
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
}

// VendorFix는 배포판별 단일 패키지 보안 권고/수정 버전 인덱스 레코드입니다.
type VendorFix struct {
	Advisory     string   `json:"advisory"`
	Package      string   `json:"package"`
	FixedVersion string   `json:"fixed_version"`
	Severity     string   `json:"severity,omitempty"`
	CVSS         float64  `json:"cvss,omitempty"`
	CVEs         []string `json:"cves,omitempty"`
	Title        string   `json:"title,omitempty"`
	ReferenceURL string   `json:"reference_url,omitempty"`
}

// VendorDB는 단일 배포판/릴리스(예: ubuntu/noble.json, debian/bookworm.json) 샤딩 파일 구조입니다.
type VendorDB struct {
	Distro   string                 `json:"distro"`
	Release  string                 `json:"release"`
	Updated  time.Time              `json:"updated"`
	Packages map[string][]VendorFix `json:"packages"`
}

// MatchResult는 오프라인 DB와 로컬 설치 패키지 비교로 탐지된 취약점 결과입니다.
type MatchResult struct {
	Advisory         string   `json:"advisory"`
	Package          string   `json:"package"`
	InstalledVersion string   `json:"installed_version"`
	FixedVersion     string   `json:"fixed_version"`
	Severity         string   `json:"severity,omitempty"`
	CVSS             float64  `json:"cvss,omitempty"`
	CVEs             []string `json:"cves,omitempty"`
	Title            string   `json:"title,omitempty"`
	ReferenceURL     string   `json:"reference_url,omitempty"`
}

// StatusMeta는 감사 보고서 및 TUI 헤더에 기록되는 오프라인 DB 상태 요약입니다.
type StatusMeta struct {
	Available bool      `json:"available"`
	DBDir     string    `json:"db_dir,omitempty"`
	BuiltAt   time.Time `json:"built_at,omitempty"`
	AgeDays   int       `json:"age_days,omitempty"`
	Stale     bool      `json:"stale,omitempty"`
	KEVCount  int       `json:"kev_count,omitempty"`
	EPSSCount int       `json:"epss_count,omitempty"`
	Sources   []string  `json:"sources,omitempty"`
	Warning   string    `json:"warning,omitempty"`
}

// Snapshot은 인메모리에 적재된 KEV/EPSS 위협 인텔리전스 조회 테이블입니다.
type Snapshot struct {
	Manifest *Manifest
	KEV      map[string]KEVEntry
	EPSS     map[string]EPSSEntry
}

// LookupKEV는 CVE ID의 CISA KEV 등재 여부를 반환합니다.
func (s *Snapshot) LookupKEV(cveID string) (KEVEntry, bool) {
	if s == nil || len(s.KEV) == 0 {
		return KEVEntry{}, false
	}
	e, ok := s.KEV[cveID]
	return e, ok
}

// LookupEPSS는 CVE ID의 EPSS 확률 정보를 반환합니다.
func (s *Snapshot) LookupEPSS(cveID string) (EPSSEntry, bool) {
	if s == nil || len(s.EPSS) == 0 {
		return EPSSEntry{}, false
	}
	e, ok := s.EPSS[cveID]
	return e, ok
}
