// =======================================
// @author : parkjunhong77@gmail.com
// @title : CISA KEV + EPSS + 런타임 노출 기반 실효 위험 점수(Effective Risk Score) 산출기
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package risk는 단순 CVSS 점수 대신 CISA KEV 등재 여부, FIRST EPSS 30일 악용 확률,
// 런타임 메모리 노출 여부를 결합하여 0~100 실효 위험 점수와 P0~P3 우선순위를 계산합니다.
package risk

import (
	"math"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/offlinedb"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// Info는 AuditReport Finding에 첨부되는 실효 위험 우선순위 메타데이터입니다.
type Info struct {
	KEV             bool    `json:"kev,omitempty"`
	KEVDateAdded    string  `json:"kev_date_added,omitempty"`
	KEVDueDate      string  `json:"kev_due_date,omitempty"`
	RansomwareKnown bool    `json:"ransomware_known,omitempty"`
	EPSS            float64 `json:"epss,omitempty"`
	EPSSPercentile  float64 `json:"epss_percentile,omitempty"`
	RuntimeExposed  bool    `json:"runtime_exposed,omitempty"`
	EffectiveScore  float64 `json:"effective_score"`
	Priority        string  `json:"priority"` // P0 | P1 | P2 | P3
}

// Input은 단일 취약점 항목의 위험 점수 계산 입력값입니다.
type Input struct {
	Severity       advisory.Severity
	CVSS           float64
	CVEs           []string
	Package        string
	RuntimeExposed bool
}

// Evaluate는 위협 인텔리전스 스냅샷(KEV/EPSS)과 런타임 노출 여부를 조합하여 실효 위험 정보를 산출합니다.
// 공식: EffectiveScore = min(100, CVSS*6.0 + KEVBonus(30) + EPSS*25.0 + RuntimeBonus(15))
func Evaluate(in Input, snap *offlinedb.Snapshot) *Info {
	baseCVSS := in.CVSS
	if baseCVSS <= 0 {
		baseCVSS = defaultCVSSForSeverity(in.Severity)
	}
	if baseCVSS > 10 {
		baseCVSS = 10
	}

	info := &Info{
		RuntimeExposed: in.RuntimeExposed,
	}

	if snap != nil {
		for _, rawCVE := range in.CVEs {
			cve := strings.ToUpper(strings.TrimSpace(rawCVE))
			if cve == "" {
				continue
			}
			if kev, ok := snap.LookupKEV(cve); ok && !info.KEV {
				info.KEV = true
				info.KEVDateAdded = kev.DateAdded
				info.KEVDueDate = kev.DueDate
				info.RansomwareKnown = strings.EqualFold(strings.TrimSpace(kev.KnownRansomwareCampaignUse), "Known")
			}
			if epss, ok := snap.LookupEPSS(cve); ok {
				if epss.EPSS > info.EPSS {
					info.EPSS = epss.EPSS
					info.EPSSPercentile = epss.Percentile
				}
			}
		}
	}

	score := baseCVSS * 6.0
	if info.KEV {
		score += 30.0
	}
	score += info.EPSS * 25.0
	if info.RuntimeExposed {
		score += 15.0
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	info.EffectiveScore = math.Round(score*10) / 10
	info.Priority = classifyPriority(info.KEV, info.EffectiveScore)
	return info
}

func defaultCVSSForSeverity(sev advisory.Severity) float64 {
	switch advisory.NormalizeSeverity(string(sev)) {
	case advisory.SeverityCritical:
		return 9.5
	case advisory.SeverityHigh:
		return 7.8
	case advisory.SeverityMedium:
		return 5.5
	case advisory.SeverityLow:
		return 3.0
	default:
		return 4.0
	}
}

func classifyPriority(isKEV bool, score float64) string {
	switch {
	case isKEV || score >= 85.0:
		return "P0"
	case score >= 65.0:
		return "P1"
	case score >= 40.0:
		return "P2"
	default:
		return "P3"
	}
}
