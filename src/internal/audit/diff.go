// =======================================
// @author : parkjunhong77@gmail.com
// @title : 시점 간 감사 스냅샷 비교(Diff) 엔진 (+신규 / -해결 / =지속)
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package audit

import (
	"math"
	"sort"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
)

// DiffKind는 두 시점 간 항목 변화 유형입니다.
type DiffKind string

// Diff 변화 유형 상수입니다.
const (
	DiffAdded     DiffKind = "added"     // + 신규 발생 (또는 미조치로 악화)
	DiffResolved  DiffKind = "resolved"  // - 조치 완료 (또는 사라짐)
	DiffPersisted DiffKind = "persisted" // = 미조치 지속
	DiffChanged   DiffKind = "changed"   // ~ 기타 상태 변경
)

// DiffItem은 두 보고서 간 개별 항목 비교 결과입니다.
type DiffItem struct {
	Kind          DiffKind               `json:"kind"`
	Key           string                 `json:"key"`
	Advisory      string                 `json:"advisory"`
	Package       string                 `json:"package,omitempty"`
	Severity      advisory.Severity      `json:"severity"`
	OldStatus     advisory.FindingStatus `json:"old_status,omitempty"`
	NewStatus     advisory.FindingStatus `json:"new_status,omitempty"`
	DaysPersisted int                    `json:"days_persisted,omitempty"`
	Title         string                 `json:"title"`
}

// DiffResult는 두 감사 보고서 간의 종합 비교 결과입니다.
type DiffResult struct {
	OldReportID  string     `json:"old_report_id"`
	NewReportID  string     `json:"new_report_id"`
	OldScannedAt time.Time  `json:"old_scanned_at"`
	NewScannedAt time.Time  `json:"new_scanned_at"`
	OldHost      string     `json:"old_host"`
	NewHost      string     `json:"new_host"`
	AddedCount   int        `json:"added_count"`
	ResolvedCnt  int        `json:"resolved_count"`
	PersistedCnt int        `json:"persisted_count"`
	ChangedCount int        `json:"changed_count"`
	Items        []DiffItem `json:"items"`
}

// CompareReports는 기준(oldRep) 보고서 대비 최신(newRep) 보고서의 취약점 변화량을 계산합니다.
func CompareReports(oldRep, newRep *AuditReport) DiffResult {
	res := DiffResult{}
	if oldRep == nil || newRep == nil {
		return res
	}
	res.OldReportID = oldRep.Metadata.ReportID
	res.NewReportID = newRep.Metadata.ReportID
	res.OldScannedAt = oldRep.Metadata.ScannedAt
	res.NewScannedAt = newRep.Metadata.ScannedAt
	res.OldHost = oldRep.Metadata.Hostname
	res.NewHost = newRep.Metadata.Hostname

	daysBetween := 0
	if !oldRep.Metadata.ScannedAt.IsZero() && !newRep.Metadata.ScannedAt.IsZero() {
		diffH := newRep.Metadata.ScannedAt.Sub(oldRep.Metadata.ScannedAt).Hours()
		if diffH > 0 {
			daysBetween = int(math.Floor(diffH / 24.0))
		}
	}

	oldMap := make(map[string]Finding, len(oldRep.Findings))
	for _, f := range oldRep.Findings {
		oldMap[diffKey(f)] = f
	}
	newMap := make(map[string]Finding, len(newRep.Findings))
	for _, f := range newRep.Findings {
		newMap[diffKey(f)] = f
	}

	seen := make(map[string]struct{})
	for k, nf := range newMap {
		seen[k] = struct{}{}
		of, existed := oldMap[k]
		if !existed {
			if nf.Status == advisory.StatusActionRequired || nf.Status == advisory.StatusPendingVendor || nf.Status == advisory.StatusCheckRequired {
				res.AddedCount++
				res.Items = append(res.Items, DiffItem{
					Kind:      DiffAdded,
					Key:       k,
					Advisory:  nf.Advisory,
					Package:   nf.Package,
					Severity:  nf.Severity,
					NewStatus: nf.Status,
					Title:     nf.TitleShort,
				})
			}
			continue
		}

		oldOpen := isOpenStatus(of.Status)
		newOpen := isOpenStatus(nf.Status)

		switch {
		case oldOpen && newOpen:
			res.PersistedCnt++
			res.Items = append(res.Items, DiffItem{
				Kind:          DiffPersisted,
				Key:           k,
				Advisory:      nf.Advisory,
				Package:       nf.Package,
				Severity:      nf.Severity,
				OldStatus:     of.Status,
				NewStatus:     nf.Status,
				DaysPersisted: daysBetween,
				Title:         nf.TitleShort,
			})
		case oldOpen && !newOpen:
			res.ResolvedCnt++
			res.Items = append(res.Items, DiffItem{
				Kind:      DiffResolved,
				Key:       k,
				Advisory:  nf.Advisory,
				Package:   nf.Package,
				Severity:  nf.Severity,
				OldStatus: of.Status,
				NewStatus: nf.Status,
				Title:     nf.TitleShort,
			})
		case !oldOpen && newOpen:
			res.AddedCount++
			res.Items = append(res.Items, DiffItem{
				Kind:      DiffAdded,
				Key:       k,
				Advisory:  nf.Advisory,
				Package:   nf.Package,
				Severity:  nf.Severity,
				OldStatus: of.Status,
				NewStatus: nf.Status,
				Title:     nf.TitleShort,
			})
		case of.Status != nf.Status:
			res.ChangedCount++
			res.Items = append(res.Items, DiffItem{
				Kind:      DiffChanged,
				Key:       k,
				Advisory:  nf.Advisory,
				Package:   nf.Package,
				Severity:  nf.Severity,
				OldStatus: of.Status,
				NewStatus: nf.Status,
				Title:     nf.TitleShort,
			})
		}
	}

	for k, of := range oldMap {
		if _, ok := seen[k]; ok {
			continue
		}
		if isOpenStatus(of.Status) {
			res.ResolvedCnt++
			res.Items = append(res.Items, DiffItem{
				Kind:      DiffResolved,
				Key:       k,
				Advisory:  of.Advisory,
				Package:   of.Package,
				Severity:  of.Severity,
				OldStatus: of.Status,
				NewStatus: advisory.StatusResolved,
				Title:     of.TitleShort,
			})
		}
	}

	sort.Slice(res.Items, func(i, j int) bool {
		if diffKindOrder(res.Items[i].Kind) != diffKindOrder(res.Items[j].Kind) {
			return diffKindOrder(res.Items[i].Kind) < diffKindOrder(res.Items[j].Kind)
		}
		if advisory.SeverityRank(res.Items[i].Severity) != advisory.SeverityRank(res.Items[j].Severity) {
			return advisory.SeverityRank(res.Items[i].Severity) > advisory.SeverityRank(res.Items[j].Severity)
		}
		return res.Items[i].Advisory < res.Items[j].Advisory
	})

	return res
}

func diffKey(f Finding) string {
	return f.Advisory + "|" + f.Package
}

func isOpenStatus(st advisory.FindingStatus) bool {
	return st == advisory.StatusActionRequired || st == advisory.StatusPendingVendor
}

func diffKindOrder(k DiffKind) int {
	switch k {
	case DiffAdded:
		return 0
	case DiffPersisted:
		return 1
	case DiffChanged:
		return 2
	default:
		return 3
	}
}
