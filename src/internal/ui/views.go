// =======================================
// @author : parkjunhong77@gmail.com
// @title : 5탭 Split-Pane 보안 감사 워크벤치 뷰 및 모달 렌더러
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// TabID는 메인 워크벤치 5개 탭 식별자입니다.
type TabID int

// 메인 탭 상수입니다.
const (
	TabFindings TabID = iota
	TabPackages
	TabNewAudit
	TabHistory
	TabExport
	TabCompliance
)

// ModalKind는 현재 열린 오버레이 모달 종류입니다.
type ModalKind int

// 모달 종류 상수입니다.
const (
	ModalNone ModalKind = iota
	ModalNote
	ModalSettings
	ModalHelp
	ModalIssues
	ModalQuit
	ModalFileBrowser
	ModalCopy
	ModalSelection
	ModalSchedule
)

// FileBrowserEntry는 파일 탐색기 모달에 표시되는 단일 디렉토리/파일 항목입니다.
type FileBrowserEntry struct {
	Name    string
	Path    string
	IsDir   bool
	IsUp    bool
	Size    int64
	ModTime time.Time
}

// FilterMode는 [1] Findings 상태 필터 열거형입니다.
type FilterMode int

// 상태 필터 상수입니다.
const (
	FilterAll FilterMode = iota
	FilterAction
	FilterPending
	FilterResolved
	FilterWaived
	FilterNotAffected
	FilterCheck
	FilterKEV
)

// FilterLabel은 필터 모드에 대응하는 표시 라벨을 반환합니다.
func FilterLabel(f FilterMode) string {
	switch f {
	case FilterAction:
		return "⚠️ Action"
	case FilterPending:
		return "⏳ Pending"
	case FilterResolved:
		return "✅ Resolved"
	case FilterWaived:
		return "🏷️ Waived"
	case FilterNotAffected:
		return "➖ N/A"
	case FilterCheck:
		return "❓ Check"
	case FilterKEV:
		return "🔥 KEV"
	default:
		return "All"
	}
}

// SortMode는 [1] Findings 정렬 기준입니다.
type SortMode int

// 정렬 기준 상수입니다.
const (
	SortStatusSeverity SortMode = iota
	SortRiskScore
	SortSeverity
	SortPackage
	SortAdvisory
)

// SortLabel은 정렬 모드 라벨을 반환합니다.
func SortLabel(s SortMode) string {
	switch s {
	case SortRiskScore:
		return "위험도순"
	case SortSeverity:
		return "심각도순"
	case SortPackage:
		return "패키지순"
	case SortAdvisory:
		return "권고ID순"
	default:
		return "상태+심각도순"
	}
}

// HitRegion은 마우스 클릭 판정용 좌표 영역입니다.
type HitRegion struct {
	Rect PanelRect
	ID   int
}

// HitMap은 1회 렌더링 후 마우스 이벤트 라우팅 및 스크롤 클램핑에 사용되는 영역·상태 집합입니다.
type HitMap struct {
	IssuesBadge        PanelRect
	Tabs               []HitRegion
	TabBar             PanelRect
	Filters            []HitRegion
	LeftPane           PanelRect
	RightPane          PanelRect
	CompliancePane     PanelRect
	SplitArea          PanelRect
	SplitBorderX       int
	ListRows           []HitRegion
	PkgIndexRows       []HitRegion
	NewAuditRegions    []HitRegion
	NewAuditTextInputs []TextInputHit
	ExportRegions      []HitRegion
	ExportTextInput    *TextInputHit
	FileBrowserRect    PanelRect
	FileBrowserListH   int
	FileBrowserRows    []HitRegion
	FileBrowserButtons []HitRegion
	SelectionMenuRect  PanelRect
	SelectionMenuRows  []HitRegion
	ScheduleTextInputs []TextInputHit
	ScheduleButtons    []HitRegion
	MaxDetailScroll    int
	MaxPkgDetailScroll int
	MaxDiffScroll      int
	CursorVisible      bool
	CursorX            int
	CursorY            int
}

// ScanStageItem은 실시간 스캔 진행 패널의 단계 체크리스트 항목입니다.
type ScanStageItem struct {
	Phase  string
	Label  string
	Detail string
	State  int // 0: 대기(○), 1: 진행 중(⠋), 2: 완료(✓)
}

// ScanLogLine은 실시간 스캔 진행 중 '취약점 목록' 영역에 누적 출력되는 항목 로그입니다.
type ScanLogLine struct {
	Timestamp string
	Icon      string
	Text      string
	Status    advisory.FindingStatus
}

// ScanProgressState는 스캔/정밀 감사 동작 중 실시간으로 화면에 표시할 진행 상태입니다.
type ScanProgressState struct {
	Active       bool
	Title        string
	ModeLabel    string
	Workers      int
	StartedAt    time.Time
	Phase        string
	CurrentLabel string
	Completed    int
	Total        int
	Targets      []string
	Stages       []ScanStageItem
	Logs         []ScanLogLine
}

// RenderState는 UI 렌더러가 화면을 그리기 위해 참조하는 순수 읽기 전용 스냅샷입니다.
type RenderState struct {
	Theme        Theme
	VersionTitle string
	ShortTitle   string
	OSInfo       sysenv.OSInfo
	OnlineMode   bool
	ActiveTab    TabID
	FocusRight   bool
	SplitRatio   float64
	Now          time.Time

	Busy          bool
	BusyMessage   string
	SpinnerFrame  int
	CursorBlinkOn bool
	DraggingSplit bool
	HoverSplit    bool // 마우스가 패널 경계선 위에 있음
	HoverTab      int  // 마우스가 올라간 탭 (1-based, 0=없음)
	Maximized     bool // 포커스된 패널 최대화 ([z])
	Toast         string
	ToastIsError  bool
	ScanProgress  ScanProgressState

	Report          *audit.AuditReport
	FilteredIndices []int
	Filter          FilterMode
	Sort            SortMode
	SearchQuery     string
	SearchActive    bool
	FindingCursor   int
	FindingScroll   int
	DetailScroll    int

	// [2] Packages
	Packages        []sysenv.PackageInfo
	PkgCursor       int
	PkgScroll       int
	PkgChangelog    string
	PkgChangelogPkg string
	PkgDetailScroll int

	// [3] New Audit Form
	FormFocus       int // 0: OSS/CVE 입력, 1: 패키지 입력, 2: 온라인/오프라인 토글, 3: 타깃 감사 실행, 4: 전체 시스템 스캔
	FormOSSInput    string
	FormOSSCursor   int
	FormPkgInput    string
	FormPkgCursor   int
	FormExtractedID []string

	// [4] History & Diff
	HistoryEntries []history.Entry
	HistoryCursor  int
	HistoryScroll  int
	BaselineID     string
	DiffResult     *audit.DiffResult
	DiffScroll     int

	// [5] Export
	ExportFormatIdx  int
	ExportFormats    []string
	ExportPath       string
	ExportPathCursor int
	ExportField      int // 0: 포맷, 1: 경로, 2: 실행 버튼
	LastExportMsg    string

	// 복사 폴백 모달 (원격 SSH / VTE 등 OSC52 미지원 터미널에서 마우스 캡처 해제 후 직접 드래그 복사 지원)
	CopyModalTitle string
	CopyModalText  string
	CopyModalHint  string

	// 패널 영역 한정 Ctrl+좌클릭 텍스트 선택 오버레이 및 SELECTION 플로팅 메뉴
	PanelSelection *PanelSelectionOverlay
	SelectionMenu  *SelectionMenuState

	// Modal 상태
	Modal         ModalKind
	NoteField     int // 0: 소견, 1: 예외사유, 2: 기한, 3: 예외승인 토글
	NoteText      string
	WaiverReason  string
	WaiverUntil   string
	WaiverEnabled bool
	SettingsField int
	ConfigCopy    config.Config

	// 중앙 플랫폼 연동 및 일일 스케줄 상태 (헤더 배지 + [F4] 모달)
	ScheduleBadgeText string
	OutboxPending     int
	ScheduleModal     *ScheduleModalState

	// [5] Export 파일 탐색기 모달 상태
	FBDir        string
	FBFileName   string
	FBEntries    []FileBrowserEntry
	FBCursor     int
	FBScroll     int
	FBShowHidden bool
	FBError      string
}

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Render는 전체 TUI 화면을 screen에 그리고 마우스 히트맵을 반환합니다.
func Render(screen tcell.Screen, st RenderState) HitMap {
	hm := HitMap{SplitBorderX: -1}
	if screen == nil {
		return hm
	}
	w, h := screen.Size()
	if w < 40 || h < 12 {
		screen.Clear()
		DrawString(screen, 1, 1, "터미널 크기가 너무 작습니다 (최소 40x12 필요).", st.Theme.StatusErr)
		return hm
	}

	FillRect(screen, PanelRect{X: 0, Y: 0, W: w, H: h}, st.Theme.Base)

	hm.IssuesBadge = renderHeader(screen, w, st)
	hm.Tabs = renderTabBar(screen, w, st)
	hm.TabBar = PanelRect{X: 0, Y: 1, W: w, H: 1}

	bodyRect := PanelRect{X: 0, Y: 2, W: w, H: h - 4}
	switch st.ActiveTab {
	case TabFindings:
		renderFindingsTab(screen, bodyRect, st, &hm)
	case TabPackages:
		renderPackagesTab(screen, bodyRect, st, &hm)
	case TabNewAudit:
		renderNewAuditTab(screen, bodyRect, st, &hm)
	case TabHistory:
		renderHistoryTab(screen, bodyRect, st, &hm)
	case TabExport:
		renderExportTab(screen, bodyRect, st, &hm)
	case TabCompliance:
		renderComplianceTab(screen, bodyRect, st, &hm)
	}

	renderSplitDecor(screen, st, hm)
	if st.PanelSelection != nil {
		RenderPanelSelectionOverlay(screen, *st.PanelSelection)
	}
	renderActionAndFooter(screen, w, h, st, splitHintText(st, hm))

	if st.Modal != ModalNone {
		hm.CursorVisible = false
		renderModal(screen, w, h, st, &hm)
	}
	return hm
}

func renderHeader(screen tcell.Screen, w int, st RenderState) PanelRect {
	FillRect(screen, PanelRect{X: 0, Y: 0, W: w, H: 1}, st.Theme.Header)

	issuesTxt := " [Issues] "
	issuesW := DisplayWidth(issuesTxt)
	issuesX := w - issuesW
	if issuesX < 0 {
		issuesX = 0
	}

	title := st.ShortTitle
	if strings.TrimSpace(title) == "" {
		title = st.VersionTitle
	}
	localHost := strings.TrimSpace(st.OSInfo.Hostname)
	osDesc := st.OSInfo.OSDesc
	reportHost := ""
	if st.Report != nil {
		reportHost = strings.TrimSpace(st.Report.Metadata.Hostname)
		if st.Report.Metadata.OSInfo.OSDesc != "" {
			osDesc = st.Report.Metadata.OSInfo.OSDesc
		}
	}

	hostBadge := ""
	switch {
	case localHost != "" && reportHost != "" && reportHost != localHost:
		hostBadge = fmt.Sprintf(" @%s→@%s ", localHost, reportHost)
	case reportHost != "":
		hostBadge = fmt.Sprintf(" @%s ", reportHost)
	case localHost != "":
		hostBadge = fmt.Sprintf(" @%s ", localHost)
	}

	curX := 0
	appPart := fmt.Sprintf(" 🛡️ %s ", title)
	if curX < issuesX-1 {
		curX += DrawString(screen, curX, 0, TruncateDisplay(appPart, issuesX-1-curX, "…"), st.Theme.Header)
	}
	if hostBadge != "" && curX < issuesX-1 {
		curX += DrawString(screen, curX, 0, TruncateDisplay(hostBadge, issuesX-1-curX, "…"), st.Theme.HeaderHost)
	}

	mode := "Online"
	if !st.OnlineMode {
		mode = "Offline"
	}
	clock := st.Now.Format("2006-01-02 15:04")
	var tail string
	if st.Busy {
		frame := spinnerFrames[st.SpinnerFrame%len(spinnerFrames)]
		tail = fmt.Sprintf(" │ %s %s", frame, st.BusyMessage)
	} else {
		extra := ""
		if st.Report != nil {
			if st.Report.Metadata.OfflineDB != nil && st.Report.Metadata.OfflineDB.Stale {
				extra += fmt.Sprintf(" │ ⚠DB:%dd", st.Report.Metadata.OfflineDB.AgeDays)
			}
			if st.Report.Summary.RebootRequired {
				extra += " │ 🔄Reboot"
			}
		}
		if st.ScheduleBadgeText != "" {
			extra += " │ " + st.ScheduleBadgeText
		}
		if st.OutboxPending > 0 {
			extra += fmt.Sprintf(" │ 📤Outbox:%d", st.OutboxPending)
		}
		tail = fmt.Sprintf(" │ %s │ %s%s │ %s", osDesc, mode, extra, clock)
	}
	if curX < issuesX-1 {
		DrawString(screen, curX, 0, TruncateDisplay(tail, issuesX-1-curX, "…"), st.Theme.Header)
	}

	DrawString(screen, issuesX, 0, issuesTxt, st.Theme.HeaderIssues)
	return PanelRect{X: issuesX, Y: 0, W: issuesW, H: 1}
}

func renderComplianceTab(screen tcell.Screen, area PanelRect, st RenderState, hm *HitMap) {
	if area.H < 4 || area.W < 20 {
		return
	}
	hm.CompliancePane = area
	DrawBox(screen, area, st.Theme.BorderFocus, " [6] OS 보안 컴플라이언스 (KISA · CIS) ", st.Theme.BorderFocus)
	x := area.X + 2
	y := area.Y + 1
	maxY := area.Y + area.H - 1
	innerW := area.W - 4

	if st.Report == nil || st.Report.ComplianceSummary == nil {
		DrawString(screen, x, y+1, TruncateDisplay("컴플라이언스 진단 결과가 없습니다. 'secaudit --profile kisa|cis|all'로 실행하세요.", innerW, "…"), st.Theme.Dim)
		drawPanelFooter(screen, area, "[1~6]탭이동 [q]종료", st.Theme)
		return
	}
	cs := st.Report.ComplianceSummary
	head := fmt.Sprintf("종합 보안 점수: %.1f / 100 (등급: %s) │ 양호 %d · 취약 %d · 권한필요 %d", cs.OverallScore, cs.Grade, cs.Passed, cs.Failed, cs.PermissionSkipped)
	hStyle := st.Theme.StatusOK
	if cs.OverallScore < 60 {
		hStyle = st.Theme.StatusErr
	} else if cs.OverallScore < 80 {
		hStyle = st.Theme.StatusWarn
	}
	DrawString(screen, x, y, TruncateDisplay(head, innerW, "…"), hStyle)
	y++
	if cs.Notice != "" && y < maxY {
		DrawString(screen, x, y, TruncateDisplay("⚠ "+cs.Notice, innerW, "…"), st.Theme.StatusWarn)
		y++
	}
	y++
	for _, d := range cs.Domains {
		if y >= maxY-1 {
			break
		}
		barFilled := int(d.Score / 5.0)
		if barFilled < 0 {
			barFilled = 0
		} else if barFilled > 20 {
			barFilled = 20
		}
		bar := strings.Repeat("█", barFilled) + strings.Repeat("░", 20-barFilled)
		line := fmt.Sprintf("%-4s %-22s [%s] %5.1f점  (양호:%d 취약:%d 권한:%d)", d.Domain, d.Label, bar, d.Score, d.Passed, d.Failed, d.PermissionSkipped)
		DrawString(screen, x, y, TruncateDisplay(line, innerW, "…"), st.Theme.Base)
		y++
	}
	y++
	if y < maxY-1 {
		DrawString(screen, x, y, TruncateDisplay("─ 주요 미조치(취약) / 권한 필요 항목 ─", innerW, "…"), st.Theme.Accent)
		y++
	}
	for _, f := range st.Report.Findings {
		if y >= maxY-1 {
			break
		}
		if f.Module != "compliance" || f.Status == advisory.StatusResolved {
			continue
		}
		line := fmt.Sprintf("%s %-8s %s", advisory.StatusEmoji(f.Status), f.Advisory, f.TitleShort)
		DrawString(screen, x, y, TruncateDisplay(line, innerW, "…"), statusStyle(st.Theme, f.Status))
		y++
	}
	drawPanelFooter(screen, area, "[1]Findings에서 전체 규칙 상세/수정가이드 확인 [1~6]탭이동", st.Theme)
}

func renderFindingsTab(screen tcell.Screen, area PanelRect, st RenderState, hm *HitMap) {
	// 상단 1줄: 상태 필터바 + 검색 + 정렬
	filterBar := PanelRect{X: area.X, Y: area.Y, W: area.W, H: 1}
	FillRect(screen, filterBar, st.Theme.ActionBar)

	var sum audit.ReportSummary
	if st.Report != nil {
		sum = st.Report.Summary
	}
	filters := []struct {
		mode FilterMode
		text string
	}{
		{FilterAll, fmt.Sprintf(" All:%d ", sum.Total)},
		{FilterAction, fmt.Sprintf(" ⚠️ Action:%d ", sum.ActionRequired)},
		{FilterKEV, fmt.Sprintf(" 🔥 KEV:%d ", sum.KEVCount)},
		{FilterPending, fmt.Sprintf(" ⏳ Pending:%d ", sum.PendingVendor)},
		{FilterResolved, fmt.Sprintf(" ✅ Resolved:%d ", sum.Resolved)},
		{FilterWaived, fmt.Sprintf(" 🏷️ Waived:%d ", sum.Waived)},
		{FilterNotAffected, fmt.Sprintf(" ➖ N/A:%d ", sum.NotAffected)},
		{FilterCheck, fmt.Sprintf(" ❓ Check:%d ", sum.CheckRequired)},
	}

	x := area.X + 1
	for _, f := range filters {
		fw := DisplayWidth(f.text)
		if x+fw >= area.W-20 {
			break
		}
		style := st.Theme.FilterInactive
		if st.Filter == f.mode {
			style = st.Theme.FilterActive
		}
		DrawString(screen, x, area.Y, f.text, style)
		hm.Filters = append(hm.Filters, HitRegion{
			Rect: PanelRect{X: x, Y: area.Y, W: fw, H: 1},
			ID:   int(f.mode),
		})
		x += fw + 1
	}

	rightMeta := fmt.Sprintf("Sort:%s │ /%s", SortLabel(st.Sort), st.SearchQuery)
	if st.SearchActive {
		if st.CursorBlinkOn {
			rightMeta += "█"
		} else {
			rightMeta += " "
		}
	}
	rw := DisplayWidth(rightMeta)
	if area.W-rw-1 > x {
		sStyle := st.Theme.ActionBar
		if st.SearchActive {
			sStyle = st.Theme.InputFocused
		}
		startX := area.W - rw - 1
		DrawString(screen, startX, area.Y, rightMeta, sStyle)
		if st.SearchActive {
			hm.CursorVisible = true
			hm.CursorX = startX + rw - 1
			hm.CursorY = area.Y
		}
	}

	// 좌우 Split-Pane
	paneY := area.Y + 1
	paneH := area.H - 1
	if paneH < 5 {
		return
	}
	paneArea := PanelRect{X: area.X, Y: paneY, W: area.W, H: paneH}
	lay := computeSplitLayout(paneArea, st)
	leftRect, rightRect := lay.Left, lay.Right
	hm.LeftPane = leftRect
	hm.RightPane = rightRect
	hm.SplitArea = paneArea
	hm.SplitBorderX = lay.BorderX
	suffix := lay.titleSuffix()

	leftBorder := st.Theme.Border
	rightBorder := st.Theme.Border
	if st.DraggingSplit {
		leftBorder = st.Theme.StatusWarn
		rightBorder = st.Theme.StatusWarn
	} else if !st.FocusRight {
		leftBorder = st.Theme.BorderFocus
	} else {
		rightBorder = st.Theme.BorderFocus
	}

	if st.ScanProgress.Active {
		frame := spinnerFrames[st.SpinnerFrame%len(spinnerFrames)]
		elapsed := 0.0
		if !st.ScanProgress.StartedAt.IsZero() {
			elapsed = st.Now.Sub(st.ScanProgress.StartedAt).Seconds()
			if elapsed < 0 {
				elapsed = 0
			}
		}
		leftTitle := fmt.Sprintf("%s 스캔 진행 중... (%.1fs)", frame, elapsed)
		if lay.ShowLeft {
			DrawBox(screen, leftRect, st.Theme.StatusWarn, paneTitle(leftTitle, suffix, leftRect.W), st.Theme.StatusWarn)
			renderScanProgressLeft(screen, leftRect, st, elapsed)
		}
		if lay.ShowRight {
			DrawBox(screen, rightRect, st.Theme.Accent, paneTitle("실시간 감사 컨텍스트 (Read-Only)", suffix, rightRect.W), st.Theme.Accent)
			renderScanProgressRight(screen, rightRect, st)
		}
		return
	}

	if lay.ShowLeft {
		renderFindingsLeft(screen, leftRect, leftBorder, suffix, st, hm)
	}
	if lay.ShowRight {
		DrawBox(screen, rightRect, rightBorder, paneTitle("상세 분석 · 체인지로그 증적 · 조치 가이드", suffix, rightRect.W), rightBorder)
		// 우측 상세 패널
		renderFindingDetail(screen, rightRect, st, hm)
		drawPanelFooter(screen, rightRect, "[↑↓/휠]스크롤 [n]소견편집 [c]조치명령복사 [s]저장 [e]내보내기", st.Theme)
	}
}

// renderFindingsLeft는 [1] Findings 좌측 '취약점 목록' 패널을 그립니다.
func renderFindingsLeft(screen tcell.Screen, leftRect PanelRect, leftBorder tcell.Style, suffix string, st RenderState, hm *HitMap) {
	DrawBox(screen, leftRect, leftBorder, paneTitle(fmt.Sprintf("취약점 목록 (%d)", len(st.FilteredIndices)), suffix, leftRect.W), leftBorder)

	// 좌측 테이블 헤더
	innerW := leftRect.W - 2
	colY := leftRect.Y + 1
	if innerW > 20 && leftRect.H > 4 {
		hdr := formatFindingHeader(innerW)
		DrawString(screen, leftRect.X+1, colY, hdr, st.Theme.ColHeader)
	}

	visibleRows := leftRect.H - 4
	if st.Report == nil {
		msg := "아직 실행된 감사가 없습니다. [3] New Audit 또는 [r] 전체 스캔을 실행하세요."
		DrawString(screen, leftRect.X+2, leftRect.Y+3, TruncateDisplay(msg, innerW-2, "…"), st.Theme.Dim)
	} else if len(st.Report.Findings) == 0 {
		renderCleanEmptyLeft(screen, leftRect, st)
	} else if len(st.FilteredIndices) == 0 {
		msg := "현재 필터/검색 조건에 일치하는 항목이 없습니다 ([f] 필터 변경 / [Esc] 검색 초기화)."
		DrawString(screen, leftRect.X+2, leftRect.Y+3, TruncateDisplay(msg, innerW-2, "…"), st.Theme.Dim)
	} else {
		for row := 0; row < visibleRows; row++ {
			idx := st.FindingScroll + row
			if idx >= len(st.FilteredIndices) {
				break
			}
			f := st.Report.Findings[st.FilteredIndices[idx]]
			y := leftRect.Y + 2 + row
			selected := idx == st.FindingCursor
			rowStyle := st.Theme.Base
			if selected {
				if st.FocusRight {
					rowStyle = st.Theme.RowSelectedDim
				} else {
					rowStyle = st.Theme.RowSelected
				}
			}
			FillRect(screen, PanelRect{X: leftRect.X + 1, Y: y, W: innerW, H: 1}, rowStyle)
			line := formatFindingRow(f, innerW, selected)
			DrawString(screen, leftRect.X+1, y, line, rowStyle)
			hm.ListRows = append(hm.ListRows, HitRegion{
				Rect: PanelRect{X: leftRect.X + 1, Y: y, W: innerW, H: 1},
				ID:   idx,
			})
		}
	}
	drawPanelFooter(screen, leftRect, "[↑↓]이동 [f]필터 [/]검색 [o]정렬 [n]소견 [c]복사 [r]스캔", st.Theme)
}

func renderCleanEmptyLeft(screen tcell.Screen, rect PanelRect, st RenderState) {
	innerW := rect.W - 4
	if innerW < 12 || rect.H < 6 || st.Report == nil {
		return
	}
	y := rect.Y + 3
	x := rect.X + 2
	for _, wl := range WrapText("✅ 보안 점검 완료 — 미적용 보안 패치가 없습니다!", innerW) {
		if y >= rect.Y+rect.H-2 {
			break
		}
		DrawString(screen, x, y, wl, st.Theme.StatusOK)
		y++
	}
	y++
	lines := []string{
		fmt.Sprintf("점검 유형   : %s (%s)", st.Report.Metadata.ScanType, st.Report.Metadata.Mode),
		fmt.Sprintf("점검 시각   : %s", st.Report.Metadata.ScannedAt.Local().Format("2006-01-02 15:04:05")),
		fmt.Sprintf("설치 패키지 : %d개 확인됨", len(st.Report.Packages)),
		fmt.Sprintf("소요 시간   : %d ms", st.Report.Metadata.DurationMS),
		fmt.Sprintf("SHA-256     : %s…", truncateHash(st.Report.Integrity.SHA256)),
	}
	for _, l := range lines {
		if y >= rect.Y+rect.H-2 {
			break
		}
		DrawString(screen, x, y, TruncateDisplay(l, innerW, "…"), st.Theme.Base)
		y++
	}
	if y+1 < rect.Y+rect.H-1 {
		for _, wl := range WrapText("안내: [4] History & Diff에서 과거 시점과의 변화를 비교할 수 있습니다.", innerW) {
			if y+1 >= rect.Y+rect.H-1 {
				break
			}
			DrawString(screen, x, y+1, wl, st.Theme.Dim)
			y++
		}
	}
}

func renderScanProgressLeft(screen tcell.Screen, rect PanelRect, st RenderState, elapsed float64) {
	innerW := rect.W - 4
	if innerW < 12 || rect.H < 6 {
		return
	}
	sp := st.ScanProgress
	frame := spinnerFrames[st.SpinnerFrame%len(spinnerFrames)]
	x := rect.X + 2
	y := rect.Y + 1
	maxY := rect.Y + rect.H - 1

	DrawString(screen, x, y, TruncateDisplay(fmt.Sprintf("%s %s", frame, sp.Title), innerW, "…"), st.Theme.StatusWarn)
	y++
	if y < maxY {
		meta := fmt.Sprintf("모드: %s │ 워커: %d │ 경과: %.1fs", sp.ModeLabel, sp.Workers, elapsed)
		DrawString(screen, x, y, TruncateDisplay(meta, innerW, "…"), st.Theme.Dim)
		y++
	}
	if y < maxY {
		barW := minInt(26, maxInt(10, innerW-18))
		bar := buildProgressBar(barW, sp.Completed, sp.Total, st.SpinnerFrame)
		DrawString(screen, x, y, TruncateDisplay(bar, innerW, "…"), st.Theme.Accent)
		y++
	}
	if y < maxY && sp.CurrentLabel != "" {
		DrawString(screen, x, y, TruncateDisplay("현재 작업: "+sp.CurrentLabel, innerW, "…"), st.Theme.Base)
		y++
	}

	if y < maxY {
		y++
	}
	if y < maxY && len(sp.Stages) > 0 {
		DrawString(screen, x, y, "진행 단계:", st.Theme.ColHeader)
		y++
		for _, stage := range sp.Stages {
			if y >= maxY-2 {
				break
			}
			icon := "○"
			style := st.Theme.Dim
			switch stage.State {
			case 1:
				icon = frame
				style = st.Theme.StatusWarn
			case 2:
				icon = "✓"
				style = st.Theme.StatusOK
			}
			txt := fmt.Sprintf("  %s %s", icon, stage.Label)
			if stage.Detail != "" {
				txt += " — " + stage.Detail
			}
			DrawString(screen, x, y, TruncateDisplay(txt, innerW, "…"), style)
			y++
		}
	}

	if y < maxY {
		DrawString(screen, x, y, strings.Repeat("─", minInt(innerW, 56)), st.Theme.Dim)
		y++
	}
	if y < maxY {
		DrawString(screen, x, y, fmt.Sprintf("실시간 스캐닝 목록 (%d건 처리):", len(sp.Logs)), st.Theme.ColHeader)
		y++
	}

	avail := maxY - y
	if avail <= 0 {
		return
	}
	if len(sp.Logs) == 0 {
		DrawString(screen, x, y, TruncateDisplay("  "+frame+" 시스템 패키지·보안 권고 데이터 수집 대기 중...", innerW, "…"), st.Theme.Dim)
		return
	}
	startIdx := 0
	if len(sp.Logs) > avail {
		startIdx = len(sp.Logs) - avail
	}
	for i := startIdx; i < len(sp.Logs) && y < maxY; i++ {
		lg := sp.Logs[i]
		style := st.Theme.Base
		if lg.Status != "" {
			style = statusStyle(st.Theme, lg.Status)
		}
		line := fmt.Sprintf("  %s %s %s", lg.Timestamp, lg.Icon, lg.Text)
		DrawString(screen, x, y, TruncateDisplay(line, innerW, "…"), style)
		y++
	}
}

func renderScanProgressRight(screen tcell.Screen, rect PanelRect, st RenderState) {
	innerW := rect.W - 4
	if innerW < 12 || rect.H < 6 {
		return
	}
	sp := st.ScanProgress
	x := rect.X + 2
	y := rect.Y + 2
	maxY := rect.Y + rect.H - 1

	rows := []struct {
		k, v string
		st   tcell.Style
	}{
		{"호스트      : ", st.OSInfo.Hostname, st.Theme.Base},
		{"시스템      : ", fmt.Sprintf("%s (%s)", st.OSInfo.OSDesc, st.OSInfo.PkgMgr), st.Theme.Base},
		{"커널        : ", st.OSInfo.Kernel, st.Theme.Dim},
		{"조회 모드   : ", sp.ModeLabel, st.Theme.Accent},
		{"병렬 워커   : ", fmt.Sprintf("%d workers", sp.Workers), st.Theme.Base},
		{"실행 안전성 : ", "Read-Only (시스템 패키지·설정 무변경)", st.Theme.StatusOK},
	}
	for _, r := range rows {
		if y >= maxY {
			return
		}
		DrawString(screen, x, y, TruncateDisplay(r.k+r.v, innerW, "…"), r.st)
		y++
	}

	if y+1 < maxY && len(sp.Targets) > 0 {
		y++
		DrawString(screen, x, y, fmt.Sprintf("검사 대상 (%d건):", len(sp.Targets)), st.Theme.ColHeader)
		y++
		joined := strings.Join(sp.Targets, ", ")
		for _, wl := range WrapText(joined, innerW-2) {
			if y >= maxY-2 {
				break
			}
			DrawString(screen, x+2, y, wl, st.Theme.Base)
			y++
		}
	}

	if y+2 < maxY {
		y++
		DrawString(screen, x, y, TruncateDisplay("안내: 점검이 완료되면 취약점 목록 및 상세 증적이 자동으로 표시됩니다.", innerW, "…"), st.Theme.Dim)
	}
}

func buildProgressBar(barW, completed, total, frame int) string {
	if barW < 6 {
		barW = 6
	}
	if total > 0 {
		if completed > total {
			completed = total
		}
		if completed < 0 {
			completed = 0
		}
		filled := (completed * barW) / total
		pct := (completed * 100) / total
		return fmt.Sprintf("[%s%s] %d/%d (%d%%)",
			strings.Repeat("█", filled),
			strings.Repeat("░", barW-filled),
			completed, total, pct)
	}
	// 확정 Total이 없는 단계(단일 OS 패키지 매니저 명령 실행 중): 좌우 왕복 펄스 바
	seg := maxInt(3, barW/4)
	span := maxInt(1, barW-seg)
	pos := frame % (span * 2)
	if pos > span {
		pos = span*2 - pos
	}
	return fmt.Sprintf("[%s%s%s] 스캔 진행 중",
		strings.Repeat("░", pos),
		strings.Repeat("█", seg),
		strings.Repeat("░", maxInt(0, barW-pos-seg)))
}

func formatFindingHeader(w int) string {
	idW, pkgW, sevW := calcFindingCols(w)
	return "  " + PadDisplay("ADVISORY / CVE", idW) + " " + PadDisplay("PACKAGE", pkgW) + " " + PadDisplay("SEV", sevW) + " STATUS"
}

func formatFindingRow(f audit.Finding, w int, selected bool) string {
	idW, pkgW, sevW := calcFindingCols(w)
	prefix := "  "
	if selected {
		prefix = "▶ "
	}
	pkg := f.Package
	if pkg == "" {
		pkg = "-"
	}
	sev := shortSeverity(f.Severity)
	if f.Risk != nil && f.Risk.KEV {
		sev = "KEV!"
	}
	stShort := advisory.StatusEmoji(f.Status) + " " + shortStatus(f.Status)
	return TruncateDisplay(
		prefix+PadDisplay(f.Advisory, idW)+" "+PadDisplay(pkg, pkgW)+" "+PadDisplay(sev, sevW)+" "+stShort,
		w, "…",
	)
}

func calcFindingCols(w int) (idW, pkgW, sevW int) {
	sevW = 5
	idW = 16
	pkgW = w - idW - sevW - 14
	if pkgW < 8 {
		pkgW = 8
		idW = maxInt(10, w-pkgW-sevW-12)
	}
	return idW, pkgW, sevW
}

func shortSeverity(s advisory.Severity) string {
	switch s {
	case advisory.SeverityCritical:
		return "CRIT"
	case advisory.SeverityHigh:
		return "HIGH"
	case advisory.SeverityMedium:
		return "MED"
	case advisory.SeverityLow:
		return "LOW"
	default:
		return "UNK"
	}
}

func shortStatus(s advisory.FindingStatus) string {
	switch s {
	case advisory.StatusResolved:
		return "완료"
	case advisory.StatusActionRequired:
		return "조치"
	case advisory.StatusPendingVendor:
		return "대기"
	case advisory.StatusNotAffected:
		return "N/A"
	case advisory.StatusWaived:
		return "예외"
	default:
		return "확인"
	}
}

func renderFindingDetail(screen tcell.Screen, rect PanelRect, st RenderState, hm *HitMap) {
	innerW := rect.W - 4
	innerH := rect.H - 3
	if innerW < 10 || innerH < 2 {
		return
	}
	if st.Report == nil || len(st.FilteredIndices) == 0 || st.FindingCursor < 0 || st.FindingCursor >= len(st.FilteredIndices) {
		if st.Report != nil && len(st.Report.Findings) == 0 {
			DrawString(screen, rect.X+2, rect.Y+2, "✅ 현재 시스템에 미적용 보안 패치가 없습니다.", st.Theme.StatusOK)
			DrawString(screen, rect.X+2, rect.Y+4, "특정 권고번호(USN/RHSA/DSA/CVE)를 정밀 조회하려면 [3] New Audit를 사용하세요.", st.Theme.Dim)
			return
		}
		DrawString(screen, rect.X+2, rect.Y+2, "좌측 목록에서 취약점 항목을 선택하면 상세 내역이 표시됩니다.", st.Theme.Dim)
		return
	}

	f := st.Report.Findings[st.FilteredIndices[st.FindingCursor]]
	type detailLine struct {
		text  string
		style tcell.Style
		hlCVE bool
	}
	var lines []detailLine
	addWrapped := func(prefix, text string, style tcell.Style, hl bool) {
		wrapped := WrapTextCached(prefix+text, innerW)
		for _, wl := range wrapped {
			lines = append(lines, detailLine{text: wl, style: style, hlCVE: hl})
		}
	}

	addWrapped("", fmt.Sprintf("📢 [%s] %s", f.Advisory, f.TitleFull), st.Theme.Accent, false)
	lines = append(lines, detailLine{text: strings.Repeat("─", minInt(innerW, 64)), style: st.Theme.Dim})

	stStyle := statusStyle(st.Theme, f.Status)
	addWrapped("상태     : ", fmt.Sprintf("%s %s", advisory.StatusEmoji(f.Status), f.StatusText), stStyle, false)
	sevText := strings.ToUpper(string(f.Severity))
	if f.CVSS > 0 {
		sevText = fmt.Sprintf("%s (CVSS %.1f)", sevText, f.CVSS)
	}
	addWrapped("심각도   : ", sevText, severityStyle(st.Theme, f.Severity), false)
	if f.Risk != nil {
		riskLine := fmt.Sprintf("%s (%.1f점, EPSS %.2f)", f.Risk.Priority, f.Risk.EffectiveScore, f.Risk.EPSS)
		if f.Risk.KEV {
			riskLine += " [KEV]"
		}
		if f.Risk.RuntimeExposed {
			riskLine += " [실행중 노출]"
		}
		rStyle := st.Theme.Base
		if f.Risk.KEV || f.Risk.Priority == "P0" {
			rStyle = st.Theme.StatusErr
		} else if f.Risk.Priority == "P1" {
			rStyle = st.Theme.StatusWarn
		}
		addWrapped("실효 위험: ", riskLine, rStyle, false)
	}
	if f.Package != "" {
		addWrapped("패키지   : ", f.Package, st.Theme.Base, false)
	}
	if f.InstalledVersion != "" || f.FixedVersion != "" {
		addWrapped("버전     : ", fmt.Sprintf("설치 %s  →  수정 %s", dashEmpty(f.InstalledVersion), dashEmpty(f.FixedVersion)), st.Theme.Base, false)
	}
	if len(f.CVEs) > 0 {
		addWrapped("연관 CVE : ", strings.Join(f.CVEs, ", "), st.Theme.Base, true)
	}
	if len(f.Sources) > 0 {
		addWrapped("판정 근거: ", strings.Join(f.Sources, ", "), st.Theme.Dim, false)
	}
	if f.ReferenceURL != "" {
		addWrapped("참고 URL : ", f.ReferenceURL, st.Theme.Dim, false)
	}

	lines = append(lines, detailLine{text: "", style: st.Theme.Base})
	lines = append(lines, detailLine{text: "🔒 체인지로그 / 패치 증적:", style: st.Theme.ColHeader})
	if len(f.ChangelogBlocks) > 0 {
		for _, blk := range f.ChangelogBlocks {
			for _, bl := range WrapTextCached(strings.TrimRight(blk, "\n"), innerW-2) {
				lines = append(lines, detailLine{text: "  " + bl, style: st.Theme.Base, hlCVE: true})
			}
		}
	} else {
		lines = append(lines, detailLine{text: "  (현재 설치 버전 체인지로그에서 매칭된 CVE 블록 없음)", style: st.Theme.Dim})
	}

	lines = append(lines, detailLine{text: "", style: st.Theme.Base})
	lines = append(lines, detailLine{text: "💡 권고 조치 명령 ([c] 클립보드 복사, Read-Only):", style: st.Theme.ColHeader})
	if f.Remediation != "" {
		addWrapped("  ", f.Remediation, st.Theme.StatusOK, false)
	} else {
		lines = append(lines, detailLine{text: "  (추가 조치 불필요 또는 수동 확인 대상)", style: st.Theme.Dim})
	}

	lines = append(lines, detailLine{text: "", style: st.Theme.Base})
	lines = append(lines, detailLine{text: "📝 감사자 소견 / 예외 승인 ([n] 편집):", style: st.Theme.ColHeader})
	if f.Waiver != nil && (f.Waiver.AuditorNote != "" || f.Waiver.Reason != "" || f.Waiver.Waived) {
		if f.Waiver.Waived {
			addWrapped("  [예외 승인됨] ", fmt.Sprintf("사유: %s | 기한: %s", dashEmpty(f.Waiver.Reason), dashEmpty(f.Waiver.Until)), st.Theme.StatusWaived, false)
		}
		if f.Waiver.AuditorNote != "" {
			addWrapped("  소견: ", f.Waiver.AuditorNote, st.Theme.Base, false)
		}
	} else {
		lines = append(lines, detailLine{text: "  (기록된 감사자 소견 없음 — [n] 키로 소견/예외 작성)", style: st.Theme.Dim})
	}

	scroll := st.DetailScroll
	maxScroll := len(lines) - innerH
	if maxScroll < 0 {
		maxScroll = 0
	}
	hm.MaxDetailScroll = maxScroll
	if scroll > maxScroll {
		scroll = maxScroll
	}
	if scroll < 0 {
		scroll = 0
	}

	for row := 0; row < innerH; row++ {
		idx := scroll + row
		if idx >= len(lines) {
			break
		}
		ln := lines[idx]
		y := rect.Y + 1 + row
		if ln.hlCVE {
			DrawStringHighlightCVE(screen, rect.X+2, y, innerW, ln.text, ln.style, st.Theme.HighlightCVE)
		} else {
			DrawString(screen, rect.X+2, y, TruncateDisplay(ln.text, innerW, "…"), ln.style)
		}
	}
}

func renderPackagesTab(screen tcell.Screen, area PanelRect, st RenderState, hm *HitMap) {
	bar := PanelRect{X: area.X, Y: area.Y, W: area.W, H: 1}
	FillRect(screen, bar, st.Theme.ActionBar)
	searchInfo := fmt.Sprintf(" 설치 패키지 인벤토리 (%d개) │ [/] 검색: %s", len(st.Packages), st.SearchQuery)
	if st.SearchActive {
		if st.CursorBlinkOn {
			searchInfo += "█"
		} else {
			searchInfo += " "
		}
	}
	DrawString(screen, area.X+1, area.Y, searchInfo, st.Theme.ActionBar)
	if st.SearchActive {
		hm.CursorVisible = true
		hm.CursorX = area.X + 1 + DisplayWidth(searchInfo) - 1
		hm.CursorY = area.Y
	}

	paneY := area.Y + 1
	paneH := area.H - 1
	if paneH < 5 {
		return
	}
	paneArea := PanelRect{X: area.X, Y: paneY, W: area.W, H: paneH}
	lay := computeSplitLayout(paneArea, st)
	leftRect, rightRect := lay.Left, lay.Right
	hm.LeftPane = leftRect
	hm.RightPane = rightRect
	hm.SplitArea = paneArea
	hm.SplitBorderX = lay.BorderX
	suffix := lay.titleSuffix()

	lb, rb := st.Theme.BorderFocus, st.Theme.Border
	if st.DraggingSplit {
		lb, rb = st.Theme.StatusWarn, st.Theme.StatusWarn
	} else if st.FocusRight {
		lb, rb = st.Theme.Border, st.Theme.BorderFocus
	}
	if lay.ShowLeft {
		renderPackagesLeft(screen, leftRect, lb, suffix, st, hm)
	}
	if lay.ShowRight {
		clTitle := "체인지로그 미리보기"
		if st.PkgChangelogPkg != "" {
			clTitle = "체인지로그: " + st.PkgChangelogPkg
		}
		DrawBox(screen, rightRect, rb, paneTitle(clTitle, suffix, rightRect.W), rb)
		renderPackagesRight(screen, rightRect, st, hm)
	}
}

// renderPackagesLeft는 [2] Packages 좌측 '패키지 목록' 패널을 그립니다.
func renderPackagesLeft(screen tcell.Screen, leftRect PanelRect, lb tcell.Style, suffix string, st RenderState, hm *HitMap) {
	DrawBox(screen, leftRect, lb, paneTitle("패키지 목록 ([Enter] 체인지로그 조회)", suffix, leftRect.W), lb)

	// 좌측 A-Z 알파벳 인덱스 레일 (실제 존재하는 첫 글자만 표시)
	alphaIdx := buildPackageAlphaIndex(st.Packages)
	railW := 0
	if len(alphaIdx) > 0 && leftRect.W >= 32 {
		railW = 4 // " A │"
	}
	listX := leftRect.X + 1 + railW
	listW := leftRect.W - 2 - railW
	vis := leftRect.H - 4

	if railW > 0 {
		activeLetter := rune(0)
		if st.PkgCursor >= 0 && st.PkgCursor < len(st.Packages) {
			activeLetter = pkgIndexLetter(st.Packages[st.PkgCursor].Name)
		}
		railH := leftRect.H - 3
		startIdx := 0
		if len(alphaIdx) > railH {
			activePos := 0
			for i, item := range alphaIdx {
				if item.letter == activeLetter {
					activePos = i
					break
				}
			}
			startIdx = activePos - railH/2
			if startIdx < 0 {
				startIdx = 0
			}
			if startIdx+railH > len(alphaIdx) {
				startIdx = len(alphaIdx) - railH
			}
		}
		for r := 0; r < railH; r++ {
			ry := leftRect.Y + 1 + r
			DrawString(screen, leftRect.X+4, ry, "│", st.Theme.Border)
			idxPos := startIdx + r
			if idxPos >= len(alphaIdx) {
				continue
			}
			item := alphaIdx[idxPos]
			stLetter := st.Theme.Dim
			if item.letter == activeLetter {
				stLetter = st.Theme.TabActive
			}
			DrawString(screen, leftRect.X+1, ry, fmt.Sprintf(" %c ", item.letter), stLetter)
			hm.PkgIndexRows = append(hm.PkgIndexRows, HitRegion{
				Rect: PanelRect{X: leftRect.X + 1, Y: ry, W: 3, H: 1},
				ID:   item.firstPkgIdx,
			})
		}
	}

	if listW > 12 {
		DrawString(screen, listX, leftRect.Y+1, "  "+PadDisplay("PACKAGE", listW/2)+" "+PadDisplay("VERSION", listW-listW/2-3), st.Theme.ColHeader)
		for row := 0; row < vis; row++ {
			idx := st.PkgScroll + row
			if idx >= len(st.Packages) {
				break
			}
			p := st.Packages[idx]
			y := leftRect.Y + 2 + row
			selected := idx == st.PkgCursor
			rowSt := st.Theme.Base
			if selected {
				if st.FocusRight {
					rowSt = st.Theme.RowSelectedDim
				} else {
					rowSt = st.Theme.RowSelected
				}
			}
			FillRect(screen, PanelRect{X: listX, Y: y, W: listW, H: 1}, rowSt)
			pfx := "  "
			if selected {
				pfx = "▶ "
			}
			line := pfx + PadDisplay(p.Name, listW/2) + " " + PadDisplay(p.Version, listW-listW/2-3)
			DrawString(screen, listX, y, TruncateDisplay(line, listW, "…"), rowSt)
			hm.ListRows = append(hm.ListRows, HitRegion{Rect: PanelRect{X: listX, Y: y, W: listW, H: 1}, ID: idx})
		}
	}
	drawPanelFooter(screen, leftRect, "[클릭 A-Z]인덱스점프 [↑↓]이동 [/]검색 [Enter]체인지로그 [c]복사", st.Theme)
}

// renderPackagesRight는 [2] Packages 우측 '체인지로그' 본문을 그립니다 (박스는 호출자가 그립니다).
func renderPackagesRight(screen tcell.Screen, rightRect PanelRect, st RenderState, hm *HitMap) {
	rInnerW := rightRect.W - 4
	rInnerH := rightRect.H - 3
	if st.PkgChangelog == "" {
		DrawString(screen, rightRect.X+2, rightRect.Y+2, "패키지를 선택하고 [Enter]를 누르면 체인지로그를 표시합니다.", st.Theme.Dim)
		hm.MaxPkgDetailScroll = 0
	} else {
		lines := WrapTextCached(st.PkgChangelog, rInnerW)
		maxSc := maxInt(0, len(lines)-rInnerH)
		hm.MaxPkgDetailScroll = maxSc
		sc := st.PkgDetailScroll
		if sc > maxSc {
			sc = maxSc
		}
		if sc < 0 {
			sc = 0
		}
		for row := 0; row < rInnerH; row++ {
			idx := sc + row
			if idx >= len(lines) {
				break
			}
			DrawStringHighlightCVE(screen, rightRect.X+2, rightRect.Y+1+row, rInnerW, lines[idx], st.Theme.Base, st.Theme.HighlightCVE)
		}
	}
	drawPanelFooter(screen, rightRect, "[↑↓/휠]체인지로그 스크롤 [c]패키지·체인지로그 복사", st.Theme)
}

func renderNewAuditTab(screen tcell.Screen, area PanelRect, st RenderState, hm *HitMap) {
	DrawBox(screen, area, st.Theme.BorderFocus, "새 보안 감사 실행 (New Audit Workbench)", st.Theme.BorderFocus)
	x := area.X + 3
	y := area.Y + 2
	maxW := area.W - 6

	DrawString(screen, x, y, "보안 공지 메일/텍스트에서 USN·RHSA·DSA·CVE 목록을 그대로 붙여넣으면 자동 추출됩니다.", st.Theme.Dim)
	y += 2

	fieldStyle := func(idx int) tcell.Style {
		if st.FormFocus == idx {
			return st.Theme.InputFocused
		}
		return st.Theme.InputNormal
	}

	DrawString(screen, x, y, "1) OS 권고번호 / CVE 목록 (공백·콤마·자유 텍스트 입력):", st.Theme.ColHeader)
	y++
	r0 := PanelRect{X: x, Y: y, W: maxW, H: 1}
	hit0 := DrawTextInputField(screen, r0, 0, st.FormOSSInput, st.FormOSSCursor, st.FormFocus == 0, st.CursorBlinkOn, fieldStyle(0), hm)
	hm.NewAuditRegions = append(hm.NewAuditRegions, HitRegion{Rect: r0, ID: 0})
	hm.NewAuditTextInputs = append(hm.NewAuditTextInputs, hit0)
	y++
	if len(st.FormExtractedID) > 0 {
		ext := fmt.Sprintf("   ↳ 자동 추출됨 (%d건): %s", len(st.FormExtractedID), strings.Join(st.FormExtractedID, ", "))
		DrawString(screen, x, y, TruncateDisplay(ext, maxW, "…"), st.Theme.StatusOK)
	} else {
		DrawString(screen, x, y, "   ↳ 예시: USN-6900-1, RHSA-2024:1234, CVE-2024-5535", st.Theme.Dim)
	}
	y += 2

	DrawString(screen, x, y, "2) 대상 패키지명 (선택, 공백 또는 콤마 구분):", st.Theme.ColHeader)
	y++
	r1 := PanelRect{X: x, Y: y, W: maxW, H: 1}
	hit1 := DrawTextInputField(screen, r1, 1, st.FormPkgInput, st.FormPkgCursor, st.FormFocus == 1, st.CursorBlinkOn, fieldStyle(1), hm)
	hm.NewAuditRegions = append(hm.NewAuditRegions, HitRegion{Rect: r1, ID: 1})
	hm.NewAuditTextInputs = append(hm.NewAuditTextInputs, hit1)
	y += 2

	modeLabel := "온라인 (공식 보안 API + 로컬 체인지로그)"
	if !st.OnlineMode {
		modeLabel = "오프라인 (폐쇄망 로컬 캐시·체인지로그 전용)"
	}
	modePrompt := "3) 조회 모드 ([클릭/Space] 전환): "
	DrawString(screen, x, y, modePrompt, st.Theme.ColHeader)
	modeX := x + DisplayWidth(modePrompt)
	modeText := " " + modeLabel + " "
	DrawString(screen, modeX, y, modeText, fieldStyle(2))
	hm.NewAuditRegions = append(hm.NewAuditRegions, HitRegion{
		Rect: PanelRect{X: x, Y: y, W: DisplayWidth(modePrompt) + DisplayWidth(modeText), H: 1},
		ID:   2,
	})
	y += 2

	btnTarget := " [ ▶ 지정 권고/패키지 정밀 감사 실행 ] "
	btnFull := " [ 🛡️ 전체 시스템 보안 패치 자동 스캔 (--scan) ] "
	btnTargetW := DisplayWidth(btnTarget)
	btnFullW := DisplayWidth(btnFull)
	DrawString(screen, x, y, btnTarget, fieldStyle(3))
	hm.NewAuditRegions = append(hm.NewAuditRegions, HitRegion{
		Rect: PanelRect{X: x, Y: y, W: btnTargetW, H: 1},
		ID:   3,
	})
	fullX := x + btnTargetW + 3
	DrawString(screen, fullX, y, btnFull, fieldStyle(4))
	hm.NewAuditRegions = append(hm.NewAuditRegions, HitRegion{
		Rect: PanelRect{X: fullX, Y: y, W: btnFullW, H: 1},
		ID:   4,
	})

	drawPanelFooter(screen, area, "[클릭/←→]커서이동 [Tab/↑↓]항목선택 [Space]모드전환 [Enter]실행 [Esc]Findings복귀", st.Theme)
}

func renderHistoryTab(screen tcell.Screen, area PanelRect, st RenderState, hm *HitMap) {
	if area.H < 6 {
		return
	}
	lay := computeSplitLayout(area, st)
	leftRect, rightRect := lay.Left, lay.Right
	hm.LeftPane = leftRect
	hm.RightPane = rightRect
	hm.SplitArea = area
	hm.SplitBorderX = lay.BorderX
	suffix := lay.titleSuffix()

	lb, rb := st.Theme.BorderFocus, st.Theme.Border
	if st.DraggingSplit {
		lb, rb = st.Theme.StatusWarn, st.Theme.StatusWarn
	} else if st.FocusRight {
		lb, rb = st.Theme.Border, st.Theme.BorderFocus
	}
	if lay.ShowLeft {
		renderHistoryLeft(screen, leftRect, lb, suffix, st, hm)
	}
	if lay.ShowRight {
		DrawBox(screen, rightRect, rb, paneTitle("시점 간 Diff 비교 결과 (+신규 / -해결 / =지속)", suffix, rightRect.W), rb)
		renderHistoryDiff(screen, rightRect, st, hm)
	}
}

// renderHistoryLeft는 [4] History & Diff 좌측 '감사 이력 스냅샷' 패널을 그립니다.
func renderHistoryLeft(screen tcell.Screen, leftRect PanelRect, lb tcell.Style, suffix string, st RenderState, hm *HitMap) {
	DrawBox(screen, leftRect, lb, paneTitle("감사 이력 스냅샷", suffix, leftRect.W), lb)

	innerW := leftRect.W - 2
	// ★ 별표 범례 고정 표시
	legend := " ★ = 비교 기준(Old) 스냅샷  │  [b] 기준 지정/해제"
	if st.BaselineID != "" {
		legend = fmt.Sprintf(" ★ 기준(Old): %s ([b] 재입력 시 해제)", st.BaselineID)
	}
	DrawString(screen, leftRect.X+1, leftRect.Y+1, TruncateDisplay(legend, innerW, "…"), st.Theme.StatusWarn)
	DrawString(screen, leftRect.X+1, leftRect.Y+2, "  "+PadDisplay("SCANNED AT", 17)+" "+PadDisplay("HOST", 12)+" "+PadDisplay("TOT/ACT", 9)+" TYPE", st.Theme.ColHeader)

	if len(st.HistoryEntries) == 0 {
		DrawString(screen, leftRect.X+2, leftRect.Y+4, "저장된 이력이 없습니다. [s] 키로 현재 결과를 저장하세요.", st.Theme.Dim)
	} else {
		vis := leftRect.H - 5
		for row := 0; row < vis; row++ {
			idx := st.HistoryScroll + row
			if idx >= len(st.HistoryEntries) {
				break
			}
			e := st.HistoryEntries[idx]
			y := leftRect.Y + 3 + row
			selected := idx == st.HistoryCursor
			isBaseline := e.ReportID == st.BaselineID
			rowSt := st.Theme.Base
			if selected {
				if st.FocusRight {
					rowSt = st.Theme.RowSelectedDim
				} else {
					rowSt = st.Theme.RowSelected
				}
			} else if isBaseline {
				rowSt = st.Theme.StatusWarn
			}
			FillRect(screen, PanelRect{X: leftRect.X + 1, Y: y, W: innerW, H: 1}, rowSt)
			mark := "  "
			if isBaseline && selected {
				mark = "★▶"
			} else if isBaseline {
				mark = "★ "
			} else if selected {
				mark = "▶ "
			}
			ts := e.ScannedAt.Local().Format("2006-01-02 15:04")
			stat := fmt.Sprintf("%d/%d", e.Total, e.ActionRequired)
			line := mark + PadDisplay(ts, 17) + " " + PadDisplay(e.Hostname, 12) + " " + PadDisplay(stat, 9) + " " + e.ScanType
			DrawString(screen, leftRect.X+1, y, TruncateDisplay(line, innerW, "…"), rowSt)
			hm.ListRows = append(hm.ListRows, HitRegion{Rect: PanelRect{X: leftRect.X + 1, Y: y, W: innerW, H: 1}, ID: idx})
		}
	}
	drawPanelFooter(screen, leftRect, "[Enter/더블클릭]스냅샷열기 [b]기준(★)지정/해제 [d]비교 [x]삭제", st.Theme)
}

// renderHistoryDiff는 [4] History & Diff 우측 Diff 본문을 그립니다 (박스는 호출자가 그립니다).
func renderHistoryDiff(screen tcell.Screen, rightRect PanelRect, st RenderState, hm *HitMap) {
	// 우측 Diff 패널: 상단 3줄(Old/New 메타, 집계 요약, 구분선) 고정 + 취약점 목록만 스크롤
	rInnerW := rightRect.W - 4
	if st.DiffResult == nil {
		DrawString(screen, rightRect.X+2, rightRect.Y+2, "1) 좌측 기준 스냅샷에서 [b] 키를 눌러 기준(★ Old)으로 지정 (재입력 시 해제)", st.Theme.Dim)
		DrawString(screen, rightRect.X+2, rightRect.Y+3, "2) 비교할 스냅샷에서 [d] 키를 눌러 시점 간 변화량을 확인하세요.", st.Theme.Dim)
		if st.BaselineID != "" {
			DrawString(screen, rightRect.X+2, rightRect.Y+5, "현재 지정된 기준(★ Old): "+st.BaselineID, st.Theme.StatusWarn)
		}
		hm.MaxDiffScroll = 0
		drawPanelFooter(screen, rightRect, "[↑↓/휠]목록스크롤 [c]Diff요약복사", st.Theme)
		return
	}

	diff := st.DiffResult
	hdr1 := fmt.Sprintf("Old(★): %s (%s) → New: %s (%s)",
		diff.OldReportID, diff.OldScannedAt.Local().Format("01-02 15:04"),
		diff.NewReportID, diff.NewScannedAt.Local().Format("01-02 15:04"))
	DrawString(screen, rightRect.X+2, rightRect.Y+1, TruncateDisplay(hdr1, rInnerW, "…"), st.Theme.Accent)

	listY := rightRect.Y + 4
	listH := rightRect.H - 6
	if listH < 1 {
		listH = 1
	}

	maxSc := maxInt(0, len(diff.Items)-listH)
	hm.MaxDiffScroll = maxSc
	sc := st.DiffScroll
	if sc > maxSc {
		sc = maxSc
	}
	if sc < 0 {
		sc = 0
	}

	posInfo := ""
	if len(diff.Items) > 0 {
		endIdx := minInt(len(diff.Items), sc+listH)
		posInfo = fmt.Sprintf("  [%d-%d/%d]", sc+1, endIdx, len(diff.Items))
	}
	hdr2 := fmt.Sprintf("+신규:%d │ -해결:%d │ =지속:%d │ ~변경:%d%s",
		diff.AddedCount, diff.ResolvedCnt, diff.PersistedCnt, diff.ChangedCount, posInfo)
	DrawString(screen, rightRect.X+2, rightRect.Y+2, TruncateDisplay(hdr2, rInnerW, "…"), st.Theme.ColHeader)
	DrawString(screen, rightRect.X+2, rightRect.Y+3, strings.Repeat("─", minInt(rInnerW, 72)), st.Theme.Dim)

	if len(diff.Items) == 0 {
		DrawString(screen, rightRect.X+2, listY, "(두 시점 간 취약점 변화가 없습니다)", st.Theme.StatusOK)
	} else {
		for row := 0; row < listH; row++ {
			idx := sc + row
			if idx >= len(diff.Items) {
				break
			}
			it := diff.Items[idx]
			var pfx string
			var stCol tcell.Style
			switch it.Kind {
			case audit.DiffAdded:
				pfx = "+ 신규"
				stCol = st.Theme.StatusErr
			case audit.DiffResolved:
				pfx = "- 해결"
				stCol = st.Theme.StatusOK
			case audit.DiffPersisted:
				pfx = fmt.Sprintf("= 지속(%dd)", it.DaysPersisted)
				stCol = st.Theme.StatusWarn
			default:
				pfx = "~ 변경"
				stCol = st.Theme.Dim
			}
			line := fmt.Sprintf("[%-10s] %-16s %-12s %s", pfx, it.Advisory, dashEmpty(it.Package), it.Title)
			DrawString(screen, rightRect.X+2, listY+row, TruncateDisplay(line, rInnerW, "…"), stCol)
		}
	}
	drawPanelFooter(screen, rightRect, "[↑↓/휠]목록스크롤 [PgUp/PgDn]페이지 [c]Diff요약복사", st.Theme)
}

func renderExportTab(screen tcell.Screen, area PanelRect, st RenderState, hm *HitMap) {
	DrawBox(screen, area, st.Theme.BorderFocus, "감사 증적 내보내기 (Multi-Format Export)", st.Theme.BorderFocus)
	x := area.X + 3
	y := area.Y + 2
	maxW := area.W - 6

	if st.Report == nil {
		DrawString(screen, x, y, "내보낼 감사 보고서가 없습니다. 먼저 [3] New Audit 또는 [r] 전체 스캔을 실행하세요.", st.Theme.StatusWarn)
		drawPanelFooter(screen, area, "[3]New Audit 이동 [r]전체스캔 [Esc]Findings복귀", st.Theme)
		return
	}

	DrawString(screen, x, y, fmt.Sprintf("대상 보고서: %s (%s, 총 %d건, SHA-256: %s…)",
		st.Report.Metadata.ReportID, st.Report.Metadata.Hostname, len(st.Report.Findings), truncateHash(st.Report.Integrity.SHA256)), st.Theme.Accent)
	y += 2

	DrawString(screen, x, y, "1) 출력 포맷 ([클릭/←/→] 선택):", st.Theme.ColHeader)
	y++
	fx := x
	for i, f := range st.ExportFormats {
		lbl := " " + strings.ToUpper(f) + " "
		lw := DisplayWidth(lbl)
		style := st.Theme.FilterInactive
		if i == st.ExportFormatIdx {
			if st.ExportField == 0 {
				style = st.Theme.TabActive
			} else {
				style = st.Theme.FilterActive
			}
		}
		DrawString(screen, fx, y, lbl, style)
		hm.ExportRegions = append(hm.ExportRegions, HitRegion{
			Rect: PanelRect{X: fx, Y: y, W: lw, H: 1},
			ID:   i,
		})
		fx += lw + 1
	}
	y += 2

	DrawString(screen, x, y, "2) 저장 파일 경로 ([클릭/←→] 커서 이동 · [Ctrl+O] 파일 탐색기):", st.Theme.ColHeader)
	y++
	pStyle := st.Theme.InputNormal
	if st.ExportField == 1 {
		pStyle = st.Theme.InputFocused
	}
	browseBtn := " [ 📂 탐색 (Ctrl+O) ] "
	browseW := DisplayWidth(browseBtn)
	pathW := maxW
	showInlineBrowse := maxW >= browseW+20
	if showInlineBrowse {
		pathW = maxW - browseW - 1
	}
	pathRect := PanelRect{X: x, Y: y, W: pathW, H: 1}
	pathHit := DrawTextInputField(screen, pathRect, 100, st.ExportPath, st.ExportPathCursor, st.ExportField == 1, st.CursorBlinkOn, pStyle, hm)
	hm.ExportRegions = append(hm.ExportRegions, HitRegion{Rect: pathRect, ID: 100})
	hm.ExportTextInput = &pathHit
	if showInlineBrowse {
		bx := x + pathW + 1
		DrawString(screen, bx, y, browseBtn, st.Theme.FilterInactive)
		hm.ExportRegions = append(hm.ExportRegions, HitRegion{
			Rect: PanelRect{X: bx, Y: y, W: browseW, H: 1},
			ID:   102,
		})
	}
	y += 2

	bStyle := st.Theme.InputNormal
	if st.ExportField == 2 {
		bStyle = st.Theme.TabActive
	}
	saveBtn := " [ 💾 감사 보고서 파일 생성 및 저장 (Enter) ] "
	DrawString(screen, x, y, saveBtn, bStyle)
	hm.ExportRegions = append(hm.ExportRegions, HitRegion{
		Rect: PanelRect{X: x, Y: y, W: DisplayWidth(saveBtn), H: 1},
		ID:   101,
	})
	if !showInlineBrowse {
		bx := x + DisplayWidth(saveBtn) + 2
		if bx+browseW <= x+maxW {
			DrawString(screen, bx, y, browseBtn, st.Theme.FilterInactive)
			hm.ExportRegions = append(hm.ExportRegions, HitRegion{
				Rect: PanelRect{X: bx, Y: y, W: browseW, H: 1},
				ID:   102,
			})
		}
	}
	y += 2

	if st.LastExportMsg != "" {
		maxMsgY := area.Y + area.H - 3
		for _, wl := range WrapText(st.LastExportMsg, maxW) {
			if y > maxMsgY {
				break
			}
			DrawString(screen, x, y, wl, st.Theme.StatusOK)
			y++
		}
	}
	drawPanelFooter(screen, area, "[클릭/←→]포맷·커서이동 [Ctrl+O]파일탐색기 [Tab]항목이동 [Enter]파일저장 [Esc]Findings복귀", st.Theme)
}

func renderActionAndFooter(screen tcell.Screen, w, h int, st RenderState, splitHint string) {
	// 하단 위 1줄: 토스트 또는 현재 보고서 요약 상태바
	toastY := h - 2
	FillRect(screen, PanelRect{X: 0, Y: toastY, W: w, H: 1}, st.Theme.ActionBar)
	if splitHint != "" {
		DrawString(screen, 1, toastY, TruncateDisplay(" "+splitHint, w-2, "…"), splitDecorStyle(st))
	} else if st.Toast != "" {
		ts := st.Theme.StatusOK
		if st.ToastIsError {
			ts = st.Theme.StatusErr
		}
		DrawString(screen, 1, toastY, TruncateDisplay(st.Toast, w-2, "…"), ts)
	} else if st.Report != nil {
		info := fmt.Sprintf(" Report: %s │ 조치필요:%d 대기:%d 완료:%d 예외:%d │ SHA256:%s",
			st.Report.Metadata.ReportID, st.Report.Summary.ActionRequired, st.Report.Summary.PendingVendor,
			st.Report.Summary.Resolved, st.Report.Summary.Waived, truncateHash(st.Report.Integrity.SHA256))
		DrawString(screen, 1, toastY, TruncateDisplay(info, w-2, "…"), st.Theme.ActionBar)
	} else {
		DrawString(screen, 1, toastY, " 준비 완료 — [r] 전체 보안 패치 스캔  [3] 권고번호/CVE 입력  [4] 이력 열람  [F3] 설정", st.Theme.Dim)
	}

	// 최하단 1줄: 전역 공통 단축키만 간결하게 표시 (패널별 전용 키는 각 패널 하단에 동적 표시)
	footerY := h - 1
	FillRect(screen, PanelRect{X: 0, Y: footerY, W: w, H: 1}, st.Theme.Footer)

	authorBadge := " " + config.AuthorEmail + " "
	authorW := DisplayWidth(authorBadge)
	authorX := w - authorW
	if authorX < 0 {
		authorX = 0
	}

	hint := " [1-6/Shift+Tab]탭 [Tab]패널 [z]최대화 [F3]설정 [F4]스케줄 [?]도움말 [q]종료"
	DrawString(screen, 0, footerY, TruncateDisplay(hint, authorX-1, "…"), st.Theme.Footer)
	DrawString(screen, authorX, footerY, authorBadge, st.Theme.FooterAuthor)
}

func renderModal(screen tcell.Screen, w, h int, st RenderState, hm *HitMap) {
	if st.Modal == ModalSelection {
		renderSelectionMenu(screen, w, h, st, hm)
		return
	}
	if st.Modal == ModalSchedule {
		renderScheduleModal(screen, w, h, st, hm)
		return
	}
	mw := minInt(w-8, 72)
	mh := minInt(h-6, 18)
	if mw < 36 {
		mw = w - 2
	}
	if mh < 10 {
		mh = h - 2
	}
	rect := PanelRect{X: (w - mw) / 2, Y: (h - mh) / 2, W: mw, H: mh}
	FillRect(screen, rect, st.Theme.ModalBg)

	blinkCh := " "
	if st.CursorBlinkOn {
		blinkCh = "█"
	}

	switch st.Modal {
	case ModalNote:
		DrawBox(screen, rect, st.Theme.BorderFocus, "📝 감사자 소견 및 예외 승인 (Waiver)", st.Theme.BorderFocus)
		x, y := rect.X+2, rect.Y+2
		fw := rect.W - 4
		fStyle := func(i int) tcell.Style {
			if st.NoteField == i {
				return st.Theme.InputFocused
			}
			return st.Theme.InputNormal
		}
		renderField := func(label, val string, idx int) {
			DrawString(screen, x, y, label, st.Theme.ColHeader)
			y++
			FillRect(screen, PanelRect{X: x, Y: y, W: fw, H: 1}, fStyle(idx))
			clipped := TruncateDisplay(val, maxInt(4, fw-3), "…")
			disp := clipped
			if st.NoteField == idx {
				disp += blinkCh
				hm.CursorVisible = true
				hm.CursorX = minInt(x+1+DisplayWidth(clipped), x+fw-1)
				hm.CursorY = y
			}
			DrawString(screen, x+1, y, disp, fStyle(idx))
			y += 2
		}
		renderField("감사자 소견 (Auditor Note):", st.NoteText, 0)
		renderField("예외 사유 (Waiver Reason):", st.WaiverReason, 1)
		renderField("예외 만료일 (YYYY-MM-DD):", st.WaiverUntil, 2)

		chk := "[ ] 예외 승인(Waived) 미적용"
		if st.WaiverEnabled {
			chk = "[x] 예외 승인(Waived) 적용"
		}
		DrawString(screen, x, y, chk, fStyle(3))
		DrawString(screen, x, rect.Y+rect.H-2, "[Tab/↑↓]이동  [Space]예외토글  [Enter]저장  [Esc]취소", st.Theme.Dim)

	case ModalSettings:
		DrawBox(screen, rect, st.Theme.BorderFocus, "⚙️ 프로그램 설정 (F3)", st.Theme.BorderFocus)
		x, y := rect.X+3, rect.Y+2
		rows := []struct{ k, v string }{
			{"테마 (Theme)", st.ConfigCopy.Theme},
			{"마우스 스크롤 줄 수", fmt.Sprintf("%d 줄", st.ConfigCopy.MouseScrollLines)},
			{"기본 Export 포맷", strings.ToUpper(st.ConfigCopy.DefaultFormat)},
			{"이력 자동 저장", fmt.Sprintf("%t", st.ConfigCopy.AutoSaveHistory)},
			{"병렬 워커 수", fmt.Sprintf("%d", st.ConfigCopy.MaxWorkers)},
		}
		for i, r := range rows {
			style := st.Theme.ModalBg
			pfx := "  "
			if i == st.SettingsField {
				style = st.Theme.RowSelected
				pfx = "▶ "
			}
			DrawString(screen, x, y+i*2, PadDisplay(fmt.Sprintf("%s%-20s : < %s >", pfx, r.k, r.v), rect.W-6), style)
		}
		DrawString(screen, x, rect.Y+rect.H-2, "[↑↓]항목  [←→/Space]변경  [Enter]저장  [Esc]닫기", st.Theme.Dim)

	case ModalHelp:
		DrawBox(screen, rect, st.Theme.BorderFocus, "❓ secaudit TUI 단축키 및 사용 안내", st.Theme.BorderFocus)
		helpLines := []string{
			"1~5             : 탭 전환 (Findings / Packages / New Audit / History / Export)",
			"Shift+Tab/Ctrl+PgUp·PgDn : 이전 / 다음 탭 (탭 바 위 마우스 휠도 가능)",
			"Tab             : 좌측 목록 ↔ 우측 상세 패널 포커스 전환 (탭별로 기억)",
			"Shift+←→ / [ ]  : 좌·우 패널 폭 조절 (탭별 저장, 경계선 드래그 지원)",
			"z / =           : 포커스 패널 최대화·복원 / 패널 폭 기본값(45%) 복원 (경계선 더블클릭)",
			"↑↓ / j k / 휠   : 목록 이동 또는 상세·Diff 목록 스크롤",
			"f / o / /       : [Findings] 상태 필터 / 정렬 순환 / 키워드 검색",
			"n               : [Findings] 선택 항목 감사자 소견·예외 승인(Waiver) 편집",
			"c / y           : 현재 패널 핵심 항목 복사 (조치명령/패키지/Diff, ssh-clip-bridge+OSC52)",
			"Ctrl+좌클릭드래그 : 패널 내부 영역 문자열 선택 후 SELECTION 메뉴 복사",
			"s / e / r       : 이력 저장 / Export 탭 이동 / 전체 시스템 재스캔",
			"b / d / x       : [History] 기준(★) 지정·해제 / Diff 비교 / 이력 삭제 (더블클릭 열기)",
			"Ctrl+O / ←→     : [Export] 파일 탐색기 열기 / 입력창 커서 이동 (마우스 클릭 지원)",
			"F3 / F4 / q / Esc : 설정 / 플랫폼·스케줄 관리 / 종료 확인 / 모달 닫기 (비영문 키보드 지원)",
		}
		for i, hl := range helpLines {
			if rect.Y+2+i >= rect.Y+rect.H-2 {
				break
			}
			DrawString(screen, rect.X+2, rect.Y+2+i, TruncateDisplay(hl, rect.W-4, "…"), st.Theme.ModalBg)
		}
		DrawString(screen, rect.X+2, rect.Y+rect.H-2, "[Esc/Enter] 닫기", st.Theme.Dim)

	case ModalIssues:
		DrawBox(screen, rect, st.Theme.StatusErr, "🐛 이슈 제보 및 개선 요청 (Issues)", st.Theme.StatusErr)
		lines := []string{
			"secaudit 버그 제보, OS 벤더 지원 요청 및 기능 제안은 아래 저장소로 등록해 주세요.",
			"",
			"GitHub Issues : https://github.com/parkjunhong/secaudit/issues",
			"Documentation : https://github.com/parkjunhong/secaudit#readme",
			"Maintainer    : parkjunhong77@gmail.com",
		}
		for i, l := range lines {
			DrawString(screen, rect.X+2, rect.Y+2+i, TruncateDisplay(l, rect.W-4, "…"), st.Theme.ModalBg)
		}
		DrawString(screen, rect.X+2, rect.Y+rect.H-2, "[c] Issues URL 복사   [Esc/Enter] 닫기", st.Theme.Dim)

	case ModalQuit:
		qRect := PanelRect{X: (w - 46) / 2, Y: (h - 7) / 2, W: 46, H: 7}
		FillRect(screen, qRect, st.Theme.ModalBg)
		DrawBox(screen, qRect, st.Theme.StatusWarn, "종료 확인", st.Theme.StatusWarn)
		DrawString(screen, qRect.X+3, qRect.Y+2, "secaudit TUI 워크벤치를 종료하시겠습니까?", st.Theme.ModalBg)
		DrawString(screen, qRect.X+3, qRect.Y+4, "[y / Enter] 종료     [n / Esc] 취소", st.Theme.Accent)

	case ModalFileBrowser:
		renderFileBrowserModal(screen, w, h, st, hm)

	case ModalCopy:
		renderCopyModal(screen, w, h, st)
	}
}

func renderCopyModal(screen tcell.Screen, w, h int, st RenderState) {
	// 좌우 테두리 없는 전체 폭 영역에 텍스트를 배치하여 터미널 마우스 드래그 시 박스 문자가 섞이지 않도록 함
	var hintLines []string
	if strings.TrimSpace(st.CopyModalHint) != "" {
		hintLines = strings.Split(strings.TrimRight(st.CopyModalHint, "\n"), "\n")
		if len(hintLines) > 5 {
			hintLines = hintLines[:5]
		}
	}

	mh := minInt(h-4, 12+len(hintLines))
	if mh < 9+len(hintLines) {
		mh = maxInt(8, h-2)
	}
	y0 := (h - mh) / 2
	rect := PanelRect{X: 0, Y: y0, W: w, H: mh}
	FillRect(screen, rect, st.Theme.ModalBg)

	sep := strings.Repeat("═", w)
	DrawString(screen, 0, y0, sep, st.Theme.StatusWarn)
	title := st.CopyModalTitle
	if title == "" {
		title = "클립보드 복사 안내 (OSC52 / 터미널 복사 폴백)"
	}
	DrawString(screen, 2, y0+1, TruncateDisplay("📋 "+title+" — 마우스 캡처 일시 해제됨 (드래그 후 Ctrl+Shift+C 복사)", w-4, "…"), st.Theme.StatusWarn)

	curY := y0 + 2
	for _, hl := range hintLines {
		if curY >= y0+mh-4 {
			break
		}
		DrawString(screen, 2, curY, TruncateDisplay(hl, w-4, "…"), st.Theme.Dim)
		curY++
	}
	DrawString(screen, 0, curY, strings.Repeat("─", w), st.Theme.Dim)
	curY++

	// 복사 대상 텍스트 (테두리 없음, 왼쪽 여백 2칸)
	maxLines := (y0 + mh - 2) - curY
	if maxLines < 1 {
		maxLines = 1
	}
	lines := strings.Split(strings.TrimRight(st.CopyModalText, "\n"), "\n")
	for i := 0; i < len(lines) && i < maxLines; i++ {
		DrawString(screen, 2, curY+i, TruncateDisplay(lines[i], w-3, "…"), st.Theme.Accent)
	}
	DrawString(screen, 2, y0+mh-2, TruncateDisplay("[Esc / Enter / q] 닫기 (마우스 모드 자동 복원)   │   SSH 브릿지 옵션: --bridge-port / --bridge-socket", w-4, "…"), st.Theme.Dim)
	DrawString(screen, 0, y0+mh-1, sep, st.Theme.StatusWarn)
}

func renderFileBrowserModal(screen tcell.Screen, w, h int, st RenderState, hm *HitMap) {
	mw := minInt(w-6, 88)
	mh := minInt(h-4, 24)
	if mw < 44 {
		mw = maxInt(20, w-2)
	}
	if mh < 12 {
		mh = maxInt(10, h-2)
	}
	rect := PanelRect{X: (w - mw) / 2, Y: (h - mh) / 2, W: mw, H: mh}
	hm.FileBrowserRect = rect
	FillRect(screen, rect, st.Theme.ModalBg)
	DrawBox(screen, rect, st.Theme.BorderFocus, "📂 저장 경로 선택 (파일 탐색기 — Ctrl+O)", st.Theme.BorderFocus)

	x := rect.X + 2
	innerW := rect.W - 4
	y := rect.Y + 1

	// 현재 위치 표시줄
	hiddenTag := "숨김:OFF"
	if st.FBShowHidden {
		hiddenTag = "숨김:ON"
	}
	dirHeader := fmt.Sprintf("현재 위치: %s  [%s]", st.FBDir, hiddenTag)
	DrawString(screen, x, y, TruncateDisplay(dirHeader, innerW, "…"), st.Theme.Accent)
	y++
	DrawString(screen, x, y, strings.Repeat("─", innerW), st.Theme.Dim)
	y++

	// 목록 영역 높이 계산 (하단 4줄: 구분선, 미리보기, 버튼바, 안내문구)
	listStartY := y
	listEndY := rect.Y + rect.H - 5
	listH := maxInt(1, listEndY-listStartY)
	hm.FileBrowserListH = listH

	if st.FBError != "" {
		DrawString(screen, x, listStartY, TruncateDisplay("오류: "+st.FBError, innerW, "…"), st.Theme.StatusErr)
	} else if len(st.FBEntries) == 0 {
		DrawString(screen, x, listStartY, "(비어 있는 디렉토리입니다 — [Space]로 현재 디렉토리를 선택할 수 있습니다)", st.Theme.Dim)
	} else {
		scroll := st.FBScroll
		if scroll < 0 {
			scroll = 0
		}
		for row := 0; row < listH; row++ {
			idx := scroll + row
			if idx >= len(st.FBEntries) {
				break
			}
			ent := st.FBEntries[idx]
			ry := listStartY + row
			selected := idx == st.FBCursor
			rowStyle := st.Theme.ModalBg
			if selected {
				rowStyle = st.Theme.RowSelected
			} else if ent.IsDir {
				rowStyle = st.Theme.ColHeader
			}
			FillRect(screen, PanelRect{X: x, Y: ry, W: innerW, H: 1}, rowStyle)
			pfx := "  "
			if selected {
				pfx = "▶ "
			}
			var label string
			if ent.IsUp {
				label = pfx + "📁 ../ (상위 디렉토리)"
			} else if ent.IsDir {
				label = pfx + "📁 " + ent.Name + "/"
			} else {
				sizeStr := formatFileSize(ent.Size)
				nameW := maxInt(12, innerW-DisplayWidth(pfx)-DisplayWidth(sizeStr)-5)
				label = pfx + "📄 " + PadDisplay(ent.Name, nameW) + " " + sizeStr
			}
			DrawString(screen, x, ry, TruncateDisplay(label, innerW, "…"), rowStyle)
			hm.FileBrowserRows = append(hm.FileBrowserRows, HitRegion{
				Rect: PanelRect{X: x, Y: ry, W: innerW, H: 1},
				ID:   idx,
			})
		}
	}

	// 하단 구분선 + 저장 예정 경로 미리보기
	sepY := rect.Y + rect.H - 5
	DrawString(screen, x, sepY, strings.Repeat("─", innerW), st.Theme.Dim)

	previewPath := filepath.Join(st.FBDir, st.FBFileName)
	if st.FBCursor >= 0 && st.FBCursor < len(st.FBEntries) && !st.FBEntries[st.FBCursor].IsDir {
		previewPath = st.FBEntries[st.FBCursor].Path
	}
	DrawString(screen, x, sepY+1, TruncateDisplay("선택 경로: "+previewPath, innerW, "…"), st.Theme.StatusOK)

	// 클릭 가능한 액션 버튼 바
	btnY := sepY + 2
	buttons := []struct {
		id    int
		label string
		style tcell.Style
	}{
		{1, " [ ✓ 현재 디렉토리 선택 (Space) ] ", st.Theme.TabActive},
		{2, " [ 🏠 기본 Export ] ", st.Theme.FilterInactive},
		{3, " [ . 숨김토글 ] ", st.Theme.FilterInactive},
		{4, " [ ✖ 취소 (Esc) ] ", st.Theme.FilterInactive},
	}
	bx := x
	for _, b := range buttons {
		bw := DisplayWidth(b.label)
		if bx+bw > rect.X+rect.W-2 {
			break
		}
		DrawString(screen, bx, btnY, b.label, b.style)
		hm.FileBrowserButtons = append(hm.FileBrowserButtons, HitRegion{
			Rect: PanelRect{X: bx, Y: btnY, W: bw, H: 1},
			ID:   b.id,
		})
		bx += bw + 1
	}

	hint := "[↑↓/휠]이동 [Enter/더블클릭]진입·파일선택 [←/BS]상위 [Space]현재폴더선택 [.]숨김 [~]홈 [Esc]취소"
	DrawString(screen, x, rect.Y+rect.H-2, TruncateDisplay(hint, innerW, "…"), st.Theme.Dim)
}

func formatFileSize(n int64) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.1fMB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024)
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func calcSplitWidths(totalW int, ratio float64) (leftW, rightW int) {
	if ratio < config.MinSplitRatio {
		ratio = config.MinSplitRatio
	}
	if ratio > config.MaxSplitRatio {
		ratio = config.MaxSplitRatio
	}
	leftW = int(float64(totalW) * ratio)
	minLeft := 28
	minRight := 26
	if totalW < minLeft+minRight {
		leftW = totalW / 2
	} else {
		if leftW < minLeft {
			leftW = minLeft
		}
		if leftW > totalW-minRight {
			leftW = totalW - minRight
		}
	}
	return leftW, totalW - leftW
}

func drawPanelFooter(screen tcell.Screen, rect PanelRect, text string, theme Theme) {
	if screen == nil || rect.W < 6 || rect.H < 4 {
		return
	}
	y := rect.Y + rect.H - 2
	innerW := rect.W - 2
	FillRect(screen, PanelRect{X: rect.X + 1, Y: y, W: innerW, H: 1}, theme.ActionBar)
	DrawString(screen, rect.X+2, y, TruncateDisplay(text, innerW-2, "…"), theme.ActionBar)
}

type pkgAlphaEntry struct {
	letter      rune
	firstPkgIdx int
}

func pkgIndexLetter(name string) rune {
	if name == "" {
		return '#'
	}
	r := rune(strings.ToUpper(name[:1])[0])
	if r >= 'A' && r <= 'Z' {
		return r
	}
	return '#'
}

func buildPackageAlphaIndex(pkgs []sysenv.PackageInfo) []pkgAlphaEntry {
	if len(pkgs) == 0 {
		return nil
	}
	seen := make(map[rune]bool)
	var out []pkgAlphaEntry
	for i, p := range pkgs {
		ch := pkgIndexLetter(p.Name)
		if !seen[ch] {
			seen[ch] = true
			out = append(out, pkgAlphaEntry{letter: ch, firstPkgIdx: i})
		}
	}
	return out
}

func statusStyle(t Theme, st advisory.FindingStatus) tcell.Style {
	switch st {
	case advisory.StatusResolved:
		return t.StatusOK
	case advisory.StatusActionRequired:
		return t.StatusErr
	case advisory.StatusPendingVendor:
		return t.StatusPending
	case advisory.StatusWaived:
		return t.StatusWaived
	case advisory.StatusCheckRequired:
		return t.StatusWarn
	default:
		return t.Dim
	}
}

func severityStyle(t Theme, sev advisory.Severity) tcell.Style {
	switch sev {
	case advisory.SeverityCritical:
		return t.SevCritical
	case advisory.SeverityHigh:
		return t.SevHigh
	case advisory.SeverityMedium:
		return t.SevMedium
	case advisory.SeverityLow:
		return t.SevLow
	default:
		return t.Dim
	}
}

func dashEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func truncateHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
