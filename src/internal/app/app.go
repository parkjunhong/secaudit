// =======================================
// @author : parkjunhong77@gmail.com
// @title : secaudit Interactive TUI 컨트롤러 및 비동기 이벤트 루프
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package app은 tcell/v2 화면 생명주기, 키보드·마우스 이벤트 라우팅, 비동기 보안 감사 실행,
// 감사자 소견(Waiver) 영속화, 이력 Diff 및 다중 포맷 Export 워크플로우를 통합 제어합니다.
package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/changelog"
	"github.com/parkjunhong/secaudit/src/internal/clipboard"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/input"
	"github.com/parkjunhong/secaudit/src/internal/report"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/ui"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.18.2"

const (
	issuesURL            = "https://github.com/parkjunhong/secaudit/issues"
	doubleClickThreshold = 450 * time.Millisecond
)

// Options는 TUI 애플리케이션 초기화 옵션입니다.
type Options struct {
	Screen           tcell.Screen // nil이면 기본 실제 터미널 스크린 생성
	Engine           *audit.Engine
	ConfigManager    *config.Manager
	HistoryStore     *history.Store
	InitialReport    *audit.AuditReport
	InitialPath      string
	VersionTitle     string
	ShortTitle       string
	OnlineMode       bool
	AutoScanOnLaunch bool
}

type asyncResultMsg struct {
	kind    string // audit | packages | changelog
	report  *audit.AuditReport
	pkgs    []sysenv.PackageInfo
	clPkg   string
	clText  string
	err     error
	savedAs string
}

// App은 secaudit TUI 워크벤치의 런타임 상태와 이벤트 루프를 보유합니다.
type App struct {
	screen               tcell.Screen
	ownsScreen           bool
	engine               *audit.Engine
	cfgMgr               *config.Manager
	histStore            *history.Store
	versionTitle         string
	currentPath          string
	osInfo               sysenv.OSInfo
	state                ui.RenderState
	hitMap               ui.HitMap
	allPackages          []sysenv.PackageInfo
	filteredPkgs         []sysenv.PackageInfo
	x11Clip              *clipboard.X11Owner
	blinkTicks           int
	draggingSplit        bool
	exportPathCustom     bool
	lastHistoryClickID   int
	lastHistoryClickAt   time.Time
	historyClickReleased bool
	lastFBClickID        int
	lastFBClickAt        time.Time
	fbClickReleased      bool
	asyncCh              chan asyncResultMsg
	progressCh           chan audit.ProgressEvent
	autoScanStart        bool
}

// NewApp은 주어진 옵션으로 TUI App 인스턴스를 생성합니다.
func NewApp(opts Options) (*App, error) {
	screen := opts.Screen
	owns := false
	if screen == nil {
		s, err := tcell.NewScreen()
		if err != nil {
			return nil, err
		}
		screen = s
		owns = true
	}
	cfgMgr := opts.ConfigManager
	if cfgMgr == nil {
		cfgMgr = config.NewManager("")
	}
	cfg := cfgMgr.Get()
	histStore := opts.HistoryStore
	if histStore == nil {
		histStore = history.NewStore(cfg.HistoryDir)
	}
	eng := opts.Engine
	if eng == nil {
		eng = audit.NewEngine(sysenv.ExecRunner{}, opts.VersionTitle)
	}

	exportFormats := []string{"json", "html", "md", "csv", "txt", "sarif"}
	fmtIdx := 0
	for i, f := range exportFormats {
		if f == cfg.DefaultFormat {
			fmtIdx = i
			break
		}
	}

	osInfo := sysenv.DetectOS(context.Background(), eng.Runner)
	a := &App{
		screen:               screen,
		ownsScreen:           owns,
		engine:               eng,
		cfgMgr:               cfgMgr,
		histStore:            histStore,
		versionTitle:         opts.VersionTitle,
		currentPath:          opts.InitialPath,
		osInfo:               osInfo,
		x11Clip:              clipboard.NewX11Owner(),
		lastHistoryClickID:   -1,
		historyClickReleased: true,
		lastFBClickID:        -1,
		fbClickReleased:      true,
		asyncCh:              make(chan asyncResultMsg, 8),
		progressCh:           make(chan audit.ProgressEvent, 128),
		autoScanStart:        opts.AutoScanOnLaunch,
		state: ui.RenderState{
			Theme:           ui.ResolveTheme(cfg.Theme),
			VersionTitle:    opts.VersionTitle,
			ShortTitle:      opts.ShortTitle,
			OSInfo:          osInfo,
			OnlineMode:      opts.OnlineMode,
			ActiveTab:       ui.TabFindings,
			SplitRatio:      cfg.SplitRatio,
			CursorBlinkOn:   true,
			Now:             time.Now(),
			Report:          opts.InitialReport,
			ExportFormats:   exportFormats,
			ExportFormatIdx: fmtIdx,
			ConfigCopy:      cfg,
		},
	}

	a.reloadHistory()
	a.rebuildFilteredFindings()
	a.refreshDefaultExportPath()
	return a, nil
}

// Run은 tcell 스크린을 초기화하고 컨텍스트 종료 또는 사용자 종료 시까지 메인 루프를 실행합니다.
func (a *App) Run(ctx context.Context) error {
	if err := a.screen.Init(); err != nil {
		return err
	}
	if a.ownsScreen {
		defer a.screen.Fini()
	}
	if a.x11Clip != nil {
		defer a.x11Clip.Close()
	}
	a.screen.EnableMouse()
	a.screen.Clear()

	eventCh := make(chan tcell.Event, 32)
	stopPoll := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopPoll:
				return
			default:
			}
			ev := a.screen.PollEvent()
			if ev == nil {
				return
			}
			select {
			case eventCh <- ev:
			case <-stopPoll:
				return
			}
		}
	}()
	defer close(stopPoll)

	// 초기 패키지 목록 백그라운드 로드
	a.loadPackagesAsync(ctx)
	if a.autoScanStart && a.state.Report == nil {
		a.startAuditAsync(ctx, audit.Request{
			ScanAll:    true,
			Online:     a.state.OnlineMode,
			MaxWorkers: a.cfgMgr.Get().MaxWorkers,
		})
	}

	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	a.draw()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			a.state.Now = time.Now()
			needDraw := false
			if a.state.Busy {
				a.state.SpinnerFrame++
				needDraw = true
			}
			if a.hasActiveTextInput() {
				a.blinkTicks++
				if a.blinkTicks >= 3 {
					a.blinkTicks = 0
					a.state.CursorBlinkOn = !a.state.CursorBlinkOn
					needDraw = true
				}
			}
			if needDraw {
				a.draw()
			}
		case pev := <-a.progressCh:
			a.applyProgressEvent(pev)
			a.draw()
		case msg := <-a.asyncCh:
			a.handleAsyncResult(msg)
			a.draw()
		case ev := <-eventCh:
			quit := a.handleEvent(ctx, ev)
			if quit {
				return nil
			}
			a.draw()
		}
	}
}

func (a *App) draw() {
	a.hitMap = ui.Render(a.screen, a.state)
	if a.hitMap.CursorVisible {
		a.screen.ShowCursor(a.hitMap.CursorX, a.hitMap.CursorY)
	} else {
		a.screen.HideCursor()
	}
	a.screen.Show()
}

func (a *App) hasActiveTextInput() bool {
	if a.state.Modal == ui.ModalNote && a.state.NoteField >= 0 && a.state.NoteField <= 2 {
		return true
	}
	if a.state.Modal != ui.ModalNone {
		return false
	}
	if a.state.SearchActive {
		return true
	}
	if a.state.ActiveTab == ui.TabNewAudit && (a.state.FormFocus == 0 || a.state.FormFocus == 1) {
		return true
	}
	if a.state.ActiveTab == ui.TabExport && a.state.ExportField == 1 {
		return true
	}
	return false
}

func (a *App) setToast(msg string, isErr bool) {
	a.state.Toast = msg
	a.state.ToastIsError = isErr
}

func (a *App) reloadHistory() {
	entries, err := a.histStore.List()
	if err == nil {
		a.state.HistoryEntries = entries
		if a.state.HistoryCursor >= len(entries) {
			a.state.HistoryCursor = maxInt(0, len(entries)-1)
		}
	}
}

func (a *App) loadPackagesAsync(ctx context.Context) {
	go func() {
		pkgs := sysenv.ListInstalledPackages(ctx, a.engine.Runner, a.osInfo.PkgMgr)
		a.asyncCh <- asyncResultMsg{kind: "packages", pkgs: pkgs}
	}()
}

func (a *App) startAuditAsync(ctx context.Context, req audit.Request) {
	if a.state.Busy {
		a.setToast("이미 보안 감사가 진행 중입니다.", true)
		return
	}
	a.state.Busy = true
	a.state.ActiveTab = ui.TabFindings
	a.state.FocusRight = false
	a.state.BusyMessage = "보안 감사 준비 중..."
	a.state.ScanProgress = buildInitialScanProgress(req, a.state.Now)
	a.setToast("보안 감사를 시작했습니다 (Read-Only) — '취약점 목록'에서 실시간 진행 상황을 확인하세요.", false)

	go func() {
		rep, err := a.engine.Run(ctx, req, func(pev audit.ProgressEvent) {
			select {
			case a.progressCh <- pev:
			default:
			}
		})
		savedAs := ""
		if err == nil && rep != nil && a.cfgMgr.Get().AutoSaveHistory {
			if p, sErr := a.histStore.Save(rep); sErr == nil {
				savedAs = p
			}
		}
		a.asyncCh <- asyncResultMsg{kind: "audit", report: rep, err: err, savedAs: savedAs}
	}()
}

func buildInitialScanProgress(req audit.Request, now time.Time) ui.ScanProgressState {
	title := "지정 권고·패키지 정밀 감사"
	if req.ScanAll && len(req.OSSNumbers) > 0 {
		title = "전체 시스템 스캔 + 지정 권고 정밀 감사"
	} else if req.ScanAll {
		title = "전체 시스템 보안 패치 스캔 (--scan)"
	} else if len(req.TargetPackages) > 0 && len(req.OSSNumbers) == 0 {
		title = "시스템 패키지 설치 상태 검사"
	}

	modeLabel := "온라인 (공식 보안 API + 로컬)"
	if !req.Online {
		modeLabel = "오프라인 (로컬 캐시·체인지로그 전용)"
	}

	stages := []ui.ScanStageItem{
		{Phase: "detect", Label: "OS 환경 및 패키지 백엔드 감지", State: 1},
		{Phase: "packages", Label: "패키지 설치 정보 수집", State: 0},
	}
	if req.ScanAll {
		stages = append(stages, ui.ScanStageItem{Phase: "scan", Label: "전체 시스템 미적용 보안 패치 스캔", State: 0})
	}
	if len(req.OSSNumbers) > 0 {
		stages = append(stages, ui.ScanStageItem{Phase: "advisories", Label: fmt.Sprintf("보안 권고·CVE 분석 (%d건)", len(req.OSSNumbers)), State: 0})
	}
	if req.ScanAll || len(req.OSSNumbers) > 0 {
		stages = append(stages, ui.ScanStageItem{Phase: "changelog", Label: "로컬 체인지로그 교차 검증 및 증적 추출", State: 0})
	}

	var targets []string
	targets = append(targets, req.OSSNumbers...)
	for _, p := range req.TargetPackages {
		targets = append(targets, "pkg:"+p)
	}
	workers := req.MaxWorkers
	if workers <= 0 {
		workers = 4
	}
	if now.IsZero() {
		now = time.Now()
	}

	return ui.ScanProgressState{
		Active:       true,
		Title:        title,
		ModeLabel:    modeLabel,
		Workers:      workers,
		StartedAt:    now,
		Phase:        "detect",
		CurrentLabel: "OS 환경 및 패키지 백엔드 감지 중...",
		Targets:      targets,
		Stages:       stages,
	}
}

func (a *App) applyProgressEvent(pev audit.ProgressEvent) {
	if pev.Label != "" {
		a.state.BusyMessage = pev.Label
	}
	sp := &a.state.ScanProgress
	if !sp.Active {
		return
	}
	if pev.Phase != "" {
		sp.Phase = pev.Phase
	}
	if pev.Label != "" {
		sp.CurrentLabel = pev.Label
	}
	if pev.Total > 0 {
		sp.Completed = pev.Completed
		sp.Total = pev.Total
	} else if pev.Phase != "advisories" && pev.Phase != "packages" && pev.Phase != "cross_verify" && pev.Phase != "changelog" {
		sp.Completed = 0
		sp.Total = 0
	}

	// 단계 체크리스트 상태 갱신
	targetPhase := pev.Phase
	if targetPhase == "cross_verify" {
		targetPhase = "changelog"
	}
	matchedIdx := -1
	for i := range sp.Stages {
		if sp.Stages[i].Phase == targetPhase {
			matchedIdx = i
			break
		}
	}
	if matchedIdx >= 0 {
		for i := 0; i < matchedIdx; i++ {
			sp.Stages[i].State = 2
		}
		if pev.Detail != "" {
			sp.Stages[matchedIdx].Detail = pev.Detail
			sp.Stages[matchedIdx].State = 2
		} else if sp.Stages[matchedIdx].State < 2 {
			sp.Stages[matchedIdx].State = 1
		}
	}
	if pev.Phase == "done" {
		for i := range sp.Stages {
			sp.Stages[i].State = 2
		}
	}

	// 실시간 스캐닝 항목 로그 추가
	ts := a.state.Now.Format("15:04:05")
	if pev.ItemID != "" {
		icon := "🔍"
		if pev.ItemStatus != "" {
			icon = advisory.StatusEmoji(pev.ItemStatus)
		} else if pev.Phase == "packages" {
			icon = "📦"
		}
		txt := "[" + pev.ItemID + "]"
		if pev.ItemTitle != "" {
			txt += " " + pev.ItemTitle
		}
		sp.Logs = append(sp.Logs, ui.ScanLogLine{
			Timestamp: ts,
			Icon:      icon,
			Text:      txt,
			Status:    pev.ItemStatus,
		})
	} else if pev.Detail != "" {
		sp.Logs = append(sp.Logs, ui.ScanLogLine{
			Timestamp: ts,
			Icon:      "✓",
			Text:      pev.Detail,
			Status:    advisory.StatusResolved,
		})
	}
	if len(sp.Logs) > 120 {
		sp.Logs = sp.Logs[len(sp.Logs)-120:]
	}
}

func (a *App) handleAsyncResult(msg asyncResultMsg) {
	switch msg.kind {
	case "packages":
		a.allPackages = msg.pkgs
		a.rebuildFilteredPackages()
	case "changelog":
		a.state.Busy = false
		a.state.PkgChangelogPkg = msg.clPkg
		if msg.clText == "" {
			a.state.PkgChangelog = "(체인지로그를 찾을 수 없습니다)"
		} else {
			a.state.PkgChangelog = msg.clText
		}
		a.state.PkgDetailScroll = 0
	case "audit":
		a.state.Busy = false
		a.state.BusyMessage = ""
		a.state.ScanProgress.Active = false
		if msg.err != nil {
			a.setToast("보안 감사 실패: "+msg.err.Error(), true)
			return
		}
		a.state.Report = msg.report
		a.currentPath = msg.savedAs
		a.state.ActiveTab = ui.TabFindings
		a.state.FindingCursor = 0
		a.state.FindingScroll = 0
		a.state.DetailScroll = 0
		a.rebuildFilteredFindings()
		a.reloadHistory()
		a.refreshDefaultExportPath()
		if msg.report.Summary.Total == 0 {
			a.setToast(fmt.Sprintf("✅ 감사 완료: 미적용 보안 패치 없음 (설치 패키지 %d개 점검)", len(msg.report.Packages)), false)
		} else {
			a.setToast(fmt.Sprintf("감사 완료: 총 %d건 (조치 필요 %d건, 완료 %d건)",
				msg.report.Summary.Total, msg.report.Summary.ActionRequired, msg.report.Summary.Resolved), false)
		}
	}
}

func (a *App) handleEvent(ctx context.Context, ev tcell.Event) bool {
	switch tev := ev.(type) {
	case *tcell.EventResize:
		a.screen.Sync()
		return false
	case *tcell.EventMouse:
		a.handleMouse(ctx, tev)
		return false
	case *tcell.EventKey:
		return a.handleKey(ctx, tev)
	}
	return false
}

func (a *App) handleMouse(ctx context.Context, ev *tcell.EventMouse) {
	mx, my := ev.Position()
	btn := ev.Buttons()
	scrollLines := a.cfgMgr.Get().MouseScrollLines

	if btn&tcell.Button1 == 0 {
		a.historyClickReleased = true
		a.fbClickReleased = true
	}

	if a.state.Modal == ui.ModalFileBrowser {
		a.handleFileBrowserMouse(ev, scrollLines)
		return
	}
	if a.state.Modal != ui.ModalNone {
		return
	}

	// 좌우 패널 경계선 드래그 진행 / 종료 처리
	if a.draggingSplit {
		if btn&tcell.Button1 != 0 && a.hitMap.SplitArea.W > 0 {
			ratio := float64(mx-a.hitMap.SplitArea.X) / float64(a.hitMap.SplitArea.W)
			a.setSplitRatio(ratio, false)
			return
		}
		a.draggingSplit = false
		a.state.DraggingSplit = false
		a.saveSplitRatio()
		return
	}

	if btn&tcell.WheelUp != 0 {
		a.handleWheel(mx, my, -scrollLines)
		return
	}
	if btn&tcell.WheelDown != 0 {
		a.handleWheel(mx, my, scrollLines)
		return
	}
	if btn&tcell.Button1 == 0 {
		return
	}

	// 경계선 클릭 시 드래그 시작 ([1] Findings, [2] Packages, [4] History & Diff)
	if a.hitMap.SplitBorderX >= 0 &&
		my >= a.hitMap.SplitArea.Y && my < a.hitMap.SplitArea.Y+a.hitMap.SplitArea.H &&
		mx >= a.hitMap.SplitBorderX-1 && mx <= a.hitMap.SplitBorderX+1 {
		a.draggingSplit = true
		a.state.DraggingSplit = true
		return
	}

	if a.hitMap.IssuesBadge.Contains(mx, my) {
		a.state.Modal = ui.ModalIssues
		return
	}
	for _, tr := range a.hitMap.Tabs {
		if tr.Rect.Contains(mx, my) {
			a.switchTab(ui.TabID(tr.ID))
			return
		}
	}
	if a.state.ActiveTab == ui.TabFindings {
		for _, fr := range a.hitMap.Filters {
			if fr.Rect.Contains(mx, my) {
				a.state.Filter = ui.FilterMode(fr.ID)
				a.state.FindingCursor = 0
				a.state.FindingScroll = 0
				a.state.DetailScroll = 0
				a.rebuildFilteredFindings()
				return
			}
		}
	}
	if a.state.ActiveTab == ui.TabPackages {
		for _, ir := range a.hitMap.PkgIndexRows {
			if ir.Rect.Contains(mx, my) {
				a.jumpToPackageIndex(ir.ID)
				return
			}
		}
	}
	if a.state.ActiveTab == ui.TabNewAudit {
		for _, ti := range a.hitMap.NewAuditTextInputs {
			if ti.Rect.Contains(mx, my) {
				a.state.FormFocus = ti.ID
				a.state.CursorBlinkOn = true
				a.blinkTicks = 0
				clickRelX := mx - ti.TextStartX
				if ti.ID == 0 {
					a.state.FormOSSCursor = ui.CursorIndexFromClickX(a.state.FormOSSInput, ti.ViewStartRune, clickRelX)
				} else if ti.ID == 1 {
					a.state.FormPkgCursor = ui.CursorIndexFromClickX(a.state.FormPkgInput, ti.ViewStartRune, clickRelX)
				}
				return
			}
		}
		for _, nr := range a.hitMap.NewAuditRegions {
			if nr.Rect.Contains(mx, my) {
				a.state.FormFocus = nr.ID
				a.state.CursorBlinkOn = true
				a.blinkTicks = 0
				switch nr.ID {
				case 2:
					a.state.OnlineMode = !a.state.OnlineMode
				case 3:
					a.submitNewAuditTarget(ctx)
				case 4:
					a.startAuditAsync(ctx, audit.Request{
						ScanAll:    true,
						Online:     a.state.OnlineMode,
						MaxWorkers: a.cfgMgr.Get().MaxWorkers,
					})
				}
				return
			}
		}
	}
	if a.state.ActiveTab == ui.TabExport {
		if ti := a.hitMap.ExportTextInput; ti != nil && ti.Rect.Contains(mx, my) {
			a.state.ExportField = 1
			a.state.CursorBlinkOn = true
			a.blinkTicks = 0
			a.state.ExportPathCursor = ui.CursorIndexFromClickX(a.state.ExportPath, ti.ViewStartRune, mx-ti.TextStartX)
			return
		}
		for _, er := range a.hitMap.ExportRegions {
			if er.Rect.Contains(mx, my) {
				a.state.CursorBlinkOn = true
				a.blinkTicks = 0
				switch {
				case er.ID >= 0 && er.ID < len(a.state.ExportFormats):
					a.state.ExportField = 0
					a.state.ExportFormatIdx = er.ID
					a.onExportFormatChanged()
				case er.ID == 100:
					a.state.ExportField = 1
				case er.ID == 101:
					a.state.ExportField = 2
					a.executeExport()
				case er.ID == 102:
					a.openFileBrowser()
				}
				return
			}
		}
	}
	for _, rr := range a.hitMap.ListRows {
		if rr.Rect.Contains(mx, my) {
			a.state.FocusRight = false
			switch a.state.ActiveTab {
			case ui.TabFindings:
				a.state.FindingCursor = rr.ID
				a.state.DetailScroll = 0
			case ui.TabPackages:
				a.state.PkgCursor = rr.ID
				a.loadSelectedPkgChangelog(ctx)
			case ui.TabHistory:
				now := ev.When()
				if now.IsZero() {
					now = time.Now()
				}
				isDouble := a.historyClickReleased && a.lastHistoryClickID == rr.ID && now.Sub(a.lastHistoryClickAt) <= doubleClickThreshold
				a.state.HistoryCursor = rr.ID
				if isDouble {
					a.lastHistoryClickID = -1
					a.lastHistoryClickAt = time.Time{}
					a.historyClickReleased = false
					a.openSelectedHistorySnapshot()
				} else {
					a.lastHistoryClickID = rr.ID
					a.lastHistoryClickAt = now
					a.historyClickReleased = false
				}
			}
			return
		}
	}
	if a.hitMap.RightPane.Contains(mx, my) {
		a.state.FocusRight = true
	} else if a.hitMap.LeftPane.Contains(mx, my) {
		a.state.FocusRight = false
	}
}

func (a *App) handleWheel(mx, my, delta int) {
	if a.hitMap.RightPane.Contains(mx, my) {
		switch a.state.ActiveTab {
		case ui.TabFindings:
			a.state.DetailScroll = clampInt(a.state.DetailScroll+delta, 0, a.hitMap.MaxDetailScroll)
		case ui.TabPackages:
			a.state.PkgDetailScroll = clampInt(a.state.PkgDetailScroll+delta, 0, a.hitMap.MaxPkgDetailScroll)
		case ui.TabHistory:
			a.state.DiffScroll = clampInt(a.state.DiffScroll+delta, 0, a.hitMap.MaxDiffScroll)
		}
		return
	}
	switch a.state.ActiveTab {
	case ui.TabFindings:
		a.moveFindingCursor(delta)
	case ui.TabPackages:
		a.movePkgCursor(delta)
	case ui.TabHistory:
		a.moveHistoryCursor(delta)
	}
}

func (a *App) handleKey(ctx context.Context, ev *tcell.EventKey) bool {
	if input.IsCtrlC(ev) {
		return true
	}

	// 1) 모달 우선 처리
	if a.state.Modal != ui.ModalNone {
		return a.handleModalKey(ev)
	}

	// 2) 검색 입력 모드
	if a.state.SearchActive {
		a.handleSearchKey(ev)
		return false
	}

	// 3) 폼 입력 탭([3] New Audit, [5] Export 텍스트 필드)
	if a.state.ActiveTab == ui.TabNewAudit && a.handleNewAuditKey(ctx, ev) {
		return false
	}
	if a.state.ActiveTab == ui.TabExport && a.handleExportKey(ev) {
		return false
	}

	results := input.TranslateKeys(ev)
	for _, kr := range results {
		if kr.Hint != "" {
			a.setToast(kr.Hint, true)
			return false
		}
		if a.state.Modal != ui.ModalNone {
			if kr.NormalizedRune != 0 {
				if a.handleModalKey(tcell.NewEventKey(tcell.KeyRune, kr.NormalizedRune, tcell.ModNone)) {
					return true
				}
			}
			continue
		}
		if a.dispatchAction(ctx, kr.Action) {
			return true
		}
	}
	return false
}

func (a *App) dispatchAction(ctx context.Context, act input.Action) bool {
	switch act {
	case input.ActionInterrupt:
		return true
	case input.ActionQuit:
		a.state.Modal = ui.ModalQuit
	case input.ActionCancel:
		if a.state.SearchQuery != "" {
			a.state.SearchQuery = ""
			a.rebuildFilteredFindings()
			a.rebuildFilteredPackages()
		} else if a.state.ActiveTab == ui.TabHistory && a.state.BaselineID != "" {
			a.state.BaselineID = ""
			a.setToast("Diff 기준(★ Old) 스냅샷 지정이 해제되었습니다.", false)
		} else {
			a.state.FocusRight = false
		}
	case input.ActionResizeLeft:
		a.adjustSplitRatio(-0.03)
	case input.ActionResizeRight:
		a.adjustSplitRatio(0.03)
	case input.ActionTab1:
		a.switchTab(ui.TabFindings)
	case input.ActionTab2:
		a.switchTab(ui.TabPackages)
	case input.ActionTab3:
		a.switchTab(ui.TabNewAudit)
	case input.ActionTab4:
		a.switchTab(ui.TabHistory)
	case input.ActionTab5:
		a.switchTab(ui.TabExport)
	case input.ActionSwitchPane:
		a.state.FocusRight = !a.state.FocusRight
	case input.ActionMoveUp:
		a.handleMove(-1)
	case input.ActionMoveDown:
		a.handleMove(1)
	case input.ActionPageUp:
		a.handleMove(-10)
	case input.ActionPageDown:
		a.handleMove(10)
	case input.ActionHome:
		a.handleMove(-99999)
	case input.ActionEnd:
		a.handleMove(99999)
	case input.ActionFilterCycle:
		if a.state.ActiveTab == ui.TabFindings {
			a.state.Filter = (a.state.Filter + 1) % 7
			a.state.FindingCursor = 0
			a.state.FindingScroll = 0
			a.state.DetailScroll = 0
			a.rebuildFilteredFindings()
		}
	case input.ActionSortCycle:
		if a.state.ActiveTab == ui.TabFindings {
			a.state.Sort = (a.state.Sort + 1) % 4
			a.rebuildFilteredFindings()
			a.setToast("정렬 변경: "+ui.SortLabel(a.state.Sort), false)
		}
	case input.ActionSearch:
		if a.state.ActiveTab == ui.TabFindings || a.state.ActiveTab == ui.TabPackages {
			a.state.SearchActive = true
		}
	case input.ActionEditNote:
		if a.state.ActiveTab == ui.TabFindings {
			a.openNoteModal()
		}
	case input.ActionCopy:
		a.copyCurrentContext()
	case input.ActionSave:
		a.saveCurrentReportToHistory()
	case input.ActionExport:
		a.switchTab(ui.TabExport)
	case input.ActionRescan:
		a.startAuditAsync(ctx, audit.Request{
			ScanAll:    true,
			Online:     a.state.OnlineMode,
			MaxWorkers: a.cfgMgr.Get().MaxWorkers,
		})
	case input.ActionToggleMode:
		a.state.OnlineMode = !a.state.OnlineMode
		if a.state.OnlineMode {
			a.setToast("조회 모드 전환: 온라인 (API + 로컬)", false)
		} else {
			a.setToast("조회 모드 전환: 오프라인 (로컬 전용)", false)
		}
	case input.ActionSettings:
		a.state.ConfigCopy = a.cfgMgr.Get()
		a.state.SettingsField = 0
		a.state.Modal = ui.ModalSettings
	case input.ActionHelp:
		a.state.Modal = ui.ModalHelp
	case input.ActionConfirm:
		a.handleTabEnter(ctx)
	case input.ActionDiffBaseline:
		if a.state.ActiveTab == ui.TabHistory && a.state.HistoryCursor < len(a.state.HistoryEntries) {
			curID := a.state.HistoryEntries[a.state.HistoryCursor].ReportID
			if a.state.BaselineID == curID {
				a.state.BaselineID = ""
				a.setToast("Diff 기준(★ Old) 스냅샷 지정이 해제되었습니다.", false)
			} else {
				a.state.BaselineID = curID
				a.setToast("Diff 기준(★ Old) 지정됨: "+curID+" ([b] 재입력 시 해제)", false)
			}
		}
	case input.ActionDiffCompare:
		if a.state.ActiveTab == ui.TabHistory {
			a.compareSelectedHistory()
		}
	case input.ActionDelete:
		if a.state.ActiveTab == ui.TabHistory && a.state.HistoryCursor < len(a.state.HistoryEntries) {
			id := a.state.HistoryEntries[a.state.HistoryCursor].ReportID
			if err := a.histStore.Delete(id); err != nil {
				a.setToast("삭제 실패: "+err.Error(), true)
			} else {
				a.reloadHistory()
				a.setToast("이력 삭제 완료: "+id, false)
			}
		}
	}
	return false
}

func (a *App) handleModalKey(ev *tcell.EventKey) bool {
	switch a.state.Modal {
	case ui.ModalQuit:
		if ev.Key() == tcell.KeyEnter {
			return true
		}
		if ev.Key() == tcell.KeyEscape {
			a.state.Modal = ui.ModalNone
			return false
		}
		if ev.Key() == tcell.KeyRune {
			for _, r := range input.NormalizeShortcutRunes(ev.Rune()) {
				if r == 'y' || r == 'Y' || r == 'q' || r == 'Q' {
					return true
				}
			}
			a.state.Modal = ui.ModalNone
		}
		return false

	case ui.ModalHelp:
		if ev.Key() == tcell.KeyEscape || ev.Key() == tcell.KeyEnter {
			a.state.Modal = ui.ModalNone
			return false
		}
		if ev.Key() == tcell.KeyRune {
			for _, r := range input.NormalizeShortcutRunes(ev.Rune()) {
				if r == 'q' || r == 'Q' || r == 'h' || r == 'H' || r == '?' {
					a.state.Modal = ui.ModalNone
					return false
				}
			}
		}
		return false

	case ui.ModalIssues:
		if ev.Key() == tcell.KeyEscape || ev.Key() == tcell.KeyEnter {
			a.state.Modal = ui.ModalNone
			return false
		}
		if ev.Key() == tcell.KeyRune {
			for _, r := range input.NormalizeShortcutRunes(ev.Rune()) {
				if r == 'c' || r == 'C' || r == 'y' || r == 'Y' {
					if method, err := clipboard.CopyWithBackends(issuesURL, a.x11Clip, a.screen.SetClipboard); err == nil {
						a.setToast(fmt.Sprintf("Issues URL 복사 완료 (%s)", method), false)
					}
					a.state.Modal = ui.ModalNone
					return false
				}
				if r == 'q' || r == 'Q' {
					a.state.Modal = ui.ModalNone
					return false
				}
			}
		}
		return false

	case ui.ModalSettings:
		switch ev.Key() {
		case tcell.KeyEscape:
			a.state.Modal = ui.ModalNone
		case tcell.KeyUp:
			a.state.SettingsField = (a.state.SettingsField + 4) % 5
		case tcell.KeyDown, tcell.KeyTab:
			a.state.SettingsField = (a.state.SettingsField + 1) % 5
		case tcell.KeyLeft:
			a.adjustSetting(-1)
		case tcell.KeyRight:
			a.adjustSetting(1)
		case tcell.KeyEnter:
			cfg := a.state.ConfigCopy
			a.cfgMgr.Update(func(c *config.Config) { *c = cfg })
			a.state.Theme = ui.ResolveTheme(cfg.Theme)
			if err := a.cfgMgr.Save(); err != nil {
				a.setToast("설정 저장 실패: "+err.Error(), true)
			} else {
				a.setToast("설정이 저장되었습니다: "+a.cfgMgr.ConfigPath(), false)
			}
			a.state.Modal = ui.ModalNone
		case tcell.KeyRune:
			for _, r := range input.NormalizeShortcutRunes(ev.Rune()) {
				switch r {
				case ' ':
					a.adjustSetting(1)
				case 'j', 'J':
					a.state.SettingsField = (a.state.SettingsField + 1) % 5
				case 'k', 'K':
					a.state.SettingsField = (a.state.SettingsField + 4) % 5
				case 'h', 'H':
					a.adjustSetting(-1)
				case 'l', 'L':
					a.adjustSetting(1)
				case 'q', 'Q':
					a.state.Modal = ui.ModalNone
				}
			}
		}
		return false

	case ui.ModalNote:
		switch ev.Key() {
		case tcell.KeyEscape:
			a.state.Modal = ui.ModalNone
		case tcell.KeyUp:
			a.state.NoteField = (a.state.NoteField + 3) % 4
		case tcell.KeyDown, tcell.KeyTab:
			a.state.NoteField = (a.state.NoteField + 1) % 4
		case tcell.KeyEnter:
			a.saveNoteModal()
		case tcell.KeyBackspace, tcell.KeyBackspace2:
			switch a.state.NoteField {
			case 0:
				a.state.NoteText = trimLastRune(a.state.NoteText)
			case 1:
				a.state.WaiverReason = trimLastRune(a.state.WaiverReason)
			case 2:
				a.state.WaiverUntil = trimLastRune(a.state.WaiverUntil)
			}
		case tcell.KeyRune:
			r := ev.Rune()
			if a.state.NoteField == 3 && (r == ' ' || r == '\u3000') {
				a.state.WaiverEnabled = !a.state.WaiverEnabled
				return false
			}
			switch a.state.NoteField {
			case 0:
				a.state.NoteText += string(r)
			case 1:
				a.state.WaiverReason += string(r)
			case 2:
				a.state.WaiverUntil += string(r)
			}
		}
		return false

	case ui.ModalFileBrowser:
		a.handleFileBrowserKey(ev)
		return false
	}
	return false
}

func (a *App) adjustSetting(dir int) {
	switch a.state.SettingsField {
	case 0: // Theme
		themes := config.AllThemes()
		cur := 0
		for i, t := range themes {
			if t == a.state.ConfigCopy.Theme {
				cur = i
				break
			}
		}
		cur = (cur + dir + len(themes)) % len(themes)
		a.state.ConfigCopy.Theme = themes[cur]
		a.state.Theme = ui.ResolveTheme(themes[cur])
	case 1: // Scroll lines
		a.state.ConfigCopy.MouseScrollLines += dir
		a.state.ConfigCopy.Normalize()
	case 2: // Default format
		fmts := a.state.ExportFormats
		cur := 0
		for i, f := range fmts {
			if f == a.state.ConfigCopy.DefaultFormat {
				cur = i
				break
			}
		}
		cur = (cur + dir + len(fmts)) % len(fmts)
		a.state.ConfigCopy.DefaultFormat = fmts[cur]
	case 3: // AutoSave
		a.state.ConfigCopy.AutoSaveHistory = !a.state.ConfigCopy.AutoSaveHistory
	case 4: // MaxWorkers
		a.state.ConfigCopy.MaxWorkers += dir
		a.state.ConfigCopy.Normalize()
	}
}

func (a *App) handleSearchKey(ev *tcell.EventKey) {
	switch ev.Key() {
	case tcell.KeyEscape, tcell.KeyEnter:
		a.state.SearchActive = false
	case tcell.KeyBackspace, tcell.KeyBackspace2:
		a.state.SearchQuery = trimLastRune(a.state.SearchQuery)
		a.rebuildFilteredFindings()
		a.rebuildFilteredPackages()
	case tcell.KeyRune:
		a.state.SearchQuery += string(ev.Rune())
		a.rebuildFilteredFindings()
		a.rebuildFilteredPackages()
	}
}

func (a *App) handleNewAuditKey(ctx context.Context, ev *tcell.EventKey) bool {
	if a.state.FormFocus == 0 || a.state.FormFocus == 1 {
		if a.state.FormFocus == 0 {
			if a.handleSingleLineEditKey(ev, &a.state.FormOSSInput, &a.state.FormOSSCursor) {
				a.state.FormExtractedID = advisory.ExtractIdentifiers(a.state.FormOSSInput)
				return true
			}
		} else {
			if a.handleSingleLineEditKey(ev, &a.state.FormPkgInput, &a.state.FormPkgCursor) {
				return true
			}
		}
	}

	switch ev.Key() {
	case tcell.KeyEscape:
		a.switchTab(ui.TabFindings)
		return true
	case tcell.KeyTab, tcell.KeyDown:
		a.state.FormFocus = (a.state.FormFocus + 1) % 5
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyBacktab, tcell.KeyUp:
		a.state.FormFocus = (a.state.FormFocus + 4) % 5
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyLeft:
		if a.state.FormFocus == 4 {
			a.state.FormFocus = 3
			return true
		}
	case tcell.KeyRight:
		if a.state.FormFocus == 3 {
			a.state.FormFocus = 4
			return true
		}
	case tcell.KeyEnter:
		switch a.state.FormFocus {
		case 2:
			a.state.OnlineMode = !a.state.OnlineMode
			return true
		case 3:
			a.submitNewAuditTarget(ctx)
			return true
		case 4:
			a.startAuditAsync(ctx, audit.Request{
				ScanAll:    true,
				Online:     a.state.OnlineMode,
				MaxWorkers: a.cfgMgr.Get().MaxWorkers,
			})
			return true
		default:
			a.state.FormFocus = (a.state.FormFocus + 1) % 5
			a.state.CursorBlinkOn = true
			a.blinkTicks = 0
			return true
		}
	case tcell.KeyRune:
		r := ev.Rune()
		if a.state.FormFocus == 2 && (r == ' ' || r == '\u3000') {
			a.state.OnlineMode = !a.state.OnlineMode
			return true
		}
	}
	return false
}

func (a *App) handleExportKey(ev *tcell.EventKey) bool {
	if input.IsCtrlO(ev) {
		a.openFileBrowser()
		return true
	}

	if a.state.ExportField == 1 {
		before := a.state.ExportPath
		if a.handleSingleLineEditKey(ev, &a.state.ExportPath, &a.state.ExportPathCursor) {
			if a.state.ExportPath != before {
				a.exportPathCustom = true
			}
			return true
		}
	}

	switch ev.Key() {
	case tcell.KeyEscape:
		a.switchTab(ui.TabFindings)
		return true
	case tcell.KeyTab, tcell.KeyDown:
		a.state.ExportField = (a.state.ExportField + 1) % 3
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyBacktab, tcell.KeyUp:
		a.state.ExportField = (a.state.ExportField + 2) % 3
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyLeft:
		if a.state.ExportField == 0 {
			a.state.ExportFormatIdx = (a.state.ExportFormatIdx + len(a.state.ExportFormats) - 1) % len(a.state.ExportFormats)
			a.onExportFormatChanged()
			return true
		}
	case tcell.KeyRight:
		if a.state.ExportField == 0 {
			a.state.ExportFormatIdx = (a.state.ExportFormatIdx + 1) % len(a.state.ExportFormats)
			a.onExportFormatChanged()
			return true
		}
	case tcell.KeyEnter:
		if a.state.ExportField == 2 || a.state.ExportField == 1 {
			a.executeExport()
			return true
		}
		a.state.ExportField = (a.state.ExportField + 1) % 3
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	}
	return false
}

func (a *App) handleSingleLineEditKey(ev *tcell.EventKey, text *string, cursor *int) bool {
	if ev == nil || text == nil || cursor == nil {
		return false
	}
	*cursor = ui.ClampCursor(*text, *cursor)
	hasCtrl := (ev.Modifiers() & tcell.ModCtrl) != 0

	if input.IsCtrlKey(ev, 'a') {
		*cursor = 0
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	}
	if input.IsCtrlKey(ev, 'e') {
		*cursor = len([]rune(*text))
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	}

	switch ev.Key() {
	case tcell.KeyLeft:
		if hasCtrl {
			*cursor = ui.MoveCursorWordLeft(*text, *cursor)
		} else if *cursor > 0 {
			*cursor--
		}
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyRight:
		if hasCtrl {
			*cursor = ui.MoveCursorWordRight(*text, *cursor)
		} else {
			*cursor = ui.ClampCursor(*text, *cursor+1)
		}
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyHome:
		*cursor = 0
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyEnd:
		*cursor = len([]rune(*text))
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyBackspace, tcell.KeyBackspace2:
		*text, *cursor = ui.BackspaceAt(*text, *cursor)
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyDelete:
		*text, *cursor = ui.DeleteAt(*text, *cursor)
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	case tcell.KeyRune:
		if hasCtrl {
			return false
		}
		r := ev.Rune()
		if r == 0 {
			return false
		}
		*text, *cursor = ui.InsertRuneAt(*text, *cursor, r)
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
		return true
	}
	return false
}

func (a *App) handleMove(delta int) {
	if a.state.FocusRight {
		switch a.state.ActiveTab {
		case ui.TabFindings:
			a.state.DetailScroll = clampInt(a.state.DetailScroll+delta, 0, a.hitMap.MaxDetailScroll)
		case ui.TabPackages:
			a.state.PkgDetailScroll = clampInt(a.state.PkgDetailScroll+delta, 0, a.hitMap.MaxPkgDetailScroll)
		case ui.TabHistory:
			a.state.DiffScroll = clampInt(a.state.DiffScroll+delta, 0, a.hitMap.MaxDiffScroll)
		}
		return
	}
	switch a.state.ActiveTab {
	case ui.TabFindings:
		a.moveFindingCursor(delta)
	case ui.TabPackages:
		a.movePkgCursor(delta)
	case ui.TabHistory:
		a.moveHistoryCursor(delta)
	}
}

func (a *App) moveFindingCursor(delta int) {
	n := len(a.state.FilteredIndices)
	if n == 0 {
		return
	}
	a.state.FindingCursor = clampInt(a.state.FindingCursor+delta, 0, n-1)
	a.state.DetailScroll = 0
	vis := maxInt(1, a.hitMap.LeftPane.H-4)
	if a.state.FindingCursor < a.state.FindingScroll {
		a.state.FindingScroll = a.state.FindingCursor
	} else if a.state.FindingCursor >= a.state.FindingScroll+vis {
		a.state.FindingScroll = a.state.FindingCursor - vis + 1
	}
}

func (a *App) movePkgCursor(delta int) {
	n := len(a.state.Packages)
	if n == 0 {
		return
	}
	a.state.PkgCursor = clampInt(a.state.PkgCursor+delta, 0, n-1)
	vis := maxInt(1, a.hitMap.LeftPane.H-4)
	if a.state.PkgCursor < a.state.PkgScroll {
		a.state.PkgScroll = a.state.PkgCursor
	} else if a.state.PkgCursor >= a.state.PkgScroll+vis {
		a.state.PkgScroll = a.state.PkgCursor - vis + 1
	}
}

func (a *App) moveHistoryCursor(delta int) {
	n := len(a.state.HistoryEntries)
	if n == 0 {
		return
	}
	a.state.HistoryCursor = clampInt(a.state.HistoryCursor+delta, 0, n-1)
	vis := maxInt(1, a.hitMap.LeftPane.H-5)
	if a.state.HistoryCursor < a.state.HistoryScroll {
		a.state.HistoryScroll = a.state.HistoryCursor
	} else if a.state.HistoryCursor >= a.state.HistoryScroll+vis {
		a.state.HistoryScroll = a.state.HistoryCursor - vis + 1
	}
}

func (a *App) jumpToPackageIndex(idx int) {
	if idx < 0 || idx >= len(a.state.Packages) {
		return
	}
	a.state.FocusRight = false
	a.state.PkgCursor = idx
	a.state.PkgScroll = idx
	a.setToast(fmt.Sprintf("패키지 인덱스 이동: %s", a.state.Packages[idx].Name), false)
}

func (a *App) submitNewAuditTarget(ctx context.Context) {
	ids := advisory.ExtractIdentifiers(a.state.FormOSSInput)
	pkgs := splitSimpleTokens(a.state.FormPkgInput)
	if len(ids) == 0 && len(pkgs) == 0 {
		a.setToast("권고번호/CVE 또는 패키지명을 1개 이상 입력해 주세요.", true)
		return
	}
	a.startAuditAsync(ctx, audit.Request{
		TargetPackages: pkgs,
		OSSNumbers:     ids,
		Online:         a.state.OnlineMode,
		MaxWorkers:     a.cfgMgr.Get().MaxWorkers,
	})
}

func (a *App) adjustSplitRatio(delta float64) {
	if a.state.ActiveTab != ui.TabFindings && a.state.ActiveTab != ui.TabPackages && a.state.ActiveTab != ui.TabHistory {
		return
	}
	a.setSplitRatio(a.state.SplitRatio+delta, true)
}

func (a *App) setSplitRatio(ratio float64, save bool) {
	if ratio < config.MinSplitRatio {
		ratio = config.MinSplitRatio
	}
	if ratio > config.MaxSplitRatio {
		ratio = config.MaxSplitRatio
	}
	a.state.SplitRatio = ratio
	if save {
		a.saveSplitRatio()
	}
}

func (a *App) saveSplitRatio() {
	ratio := a.state.SplitRatio
	a.cfgMgr.Update(func(c *config.Config) {
		c.SplitRatio = ratio
	})
	if err := a.cfgMgr.Save(); err != nil {
		a.setToast(fmt.Sprintf("패널 폭 비율: %d%% (설정 저장 실패: %v)", int(ratio*100+0.5), err), true)
		return
	}
	a.setToast(fmt.Sprintf("패널 폭 비율 조정됨: 좌측 %d%% / 우측 %d%%", int(ratio*100+0.5), 100-int(ratio*100+0.5)), false)
}

func (a *App) handleTabEnter(ctx context.Context) {
	switch a.state.ActiveTab {
	case ui.TabPackages:
		a.loadSelectedPkgChangelog(ctx)
	case ui.TabHistory:
		a.openSelectedHistorySnapshot()
	}
}

func (a *App) openSelectedHistorySnapshot() {
	if a.state.HistoryCursor < 0 || a.state.HistoryCursor >= len(a.state.HistoryEntries) {
		return
	}
	ent := a.state.HistoryEntries[a.state.HistoryCursor]
	rep, p, err := a.histStore.Load(ent.ReportID)
	if err != nil {
		a.setToast("보고서 로드 실패: "+err.Error(), true)
		return
	}
	a.state.Report = rep
	a.currentPath = p
	a.state.ActiveTab = ui.TabFindings
	a.state.FindingCursor = 0
	a.state.FindingScroll = 0
	a.state.DetailScroll = 0
	a.rebuildFilteredFindings()
	a.refreshDefaultExportPath()
	ok, _ := rep.VerifyIntegrity()
	if ok {
		a.setToast("스냅샷 로드 완료 (SHA-256 무결성 검증 OK): "+ent.ReportID, false)
	} else {
		a.setToast("스냅샷 로드 완료 (경고: SHA-256 무결성 불일치)", true)
	}
}

func (a *App) loadSelectedPkgChangelog(ctx context.Context) {
	if a.state.PkgCursor < 0 || a.state.PkgCursor >= len(a.state.Packages) {
		return
	}
	pkg := a.state.Packages[a.state.PkgCursor].Name
	a.state.Busy = true
	a.state.BusyMessage = fmt.Sprintf("'%s' 체인지로그 조회 중...", pkg)
	go func() {
		txt, _ := changelog.Fetch(ctx, a.engine.Runner, pkg, a.osInfo.PkgMgr, a.state.OnlineMode)
		a.asyncCh <- asyncResultMsg{kind: "changelog", clPkg: pkg, clText: txt}
	}()
}

func (a *App) openNoteModal() {
	if a.state.Report == nil || a.state.FindingCursor < 0 || a.state.FindingCursor >= len(a.state.FilteredIndices) {
		a.setToast("편집할 취약점 항목을 먼저 선택하세요.", true)
		return
	}
	f := a.state.Report.Findings[a.state.FilteredIndices[a.state.FindingCursor]]
	a.state.NoteField = 0
	if f.Waiver != nil {
		a.state.NoteText = f.Waiver.AuditorNote
		a.state.WaiverReason = f.Waiver.Reason
		a.state.WaiverUntil = f.Waiver.Until
		a.state.WaiverEnabled = f.Waiver.Waived
	} else {
		a.state.NoteText = ""
		a.state.WaiverReason = ""
		a.state.WaiverUntil = ""
		a.state.WaiverEnabled = false
	}
	a.state.Modal = ui.ModalNote
}

func (a *App) saveNoteModal() {
	if a.state.Report == nil || a.state.FindingCursor < 0 || a.state.FindingCursor >= len(a.state.FilteredIndices) {
		a.state.Modal = ui.ModalNone
		return
	}
	idx := a.state.FilteredIndices[a.state.FindingCursor]
	f := &a.state.Report.Findings[idx]
	f.Waiver = &audit.Waiver{
		AuditorNote: strings.TrimSpace(a.state.NoteText),
		Reason:      strings.TrimSpace(a.state.WaiverReason),
		Until:       strings.TrimSpace(a.state.WaiverUntil),
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
		Waived:      a.state.WaiverEnabled,
	}
	if a.state.WaiverEnabled {
		if f.OriginalStatus == "" {
			f.OriginalStatus = f.Status
		}
		f.Status = advisory.StatusWaived
		f.StatusText = "예외 승인 (Waived - 감사자 검토 완료)"
	} else if f.Status == advisory.StatusWaived && f.OriginalStatus != "" {
		f.Status = f.OriginalStatus
		f.StatusText = string(f.OriginalStatus)
	}

	if err := a.state.Report.SealIntegrity(); err != nil {
		a.setToast("무결성 재계산 실패: "+err.Error(), true)
	}
	if a.currentPath != "" {
		if err := a.histStore.Update(a.currentPath, a.state.Report); err != nil {
			a.setToast("소견 파일 저장 실패: "+err.Error(), true)
		} else {
			a.reloadHistory()
			a.setToast("감사자 소견 저장 및 SHA-256 재봉인 완료", false)
		}
	} else {
		a.setToast("감사자 소견 반영 완료 ([s] 키로 이력에 영구 저장 가능)", false)
	}
	a.rebuildFilteredFindings()
	a.state.Modal = ui.ModalNone
}

func (a *App) copyCurrentContext() {
	var text, label string
	switch a.state.ActiveTab {
	case ui.TabFindings:
		if a.state.Report == nil || len(a.state.FilteredIndices) == 0 || a.state.FindingCursor >= len(a.state.FilteredIndices) {
			a.setToast("복사할 취약점 항목이 없습니다.", true)
			return
		}
		f := a.state.Report.Findings[a.state.FilteredIndices[a.state.FindingCursor]]
		if f.Remediation != "" {
			text = f.Remediation
			label = "조치명령"
		} else {
			text = fmt.Sprintf("[%s] %s (%s)", f.Advisory, f.TitleFull, f.StatusText)
			label = "취약점요약"
		}
	case ui.TabPackages:
		if a.state.FocusRight && a.state.PkgChangelog != "" {
			text = a.state.PkgChangelog
			label = "체인지로그"
		} else if a.state.PkgCursor >= 0 && a.state.PkgCursor < len(a.state.Packages) {
			p := a.state.Packages[a.state.PkgCursor]
			text = fmt.Sprintf("%s %s", p.Name, p.Version)
			label = "패키지정보"
		} else {
			a.setToast("복사할 패키지 항목이 없습니다.", true)
			return
		}
	case ui.TabHistory:
		if a.state.DiffResult != nil {
			text = report.FormatDiffText(*a.state.DiffResult)
			label = "Diff보고서"
		} else if a.state.HistoryCursor >= 0 && a.state.HistoryCursor < len(a.state.HistoryEntries) {
			e := a.state.HistoryEntries[a.state.HistoryCursor]
			text = fmt.Sprintf("%s (%s, %s, %d/%d)", e.ReportID, e.Hostname, e.ScanType, e.Total, e.ActionRequired)
			label = "이력요약"
		} else {
			a.setToast("복사할 이력 또는 Diff 결과가 없습니다.", true)
			return
		}
	default:
		a.setToast("현재 탭에서는 [c] 복사를 지원하지 않습니다 ([1]/[2]/[4] 탭에서 사용).", true)
		return
	}

	method, err := clipboard.CopyWithBackends(text, a.x11Clip, a.screen.SetClipboard)
	if err != nil {
		a.setToast("클립보드 복사 실패: "+err.Error(), true)
		return
	}
	preview := ui.TruncateDisplay(ui.SanitizeText(text), 44, "…")
	a.setToast(fmt.Sprintf("%s 복사 완료 (%s): %s", label, method, preview), false)
}

func (a *App) saveCurrentReportToHistory() {
	if a.state.Report == nil {
		a.setToast("저장할 감사 보고서가 없습니다.", true)
		return
	}
	var err error
	if a.currentPath != "" {
		err = a.histStore.Update(a.currentPath, a.state.Report)
	} else {
		a.currentPath, err = a.histStore.Save(a.state.Report)
	}
	if err != nil {
		a.setToast("이력 저장 실패: "+err.Error(), true)
		return
	}
	a.reloadHistory()
	a.setToast("이력 저장 완료: "+filepath.Base(a.currentPath), false)
}

func (a *App) compareSelectedHistory() {
	if a.state.BaselineID == "" {
		a.setToast("먼저 기준 스냅샷에서 [b] 키를 눌러 기준(Old)을 지정하세요.", true)
		return
	}
	if a.state.HistoryCursor < 0 || a.state.HistoryCursor >= len(a.state.HistoryEntries) {
		return
	}
	targetID := a.state.HistoryEntries[a.state.HistoryCursor].ReportID
	oldRep, _, err := a.histStore.Load(a.state.BaselineID)
	if err != nil {
		a.setToast("기준 보고서 로드 실패: "+err.Error(), true)
		return
	}
	newRep, _, err := a.histStore.Load(targetID)
	if err != nil {
		a.setToast("비교 보고서 로드 실패: "+err.Error(), true)
		return
	}
	diff := audit.CompareReports(oldRep, newRep)
	a.state.DiffResult = &diff
	a.state.DiffScroll = 0
	a.setToast(fmt.Sprintf("Diff 완료: +신규 %d / -해결 %d / =지속 %d", diff.AddedCount, diff.ResolvedCnt, diff.PersistedCnt), false)
}

func (a *App) executeExport() {
	if a.state.Report == nil {
		a.setToast("내보낼 보고서가 없습니다.", true)
		return
	}
	fmtName := a.state.ExportFormats[a.state.ExportFormatIdx]
	outPath := strings.TrimSpace(a.state.ExportPath)
	if outPath == "" {
		a.refreshDefaultExportPath()
		outPath = a.state.ExportPath
	}
	outPath = config.ExpandPath(outPath)
	if strings.HasSuffix(outPath, string(filepath.Separator)) {
		outPath = filepath.Join(outPath, a.defaultExportFilename(fmtName))
	} else if info, err := os.Stat(outPath); err == nil && info.IsDir() {
		outPath = filepath.Join(outPath, a.defaultExportFilename(fmtName))
	}
	if absPath, err := filepath.Abs(outPath); err == nil {
		outPath = absPath
	}
	if err := report.ExportToFile(outPath, a.state.Report, fmtName, report.ExportOptions{}); err != nil {
		a.setToast("내보내기 실패: "+err.Error(), true)
		return
	}
	a.state.ExportPath = outPath
	a.state.ExportPathCursor = len([]rune(outPath))
	msg := fmt.Sprintf("감사 증적 저장 완료 (%s): %s", strings.ToUpper(fmtName), outPath)
	a.state.LastExportMsg = msg
	a.setToast(msg, false)
}

func (a *App) defaultExportDir() string {
	dir := config.ExpandPath(a.cfgMgr.Get().DefaultOutputDir)
	if dir == "" || dir == "." {
		dir = config.ResolveDefaultExportDir()
	}
	if absDir, err := filepath.Abs(dir); err == nil {
		dir = absDir
	}
	return dir
}

func (a *App) defaultExportFilename(fmtName string) string {
	host := a.osInfo.Hostname
	ts := time.Now().Format("20060102-150405")
	if a.state.Report != nil {
		if a.state.Report.Metadata.Hostname != "" {
			host = a.state.Report.Metadata.Hostname
		}
		if !a.state.Report.Metadata.ScannedAt.IsZero() {
			ts = a.state.Report.Metadata.ScannedAt.Local().Format("20060102-150405")
		}
	}
	if host == "" {
		host = "localhost"
	}
	return fmt.Sprintf("secaudit-%s-%s.%s", host, ts, fmtName)
}

func (a *App) refreshDefaultExportPath() {
	fmtName := a.state.ExportFormats[a.state.ExportFormatIdx]
	a.state.ExportPath = filepath.Join(a.defaultExportDir(), a.defaultExportFilename(fmtName))
	a.state.ExportPathCursor = len([]rune(a.state.ExportPath))
	a.exportPathCustom = false
}

func (a *App) onExportFormatChanged() {
	fmtName := a.state.ExportFormats[a.state.ExportFormatIdx]
	if a.exportPathCustom && strings.TrimSpace(a.state.ExportPath) != "" {
		cur := strings.TrimSpace(a.state.ExportPath)
		ext := filepath.Ext(cur)
		if ext != "" {
			cur = strings.TrimSuffix(cur, ext) + "." + fmtName
		} else {
			cur = cur + "." + fmtName
		}
		a.state.ExportPath = cur
		a.state.ExportPathCursor = len([]rune(cur))
		return
	}
	a.refreshDefaultExportPath()
}

func (a *App) openFileBrowser() {
	fmtName := a.state.ExportFormats[a.state.ExportFormatIdx]
	fileName := a.defaultExportFilename(fmtName)
	defaultDir := a.defaultExportDir()
	startDir := defaultDir

	cur := config.ExpandPath(strings.TrimSpace(a.state.ExportPath))
	if cur != "" {
		if absCur, err := filepath.Abs(cur); err == nil {
			cur = absCur
		}
		if info, err := os.Stat(cur); err == nil && info.IsDir() {
			startDir = cur
		} else {
			if base := filepath.Base(cur); base != "" && base != "." && base != string(filepath.Separator) {
				fileName = base
			}
			startDir = filepath.Dir(cur)
		}
	}

	if _, err := os.Stat(startDir); err != nil {
		if startDir == defaultDir {
			if mkErr := os.MkdirAll(startDir, 0o755); mkErr != nil {
				a.setToast("기본 Export 디렉토리 생성 실패: "+mkErr.Error(), true)
			}
		}
	}
	startDir = resolveExistingDir(startDir)

	a.state.FBFileName = fileName
	a.lastFBClickID = -1
	a.lastFBClickAt = time.Time{}
	a.fbClickReleased = true
	a.loadFileBrowserDir(startDir)
	a.state.Modal = ui.ModalFileBrowser
}

func resolveExistingDir(dir string) string {
	cur := filepath.Clean(dir)
	for cur != "" {
		if info, err := os.Stat(cur); err == nil && info.IsDir() {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		return cwd
	}
	return "."
}

func (a *App) loadFileBrowserDir(dir string) {
	absDir := dir
	if p, err := filepath.Abs(dir); err == nil {
		absDir = p
	}
	a.state.FBDir = absDir
	a.state.FBError = ""
	a.state.FBCursor = 0
	a.state.FBScroll = 0

	rawEntries, err := os.ReadDir(absDir)
	if err != nil {
		a.state.FBEntries = nil
		a.state.FBError = err.Error()
		return
	}

	var dirs, files []ui.FileBrowserEntry
	for _, de := range rawEntries {
		name := de.Name()
		if !a.state.FBShowHidden && strings.HasPrefix(name, ".") {
			continue
		}
		fullPath := filepath.Join(absDir, name)
		isDir := de.IsDir()
		var size int64
		var mod time.Time
		if info, infoErr := de.Info(); infoErr == nil {
			size = info.Size()
			mod = info.ModTime()
			if info.Mode()&os.ModeSymlink != 0 {
				if statInfo, statErr := os.Stat(fullPath); statErr == nil {
					isDir = statInfo.IsDir()
					size = statInfo.Size()
				}
			}
		}
		entry := ui.FileBrowserEntry{
			Name:    name,
			Path:    fullPath,
			IsDir:   isDir,
			Size:    size,
			ModTime: mod,
		}
		if isDir {
			dirs = append(dirs, entry)
		} else {
			files = append(files, entry)
		}
	}

	sort.Slice(dirs, func(i, j int) bool {
		return strings.ToLower(dirs[i].Name) < strings.ToLower(dirs[j].Name)
	})
	sort.Slice(files, func(i, j int) bool {
		return strings.ToLower(files[i].Name) < strings.ToLower(files[j].Name)
	})

	list := make([]ui.FileBrowserEntry, 0, len(dirs)+len(files)+1)
	parent := filepath.Dir(absDir)
	if parent != absDir {
		list = append(list, ui.FileBrowserEntry{
			Name:  "..",
			Path:  parent,
			IsDir: true,
			IsUp:  true,
		})
	}
	list = append(list, dirs...)
	list = append(list, files...)
	a.state.FBEntries = list
}

func (a *App) moveFileBrowserCursor(delta int) {
	n := len(a.state.FBEntries)
	if n == 0 {
		return
	}
	a.state.FBCursor = clampInt(a.state.FBCursor+delta, 0, n-1)
	vis := maxInt(1, a.hitMap.FileBrowserListH)
	if a.state.FBCursor < a.state.FBScroll {
		a.state.FBScroll = a.state.FBCursor
	} else if a.state.FBCursor >= a.state.FBScroll+vis {
		a.state.FBScroll = a.state.FBCursor - vis + 1
	}
}

func (a *App) applyFileBrowserPath(chosenPath string) {
	if absPath, err := filepath.Abs(chosenPath); err == nil {
		chosenPath = absPath
	}
	a.state.ExportPath = chosenPath
	a.state.ExportPathCursor = len([]rune(chosenPath))
	a.state.ExportField = 1
	a.exportPathCustom = true
	a.state.Modal = ui.ModalNone
	a.setToast("저장 경로 선택됨: "+chosenPath, false)
}

func (a *App) activateFileBrowserEntry() {
	if a.state.FBCursor < 0 || a.state.FBCursor >= len(a.state.FBEntries) {
		return
	}
	ent := a.state.FBEntries[a.state.FBCursor]
	if ent.IsDir {
		a.loadFileBrowserDir(ent.Path)
		return
	}
	a.applyFileBrowserPath(ent.Path)
}

func (a *App) handleFileBrowserKey(ev *tcell.EventKey) {
	if input.IsCtrlKey(ev, 's') {
		a.applyFileBrowserPath(filepath.Join(a.state.FBDir, a.state.FBFileName))
		return
	}
	switch ev.Key() {
	case tcell.KeyEscape:
		a.state.Modal = ui.ModalNone
	case tcell.KeyUp:
		a.moveFileBrowserCursor(-1)
	case tcell.KeyDown:
		a.moveFileBrowserCursor(1)
	case tcell.KeyPgUp:
		a.moveFileBrowserCursor(-10)
	case tcell.KeyPgDn:
		a.moveFileBrowserCursor(10)
	case tcell.KeyHome:
		a.moveFileBrowserCursor(-99999)
	case tcell.KeyEnd:
		a.moveFileBrowserCursor(99999)
	case tcell.KeyLeft, tcell.KeyBackspace, tcell.KeyBackspace2:
		parent := filepath.Dir(a.state.FBDir)
		if parent != a.state.FBDir {
			a.loadFileBrowserDir(parent)
		}
	case tcell.KeyRight:
		if a.state.FBCursor >= 0 && a.state.FBCursor < len(a.state.FBEntries) && a.state.FBEntries[a.state.FBCursor].IsDir {
			a.loadFileBrowserDir(a.state.FBEntries[a.state.FBCursor].Path)
		}
	case tcell.KeyEnter:
		a.activateFileBrowserEntry()
	case tcell.KeyRune:
		for _, r := range input.NormalizeShortcutRunes(ev.Rune()) {
			switch r {
			case ' ':
				a.applyFileBrowserPath(filepath.Join(a.state.FBDir, a.state.FBFileName))
				return
			case 'j', 'J':
				a.moveFileBrowserCursor(1)
			case 'k', 'K':
				a.moveFileBrowserCursor(-1)
			case 's', 'S':
				a.applyFileBrowserPath(filepath.Join(a.state.FBDir, a.state.FBFileName))
				return
			case '.', 'h', 'H':
				a.state.FBShowHidden = !a.state.FBShowHidden
				a.loadFileBrowserDir(a.state.FBDir)
				return
			case '~':
				if home, err := os.UserHomeDir(); err == nil && home != "" {
					a.loadFileBrowserDir(home)
				}
				return
			case 'd', 'D':
				a.jumpToDefaultExportDir()
				return
			case 'q', 'Q':
				a.state.Modal = ui.ModalNone
				return
			}
		}
	}
}

func (a *App) handleFileBrowserMouse(ev *tcell.EventMouse, scrollLines int) {
	mx, my := ev.Position()
	btn := ev.Buttons()
	if btn&tcell.WheelUp != 0 {
		a.moveFileBrowserCursor(-scrollLines)
		return
	}
	if btn&tcell.WheelDown != 0 {
		a.moveFileBrowserCursor(scrollLines)
		return
	}
	if btn&tcell.Button1 == 0 {
		return
	}
	for _, b := range a.hitMap.FileBrowserButtons {
		if b.Rect.Contains(mx, my) {
			switch b.ID {
			case 1:
				a.applyFileBrowserPath(filepath.Join(a.state.FBDir, a.state.FBFileName))
			case 2:
				a.jumpToDefaultExportDir()
			case 3:
				a.state.FBShowHidden = !a.state.FBShowHidden
				a.loadFileBrowserDir(a.state.FBDir)
			case 4:
				a.state.Modal = ui.ModalNone
			}
			return
		}
	}
	for _, r := range a.hitMap.FileBrowserRows {
		if r.Rect.Contains(mx, my) {
			now := ev.When()
			if now.IsZero() {
				now = time.Now()
			}
			isDouble := a.fbClickReleased && a.lastFBClickID == r.ID && now.Sub(a.lastFBClickAt) <= doubleClickThreshold
			a.state.FBCursor = r.ID
			if isDouble {
				a.lastFBClickID = -1
				a.lastFBClickAt = time.Time{}
				a.fbClickReleased = false
				a.activateFileBrowserEntry()
			} else {
				a.lastFBClickID = r.ID
				a.lastFBClickAt = now
				a.fbClickReleased = false
			}
			return
		}
	}
}

func (a *App) jumpToDefaultExportDir() {
	defDir := a.defaultExportDir()
	if err := os.MkdirAll(defDir, 0o755); err != nil {
		a.setToast("기본 Export 디렉토리 생성 실패: "+err.Error(), true)
	}
	a.loadFileBrowserDir(resolveExistingDir(defDir))
}

func (a *App) switchTab(tab ui.TabID) {
	a.state.ActiveTab = tab
	a.state.FocusRight = false
	if tab == ui.TabHistory {
		a.reloadHistory()
	} else if tab == ui.TabExport {
		if !a.exportPathCustom || strings.TrimSpace(a.state.ExportPath) == "" {
			a.refreshDefaultExportPath()
		}
	}
}

func (a *App) rebuildFilteredFindings() {
	a.state.FilteredIndices = nil
	if a.state.Report == nil {
		return
	}
	q := strings.ToLower(strings.TrimSpace(a.state.SearchQuery))
	for i, f := range a.state.Report.Findings {
		if !matchesFilter(f.Status, a.state.Filter) {
			continue
		}
		if q != "" {
			hay := strings.ToLower(f.Advisory + " " + f.Package + " " + f.TitleFull + " " + strings.Join(f.CVEs, " "))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		a.state.FilteredIndices = append(a.state.FilteredIndices, i)
	}

	sort.Slice(a.state.FilteredIndices, func(i, j int) bool {
		fi := a.state.Report.Findings[a.state.FilteredIndices[i]]
		fj := a.state.Report.Findings[a.state.FilteredIndices[j]]
		switch a.state.Sort {
		case ui.SortSeverity:
			if advisory.SeverityRank(fi.Severity) != advisory.SeverityRank(fj.Severity) {
				return advisory.SeverityRank(fi.Severity) > advisory.SeverityRank(fj.Severity)
			}
			return fi.Advisory < fj.Advisory
		case ui.SortPackage:
			if fi.Package != fj.Package {
				return fi.Package < fj.Package
			}
			return fi.Advisory < fj.Advisory
		case ui.SortAdvisory:
			return fi.Advisory < fj.Advisory
		default:
			if statusOrder(fi.Status) != statusOrder(fj.Status) {
				return statusOrder(fi.Status) < statusOrder(fj.Status)
			}
			if advisory.SeverityRank(fi.Severity) != advisory.SeverityRank(fj.Severity) {
				return advisory.SeverityRank(fi.Severity) > advisory.SeverityRank(fj.Severity)
			}
			return fi.Advisory < fj.Advisory
		}
	})

	if a.state.FindingCursor >= len(a.state.FilteredIndices) {
		a.state.FindingCursor = maxInt(0, len(a.state.FilteredIndices)-1)
	}
}

func (a *App) rebuildFilteredPackages() {
	q := strings.ToLower(strings.TrimSpace(a.state.SearchQuery))
	if q == "" {
		a.filteredPkgs = a.allPackages
	} else {
		a.filteredPkgs = nil
		for _, p := range a.allPackages {
			if strings.Contains(strings.ToLower(p.Name+" "+p.Version), q) {
				a.filteredPkgs = append(a.filteredPkgs, p)
			}
		}
	}
	a.state.Packages = a.filteredPkgs
	if a.state.PkgCursor >= len(a.state.Packages) {
		a.state.PkgCursor = maxInt(0, len(a.state.Packages)-1)
	}
}

func matchesFilter(st advisory.FindingStatus, fm ui.FilterMode) bool {
	switch fm {
	case ui.FilterAction:
		return st == advisory.StatusActionRequired
	case ui.FilterPending:
		return st == advisory.StatusPendingVendor
	case ui.FilterResolved:
		return st == advisory.StatusResolved
	case ui.FilterWaived:
		return st == advisory.StatusWaived
	case ui.FilterNotAffected:
		return st == advisory.StatusNotAffected
	case ui.FilterCheck:
		return st == advisory.StatusCheckRequired
	default:
		return true
	}
}

func statusOrder(st advisory.FindingStatus) int {
	switch st {
	case advisory.StatusActionRequired:
		return 0
	case advisory.StatusPendingVendor:
		return 1
	case advisory.StatusCheckRequired:
		return 2
	case advisory.StatusWaived:
		return 3
	case advisory.StatusResolved:
		return 4
	default:
		return 5
	}
}

func trimLastRune(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return ""
	}
	return string(r[:len(r)-1])
}

func splitSimpleTokens(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '|'
	})
	seen := make(map[string]struct{}, len(fields))
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, dup := seen[f]; !dup {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	return out
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
