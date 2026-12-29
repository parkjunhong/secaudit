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
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/changelog"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/input"
	"github.com/parkjunhong/secaudit/src/internal/report"
	"github.com/parkjunhong/secaudit/src/internal/schedule"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/ui"
	"github.com/parkjunhong/ssh-clip-bridge/src/clipbridge"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.29.2"

const (
	issuesURL            = "https://github.com/parkjunhong/secaudit/issues"
	doubleClickThreshold = 450 * time.Millisecond

	// splitSaveDelay는 키보드 패널 폭 조절 후 설정 파일을 저장하기까지의 지연(디바운스)입니다.
	splitSaveDelay = 700 * time.Millisecond
	// maxEventBatch는 한 번의 다시 그리기 전에 모아서 처리할 대기 이벤트의 최대 개수입니다.
	maxEventBatch = 256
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
	BridgePort       *int
	BridgeSocket     string
	AgentConfigPath  string
	ScheduleManager  *schedule.Manager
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
	x11Clip              *clipbridge.X11Owner
	oscOut               io.Writer
	bridgePortOverride   *int
	bridgeSocketOverride string
	agentConfigPath      string
	schedMgr             *schedule.Manager
	blinkTicks           int
	draggingSplit        bool
	dragGrabDX           int // 드래그 시작 시 마우스와 경계선 사이의 열 오프셋 (-1..1)
	selectingPanel       bool
	selectMoved          bool
	selectClickX         int
	selectClickY         int
	prevToast            string
	prevToastErr         bool
	lastSplitClickAt     time.Time
	splitClickReleased   bool
	tabRatios            map[ui.TabID]float64 // 탭별 좌측 패널 폭 비율
	ratioDirty           map[ui.TabID]bool    // 아직 설정 파일에 저장되지 않은 탭
	splitSaveAt          time.Time            // 지연 저장 마감 시각 (zero=예약 없음)
	tabFocus             map[ui.TabID]bool    // 탭별 우측 패널 포커스 기억
	tabMaximized         map[ui.TabID]bool    // 탭별 최대화 상태 기억
	pointer              *ui.PointerShaper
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
		x11Clip:              clipbridge.NewX11Owner(),
		bridgePortOverride:   opts.BridgePort,
		bridgeSocketOverride: opts.BridgeSocket,
		agentConfigPath:      opts.AgentConfigPath,
		schedMgr:             opts.ScheduleManager,
		lastHistoryClickID:   -1,
		historyClickReleased: true,
		lastFBClickID:        -1,
		fbClickReleased:      true,
		splitClickReleased:   true,
		tabRatios:            make(map[ui.TabID]float64),
		ratioDirty:           make(map[ui.TabID]bool),
		tabFocus:             make(map[ui.TabID]bool),
		tabMaximized:         make(map[ui.TabID]bool),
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
			SplitRatio:      cfg.SplitRatioFor(config.SplitKeyFindings),
			CursorBlinkOn:   true,
			Now:             time.Now(),
			Report:          opts.InitialReport,
			ExportFormats:   exportFormats,
			ExportFormatIdx: fmtIdx,
			ConfigCopy:      cfg,
		},
	}

	for _, tab := range splitTabs {
		a.tabRatios[tab] = cfg.SplitRatioFor(splitKey(tab))
	}
	a.state.SplitRatio = a.tabRatios[a.state.ActiveTab]

	a.reloadHistory()
	a.rebuildFilteredFindings()
	a.refreshDefaultExportPath()
	a.refreshScheduleSummary(context.Background())
	return a, nil
}

// splitTabs는 좌·우 분할 패널을 가진 탭 목록입니다.
var splitTabs = []ui.TabID{ui.TabFindings, ui.TabPackages, ui.TabHistory}

func isSplitTab(tab ui.TabID) bool {
	return tab == ui.TabFindings || tab == ui.TabPackages || tab == ui.TabHistory
}

// splitKey는 탭에 대응하는 config.split_ratios 키를 반환합니다 (분할 탭이 아니면 "").
func splitKey(tab ui.TabID) string {
	switch tab {
	case ui.TabFindings:
		return config.SplitKeyFindings
	case ui.TabPackages:
		return config.SplitKeyPackages
	case ui.TabHistory:
		return config.SplitKeyHistory
	default:
		return ""
	}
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

	// 종료 시: 남은 패널 폭 저장 → 마우스 커서 모양 복원 (Fini보다 먼저 실행되도록 Fini 이후에 등록)
	a.initPointer()
	defer a.flushSplitSave()
	defer a.pointer.Reset()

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
			needDraw := a.flushSplitSaveIfDue(a.state.Now)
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
			quit, dirty := a.handleEventBatch(ctx, ev, eventCh)
			if quit {
				return nil
			}
			if dirty {
				a.draw()
			}
		}
	}
}

// initPointer는 터미널 TTY로 OSC 22(마우스 커서 모양)를 보낼 PointerShaper를 준비합니다.
// pointer_shape=auto이고 지원이 기대되는 환경(tmux·screen·리눅스 콘솔 제외)에서만 활성화됩니다.
func (a *App) initPointer() {
	var w io.Writer
	if tty, ok := a.screen.Tty(); ok && tty != nil {
		w = tty
	}
	enabled := ui.PointerSupportedByEnv(a.cfgMgr.Get().PointerShape, os.Getenv)
	a.pointer = ui.NewPointerShaper(w, enabled)
}

// syncPointer는 경계선 위·드래그 중이면 좌우 화살표(↔) 커서로, 아니면 기본 커서로 맞춥니다.
// PointerShaper가 상태가 바뀔 때만 전송하므로 매 프레임 호출해도 부담이 없습니다.
func (a *App) syncPointer() {
	shape := ui.PointerShapeDefault
	if a.state.Modal == ui.ModalNone && (a.state.HoverSplit || a.draggingSplit) {
		shape = ui.PointerShapeResizeEW
	}
	a.pointer.Set(shape)
}

// handleEventBatch는 첫 이벤트와 이미 대기 중인 이벤트(최대 maxEventBatch개)를 모아 처리하고,
// 화면 변화가 있을 때만 dirty=true를 반환해 다시 그리기를 한 번으로 줄입니다.
func (a *App) handleEventBatch(ctx context.Context, first tcell.Event, ch <-chan tcell.Event) (quit, dirty bool) {
	q, d := a.processEvent(ctx, first)
	if q {
		return true, d
	}
	dirty = d
	for i := 1; i < maxEventBatch; i++ {
		select {
		case ev := <-ch:
			q, d = a.processEvent(ctx, ev)
			dirty = dirty || d
			if q {
				return true, dirty
			}
		default:
			return false, dirty
		}
	}
	return false, dirty
}

// processEvent는 이벤트 1개를 처리합니다. 마우스 이동처럼 화면이 바뀌지 않는 이벤트는 dirty=false입니다.
func (a *App) processEvent(ctx context.Context, ev tcell.Event) (quit, dirty bool) {
	if mev, ok := ev.(*tcell.EventMouse); ok {
		return false, a.handleMouse(ctx, mev)
	}
	return a.handleEvent(ctx, ev), true
}

func (a *App) draw() {
	a.hitMap = ui.Render(a.screen, a.state)
	a.syncPointer()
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
	if a.state.Modal == ui.ModalSchedule && a.state.ScheduleModal != nil && a.state.ScheduleModal.Field >= 0 && a.state.ScheduleModal.Field <= 5 {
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
	a.switchTab(ui.TabFindings)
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
	case "schedule_ping":
		a.state.Busy = false
		a.state.BusyMessage = ""
		if a.state.ScheduleModal != nil {
			if msg.err != nil {
				a.state.ScheduleModal.StatusMsg = "✗ Ping 실패: " + msg.err.Error()
				a.state.ScheduleModal.StatusIsErr = true
			} else {
				a.state.ScheduleModal.StatusMsg = msg.clText
				a.state.ScheduleModal.StatusIsErr = false
			}
		}
		if msg.err != nil {
			a.setToast("rec-api Ping 실패: "+msg.err.Error(), true)
		} else {
			a.setToast(msg.clText, false)
		}
	case "schedule_flush", "schedule_push_current":
		a.state.Busy = false
		a.state.BusyMessage = ""
		a.refreshScheduleSummary(context.Background())
		if a.state.ScheduleModal != nil {
			a.state.ScheduleModal.OutboxPending = a.state.OutboxPending
			if msg.err != nil {
				a.state.ScheduleModal.StatusMsg = "✗ 전송 실패: " + msg.err.Error()
				a.state.ScheduleModal.StatusIsErr = true
			} else {
				a.state.ScheduleModal.StatusMsg = "✓ " + msg.clText
				a.state.ScheduleModal.StatusIsErr = false
			}
		}
		if msg.err != nil {
			a.setToast("rec-api 전송 실패: "+msg.err.Error(), true)
		} else {
			a.setToast(msg.clText, false)
		}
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
		a.switchTab(ui.TabFindings)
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

// handleMouse는 마우스 이벤트를 처리하고, 화면을 다시 그려야 하는지 반환합니다.
// 버튼이 눌리지 않은 단순 이동은 호버 상태(경계선·탭)가 바뀐 경우에만 true입니다.
// 드래그 중 비율이 그대로인 이동도 false라서, 연속 이동 이벤트에 대한 불필요한 재렌더링을 피합니다.
func (a *App) handleMouse(ctx context.Context, ev *tcell.EventMouse) bool {
	mx, my := ev.Position()
	btn := ev.Buttons()
	wasDragging := a.draggingSplit
	wasSelecting := a.selectingPanel
	var prevEndX, prevEndY int
	if a.state.PanelSelection != nil {
		prevEndX, prevEndY = a.state.PanelSelection.EndX, a.state.PanelSelection.EndY
	}
	prevMenuSel := -1
	if a.state.Modal == ui.ModalSelection && a.state.SelectionMenu != nil {
		prevMenuSel = a.state.SelectionMenu.Selected
	}
	ratioBefore := a.state.SplitRatio

	a.handleMouseButtons(ctx, ev)
	hoverChanged := a.updateHover(mx, my)

	if btn == tcell.ButtonNone && !wasDragging && !wasSelecting {
		if a.state.Modal == ui.ModalSelection && a.state.SelectionMenu != nil && a.state.SelectionMenu.Selected != prevMenuSel {
			return true
		}
		return hoverChanged
	}
	if wasSelecting && a.selectingPanel && btn&tcell.Button1 != 0 && a.state.PanelSelection != nil {
		if a.state.PanelSelection.EndX == prevEndX && a.state.PanelSelection.EndY == prevEndY {
			return hoverChanged
		}
		return true
	}
	if wasDragging && a.draggingSplit && btn&tcell.Button1 != 0 && a.state.SplitRatio == ratioBefore {
		return hoverChanged
	}
	return true
}

// splitBorderHit은 좌표가 패널 경계선(양옆 한 칸 포함) 위인지 판정합니다.
func (a *App) splitBorderHit(mx, my int) bool {
	hm := a.hitMap
	return hm.SplitBorderX >= 0 &&
		my >= hm.SplitArea.Y && my < hm.SplitArea.Y+hm.SplitArea.H &&
		mx >= hm.SplitBorderX-1 && mx <= hm.SplitBorderX+1
}

// updateHover는 마우스가 올라간 경계선·탭을 갱신하고 변경 여부를 반환합니다.
// 모달이 열려 있거나 드래그 중에는 호버를 표시하지 않습니다.
func (a *App) updateHover(mx, my int) bool {
	hoverSplit, hoverTab := false, 0
	if a.state.Modal == ui.ModalNone && !a.draggingSplit && !a.selectingPanel {
		hoverSplit = a.splitBorderHit(mx, my)
		for _, tr := range a.hitMap.Tabs {
			if tr.Rect.Contains(mx, my) {
				hoverTab = tr.ID + 1
				break
			}
		}
	}
	changed := hoverSplit != a.state.HoverSplit || hoverTab != a.state.HoverTab
	a.state.HoverSplit, a.state.HoverTab = hoverSplit, hoverTab
	return changed
}

func (a *App) handleMouseButtons(ctx context.Context, ev *tcell.EventMouse) {
	mx, my := ev.Position()
	btn := ev.Buttons()
	scrollLines := a.cfgMgr.Get().MouseScrollLines

	if btn&tcell.Button1 == 0 {
		a.historyClickReleased = true
		a.fbClickReleased = true
		a.splitClickReleased = true
	}

	if a.state.Modal == ui.ModalSelection {
		a.handleSelectionMenuMouse(ev)
		return
	}
	if a.state.Modal == ui.ModalFileBrowser {
		a.handleFileBrowserMouse(ev, scrollLines)
		return
	}
	if a.state.Modal == ui.ModalSchedule {
		a.handleScheduleModalMouse(ctx, ev)
		return
	}
	if a.state.Modal != ui.ModalNone {
		return
	}

	// 패널 내부 영역 한정 Ctrl+좌클릭 텍스트 선택 드래그 진행 / 종료 처리
	if a.selectingPanel {
		if btn&tcell.Button1 != 0 && a.state.PanelSelection != nil {
			sel := a.state.PanelSelection
			cx, cy := clampPointToRect(sel.InnerRect, mx, my)
			sel.EndX = cx
			sel.EndY = cy
			if mx != a.selectClickX || my != a.selectClickY {
				a.selectMoved = true
			}
			return
		}
		a.finishPanelSelection(mx, my)
		return
	}

	// 좌우 패널 경계선 드래그 진행 / 종료 처리
	if a.draggingSplit {
		if btn&tcell.Button1 != 0 && a.hitMap.SplitArea.W > 0 {
			// 잡은 위치(dragGrabDX)를 유지해 경계선이 마우스 쪽으로 튀지 않게 합니다.
			// +0.5는 calcSplitWidths의 int() 내림이 정확히 목표 열에 닿도록 하는 보정입니다.
			border := mx - a.dragGrabDX
			ratio := (float64(border-a.hitMap.SplitArea.X) + 0.5) / float64(a.hitMap.SplitArea.W)
			a.setSplitRatio(ratio)
			return
		}
		a.draggingSplit = false
		a.state.DraggingSplit = false
		a.flushSplitSave() // 드래그를 끝내면 바로 저장
		a.setToast(fmt.Sprintf("패널 폭 비율 조정됨: 좌측 %d%% / 우측 %d%%", a.splitPct(), 100-a.splitPct()), false)
		return
	}

	if btn&tcell.WheelUp != 0 {
		if a.hitMap.TabBar.Contains(mx, my) {
			a.cycleTab(-1)
			return
		}
		a.handleWheel(mx, my, -scrollLines)
		return
	}
	if btn&tcell.WheelDown != 0 {
		if a.hitMap.TabBar.Contains(mx, my) {
			a.cycleTab(1)
			return
		}
		a.handleWheel(mx, my, scrollLines)
		return
	}
	if btn&tcell.Button1 == 0 {
		return
	}

	// Ctrl+좌클릭: 분리된 패널 내부 영역 한정 텍스트 선택 드래그 시작
	if (ev.Modifiers()&tcell.ModCtrl) != 0 && !a.draggingSplit {
		if inner, label, ok := a.findSelectablePanel(mx, my); ok {
			a.selectingPanel = true
			a.selectMoved = false
			a.selectClickX, a.selectClickY = mx, my
			a.state.HoverSplit = false
			a.state.PanelSelection = &ui.PanelSelectionOverlay{
				InnerRect:  inner,
				PanelLabel: label,
				StartX:     mx,
				StartY:     my,
				EndX:       mx,
				EndY:       my,
			}
			a.prevToast, a.prevToastErr = a.state.Toast, a.state.ToastIsError
			a.setToast(fmt.Sprintf("[텍스트 선택] %s 영역 드래그 중 — 놓으면 선택 메뉴", label), false)
			return
		}
	}

	// 경계선 클릭 시 드래그 시작, 더블클릭 시 기본 비율 복원 ([1] Findings, [2] Packages, [4] History & Diff)
	if a.splitBorderHit(mx, my) {
		now := ev.When()
		if now.IsZero() {
			now = time.Now()
		}
		isDouble := a.splitClickReleased && !a.lastSplitClickAt.IsZero() && now.Sub(a.lastSplitClickAt) <= doubleClickThreshold
		a.splitClickReleased = false
		if isDouble {
			a.lastSplitClickAt = time.Time{}
			a.resetSplitRatio()
			return
		}
		a.lastSplitClickAt = now
		a.draggingSplit = true
		a.state.DraggingSplit = true
		a.state.HoverSplit = false
		a.dragGrabDX = clampInt(mx-a.hitMap.SplitBorderX, -1, 1)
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
		return a.handleModalKey(ctx, ev)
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
				if a.handleModalKey(ctx, tcell.NewEventKey(tcell.KeyRune, kr.NormalizedRune, tcell.ModNone)) {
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
		} else if a.state.Maximized {
			a.state.Maximized = false
			a.state.HoverSplit = false
		} else {
			a.state.FocusRight = false
		}
	case input.ActionResizeLeft:
		a.adjustSplitRatio(-0.03)
	case input.ActionResizeRight:
		a.adjustSplitRatio(0.03)
	case input.ActionResetSplit:
		a.resetSplitRatio()
	case input.ActionToggleMaximize:
		a.toggleMaximize()
	case input.ActionTabNext:
		a.cycleTab(1)
	case input.ActionTabPrev:
		a.cycleTab(-1)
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
	case input.ActionTab6:
		a.switchTab(ui.TabCompliance)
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
			a.state.Filter = (a.state.Filter + 1) % 8
			a.state.FindingCursor = 0
			a.state.FindingScroll = 0
			a.state.DetailScroll = 0
			a.rebuildFilteredFindings()
		}
	case input.ActionSortCycle:
		if a.state.ActiveTab == ui.TabFindings {
			a.state.Sort = (a.state.Sort + 1) % 5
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
		a.flushSplitSave() // 대기 중인 패널 폭 저장을 먼저 반영해 설정 사본이 최신이 되도록 함
		a.state.ConfigCopy = a.cfgMgr.Get()
		a.state.SettingsField = 0
		a.state.Modal = ui.ModalSettings
	case input.ActionSchedule:
		a.openScheduleModal(ctx)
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

func (a *App) handleModalKey(ctx context.Context, ev *tcell.EventKey) bool {
	switch a.state.Modal {
	case ui.ModalSchedule:
		a.handleScheduleModalKey(ctx, ev)
		return false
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
					if a.copyText("Issues URL", issuesURL) {
						a.state.Modal = ui.ModalNone
					}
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
			a.flushSplitSave()
			cfg := a.state.ConfigCopy
			// 모달에서 편집하지 않는 항목(패널 폭 비율·커서 모양)은 현재 값을 유지해, 모달을 연 뒤 바뀐 값이 되돌아가지 않게 합니다.
			cur := a.cfgMgr.Get()
			cfg.SplitRatio, cfg.SplitRatios, cfg.PointerShape = cur.SplitRatio, cur.SplitRatios, cur.PointerShape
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
	case ui.ModalCopy:
		if ev.Key() == tcell.KeyEscape || ev.Key() == tcell.KeyEnter {
			a.closeCopyModal()
			return false
		}
		if ev.Key() == tcell.KeyRune {
			for _, r := range input.NormalizeShortcutRunes(ev.Rune()) {
				if r == 'q' || r == 'Q' {
					a.closeCopyModal()
					return false
				}
			}
		}
		return false

	case ui.ModalSelection:
		a.handleSelectionMenuKey(ev)
		return false
	}
	return false
}

func (a *App) findSelectablePanel(mx, my int) (ui.PanelRect, string, bool) {
	hm := a.hitMap
	check := func(outer ui.PanelRect, label string) (ui.PanelRect, string, bool) {
		inner := ui.PanelContentInnerRect(outer)
		if inner.Contains(mx, my) {
			return inner, label, true
		}
		return ui.PanelRect{}, "", false
	}
	switch a.state.ActiveTab {
	case ui.TabFindings:
		if inner, label, ok := check(hm.LeftPane, "취약점 목록"); ok {
			return inner, label, true
		}
		if inner, label, ok := check(hm.RightPane, "상세 분석"); ok {
			return inner, label, true
		}
	case ui.TabPackages:
		if inner, label, ok := check(hm.LeftPane, "패키지 목록"); ok {
			return inner, label, true
		}
		if inner, label, ok := check(hm.RightPane, "체인지로그"); ok {
			return inner, label, true
		}
	case ui.TabHistory:
		if inner, label, ok := check(hm.LeftPane, "감사 이력"); ok {
			return inner, label, true
		}
		if inner, label, ok := check(hm.RightPane, "Diff 비교"); ok {
			return inner, label, true
		}
	case ui.TabCompliance:
		if inner, label, ok := check(hm.CompliancePane, "컴플라이언스"); ok {
			return inner, label, true
		}
	}
	return ui.PanelRect{}, "", false
}

func (a *App) finishPanelSelection(releaseX, releaseY int) {
	sel := a.state.PanelSelection
	moved := a.selectMoved
	a.selectingPanel = false
	a.selectMoved = false
	if !moved || sel == nil {
		a.state.PanelSelection = nil
		a.state.Toast, a.state.ToastIsError = a.prevToast, a.prevToastErr
		return
	}
	txt := ui.ExtractScreenSelection(a.screen, sel.InnerRect, sel.StartX, sel.StartY, sel.EndX, sel.EndY)
	if strings.TrimSpace(txt) == "" {
		a.state.PanelSelection = nil
		a.setToast("선택된 텍스트가 비어 있습니다.", true)
		return
	}
	a.state.SelectionMenu = &ui.SelectionMenuState{
		Summary:  ui.SelectionSummary(txt),
		Text:     txt,
		Label:    sel.PanelLabel,
		AnchorX:  releaseX,
		AnchorY:  releaseY,
		Selected: 0,
	}
	a.state.Modal = ui.ModalSelection
	a.state.Toast, a.state.ToastIsError = a.prevToast, a.prevToastErr
}

func (a *App) handleSelectionMenuKey(ev *tcell.EventKey) {
	menu := a.state.SelectionMenu
	if menu == nil {
		a.closeSelectionMenu()
		return
	}
	switch ev.Key() {
	case tcell.KeyEscape:
		a.closeSelectionMenu()
	case tcell.KeyUp, tcell.KeyDown, tcell.KeyTab:
		menu.Selected = (menu.Selected + 1) % 2
	case tcell.KeyEnter:
		if menu.Selected == 0 {
			a.confirmSelectionCopy()
		} else {
			a.closeSelectionMenu()
		}
	case tcell.KeyRune:
		for _, r := range input.NormalizeShortcutRunes(ev.Rune()) {
			switch r {
			case ' ':
				if menu.Selected == 0 {
					a.confirmSelectionCopy()
				} else {
					a.closeSelectionMenu()
				}
				return
			case 'y', 'Y', 'c', 'C':
				a.confirmSelectionCopy()
				return
			case 'j', 'J', 'k', 'K':
				menu.Selected = (menu.Selected + 1) % 2
				return
			case 'q', 'Q':
				a.closeSelectionMenu()
				return
			}
		}
	}
}

func (a *App) handleSelectionMenuMouse(ev *tcell.EventMouse) {
	menu := a.state.SelectionMenu
	if menu == nil {
		a.closeSelectionMenu()
		return
	}
	mx, my := ev.Position()
	btn := ev.Buttons()
	if btn&tcell.WheelUp != 0 || btn&tcell.WheelDown != 0 {
		menu.Selected = (menu.Selected + 1) % 2
		return
	}
	if btn == tcell.ButtonNone {
		for _, row := range a.hitMap.SelectionMenuRows {
			if row.Rect.Contains(mx, my) {
				menu.Selected = row.ID
				break
			}
		}
		return
	}
	if btn&tcell.Button1 == 0 {
		return
	}
	for _, row := range a.hitMap.SelectionMenuRows {
		if row.Rect.Contains(mx, my) {
			if row.ID == 0 {
				a.confirmSelectionCopy()
			} else {
				a.closeSelectionMenu()
			}
			return
		}
	}
	if !a.hitMap.SelectionMenuRect.Contains(mx, my) {
		a.closeSelectionMenu()
	}
}

func (a *App) confirmSelectionCopy() {
	menu := a.state.SelectionMenu
	a.closeSelectionMenu()
	if menu == nil || strings.TrimSpace(menu.Text) == "" {
		return
	}
	a.copyText(menu.Label, menu.Text)
}

func (a *App) closeSelectionMenu() {
	a.state.Modal = ui.ModalNone
	a.state.PanelSelection = nil
	a.state.SelectionMenu = nil
}

func clampPointToRect(r ui.PanelRect, x, y int) (int, int) {
	if r.W <= 0 || r.H <= 0 {
		return x, y
	}
	if x < r.X {
		x = r.X
	} else if x >= r.X+r.W {
		x = r.X + r.W - 1
	}
	if y < r.Y {
		y = r.Y
	} else if y >= r.Y+r.H {
		y = r.Y + r.H - 1
	}
	return x, y
}

func (a *App) closeCopyModal() {
	a.state.Modal = ui.ModalNone
	a.state.CopyModalTitle = ""
	a.state.CopyModalText = ""
	a.state.CopyModalHint = ""
	a.screen.EnableMouse()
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
	if !isSplitTab(a.state.ActiveTab) {
		return
	}
	if a.state.Maximized || a.hitMap.SplitBorderX < 0 {
		a.setToast("최대화·단일 패널 상태에서는 폭을 조절할 수 없습니다 ([z]로 복원)", true)
		return
	}
	a.setSplitRatio(a.state.SplitRatio + delta)
	a.scheduleSplitSave()
	a.setToast(fmt.Sprintf("패널 폭 비율: 좌 %d%% │ 우 %d%%", a.ratioPct(), 100-a.ratioPct()), false)
}

// setSplitRatio는 현재 탭의 좌측 패널 폭 비율을 허용 범위로 보정해 반영하고 저장 대상으로 표시합니다.
// 설정 파일에는 쓰지 않으며, 저장은 scheduleSplitSave(지연) 또는 flushSplitSave(즉시)가 담당합니다.
func (a *App) setSplitRatio(ratio float64) {
	if ratio < config.MinSplitRatio {
		ratio = config.MinSplitRatio
	}
	if ratio > config.MaxSplitRatio {
		ratio = config.MaxSplitRatio
	}
	a.state.SplitRatio = ratio
	if tab := a.state.ActiveTab; isSplitTab(tab) {
		a.tabRatios[tab] = ratio
		a.ratioDirty[tab] = true
	}
}

// resetSplitRatio는 현재 탭의 패널 폭을 기본값(45%)으로 되돌리고 바로 저장합니다.
func (a *App) resetSplitRatio() {
	if !isSplitTab(a.state.ActiveTab) {
		return
	}
	def := config.DefaultSplitRatio // 상수식 반올림 불가를 피하려고 변수로 받음
	a.setSplitRatio(def)
	a.flushSplitSave()
	a.setToast(fmt.Sprintf("패널 폭을 기본값(%d%%)으로 되돌렸습니다", int(def*100+0.5)), false)
}

// scheduleSplitSave는 마지막 입력 후 splitSaveDelay가 지나면 저장되도록 예약합니다 (디바운스).
func (a *App) scheduleSplitSave() {
	a.splitSaveAt = time.Now().Add(splitSaveDelay)
}

// flushSplitSaveIfDue는 예약된 저장 시각이 지났으면 저장하고 true(화면 갱신 필요)를 반환합니다.
func (a *App) flushSplitSaveIfDue(now time.Time) bool {
	if a.splitSaveAt.IsZero() || now.Before(a.splitSaveAt) {
		return false
	}
	return a.flushSplitSave()
}

// flushSplitSave는 저장되지 않은 탭별 패널 폭 비율을 config.json의 split_ratios에 즉시 저장합니다.
// 저장에 실패하면 오류 토스트를 띄우고 true를 반환합니다.
func (a *App) flushSplitSave() (toasted bool) {
	a.splitSaveAt = time.Time{}
	if len(a.ratioDirty) == 0 {
		return false
	}
	ratios := make(map[string]float64, len(a.ratioDirty))
	for tab := range a.ratioDirty {
		ratios[splitKey(tab)] = a.tabRatios[tab]
	}
	a.ratioDirty = make(map[ui.TabID]bool)
	a.cfgMgr.Update(func(c *config.Config) {
		if c.SplitRatios == nil {
			c.SplitRatios = make(map[string]float64, len(ratios))
		}
		for k, v := range ratios {
			c.SplitRatios[k] = v
		}
	})
	if err := a.cfgMgr.Save(); err != nil {
		a.setToast(fmt.Sprintf("패널 폭 설정 저장 실패: %v", err), true)
		return true
	}
	return false
}

// ratioPct는 현재 설정 비율(%)을, splitPct는 마지막 렌더링에서 실제로 적용된 좌측 폭(%)을 반환합니다.
func (a *App) ratioPct() int { return int(a.state.SplitRatio*100 + 0.5) }

func (a *App) splitPct() int {
	hm := a.hitMap
	if hm.SplitBorderX < 0 || hm.SplitArea.W <= 0 {
		return a.ratioPct()
	}
	return int(float64(hm.SplitBorderX-hm.SplitArea.X)*100/float64(hm.SplitArea.W) + 0.5)
}

// toggleMaximize는 포커스된 패널을 전체 폭으로 펼치거나 되돌립니다 ([1] [2] [4] 탭).
func (a *App) toggleMaximize() {
	if !isSplitTab(a.state.ActiveTab) {
		a.setToast("패널 최대화는 [1] [2] [4] 탭에서 사용할 수 있습니다.", true)
		return
	}
	a.state.Maximized = !a.state.Maximized
	a.state.HoverSplit = false
	if a.state.Maximized {
		side := "좌측 목록"
		if a.state.FocusRight {
			side = "우측 상세"
		}
		a.setToast(fmt.Sprintf("%s 패널 최대화 — [z]/[Esc] 복원, [Tab] 좌우 전환", side), false)
	} else {
		a.setToast("패널 최대화를 해제했습니다.", false)
	}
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
	a.switchTab(ui.TabFindings)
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

	a.copyText(label, text)
}

func (a *App) bridgeOptions() clipbridge.BridgeOptions {
	cfg := a.cfgMgr.Get()
	port := cfg.ClipboardBridgePort
	if a.bridgePortOverride != nil {
		port = *a.bridgePortOverride
	}
	sock := cfg.ClipboardBridgeSocket
	if strings.TrimSpace(a.bridgeSocketOverride) != "" {
		sock = config.ExpandPath(a.bridgeSocketOverride)
	}
	return clipbridge.BridgeOptions{
		Port:       port,
		SocketPath: sock,
	}
}

// copyText는 로컬 도구(CLIPBOARD+PRIMARY) -> X11 -> 공용 ssh-clip-bridge -> OSC 52 순으로 복사를 시도합니다.
// 클립보드 반영이 확정되었거나 실패하여 별도 복사 모달을 열지 않은 경우 true를 반환합니다.
func (a *App) copyText(label, text string) bool {
	opts := clipbridge.DefaultCopyOptions()
	opts.Bridge = a.bridgeOptions()
	opts.X11Owner = a.x11Clip
	opts.SetScreenClip = a.screen.SetClipboard
	if a.oscOut != nil {
		opts.OSC52Writer = a.oscOut
	} else {
		opts.OSC52Writer = os.Stdout
	}

	res, err := clipbridge.Copy(context.Background(), text, opts)
	if err != nil && res.BridgeErr == nil && res.SetupHint == "" {
		a.setToast("클립보드 복사 실패: "+err.Error(), true)
		return true
	}
	preview := ui.TruncateDisplay(ui.SanitizeText(text), 44, "…")
	if res.Verified {
		a.setToast(fmt.Sprintf("%s 복사 완료 (%s): %s", label, res.Method, preview), false)
		return true
	}

	// 최선책(ssh-clip-bridge)에 오류가 발생한 경우에만 공용 브릿지 설치·구성 안내를 표시하고,
	// 차선책(OSC52 전송 + 마우스 캡처 해제 터미널 드래그 복사 팝업)을 함께 제공합니다.
	setupHint := strings.TrimSpace(res.SetupHint)
	if setupHint == "" {
		setupHint = clipbridge.SetupHintMessage()
	}
	var hintLines []string
	if res.BridgeErr != nil {
		hintLines = append(hintLines, fmt.Sprintf("⚠ SSH 브릿지 오류(%v) -> 차선책(OSC52 전송 + 드래그 복사)으로 전환되었습니다.", res.BridgeErr))
		hintLines = append(hintLines, setupHint)
	} else if res.VTEWarning {
		hintLines = append(hintLines, "ℹ VTE 터미널(Terminator 등)은 OSC52를 지원하지 않습니다. 아래 텍스트를 드래그해 Ctrl+Shift+C로 복사하세요.")
		hintLines = append(hintLines, setupHint)
	} else {
		hintLines = append(hintLines, "ℹ OSC52 시퀀스를 전송했습니다. 미지원 터미널에서는 아래 텍스트를 드래그해 복사하세요.")
		hintLines = append(hintLines, setupHint)
	}
	a.state.CopyModalTitle = label + " 복사"
	a.state.CopyModalText = text
	a.state.CopyModalHint = strings.Join(hintLines, "\n")
	a.state.Modal = ui.ModalCopy
	a.screen.DisableMouse()
	a.setToast(fmt.Sprintf("%s SSH 브릿지 실패 -> OSC52/터미널 복사 폴백 열림", label), false)
	return false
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

// cycleTab은 탭을 이전(-1)·다음(+1)으로 순환 이동합니다 (양 끝에서 반대편으로 이어짐).
func (a *App) cycleTab(delta int) {
	const tabCount = 6
	next := (int(a.state.ActiveTab) + delta%tabCount + tabCount) % tabCount
	a.switchTab(ui.TabID(next))
}

// switchTab은 활성 탭을 바꾸되, 떠나는 탭의 포커스·최대화·폭 비율을 기억하고
// 들어가는 탭에서는 기억해 둔 값을 복원합니다 (기본값: 좌측 포커스, 최대화 해제).
func (a *App) switchTab(tab ui.TabID) {
	prev := a.state.ActiveTab
	a.tabFocus[prev] = a.state.FocusRight
	a.tabMaximized[prev] = a.state.Maximized
	if isSplitTab(prev) {
		a.tabRatios[prev] = a.state.SplitRatio
	}

	a.state.ActiveTab = tab
	a.state.FocusRight = a.tabFocus[tab]
	a.state.Maximized = a.tabMaximized[tab]
	if r, ok := a.tabRatios[tab]; ok {
		a.state.SplitRatio = r
	}
	a.state.HoverSplit = false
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
		if !matchesFilter(f, a.state.Filter) {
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
		case ui.SortRiskScore:
			si, sj := 0.0, 0.0
			if fi.Risk != nil {
				si = fi.Risk.EffectiveScore
			}
			if fj.Risk != nil {
				sj = fj.Risk.EffectiveScore
			}
			if si != sj {
				return si > sj
			}
			return fi.Advisory < fj.Advisory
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

func matchesFilter(f audit.Finding, fm ui.FilterMode) bool {
	st := f.Status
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
	case ui.FilterKEV:
		return f.Risk != nil && f.Risk.KEV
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
