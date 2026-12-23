// =======================================
// @author : parkjunhong77@gmail.com
// @title : 패널 폭 조절·탭 순환·탭별 상태 기억·최대화·OSC 22 연동 통합 테스트
// @license : Apache License 2.0
// @since : 2026-12-18
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/ui"
)

// newSplitTestApp은 시뮬레이션 화면(w x h)과 임시 설정 파일로 App을 만듭니다.
// preConfig가 비어 있지 않으면 NewApp 이전에 config.json 내용으로 기록합니다.
func newSplitTestApp(t *testing.T, w, h int, preConfig string) (*App, tcell.SimulationScreen, string) {
	t.Helper()
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init: %v", err)
	}
	t.Cleanup(sim.Fini)
	sim.SetSize(w, h)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if preConfig != "" {
		if err := os.WriteFile(cfgPath, []byte(preConfig), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	application, err := NewApp(Options{
		Screen:        sim,
		Engine:        audit.NewEngine(noopRunner{}, "v-test"),
		ConfigManager: config.NewManager(cfgPath),
		HistoryStore:  history.NewStore(filepath.Join(dir, "history")),
		VersionTitle:  "secaudit v-test",
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	application.draw()
	return application, sim, cfgPath
}

func readSavedRatios(t *testing.T, cfgPath string) map[string]float64 {
	t.Helper()
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil
	}
	var parsed struct {
		SplitRatio  float64            `json:"split_ratio"`
		SplitRatios map[string]float64 `json:"split_ratios"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	return parsed.SplitRatios
}

func key(k tcell.Key, r rune, mod tcell.ModMask) *tcell.EventKey { return tcell.NewEventKey(k, r, mod) }

func TestApp_TabCycle_ShiftTabCtrlPgUpDnAndWheel(t *testing.T) {
	a, _, _ := newSplitTestApp(t, 120, 30, "")
	ctx := context.Background()

	// 결함 수정 확인: Shift+Tab(Backtab)이 이전 탭으로 이동해야 함 (Findings → 양 끝 순환 → Compliance)
	a.handleKey(ctx, key(tcell.KeyBacktab, 0, tcell.ModNone))
	if a.state.ActiveTab != ui.TabCompliance {
		t.Fatalf("Shift+Tab from Findings should wrap to Compliance, got %v", a.state.ActiveTab)
	}
	a.switchTab(ui.TabPackages)
	a.handleKey(ctx, key(tcell.KeyTab, 0, tcell.ModShift))
	if a.state.ActiveTab != ui.TabFindings {
		t.Fatalf("Shift+Tab from Packages should go to Findings, got %v", a.state.ActiveTab)
	}

	// Ctrl+PgDn / Ctrl+PgUp
	a.handleKey(ctx, key(tcell.KeyPgDn, 0, tcell.ModCtrl))
	a.handleKey(ctx, key(tcell.KeyPgDn, 0, tcell.ModCtrl))
	if a.state.ActiveTab != ui.TabNewAudit {
		t.Fatalf("Ctrl+PgDn x2 from Findings should reach NewAudit, got %v", a.state.ActiveTab)
	}
	a.handleKey(ctx, key(tcell.KeyPgUp, 0, tcell.ModCtrl))
	if a.state.ActiveTab != ui.TabPackages {
		t.Fatalf("Ctrl+PgUp should go back to Packages, got %v", a.state.ActiveTab)
	}

	// 탭 바 위 마우스 휠: 위=이전, 아래=다음
	a.draw()
	a.handleMouse(ctx, tcell.NewEventMouse(5, 1, tcell.WheelDown, tcell.ModNone))
	if a.state.ActiveTab != ui.TabNewAudit {
		t.Fatalf("wheel down on tab bar should go next, got %v", a.state.ActiveTab)
	}
	a.draw()
	a.handleMouse(ctx, tcell.NewEventMouse(5, 1, tcell.WheelUp, tcell.ModNone))
	a.handleMouse(ctx, tcell.NewEventMouse(5, 1, tcell.WheelUp, tcell.ModNone))
	if a.state.ActiveTab != ui.TabFindings {
		t.Fatalf("wheel up x2 on tab bar should reach Findings, got %v", a.state.ActiveTab)
	}
}

func TestApp_DragKeepsGrabOffsetAndSavesOnRelease(t *testing.T) {
	a, _, cfgPath := newSplitTestApp(t, 120, 30, "")
	ctx := context.Background()

	border := a.hitMap.SplitBorderX
	row := a.hitMap.SplitArea.Y + 3
	// 경계선 왼쪽 한 칸(border-1)을 잡아도 경계선이 마우스 위치로 튀지 않아야 함
	a.handleMouse(ctx, tcell.NewEventMouse(border-1, row, tcell.Button1, tcell.ModNone))
	if !a.draggingSplit || !a.state.DraggingSplit {
		t.Fatal("press on border should start dragging")
	}
	a.handleMouse(ctx, tcell.NewEventMouse(border-1, row, tcell.Button1, tcell.ModNone)) // 이동 없음
	a.draw()
	if a.hitMap.SplitBorderX != border {
		t.Fatalf("border jumped on grab: %d -> %d", border, a.hitMap.SplitBorderX)
	}

	// 15칸 오른쪽으로 드래그 → 경계선도 정확히 15칸 이동
	a.handleMouse(ctx, tcell.NewEventMouse(border-1+15, row, tcell.Button1, tcell.ModNone))
	a.draw()
	if a.hitMap.SplitBorderX != border+15 {
		t.Fatalf("border after drag = %d, want %d", a.hitMap.SplitBorderX, border+15)
	}
	// 드래그 중에는 파일에 쓰지 않음
	if got := readSavedRatios(t, cfgPath); got != nil {
		t.Fatalf("must not save while dragging: %v", got)
	}

	// 버튼을 놓으면 즉시 저장
	a.handleMouse(ctx, tcell.NewEventMouse(border-1+15, row, tcell.ButtonNone, tcell.ModNone))
	if a.draggingSplit || a.state.DraggingSplit {
		t.Fatal("release should end dragging")
	}
	saved := readSavedRatios(t, cfgPath)
	if r, ok := saved[config.SplitKeyFindings]; !ok || r < 0.57 || r > 0.60 {
		t.Fatalf("saved findings ratio = %v (ok=%v), want ≈0.58", r, ok)
	}
	if _, ok := saved[config.SplitKeyPackages]; ok {
		t.Fatal("untouched tabs must not be written")
	}
}

func TestApp_MouseMotionRedrawOnlyWhenHoverChanges_AndPointerShape(t *testing.T) {
	a, _, _ := newSplitTestApp(t, 120, 30, "")
	ctx := context.Background()
	var tty bytes.Buffer
	a.pointer = ui.NewPointerShaper(&tty, true)

	border := a.hitMap.SplitBorderX
	row := a.hitMap.SplitArea.Y + 3

	// 경계선과 무관한 위치의 이동: 다시 그릴 필요 없음
	if a.handleMouse(ctx, tcell.NewEventMouse(5, row, tcell.ButtonNone, tcell.ModNone)) {
		t.Fatal("plain motion away from border must not request redraw")
	}
	// 경계선 위로 진입: 호버 변경 → 다시 그리기, 이후 같은 위치 이동은 false
	if !a.handleMouse(ctx, tcell.NewEventMouse(border, row, tcell.ButtonNone, tcell.ModNone)) || !a.state.HoverSplit {
		t.Fatal("entering border should set HoverSplit and request redraw")
	}
	if a.handleMouse(ctx, tcell.NewEventMouse(border+1, row, tcell.ButtonNone, tcell.ModNone)) {
		t.Fatal("moving within border zone must not request redraw")
	}
	a.draw()
	a.draw() // 반복 렌더링에도 OSC 22는 한 번만 전송
	if got, want := tty.String(), ui.FormatOSC22(ui.PointerShapeResizeEW); got != want {
		t.Fatalf("pointer output = %q, want %q", got, want)
	}

	// 벗어나면 기본 커서 복원
	if !a.handleMouse(ctx, tcell.NewEventMouse(5, row, tcell.ButtonNone, tcell.ModNone)) || a.state.HoverSplit {
		t.Fatal("leaving border should clear hover")
	}
	a.draw()
	if got, want := tty.String(), ui.FormatOSC22(ui.PointerShapeResizeEW)+ui.FormatOSC22(ui.PointerShapeDefault); got != want {
		t.Fatalf("pointer output after leave = %q, want %q", got, want)
	}

	// 탭 위 호버
	tab := a.hitMap.Tabs[2].Rect
	if !a.handleMouse(ctx, tcell.NewEventMouse(tab.X+1, tab.Y, tcell.ButtonNone, tcell.ModNone)) || a.state.HoverTab != 3 {
		t.Fatalf("hover on tab 3: HoverTab=%d", a.state.HoverTab)
	}

	// 드래그 중에도 ↔ 커서 유지, 종료 시 Reset으로 기본값 복원
	a.handleMouse(ctx, tcell.NewEventMouse(border, row, tcell.Button1, tcell.ModNone))
	a.draw()
	a.pointer.Reset()
	if want := ui.FormatOSC22(ui.PointerShapeResizeEW) + ui.FormatOSC22(ui.PointerShapeDefault) +
		ui.FormatOSC22(ui.PointerShapeResizeEW) + ui.FormatOSC22(ui.PointerShapeDefault); tty.String() != want {
		t.Fatalf("pointer sequence = %q, want %q", tty.String(), want)
	}
}

func TestApp_EventBatchCoalescesAndRedrawsOnce(t *testing.T) {
	a, _, _ := newSplitTestApp(t, 120, 30, "")
	ctx := context.Background()
	row := a.hitMap.SplitArea.Y + 3

	ch := make(chan tcell.Event, 400)
	motion := func(x int) tcell.Event { return tcell.NewEventMouse(x, row, tcell.ButtonNone, tcell.ModNone) }

	// 화면을 바꾸지 않는 이동 300개: 최대 256개를 한 번에 처리하고 dirty=false
	for i := 0; i < 299; i++ {
		ch <- motion(5 + i%3)
	}
	quit, dirty := a.handleEventBatch(ctx, motion(5), ch)
	if quit || dirty {
		t.Fatalf("idle motion batch: quit=%v dirty=%v, want false/false", quit, dirty)
	}
	if left := len(ch); left != 299-(maxEventBatch-1) {
		t.Fatalf("batch should consume %d events at most, %d left in queue", maxEventBatch, left)
	}

	// 배치 안에 호버 변화가 있으면 dirty=true (다시 그리기 1회)
	for len(ch) > 0 {
		<-ch
	}
	ch <- motion(6)
	ch <- motion(a.hitMap.SplitBorderX)
	ch <- motion(7)
	if _, dirty = a.handleEventBatch(ctx, motion(5), ch); !dirty {
		t.Fatal("batch containing hover change must be dirty")
	}

	// 키 이벤트는 항상 dirty, 종료 키는 quit
	ch <- key(tcell.KeyRune, 'j', tcell.ModNone)
	if _, dirty = a.handleEventBatch(ctx, motion(5), ch); !dirty {
		t.Fatal("key event must be dirty")
	}
	if quit, _ = a.handleEventBatch(ctx, key(tcell.KeyCtrlC, 0, tcell.ModCtrl), ch); !quit {
		t.Fatal("Ctrl+C must quit")
	}
}

func TestApp_KeyboardResizeIsDebouncedAndPersistsPerTab(t *testing.T) {
	a, _, cfgPath := newSplitTestApp(t, 120, 30, "")
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		a.handleKey(ctx, key(tcell.KeyRight, 0, tcell.ModShift))
	}
	if r := a.state.SplitRatio; r < 0.59 || r > 0.61 {
		t.Fatalf("ratio after 5 resizes = %v, want ≈0.60", r)
	}
	// 입력마다 저장하지 않음: 아직 파일 없음, 마감 전에는 저장하지 않음
	if _, err := os.Stat(cfgPath); err == nil {
		t.Fatal("config must not be written on every keystroke")
	}
	if a.flushSplitSaveIfDue(time.Now()) {
		t.Fatal("must not flush before the debounce deadline")
	}
	if _, err := os.Stat(cfgPath); err == nil {
		t.Fatal("config written before deadline")
	}
	// 마감(0.7초) 이후 한 번만 저장
	a.flushSplitSaveIfDue(time.Now().Add(splitSaveDelay + 50*time.Millisecond))
	saved := readSavedRatios(t, cfgPath)
	if r := saved[config.SplitKeyFindings]; r < 0.59 || r > 0.61 {
		t.Fatalf("debounced save findings = %v, want ≈0.60 (all: %v)", r, saved)
	}
	if !a.splitSaveAt.IsZero() || len(a.ratioDirty) != 0 {
		t.Fatal("pending save state must be cleared after flush")
	}

	// 종료 시 flush: 예약 마감 전이라도 남은 변경을 저장
	a.handleKey(ctx, key(tcell.KeyLeft, 0, tcell.ModShift))
	a.flushSplitSave()
	if r := readSavedRatios(t, cfgPath)[config.SplitKeyFindings]; r < 0.56 || r > 0.58 {
		t.Fatalf("flush-on-exit findings = %v, want ≈0.57", r)
	}
}

func TestApp_PerTabRatioFocusAndMaximizeMemory_LegacyDefault(t *testing.T) {
	// 기존 split_ratio(0.6)는 탭별 값이 없는 모든 탭의 기본값으로 이어받음
	a, _, cfgPath := newSplitTestApp(t, 120, 30, `{"schema_version":1,"split_ratio":0.6}`)
	ctx := context.Background()
	if a.state.SplitRatio != 0.6 {
		t.Fatalf("Findings should inherit legacy split_ratio, got %v", a.state.SplitRatio)
	}
	a.switchTab(ui.TabPackages)
	if a.state.SplitRatio != 0.6 {
		t.Fatalf("Packages should inherit legacy split_ratio, got %v", a.state.SplitRatio)
	}

	// Packages만 폭 변경 + 우측 포커스 + 최대화
	a.draw()
	for i := 0; i < 3; i++ {
		a.handleKey(ctx, key(tcell.KeyLeft, 0, tcell.ModShift))
	}
	a.handleKey(ctx, key(tcell.KeyTab, 0, tcell.ModNone))
	a.handleKey(ctx, key(tcell.KeyRune, 'z', tcell.ModNone))
	pkgRatio := a.state.SplitRatio
	if !a.state.FocusRight || !a.state.Maximized {
		t.Fatalf("Packages: want FocusRight && Maximized, got %v/%v", a.state.FocusRight, a.state.Maximized)
	}

	// Findings로 이동: 폭은 레거시 값 유지, 포커스 좌측, 최대화 해제
	a.switchTab(ui.TabFindings)
	if a.state.SplitRatio != 0.6 || a.state.FocusRight || a.state.Maximized {
		t.Fatalf("Findings state leaked from Packages: ratio=%v focusRight=%v max=%v",
			a.state.SplitRatio, a.state.FocusRight, a.state.Maximized)
	}
	// 다시 Packages: 폭·포커스·최대화가 그대로 복원
	a.switchTab(ui.TabPackages)
	if a.state.SplitRatio != pkgRatio || !a.state.FocusRight || !a.state.Maximized {
		t.Fatalf("Packages state not restored: ratio=%v(want %v) focusRight=%v max=%v",
			a.state.SplitRatio, pkgRatio, a.state.FocusRight, a.state.Maximized)
	}

	a.flushSplitSave()
	saved := readSavedRatios(t, cfgPath)
	if _, ok := saved[config.SplitKeyPackages]; !ok {
		t.Fatalf("packages ratio not saved: %v", saved)
	}
	if _, ok := saved[config.SplitKeyFindings]; ok {
		t.Fatalf("untouched findings must not be written: %v", saved)
	}

	// 재시작해도 탭별 값 유지 (Packages=pkgRatio, Findings는 레거시 0.6)
	b, _, _ := reopenApp(t, a, cfgPath)
	if got := b.tabRatios[ui.TabPackages]; got != pkgRatio {
		t.Fatalf("reloaded packages ratio = %v, want %v", got, pkgRatio)
	}
	if got := b.tabRatios[ui.TabFindings]; got != 0.6 {
		t.Fatalf("reloaded findings ratio = %v, want 0.6", got)
	}
}

func reopenApp(t *testing.T, prev *App, cfgPath string) (*App, tcell.SimulationScreen, string) {
	t.Helper()
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init: %v", err)
	}
	t.Cleanup(sim.Fini)
	sim.SetSize(120, 30)
	b, err := NewApp(Options{
		Screen:        sim,
		Engine:        audit.NewEngine(noopRunner{}, "v-test"),
		ConfigManager: config.NewManager(cfgPath),
		HistoryStore:  history.NewStore(filepath.Join(filepath.Dir(cfgPath), "history")),
		VersionTitle:  "secaudit v-test",
	})
	if err != nil {
		t.Fatalf("NewApp(reopen): %v", err)
	}
	return b, sim, cfgPath
}

func TestApp_ResetSplitByEqualsKeyAndBorderDoubleClick(t *testing.T) {
	a, _, cfgPath := newSplitTestApp(t, 120, 30, "")
	ctx := context.Background()

	for i := 0; i < 4; i++ {
		a.handleKey(ctx, key(tcell.KeyRight, 0, tcell.ModShift))
	}
	a.flushSplitSave()
	if a.state.SplitRatio < 0.56 {
		t.Fatalf("setup failed: ratio %v", a.state.SplitRatio)
	}

	// '=' 키 (전각 '＝'도 정규화되어 동작)
	a.handleKey(ctx, key(tcell.KeyRune, '＝', tcell.ModNone))
	if a.state.SplitRatio != config.DefaultSplitRatio {
		t.Fatalf("'=' should reset to %v, got %v", config.DefaultSplitRatio, a.state.SplitRatio)
	}
	if r := readSavedRatios(t, cfgPath)[config.SplitKeyFindings]; r != config.DefaultSplitRatio {
		t.Fatalf("reset must be saved immediately, got %v", r)
	}

	// 경계선 더블클릭: 먼저 폭을 바꾼 뒤 → 누름/놓음/누름(450ms 이내) → 기본값 복원
	for i := 0; i < 3; i++ {
		a.handleKey(ctx, key(tcell.KeyRight, 0, tcell.ModShift))
	}
	a.draw()
	border, row := a.hitMap.SplitBorderX, a.hitMap.SplitArea.Y+4
	a.handleMouse(ctx, tcell.NewEventMouse(border, row, tcell.Button1, tcell.ModNone))
	a.handleMouse(ctx, tcell.NewEventMouse(border, row, tcell.ButtonNone, tcell.ModNone))
	if a.state.SplitRatio == config.DefaultSplitRatio {
		t.Fatal("single click must not reset")
	}
	a.handleMouse(ctx, tcell.NewEventMouse(border, row, tcell.Button1, tcell.ModNone))
	if a.state.SplitRatio != config.DefaultSplitRatio || a.draggingSplit {
		t.Fatalf("double click should reset ratio and not start drag: ratio=%v dragging=%v", a.state.SplitRatio, a.draggingSplit)
	}

	// 드래그 도중(버튼을 놓지 않은 채) 같은 위치 재누름은 더블클릭으로 오인하지 않음
	a.handleKey(ctx, key(tcell.KeyRight, 0, tcell.ModShift))
	a.draw()
	before := a.state.SplitRatio
	border = a.hitMap.SplitBorderX
	a.handleMouse(ctx, tcell.NewEventMouse(border, row, tcell.Button1, tcell.ModNone))
	a.handleMouse(ctx, tcell.NewEventMouse(border, row, tcell.Button1, tcell.ModNone))
	if a.state.SplitRatio == config.DefaultSplitRatio || !a.draggingSplit {
		t.Fatalf("held button must not count as double click (ratio %v→%v, dragging=%v)", before, a.state.SplitRatio, a.draggingSplit)
	}
}

func TestApp_MaximizeToggleAndNarrowSinglePane(t *testing.T) {
	a, _, _ := newSplitTestApp(t, 120, 30, "")
	ctx := context.Background()

	if a.hitMap.LeftPane.W == 0 || a.hitMap.RightPane.W == 0 {
		t.Fatal("expected split panes at 120 cols")
	}
	// 한글 자판 'ㅋ'(= z)로 최대화 → 좌측 목록이 전체 폭, 경계선 없음
	a.handleKey(ctx, key(tcell.KeyRune, 'ㅋ', tcell.ModNone))
	a.draw()
	if !a.state.Maximized || a.hitMap.LeftPane.W != 120 || a.hitMap.RightPane.W != 0 || a.hitMap.SplitBorderX != -1 {
		t.Fatalf("maximize left: max=%v left=%+v right=%+v border=%d", a.state.Maximized, a.hitMap.LeftPane, a.hitMap.RightPane, a.hitMap.SplitBorderX)
	}
	// 최대화 상태에서 폭 조절은 거부, 경계선 드래그도 시작되지 않음
	prev := a.state.SplitRatio
	a.handleKey(ctx, key(tcell.KeyRight, 0, tcell.ModShift))
	if a.state.SplitRatio != prev {
		t.Fatal("ratio must not change while maximized")
	}
	a.handleMouse(ctx, tcell.NewEventMouse(54, 10, tcell.Button1, tcell.ModNone))
	if a.draggingSplit {
		t.Fatal("must not drag when no border is shown")
	}
	// Tab으로 우측 상세 패널로 전환
	a.handleKey(ctx, key(tcell.KeyTab, 0, tcell.ModNone))
	a.draw()
	if a.hitMap.RightPane.W != 120 || a.hitMap.LeftPane.W != 0 {
		t.Fatalf("Tab should switch to right pane: left=%+v right=%+v", a.hitMap.LeftPane, a.hitMap.RightPane)
	}
	// Esc로 복원
	a.handleKey(ctx, key(tcell.KeyEscape, 0, tcell.ModNone))
	a.draw()
	if a.state.Maximized || a.hitMap.SplitBorderX < 0 {
		t.Fatal("Esc should restore split view")
	}
	// New Audit 탭에서는 최대화 불가
	a.switchTab(ui.TabNewAudit)
	a.handleKey(ctx, key(tcell.KeyRune, 'z', tcell.ModNone)) // 입력 필드에 들어가므로 상태 변화 없음
	if a.state.Maximized {
		t.Fatal("non-split tab must not maximize")
	}

	// 54칸 미만: 자동 단일 패널, Tab으로 좌우 전환
	b, _, _ := newSplitTestApp(t, 50, 24, "")
	if b.hitMap.SplitBorderX != -1 || b.hitMap.LeftPane.W != 50 || b.hitMap.RightPane.W != 0 {
		t.Fatalf("50-col single pane: border=%d left=%+v right=%+v", b.hitMap.SplitBorderX, b.hitMap.LeftPane, b.hitMap.RightPane)
	}
	b.handleKey(ctx, key(tcell.KeyTab, 0, tcell.ModNone))
	b.draw()
	if b.hitMap.RightPane.W != 50 || b.hitMap.LeftPane.W != 0 {
		t.Fatalf("Tab in single pane should show right: left=%+v right=%+v", b.hitMap.LeftPane, b.hitMap.RightPane)
	}
}

func TestApp_SettingsSaveDoesNotRevertSplitRatio(t *testing.T) {
	a, _, cfgPath := newSplitTestApp(t, 120, 30, "")
	ctx := context.Background()

	// 설정 모달을 연 뒤(복사본이 만들어진 뒤) 패널 폭이 저장되는 상황: 지연 저장이 모달 중에 실행됨
	a.handleKey(ctx, key(tcell.KeyF3, 0, tcell.ModNone))
	if a.state.Modal != ui.ModalSettings {
		t.Fatalf("expected settings modal, got %v", a.state.Modal)
	}
	a.setSplitRatio(0.7)
	a.flushSplitSave()
	a.handleKey(ctx, key(tcell.KeyRight, 0, tcell.ModNone)) // 테마 변경
	a.handleKey(ctx, key(tcell.KeyEnter, 0, tcell.ModNone)) // 저장

	if a.state.Modal != ui.ModalNone {
		t.Fatal("modal should close on Enter")
	}
	if r := readSavedRatios(t, cfgPath)[config.SplitKeyFindings]; r != 0.7 {
		t.Fatalf("settings save reverted split ratio: got %v, want 0.7", r)
	}
	if got := a.cfgMgr.Get().SplitRatioFor(config.SplitKeyFindings); got != 0.7 {
		t.Fatalf("in-memory ratio reverted: %v", got)
	}
	if a.cfgMgr.Get().Theme == config.DefaultTheme {
		t.Fatal("theme change from the modal should have been saved")
	}
}
