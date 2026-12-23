// =======================================
// @author : parkjunhong77@gmail.com
// @title : 탭 바 축약·분할 레이아웃·경계선 강조·OSC 22·줄바꿈 캐시 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-18
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func sampleTabState(active TabID) RenderState {
	return RenderState{
		Theme:          ResolveTheme(config.ThemeTokyoNight),
		ActiveTab:      active,
		SplitRatio:     config.DefaultSplitRatio,
		Report:         &audit.AuditReport{Findings: make([]audit.Finding, 12)},
		Packages:       make([]sysenv.PackageInfo, 1523),
		HistoryEntries: make([]history.Entry, 3),
	}
}

func TestTabBarText_ShrinksByWidth(t *testing.T) {
	st := sampleTabState(TabFindings)
	cases := []struct {
		width int
		want  string
	}{
		{120, " [1] Findings (12) │ [2] Packages (1523) │ [3] New Audit │ [4] History & Diff (3) │ [5] Export │ [6] Compliance"},
		{80, " 1 Find │ 2 Pkg │ 3 New │ 4 Hist │ 5 Exp │ 6 Cmp"},
		{60, " 1 Find │ 2 Pkg │ 3 New │ 4 Hist │ 5 Exp │ 6 Cmp"},
		{40, " 1 Find │ 2 │ 3 │ 4 │ 5 │ 6"},
	}
	for _, tc := range cases {
		got := strings.TrimRight(TabBarText(tc.width, st), " ")
		if got != tc.want {
			t.Errorf("width %d:\n got  %q\n want %q", tc.width, got, tc.want)
		}
		if w := DisplayWidth(TabBarText(tc.width, st)); w > tc.width {
			t.Errorf("width %d: tab bar occupies %d cells (overflow)", tc.width, w)
		}
	}
}

func TestTabBarText_ActiveTabKeepsNameAtMinimalLevel(t *testing.T) {
	st := sampleTabState(TabHistory)
	got := strings.TrimRight(TabBarText(40, st), " ")
	if want := " 1 │ 2 │ 3 │ 4 Hist │ 5 │ 6"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestTabBarText_ScanProgressPercent(t *testing.T) {
	st := sampleTabState(TabFindings)
	st.ScanProgress = ScanProgressState{Active: true, Completed: 21, Total: 50}
	if got := TabBarText(120, st); !strings.Contains(got, "Scanning 42%") {
		t.Errorf("full level should show 'Scanning 42%%': %q", got)
	}
	st.ScanProgress.Total = 0
	if got := TabBarText(120, st); !strings.Contains(got, "Scanning …") {
		t.Errorf("unknown total should show ellipsis: %q", got)
	}
}

func TestRender_TabBarAllTabsVisibleAtNarrowWidths(t *testing.T) {
	for _, width := range []int{40, 60, 80, 120} {
		sim := tcell.NewSimulationScreen("UTF-8")
		if err := sim.Init(); err != nil {
			t.Fatalf("sim.Init: %v", err)
		}
		sim.SetSize(width, 20)
		st := sampleTabState(TabFindings)
		hm := renderShown(sim, st)
		if len(hm.Tabs) != 6 {
			t.Fatalf("width %d: want 6 tab regions, got %d", width, len(hm.Tabs))
		}
		for i, tr := range hm.Tabs {
			if tr.Rect.X+tr.Rect.W > width {
				t.Errorf("width %d: tab %d region %+v exceeds screen", width, i, tr.Rect)
			}
		}
		if !hm.TabBar.Contains(0, 1) || hm.TabBar.Contains(0, 0) {
			t.Errorf("width %d: unexpected TabBar rect %+v", width, hm.TabBar)
		}
		sim.Fini()
	}
}

func TestComputeSplitLayout_NormalMaximizedAndSingle(t *testing.T) {
	area := PanelRect{X: 0, Y: 3, W: 100, H: 20}
	st := RenderState{SplitRatio: 0.45}

	lay := computeSplitLayout(area, st)
	if !lay.ShowLeft || !lay.ShowRight || lay.BorderX != lay.Left.X+lay.Left.W || lay.BorderX < 0 {
		t.Fatalf("normal layout wrong: %+v", lay)
	}
	if lay.Left.W+lay.Right.W != area.W {
		t.Fatalf("widths must sum to area: %+v", lay)
	}

	st.Maximized, st.FocusRight = true, true
	lay = computeSplitLayout(area, st)
	if lay.ShowLeft || !lay.ShowRight || lay.Right != area || lay.BorderX != -1 || !lay.Maximized {
		t.Fatalf("maximized(right) layout wrong: %+v", lay)
	}
	if lay.Left.W != 0 || lay.Left.Contains(0, 3) {
		t.Fatalf("hidden pane must not be hittable: %+v", lay.Left)
	}

	st.FocusRight = false
	lay = computeSplitLayout(area, st)
	if !lay.ShowLeft || lay.ShowRight || lay.Left != area {
		t.Fatalf("maximized(left) layout wrong: %+v", lay)
	}

	// 54칸 미만 → 자동 단일 패널
	st.Maximized = false
	narrow := PanelRect{X: 0, Y: 3, W: MinSplitTotalWidth - 1, H: 20}
	lay = computeSplitLayout(narrow, st)
	if !lay.Single || lay.ShowRight || !lay.ShowLeft || lay.BorderX != -1 {
		t.Fatalf("narrow layout should be single pane: %+v", lay)
	}
	if got := computeSplitLayout(PanelRect{W: MinSplitTotalWidth, H: 20}, st); got.Single {
		t.Fatalf("width %d should still be split: %+v", MinSplitTotalWidth, got)
	}
}

func TestRender_SplitHoverAndDragDecor(t *testing.T) {
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init: %v", err)
	}
	defer sim.Fini()
	sim.SetSize(100, 30)

	st := sampleTabState(TabFindings)

	// 강조 없음: 경계선 열에 ┃ 가 없어야 함
	hm := renderShown(sim, st)
	if hm.SplitBorderX <= 0 {
		t.Fatalf("expected split border, got %d", hm.SplitBorderX)
	}
	if cellRune(sim, hm.SplitBorderX, hm.SplitArea.Y+3) == '┃' {
		t.Fatal("border must not be highlighted without hover")
	}

	// 마우스 올림: 양쪽 열 ┃ + 가운데 ◀▶ 손잡이 + 안내 문구
	st.HoverSplit = true
	hm = renderShown(sim, st)
	x0, x1 := hm.SplitBorderX-1, hm.SplitBorderX
	if r := cellRune(sim, x0, hm.SplitArea.Y+2); r != '┃' {
		t.Errorf("hover: left border column rune = %q, want ┃", r)
	}
	if r := cellRune(sim, x1, hm.SplitArea.Y+2); r != '┃' {
		t.Errorf("hover: right border column rune = %q, want ┃", r)
	}
	mid := hm.SplitArea.Y + hm.SplitArea.H/2
	if cellRune(sim, x0, mid) != '◀' || cellRune(sim, x1, mid) != '▶' {
		t.Errorf("hover: handle ◀▶ missing at row %d", mid)
	}
	if cellRune(sim, x0, mid-1) != ' ' || cellRune(sim, x1, mid+1) != ' ' {
		t.Errorf("hover: handle should span 3 rows")
	}
	if fg := cellFg(sim, x0, hm.SplitArea.Y+2); fg != fgOf(st.Theme.StatusOK) {
		t.Errorf("hover: border fg = %v, want StatusOK(초록) %v", fg, fgOf(st.Theme.StatusOK))
	}
	if txt := rowText(sim, 100, 30-2); !strings.Contains(txt, "더블클릭/[=]: 기본값 (현재 45%)") {
		t.Errorf("hover hint missing in status row: %q", txt)
	}

	// 드래그: 노란색(StatusWarn) + "좌 N% │ 우 M%" 라벨
	st.HoverSplit, st.DraggingSplit = false, true
	hm = renderShown(sim, st)
	if txt := rowText(sim, 100, hm.SplitArea.Y); !strings.Contains(txt, "좌 45% │ 우 55%") {
		t.Errorf("drag label missing on top border row: %q", txt)
	}
	if fg := cellFg(sim, hm.SplitBorderX, hm.SplitArea.Y+2); fg != fgOf(st.Theme.StatusWarn) {
		t.Errorf("drag: border fg = %v, want StatusWarn(노랑) %v", fg, fgOf(st.Theme.StatusWarn))
	}
	if r := cellRune(sim, hm.SplitBorderX, hm.SplitArea.Y+2); r != '┃' {
		t.Errorf("drag: border rune = %q, want ┃", r)
	}
	if hint := splitHintText(st, hm); !strings.Contains(hint, "좌 45% │ 우 55%") {
		t.Errorf("drag hint = %q", hint)
	}

	// 모달이 열려 있으면 강조·안내 없음
	st.Modal = ModalHelp
	if hint := splitHintText(st, hm); hint != "" {
		t.Errorf("modal open: hint must be empty, got %q", hint)
	}
}

func TestRender_SingleAndMaximizedPaneHidesBorder(t *testing.T) {
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init: %v", err)
	}
	defer sim.Fini()

	// 40칸(최소 지원 폭): 단일 패널, 경계선 없음, 오른쪽으로 포커스를 옮기면 우측 패널만 표시
	sim.SetSize(40, 20)
	st := sampleTabState(TabPackages)
	hm := renderShown(sim, st)
	if hm.SplitBorderX != -1 || hm.LeftPane.W != 40 || hm.RightPane.W != 0 {
		t.Fatalf("40-col single pane wrong: border=%d left=%+v right=%+v", hm.SplitBorderX, hm.LeftPane, hm.RightPane)
	}
	if !strings.Contains(screenRows(sim, 40, 20), "단일 패널") {
		t.Error("single-pane hint ('단일 패널') missing in title")
	}
	st.FocusRight = true
	hm = renderShown(sim, st)
	if hm.RightPane.W != 40 || hm.LeftPane.W != 0 || hm.LeftPane.Contains(5, 5) {
		t.Fatalf("focus right: right=%+v left=%+v", hm.RightPane, hm.LeftPane)
	}

	// 120칸 + 최대화: 포커스된 패널 전체 폭, 경계선 없음, 복원 안내 표시
	sim.SetSize(120, 30)
	st = sampleTabState(TabHistory)
	st.Maximized = true
	hm = renderShown(sim, st)
	if hm.SplitBorderX != -1 || hm.LeftPane.W != 120 || hm.RightPane.W != 0 {
		t.Fatalf("maximized wrong: border=%d left=%+v right=%+v", hm.SplitBorderX, hm.LeftPane, hm.RightPane)
	}
	if !strings.Contains(screenRows(sim, 120, 30), "최대화 ([z] 복원)") {
		t.Error("maximize hint missing in title")
	}
}

func TestWrapTextCached_MatchesWrapTextAndEvicts(t *testing.T) {
	text := "CVE-2024-0001 한글과 English 가 섞인 긴 체인지로그 줄입니다.\n둘째 줄\n\n마지막"
	for _, w := range []int{4, 10, 24, 80} {
		want := WrapText(text, w)
		for i := 0; i < 2; i++ { // 1회차: 미스, 2회차: 히트
			got := WrapTextCached(text, w)
			if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
				t.Fatalf("width %d pass %d: cached result differs\n got %q\nwant %q", w, i, got, want)
			}
		}
	}
	// 같은 키 재호출은 동일 슬라이스(캐시 히트)를 반환해야 함
	a := WrapTextCached(text, 33)
	b := WrapTextCached(text, 33)
	if len(a) == 0 || &a[0] != &b[0] {
		t.Error("expected cache hit to return the shared slice")
	}
	// 상한 초과 시 비우고 다시 채워 메모리가 무한히 늘지 않아야 함
	for i := 0; i < wrapCacheMaxEntries*2; i++ {
		WrapTextCached(strings.Repeat("x", i+1), 10)
	}
	if n := wrapCacheLen(); n > wrapCacheMaxEntries {
		t.Errorf("cache grew beyond limit: %d > %d", n, wrapCacheMaxEntries)
	}
}

func TestPointerSupportedByEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	cases := []struct {
		name string
		mode string
		env  map[string]string
		want bool
	}{
		{"auto on xterm-kitty", "auto", map[string]string{"TERM": "xterm-kitty"}, true},
		{"auto on xterm-256color (VTE도 무시하므로 전송 허용)", "auto", map[string]string{"TERM": "xterm-256color"}, true},
		{"off", "off", map[string]string{"TERM": "xterm-kitty"}, false},
		{"OFF 대소문자 무시", " OFF ", map[string]string{"TERM": "xterm-kitty"}, false},
		{"tmux", "auto", map[string]string{"TERM": "tmux-256color", "TMUX": "/tmp/tmux-1000/default,1,0"}, false},
		{"tmux TERM only", "auto", map[string]string{"TERM": "tmux-256color"}, false},
		{"GNU screen (STY)", "auto", map[string]string{"TERM": "screen", "STY": "123.pts-0.host"}, false},
		{"screen TERM", "auto", map[string]string{"TERM": "screen-256color"}, false},
		{"linux console", "auto", map[string]string{"TERM": "linux"}, false},
		{"dumb", "auto", map[string]string{"TERM": "dumb"}, false},
		{"empty TERM", "auto", map[string]string{}, false},
	}
	for _, tc := range cases {
		if got := PointerSupportedByEnv(tc.mode, env(tc.env)); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	if PointerSupportedByEnv("auto", nil) {
		t.Error("nil getenv must disable")
	}
}

type failingWriter struct{ calls int }

func (f *failingWriter) Write(p []byte) (int, error) { f.calls++; return 0, errors.New("tty closed") }

func TestPointerShaper_SendsOnlyOnChange(t *testing.T) {
	if got := FormatOSC22("ew-resize"); got != "\x1b]22;ew-resize\x1b\\" {
		t.Fatalf("FormatOSC22 = %q", got)
	}

	var buf bytes.Buffer
	p := NewPointerShaper(&buf, true)
	p.Set(PointerShapeDefault) // 초기 상태와 같음 → 전송 없음
	if buf.Len() != 0 {
		t.Fatalf("default->default must not send, got %q", buf.String())
	}
	p.Set(PointerShapeResizeEW)
	p.Set(PointerShapeResizeEW) // 중복 전송 금지
	p.Reset()
	p.Reset()
	want := "\x1b]22;ew-resize\x1b\\" + "\x1b]22;default\x1b\\"
	if buf.String() != want {
		t.Fatalf("sent %q, want %q", buf.String(), want)
	}

	// 비활성/ nil 대상/ nil 수신자는 아무 것도 하지 않음
	var off bytes.Buffer
	NewPointerShaper(&off, false).Set(PointerShapeResizeEW)
	NewPointerShaper(nil, true).Set(PointerShapeResizeEW)
	var nilShaper *PointerShaper
	nilShaper.Set(PointerShapeResizeEW)
	nilShaper.Reset()
	if off.Len() != 0 || nilShaper.Enabled() || NewPointerShaper(nil, true).Enabled() {
		t.Error("disabled shaper must stay silent")
	}

	// 쓰기 실패 시 이후 전송 중단
	fw := &failingWriter{}
	fp := NewPointerShaper(fw, true)
	fp.Set(PointerShapeResizeEW)
	fp.Set(PointerShapeDefault)
	if fw.calls != 1 || fp.Enabled() {
		t.Errorf("write failure should disable after first call: calls=%d enabled=%v", fw.calls, fp.Enabled())
	}
}

// ---- 시뮬레이션 화면 헬퍼 ----

// renderShown은 Render 후 Show()까지 호출해 시뮬레이션 화면 내용을 읽을 수 있게 합니다.
func renderShown(sim tcell.SimulationScreen, st RenderState) HitMap {
	hm := Render(sim, st)
	sim.Show()
	return hm
}

func fgOf(style tcell.Style) tcell.Color {
	fg, _, _ := style.Decompose()
	return fg
}

func cellFg(sim tcell.SimulationScreen, x, y int) tcell.Color {
	_, _, style, _ := sim.GetContent(x, y)
	return fgOf(style)
}

func cellRune(sim tcell.SimulationScreen, x, y int) rune {
	cells, w, _ := sim.GetContents()
	if x < 0 || x >= w {
		return 0
	}
	c := cells[y*w+x]
	if len(c.Runes) == 0 {
		return 0
	}
	return c.Runes[0]
}

func rowText(sim tcell.SimulationScreen, width, y int) string {
	var b strings.Builder
	for x := 0; x < width; x++ {
		cells, w, _ := sim.GetContents()
		if x >= w {
			break
		}
		c := cells[y*w+x]
		if len(c.Runes) == 0 || c.Runes[0] == 0 {
			continue
		}
		str := string(c.Runes)
		b.WriteString(str)
		if cw := DisplayWidth(str); cw > 1 {
			x += cw - 1 // 전각 문자 뒤 연속 셀은 건너뜀
		}
	}
	return b.String()
}

func screenRows(sim tcell.SimulationScreen, width, height int) string {
	var b strings.Builder
	for y := 0; y < height; y++ {
		b.WriteString(rowText(sim, width, y))
		b.WriteByte('\n')
	}
	return b.String()
}
