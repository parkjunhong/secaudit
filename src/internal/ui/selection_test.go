// =======================================
// @author : parkjunhong77@gmail.com
// @title : 패널 텍스트 선택 오버레이 및 SELECTION 메뉴 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestExtractScreenSelectionWideCharsAndClamping(t *testing.T) {
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init failed: %v", err)
	}
	defer sim.Fini()
	sim.SetSize(40, 10)

	outer := PanelRect{X: 2, Y: 1, W: 28, H: 6}
	inner := PanelContentInnerRect(outer)
	theme := ResolveTheme("tokyo-night")
	DrawBox(sim, outer, theme.Border, "Test", theme.Border)
	DrawString(sim, inner.X, inner.Y, "상태: 업데이트 가능", theme.Base)
	DrawString(sim, inner.X, inner.Y+1, "sudo dnf update openssl", theme.Base)
	sim.Show()

	// 경계 밖 좌표를 전달해도 패널 테두리 문자(┌│└)가 섞이지 않고 내부 텍스트만 추출되어야 함
	got := ExtractScreenSelection(sim, inner, inner.X-10, inner.Y, inner.X+999, inner.Y+1)
	if !strings.Contains(got, "상태: 업데이트 가능") || !strings.Contains(got, "sudo dnf update openssl") {
		t.Fatalf("ExtractScreenSelection unexpected: %q", got)
	}
	if strings.ContainsAny(got, "┌┐└┘│─") {
		t.Fatalf("border rune leaked into selection: %q", got)
	}

	// 역방향 드래그도 동일하게 추출되어야 함
	rev := ExtractScreenSelection(sim, inner, inner.X+999, inner.Y+1, inner.X-10, inner.Y)
	if rev != got {
		t.Fatalf("reverse selection mismatch: got %q, want %q", rev, got)
	}

	// 전각 문자 두 번째 칸에서 시작해도 첫 번째 칸으로 보정되어야 함
	// "상"은 inner.X, inner.X+1 두 칸을 차지하므로 inner.X+1부터 시작해도 "상" 포함
	mid := ExtractScreenSelection(sim, inner, inner.X+1, inner.Y, inner.X+3, inner.Y)
	if !strings.HasPrefix(mid, "상") {
		t.Fatalf("expected wide char start correction, got %q", mid)
	}
}

func TestRenderPanelSelectionOverlayAndMenu(t *testing.T) {
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init failed: %v", err)
	}
	defer sim.Fini()
	sim.SetSize(60, 16)

	inner := PanelRect{X: 2, Y: 3, W: 30, H: 4}
	theme := ResolveTheme("tokyo-night")
	DrawString(sim, inner.X, inner.Y, "Scope : local", theme.Base)
	DrawString(sim, inner.X, inner.Y+1, "Subnet: 172.17.0.0/16", theme.Base)

	RenderPanelSelectionOverlay(sim, PanelSelectionOverlay{
		InnerRect: inner,
		StartX:    inner.X,
		StartY:    inner.Y,
		EndX:      inner.X + 12,
		EndY:      inner.Y,
	})
	_, _, st, _ := sim.GetContent(inner.X, inner.Y)
	_, _, attrs := st.Decompose()
	if attrs&tcell.AttrReverse == 0 {
		t.Fatalf("expected selected cell to have AttrReverse")
	}

	hm := HitMap{}
	renderSelectionMenu(sim, 60, 16, RenderState{
		Theme: theme,
		SelectionMenu: &SelectionMenuState{
			Summary:  SelectionSummary("a\nb"),
			Text:     "a\nb",
			Label:    "선택 영역",
			AnchorX:  50,
			AnchorY:  14,
			Selected: 0,
		},
	}, &hm)
	if hm.SelectionMenuRect.W <= 0 || len(hm.SelectionMenuRows) != 2 {
		t.Fatalf("unexpected SelectionMenu hitmap: rect=%+v rows=%d", hm.SelectionMenuRect, len(hm.SelectionMenuRows))
	}
	if hm.SelectionMenuRect.X+hm.SelectionMenuRect.W > 60 || hm.SelectionMenuRect.Y+hm.SelectionMenuRect.H > 15 {
		t.Fatalf("SelectionMenu should be clamped inside viewport: %+v", hm.SelectionMenuRect)
	}
}
