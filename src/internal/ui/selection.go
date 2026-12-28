// =======================================
// @author : parkjunhong77@gmail.com
// @title : 패널 영역 한정 Ctrl+좌클릭 텍스트 선택 오버레이 및 SELECTION 플로팅 메뉴
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
)

// PanelSelectionOverlay는 패널 내부 영역 한정 Ctrl+좌클릭 드래그 선택 상태입니다.
type PanelSelectionOverlay struct {
	InnerRect  PanelRect
	PanelLabel string
	StartX     int
	StartY     int
	EndX       int
	EndY       int
}

// Normalized는 선택 시작·종료 좌표를 읽기 순서((y1,x1) <= (y2,x2))로 정렬해 반환합니다.
func (s PanelSelectionOverlay) Normalized() (x1, y1, x2, y2 int) {
	x1, y1 = clampToRect(s.InnerRect, s.StartX, s.StartY)
	x2, y2 = clampToRect(s.InnerRect, s.EndX, s.EndY)
	if y1 > y2 || (y1 == y2 && x1 > x2) {
		x1, x2 = x2, x1
		y1, y2 = y2, y1
	}
	return x1, y1, x2, y2
}

// SelectionMenuItem은 SELECTION 플로팅 메뉴의 단일 항목입니다.
type SelectionMenuItem struct {
	Label string
	ID    int // 0: Copy, 1: Cancel
}

// SelectionMenuItems는 SELECTION 플로팅 메뉴의 기본 항목 목록을 반환합니다.
func SelectionMenuItems() []SelectionMenuItem {
	return []SelectionMenuItem{
		{Label: "[Enter/Y] Copy", ID: 0},
		{Label: "[Esc] Cancel", ID: 1},
	}
}

// SelectionMenuState는 SELECTION 플로팅 메뉴 표시 상태입니다.
type SelectionMenuState struct {
	Summary  string // 예: "4줄, 100자"
	Text     string
	Label    string
	AnchorX  int
	AnchorY  int
	Selected int // 0: Copy, 1: Cancel
}

// SelectionSummary는 선택된 문자열의 줄 수와 문자 수를 요약 문자열로 반환합니다.
func SelectionSummary(text string) string {
	lines := strings.Count(text, "\n") + 1
	runes := len([]rune(text))
	if lines > 1 {
		return fmt.Sprintf("%d줄, %d자", lines, runes)
	}
	return fmt.Sprintf("%d자", runes)
}

// PanelContentInnerRect는 패널 외곽 테두리와 하단 패널 단축키 바를 제외한 순수 콘텐츠 영역을 반환합니다.
func PanelContentInnerRect(outer PanelRect) PanelRect {
	if outer.W <= 2 || outer.H <= 3 {
		return PanelRect{}
	}
	return PanelRect{
		X: outer.X + 1,
		Y: outer.Y + 1,
		W: outer.W - 2,
		H: outer.H - 3,
	}
}

// RenderPanelSelectionOverlay는 패널 내부 경계로 엄격히 클램핑된 텍스트 선택 영역을
// 기존 문자·전각 폭을 보존한 채 Reverse 반전 하이라이트로 덧그립니다.
func RenderPanelSelectionOverlay(screen tcell.Screen, sel PanelSelectionOverlay) {
	if screen == nil {
		return
	}
	inner := sel.InnerRect
	if inner.W <= 0 || inner.H <= 0 {
		return
	}
	x1, y1, x2, y2 := sel.Normalized()
	for y := y1; y <= y2; y++ {
		sx := inner.X
		ex := inner.X + inner.W - 1
		if y == y1 {
			sx = x1
		}
		if y == y2 {
			ex = x2
		}
		// 시작 좌표가 전각 문자의 두 번째 칸이면 첫 번째 칸으로 보정 (SimulationScreen은 width=0/공백, 실터미널은 mainc=0)
		if sx > inner.X {
			mc, _, _, _ := screen.GetContent(sx, y)
			_, _, _, prevW := screen.GetContent(sx-1, y)
			if mc == 0 || prevW == 2 {
				sx--
			}
		}
		for x := sx; x <= ex; x++ {
			mainc, combc, st, w := screen.GetContent(x, y)
			if mainc == 0 {
				continue
			}
			screen.SetContent(x, y, mainc, combc, st.Reverse(true))
			if w == 2 {
				x++
			}
		}
	}
}

// ExtractScreenSelection은 tcell.Screen에 렌더링된 패널 내부 콘텐츠에서
// 영역 한정 선택 좌표(x1,y1)~(x2,y2) 범위의 문자열을 전각 폭을 보존해 추출합니다.
func ExtractScreenSelection(screen tcell.Screen, inner PanelRect, x1, y1, x2, y2 int) string {
	if screen == nil || inner.W <= 0 || inner.H <= 0 {
		return ""
	}
	x1, y1 = clampToRect(inner, x1, y1)
	x2, y2 = clampToRect(inner, x2, y2)
	if y1 > y2 || (y1 == y2 && x1 > x2) {
		x1, x2 = x2, x1
		y1, y2 = y2, y1
	}

	lines := make([]string, 0, y2-y1+1)
	for y := y1; y <= y2; y++ {
		sx := inner.X
		ex := inner.X + inner.W - 1
		if y == y1 {
			sx = x1
		}
		if y == y2 {
			ex = x2
		}
		// 시작 좌표가 전각 문자의 두 번째 칸이면 첫 번째 칸으로 보정 (SimulationScreen은 width=0/공백, 실터미널은 mainc=0)
		if sx > inner.X {
			mc, _, _, _ := screen.GetContent(sx, y)
			_, _, _, prevW := screen.GetContent(sx-1, y)
			if mc == 0 || prevW == 2 {
				sx--
			}
		}
		var sb strings.Builder
		for x := sx; x <= ex; x++ {
			mainc, combc, _, w := screen.GetContent(x, y)
			if mainc == 0 {
				continue
			}
			sb.WriteRune(mainc)
			for _, cr := range combc {
				sb.WriteRune(cr)
			}
			if w == 2 {
				x++
			}
		}
		lines = append(lines, strings.TrimRight(sb.String(), " "))
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

func renderSelectionMenu(screen tcell.Screen, w, h int, st RenderState, hm *HitMap) {
	menu := st.SelectionMenu
	if menu == nil {
		return
	}
	items := SelectionMenuItems()
	title := fmt.Sprintf("SELECTION (%s)", menu.Summary)
	if strings.TrimSpace(menu.Summary) == "" {
		title = "SELECTION"
	}

	contentW := maxInt(26, DisplayWidth(title)+4)
	for _, it := range items {
		if iw := DisplayWidth("  " + it.Label + "  "); iw > contentW {
			contentW = iw
		}
	}
	mw := minInt(maxInt(10, w-2), maxInt(28, contentW+2))
	mh := minInt(maxInt(3, h-2), len(items)+2)
	if mw < 10 || mh < 3 {
		return
	}

	mx := minInt(maxInt(0, menu.AnchorX), maxInt(0, w-mw))
	my := minInt(maxInt(1, menu.AnchorY), maxInt(1, h-mh-1))
	rect := PanelRect{X: mx, Y: my, W: mw, H: mh}
	hm.SelectionMenuRect = rect
	hm.SelectionMenuRows = nil

	FillRect(screen, rect, st.Theme.ModalBg)
	DrawBox(screen, rect, st.Theme.BorderFocus, title, st.Theme.TabActive)

	innerW := maxInt(1, mw-2)
	for i, it := range items {
		ry := my + 1 + i
		if ry >= my+mh-1 {
			break
		}
		isSel := i == menu.Selected
		prefix := "  "
		rowStyle := st.Theme.ModalBg
		if isSel {
			prefix = "> "
			rowStyle = st.Theme.RowSelected
		}
		rowRect := PanelRect{X: mx + 1, Y: ry, W: innerW, H: 1}
		FillRect(screen, rowRect, rowStyle)
		DrawString(screen, mx+1, ry, PadDisplay(prefix+it.Label, innerW), rowStyle)
		hm.SelectionMenuRows = append(hm.SelectionMenuRows, HitRegion{Rect: rowRect, ID: it.ID})
	}
}

func clampToRect(r PanelRect, x, y int) (int, int) {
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
