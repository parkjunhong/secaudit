// =======================================
// @author : parkjunhong77@gmail.com
// @title : 탭 바 폭 적응형 라벨 축약, 분할 패널 레이아웃(최대화·단일 패널) 및 경계선 강조 렌더러
// @license : Apache License 2.0
// @since : 2026-12-18
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
)

// ---------------------------------------------------------------------------
// 탭 바: 터미널 폭에 맞춘 4단계 라벨 축약
// ---------------------------------------------------------------------------

// 탭 라벨 축약 단계입니다. 숫자가 클수록 더 많이 줄입니다.
const (
	tabLevelFull    = iota // " [1] Findings (12) │ [2] Packages (1523) │ ..."
	tabLevelCompact        // " 1 Findings 12 │ 2 Packages 1523 │ ..."
	tabLevelShort          // " 1 Find │ 2 Pkg │ 3 New │ 4 Hist │ 5 Exp"
	tabLevelMinimal        // " 1 Find │ 2 │ 3 │ 4 │ 5" (활성 탭만 이름 표시)
)

const tabSeparator = "│"

// tabCell은 탭 바의 탭 1개를 구성하는 텍스트 조각입니다.
// 실제 표시 문자열은 Main + Badge + " "(후행 패딩)입니다.
type tabCell struct {
	Main       string // 선행 공백을 포함한 본문
	Badge      string // 개수 등 강조 가능한 조각 (없으면 "")
	BadgeAlert bool   // true이면 Badge를 빨간 경고 배지 스타일로 그림
}

func (c tabCell) width() int {
	return DisplayWidth(c.Main) + DisplayWidth(c.Badge) + 1
}

func (c tabCell) text() string {
	return c.Main + c.Badge + " "
}

// scanPercent는 스캔 진행률(0~100)을 반환하며, 총량을 모르면 -1을 반환합니다.
func scanPercent(sp ScanProgressState) int {
	if sp.Total <= 0 {
		return -1
	}
	pct := sp.Completed * 100 / sp.Total
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct
}

// buildTabCells는 지정한 축약 단계의 탭 5개 구성 조각을 만듭니다.
func buildTabCells(level int, st RenderState) []tabCell {
	findCnt, actionCnt := 0, 0
	if st.Report != nil {
		findCnt = len(st.Report.Findings)
		actionCnt = st.Report.Summary.ActionRequired
	}
	scanning := st.ScanProgress.Active
	frame := spinnerFrames[st.SpinnerFrame%len(spinnerFrames)]
	pct := scanPercent(st.ScanProgress)
	pctText := "…"
	if pct >= 0 {
		pctText = fmt.Sprintf("%d%%", pct)
	}
	active := int(st.ActiveTab)

	cells := make([]tabCell, 6)
	switch level {
	case tabLevelFull:
		cells[0] = tabCell{Main: " [1] Findings ", Badge: fmt.Sprintf("(%d)", findCnt), BadgeAlert: actionCnt > 0}
		if scanning {
			cells[0] = tabCell{Main: fmt.Sprintf(" [1] %s Scanning %s", frame, pctText)}
		}
		cells[1] = tabCell{Main: " [2] Packages ", Badge: fmt.Sprintf("(%d)", len(st.Packages))}
		cells[2] = tabCell{Main: " [3] New Audit"}
		cells[3] = tabCell{Main: " [4] History & Diff ", Badge: fmt.Sprintf("(%d)", len(st.HistoryEntries))}
		cells[4] = tabCell{Main: " [5] Export"}
		compBadge := ""
		if st.Report != nil && st.Report.ComplianceSummary != nil {
			compBadge = fmt.Sprintf("(%s)", st.Report.ComplianceSummary.Grade)
		}
		cells[5] = tabCell{Main: " [6] Compliance ", Badge: compBadge}
	case tabLevelCompact:
		cells[0] = tabCell{Main: " 1 Findings ", Badge: fmt.Sprintf("%d", findCnt), BadgeAlert: actionCnt > 0}
		if scanning {
			cells[0] = tabCell{Main: fmt.Sprintf(" 1 %s Scan %s", frame, pctText)}
		}
		cells[1] = tabCell{Main: " 2 Packages ", Badge: fmt.Sprintf("%d", len(st.Packages))}
		cells[2] = tabCell{Main: " 3 New Audit"}
		cells[3] = tabCell{Main: " 4 History ", Badge: fmt.Sprintf("%d", len(st.HistoryEntries))}
		cells[4] = tabCell{Main: " 5 Export"}
		cells[5] = tabCell{Main: " 6 Comp"}
	default: // tabLevelShort, tabLevelMinimal
		cells[0] = tabCell{Main: " 1 Find"}
		if scanning {
			cells[0] = tabCell{Main: fmt.Sprintf(" 1 %s %s", frame, pctText)}
		}
		cells[1] = tabCell{Main: " 2 Pkg"}
		cells[2] = tabCell{Main: " 3 New"}
		cells[3] = tabCell{Main: " 4 Hist"}
		cells[4] = tabCell{Main: " 5 Exp"}
		cells[5] = tabCell{Main: " 6 Cmp"}
		if level == tabLevelMinimal {
			for i := range cells {
				if i != active {
					cells[i] = tabCell{Main: fmt.Sprintf(" %d", i+1)}
				}
			}
		}
	}
	return cells
}

func tabBarWidth(cells []tabCell) int {
	total := 0
	for _, c := range cells {
		total += c.width()
	}
	if len(cells) > 1 {
		total += (len(cells) - 1) * DisplayWidth(tabSeparator)
	}
	return total
}

// layoutTabBar는 폭 w에 모든 탭이 들어가는 가장 덜 축약된 단계의 구성 조각을 반환합니다.
// 최소 단계로도 들어가지 않으면 최소 단계를 반환합니다 (렌더러가 화면 밖은 잘라냅니다).
func layoutTabBar(w int, st RenderState) (level int, cells []tabCell) {
	for level = tabLevelFull; level <= tabLevelMinimal; level++ {
		cells = buildTabCells(level, st)
		if tabBarWidth(cells) <= w {
			return level, cells
		}
	}
	return tabLevelMinimal, cells
}

// TabBarText는 폭 w에서 탭 바가 표시하는 평문을 반환합니다 (테스트·진단용).
func TabBarText(w int, st RenderState) string {
	_, cells := layoutTabBar(w, st)
	parts := make([]string, len(cells))
	for i, c := range cells {
		parts[i] = c.text()
	}
	return strings.Join(parts, tabSeparator)
}

// styleWithBgOf는 fg 스타일의 전경색·속성에 base 스타일의 배경색을 입힙니다.
func styleWithBgOf(fg, base tcell.Style) tcell.Style {
	_, bg, _ := base.Decompose()
	return fg.Background(bg)
}

// tabHoverStyle은 마우스가 올라간 비활성 탭 스타일을 테마에서 파생합니다.
func tabHoverStyle(th Theme) tcell.Style {
	fg, _, _ := th.Accent.Decompose()
	return th.TabInactive.Foreground(fg).Bold(true).Underline(true)
}

// renderTabBar는 y=1 줄에 탭 바를 그리고 탭별 클릭 영역을 반환합니다.
func renderTabBar(screen tcell.Screen, w int, st RenderState) []HitRegion {
	FillRect(screen, PanelRect{X: 0, Y: 1, W: w, H: 1}, st.Theme.ActionBar)

	_, cells := layoutTabBar(w, st)
	sepStyle := styleWithBgOf(st.Theme.Dim, st.Theme.ActionBar)

	x := 0
	regions := make([]HitRegion, 0, len(cells))
	for i, c := range cells {
		if i > 0 {
			DrawString(screen, x, 1, tabSeparator, sepStyle)
			x += DisplayWidth(tabSeparator)
		}
		style := st.Theme.TabInactive
		switch {
		case TabID(i) == st.ActiveTab:
			style = st.Theme.TabActive
		case st.HoverTab == i+1:
			style = tabHoverStyle(st.Theme)
		}
		cw := c.width()
		cx := x
		cx += DrawString(screen, cx, 1, c.Main, style)
		if c.Badge != "" {
			badgeStyle := style
			if c.BadgeAlert {
				badgeStyle = st.Theme.HeaderIssues
			}
			cx += DrawString(screen, cx, 1, c.Badge, badgeStyle)
		}
		DrawString(screen, cx, 1, " ", style)
		regions = append(regions, HitRegion{
			Rect: PanelRect{X: x, Y: 1, W: cw, H: 1},
			ID:   i,
		})
		x += cw
	}
	return regions
}

// ---------------------------------------------------------------------------
// 분할 패널 레이아웃: 일반 / 최대화 / 좁은 화면 자동 단일 패널
// ---------------------------------------------------------------------------

// MinSplitTotalWidth 미만의 폭에서는 좌·우 패널을 동시에 표시하지 않고 하나만 표시합니다.
const MinSplitTotalWidth = 54

// SplitLayout은 분할 패널 영역의 좌·우 사각형과 표시 여부를 담습니다.
// 숨겨진 패널의 사각형은 폭이 0이어서 클릭 판정에 걸리지 않습니다 (높이는 유지).
type SplitLayout struct {
	Left, Right         PanelRect
	ShowLeft, ShowRight bool
	Maximized           bool // z 키로 최대화됨
	Single              bool // 폭이 좁아 자동 단일 패널
	BorderX             int  // 경계선 X 좌표 (분할 표시가 아니면 -1)
}

// computeSplitLayout은 패널 영역과 렌더 상태로 좌·우 패널 배치를 계산합니다.
func computeSplitLayout(area PanelRect, st RenderState) SplitLayout {
	single := area.W < MinSplitTotalWidth
	if st.Maximized || single {
		lay := SplitLayout{Maximized: st.Maximized, Single: single && !st.Maximized, BorderX: -1}
		if st.FocusRight {
			lay.Right = area
			lay.Left = PanelRect{X: area.X, Y: area.Y, W: 0, H: area.H}
			lay.ShowRight = true
		} else {
			lay.Left = area
			lay.Right = PanelRect{X: area.X + area.W, Y: area.Y, W: 0, H: area.H}
			lay.ShowLeft = true
		}
		return lay
	}
	leftW, rightW := calcSplitWidths(area.W, st.SplitRatio)
	return SplitLayout{
		Left:      PanelRect{X: area.X, Y: area.Y, W: leftW, H: area.H},
		Right:     PanelRect{X: area.X + leftW, Y: area.Y, W: rightW, H: area.H},
		ShowLeft:  true,
		ShowRight: true,
		BorderX:   area.X + leftW,
	}
}

// titleSuffix는 최대화·단일 패널 상태를 패널 제목 뒤에 덧붙일 안내 문구로 반환합니다.
func (l SplitLayout) titleSuffix() string {
	switch {
	case l.Maximized:
		return " ⛶ 최대화 ([z] 복원)"
	case l.Single:
		return " ◂▸ 단일 패널 [Tab]"
	default:
		return ""
	}
}

// paneTitle은 패널 제목 뒤에 상태 안내(suffix)를 붙이되, 박스 폭이 좁아도 안내가 잘리지 않도록
// 본문 제목을 먼저 줄입니다. DrawBox가 제목에 쓸 수 있는 폭은 boxW-6입니다.
func paneTitle(base, suffix string, boxW int) string {
	if suffix == "" {
		return base
	}
	avail := boxW - 6 - DisplayWidth(suffix)
	if avail <= 0 {
		return strings.TrimSpace(suffix)
	}
	return TruncateDisplay(base, avail, "…") + suffix
}

// splitPercent는 경계선 위치로 계산한 실제 좌측 폭 비율(%)을 반환합니다.
func splitPercent(hm HitMap) int {
	if hm.SplitBorderX < 0 || hm.SplitArea.W <= 0 {
		return 0
	}
	return int(float64(hm.SplitBorderX-hm.SplitArea.X)*100/float64(hm.SplitArea.W) + 0.5)
}

// ---------------------------------------------------------------------------
// 경계선 강조: 마우스 올림(초록) / 드래그(노랑) — OSC 22 미지원 터미널에서도 동작
// ---------------------------------------------------------------------------

// splitDecorStyle은 호버(초록)·드래그(노랑) 강조 스타일을 기존 테마 색에서 파생합니다.
func splitDecorStyle(st RenderState) tcell.Style {
	if st.DraggingSplit {
		return st.Theme.StatusWarn
	}
	return st.Theme.StatusOK
}

// splitHintText는 경계선 호버/드래그 중 상태줄에 표시할 안내 문구를 반환합니다 (표시 대상이 아니면 "").
func splitHintText(st RenderState, hm HitMap) string {
	if st.Modal != ModalNone || hm.SplitBorderX < 0 || (!st.HoverSplit && !st.DraggingSplit) {
		return ""
	}
	pct := splitPercent(hm)
	if st.DraggingSplit {
		return fmt.Sprintf("드래그 중: 좌 %d%% │ 우 %d%% — 버튼을 놓으면 저장됩니다", pct, 100-pct)
	}
	return fmt.Sprintf("드래그: 폭 조절 · 더블클릭/[=]: 기본값 (현재 %d%%)", pct)
}

// renderSplitDecor는 경계선 양쪽 열을 굵은 선(┃)으로 덧그리고, 가운데에 3줄짜리 ◀▶ 손잡이를,
// 드래그 중에는 상단에 "좌 N% │ 우 M%" 라벨을 그립니다.
func renderSplitDecor(screen tcell.Screen, st RenderState, hm HitMap) {
	if st.Modal != ModalNone || hm.SplitBorderX < 0 || (!st.HoverSplit && !st.DraggingSplit) {
		return
	}
	area := hm.SplitArea
	if area.H < 5 || area.W < 4 {
		return
	}
	sw, sh := screen.Size()
	set := func(x, y int, r rune, style tcell.Style) {
		if x >= 0 && x < sw && y >= 0 && y < sh {
			screen.SetContent(x, y, r, nil, style)
		}
	}

	style := splitDecorStyle(st)
	x0, x1 := hm.SplitBorderX-1, hm.SplitBorderX
	yTop, yBot := area.Y+1, area.Y+area.H-2
	for y := yTop; y <= yBot; y++ {
		set(x0, y, '┃', style)
		set(x1, y, '┃', style)
	}

	// 손잡이: 경계선 세로 중앙의 3줄 (배경색 반전)
	handle := style.Reverse(true)
	midY := area.Y + area.H/2
	for dy := -1; dy <= 1; dy++ {
		y := midY + dy
		if y < yTop || y > yBot {
			continue
		}
		l, r := ' ', ' '
		if dy == 0 {
			l, r = '◀', '▶'
		}
		set(x0, y, l, handle)
		set(x1, y, r, handle)
	}

	if st.DraggingSplit {
		pct := splitPercent(hm)
		label := fmt.Sprintf(" 좌 %d%% │ 우 %d%% ", pct, 100-pct)
		lw := DisplayWidth(label)
		lx := hm.SplitBorderX - lw/2
		if lx < area.X+1 {
			lx = area.X + 1
		}
		if lx+lw > area.X+area.W-1 {
			lx = area.X + area.W - 1 - lw
		}
		DrawString(screen, lx, area.Y, label, handle)
	}
}
