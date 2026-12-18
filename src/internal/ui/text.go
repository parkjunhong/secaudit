// =======================================
// @author : parkjunhong77@gmail.com
// @title : Unicode 그래핌 셀 폭 계산, 자동 줄바꿈 및 tcell 박스·셀 드로잉 헬퍼
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"regexp"
	"strings"
	"sync"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/uniseg"
)

var cveHighlightRe = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]+`)

// PanelRect는 화면 내 사각형 영역(X, Y, W, H)입니다.
type PanelRect struct {
	X, Y, W, H int
}

// Contains는 좌표 (x, y)가 사각형 내부에 있는지 반환합니다.
func (r PanelRect) Contains(x, y int) bool {
	return x >= r.X && x < r.X+r.W && y >= r.Y && y < r.Y+r.H
}

// SanitizeText는 렌더링을 깨뜨리는 제어문자를 공백으로 치환/제거합니다.
func SanitizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 32 || r == 127 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// DisplayWidth는 Unicode UAX #29 그래핌 기준 터미널 셀 폭을 반환합니다.
func DisplayWidth(s string) int {
	return uniseg.StringWidth(s)
}

// TruncateDisplay는 maxW 셀 폭을 넘지 않도록 자르고 말줄임을 붙입니다.
func TruncateDisplay(s string, maxW int, ellipsis string) string {
	if maxW <= 0 {
		return ""
	}
	if DisplayWidth(s) <= maxW {
		return s
	}
	ellW := DisplayWidth(ellipsis)
	if ellipsis == "" || ellW >= maxW {
		return takeDisplayWidth(s, maxW)
	}
	return takeDisplayWidth(s, maxW-ellW) + ellipsis
}

// PadDisplay는 문자열을 정확히 width 셀 폭으로 맞춥니다.
func PadDisplay(s string, width int) string {
	if width <= 0 {
		return ""
	}
	w := DisplayWidth(s)
	if w == width {
		return s
	}
	if w < width {
		return s + strings.Repeat(" ", width-w)
	}
	truncated := TruncateDisplay(s, width, "…")
	tw := DisplayWidth(truncated)
	if tw < width {
		return truncated + strings.Repeat(" ", width-tw)
	}
	return truncated
}

func takeDisplayWidth(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	var out strings.Builder
	used := 0
	g := uniseg.NewGraphemes(s)
	for g.Next() {
		cw := g.Width()
		if used+cw > maxW {
			break
		}
		out.WriteString(g.Str())
		used += cw
	}
	return out.String()
}

// WrapText는 주어진 셀 폭(width)에 맞춰 텍스트를 여러 줄로 줄바꿈합니다.
func WrapText(s string, width int) []string {
	if width <= 4 {
		width = 4
	}
	rawLines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	var out []string
	for _, raw := range rawLines {
		if raw == "" {
			out = append(out, "")
			continue
		}
		var cur strings.Builder
		curW := 0
		g := uniseg.NewGraphemes(raw)
		for g.Next() {
			cluster := g.Str()
			cw := g.Width()
			if curW+cw > width && curW > 0 {
				out = append(out, cur.String())
				cur.Reset()
				curW = 0
			}
			cur.WriteString(cluster)
			curW += cw
		}
		if cur.Len() > 0 {
			out = append(out, cur.String())
		}
	}
	return out
}

// 줄바꿈 결과 캐시 상한(항목 수)입니다. 초과하면 전체를 비우고 다시 채웁니다.
const wrapCacheMaxEntries = 256

type wrapCacheKey struct {
	text  string
	width int
}

var (
	wrapCacheMu sync.Mutex
	wrapCache   = make(map[wrapCacheKey][]string)
)

// WrapTextCached는 WrapText 결과를 (텍스트, 폭) 키로 캐시합니다.
// 패널 폭 드래그처럼 같은 텍스트를 연속 재렌더링할 때 그래핌 분해 비용을 줄입니다.
// 반환 슬라이스는 캐시와 공유되므로 호출자는 읽기 전용으로만 사용해야 합니다.
func WrapTextCached(s string, width int) []string {
	key := wrapCacheKey{text: s, width: width}
	wrapCacheMu.Lock()
	if lines, ok := wrapCache[key]; ok {
		wrapCacheMu.Unlock()
		return lines
	}
	wrapCacheMu.Unlock()

	lines := WrapText(s, width)

	wrapCacheMu.Lock()
	if len(wrapCache) >= wrapCacheMaxEntries {
		wrapCache = make(map[wrapCacheKey][]string)
	}
	wrapCache[key] = lines
	wrapCacheMu.Unlock()
	return lines
}

// wrapCacheLen은 현재 캐시 항목 수를 반환합니다 (테스트용).
func wrapCacheLen() int {
	wrapCacheMu.Lock()
	defer wrapCacheMu.Unlock()
	return len(wrapCache)
}

// FillRect는 rect 영역을 공백과 style로 채웁니다.
func FillRect(screen tcell.Screen, rect PanelRect, style tcell.Style) {
	if screen == nil || rect.W <= 0 || rect.H <= 0 {
		return
	}
	sw, sh := screen.Size()
	for dy := 0; dy < rect.H; dy++ {
		y := rect.Y + dy
		if y < 0 || y >= sh {
			continue
		}
		for dx := 0; dx < rect.W; dx++ {
			x := rect.X + dx
			if x < 0 || x >= sw {
				continue
			}
			screen.SetContent(x, y, ' ', nil, style)
		}
	}
}

// DrawString은 (x, y) 위치부터 그래핌 단위로 문자열을 출력하고 기록된 셀 폭을 반환합니다.
func DrawString(screen tcell.Screen, x, y int, text string, style tcell.Style) int {
	if screen == nil || text == "" {
		return 0
	}
	sw, sh := screen.Size()
	if y < 0 || y >= sh {
		return 0
	}
	curX := x
	written := 0
	g := uniseg.NewGraphemes(text)
	for g.Next() {
		cw := g.Width()
		if cw <= 0 {
			continue
		}
		if curX >= sw {
			break
		}
		runes := g.Runes()
		if len(runes) == 0 {
			continue
		}
		if curX >= 0 && curX+cw <= sw {
			var comb []rune
			if len(runes) > 1 {
				comb = runes[1:]
			}
			screen.SetContent(curX, y, runes[0], comb, style)
		}
		curX += cw
		written += cw
	}
	return written
}

// DrawStringHighlightCVE는 텍스트 내 CVE 식별자만 highlightStyle로 강조하여 출력합니다.
func DrawStringHighlightCVE(screen tcell.Screen, x, y, maxW int, text string, baseStyle, highlightStyle tcell.Style) {
	if screen == nil || maxW <= 0 {
		return
	}
	clipped := TruncateDisplay(text, maxW, "…")
	locs := cveHighlightRe.FindAllStringIndex(clipped, -1)
	if len(locs) == 0 {
		DrawString(screen, x, y, clipped, baseStyle)
		return
	}
	curX := x
	pos := 0
	for _, loc := range locs {
		if loc[0] > pos {
			curX += DrawString(screen, curX, y, clipped[pos:loc[0]], baseStyle)
		}
		curX += DrawString(screen, curX, y, clipped[loc[0]:loc[1]], highlightStyle)
		pos = loc[1]
	}
	if pos < len(clipped) {
		DrawString(screen, curX, y, clipped[pos:], baseStyle)
	}
}

// DrawBox는 둥근 모서리(╭─╮╰─╯│) 테두리와 선택적 타이틀을 그립니다.
func DrawBox(screen tcell.Screen, rect PanelRect, borderStyle tcell.Style, title string, titleStyle tcell.Style) {
	if screen == nil || rect.W < 2 || rect.H < 2 {
		return
	}
	sw, sh := screen.Size()
	setCell := func(x, y int, r rune, st tcell.Style) {
		if x >= 0 && x < sw && y >= 0 && y < sh {
			screen.SetContent(x, y, r, nil, st)
		}
	}

	x0, y0 := rect.X, rect.Y
	x1, y1 := rect.X+rect.W-1, rect.Y+rect.H-1

	setCell(x0, y0, '╭', borderStyle)
	setCell(x1, y0, '╮', borderStyle)
	setCell(x0, y1, '╰', borderStyle)
	setCell(x1, y1, '╯', borderStyle)

	for x := x0 + 1; x < x1; x++ {
		setCell(x, y0, '─', borderStyle)
		setCell(x, y1, '─', borderStyle)
	}
	for y := y0 + 1; y < y1; y++ {
		setCell(x0, y, '│', borderStyle)
		setCell(x1, y, '│', borderStyle)
	}

	if title != "" && rect.W > 6 {
		maxTitleW := rect.W - 6
		clipped := TruncateDisplay(" "+title+" ", maxTitleW+2, "…")
		DrawString(screen, x0+2, y0, clipped, titleStyle)
	}
}
