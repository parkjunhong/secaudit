// =======================================
// @author : parkjunhong77@gmail.com
// @title : 단일 줄 텍스트 입력 커서 편집, 수평 스크롤 및 마우스 클릭 좌표 매핑 유틸리티
// @license : Apache License 2.0
// @since : 2026-12-18
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"strings"
	"unicode"

	"github.com/gdamore/tcell/v2"
)

// TextInputHit는 마우스 클릭 시 정확한 문자(rune) 커서 위치를 역산하기 위한 입력 영역 메타정보입니다.
type TextInputHit struct {
	Rect          PanelRect
	ID            int
	TextStartX    int
	ViewStartRune int
}

// ClampCursor는 커서 인덱스를 text의 유효한 rune 범위 [0, len(runes)]로 보정합니다.
func ClampCursor(text string, cursor int) int {
	n := len([]rune(text))
	if cursor < 0 {
		return 0
	}
	if cursor > n {
		return n
	}
	return cursor
}

// InsertRuneAt는 text의 cursor(rune 인덱스) 위치에 문자 r을 삽입하고 새 문자열과 커서를 반환합니다.
func InsertRuneAt(text string, cursor int, r rune) (string, int) {
	runes := []rune(text)
	cursor = clampRange(cursor, 0, len(runes))
	out := make([]rune, 0, len(runes)+1)
	out = append(out, runes[:cursor]...)
	out = append(out, r)
	out = append(out, runes[cursor:]...)
	return string(out), cursor + 1
}

// BackspaceAt는 cursor 직전 문자 1개를 삭제하고 새 문자열과 커서를 반환합니다.
func BackspaceAt(text string, cursor int) (string, int) {
	runes := []rune(text)
	cursor = clampRange(cursor, 0, len(runes))
	if cursor == 0 || len(runes) == 0 {
		return text, cursor
	}
	out := make([]rune, 0, len(runes)-1)
	out = append(out, runes[:cursor-1]...)
	out = append(out, runes[cursor:]...)
	return string(out), cursor - 1
}

// DeleteAt는 cursor 위치의 문자 1개를 삭제하고 새 문자열과 커서를 반환합니다.
func DeleteAt(text string, cursor int) (string, int) {
	runes := []rune(text)
	cursor = clampRange(cursor, 0, len(runes))
	if cursor >= len(runes) {
		return text, cursor
	}
	out := make([]rune, 0, len(runes)-1)
	out = append(out, runes[:cursor]...)
	out = append(out, runes[cursor+1:]...)
	return string(out), cursor
}

// MoveCursorWordLeft는 cursor 기준 왼쪽 이전 단어의 시작 rune 인덱스를 반환합니다.
func MoveCursorWordLeft(text string, cursor int) int {
	runes := []rune(text)
	pos := clampRange(cursor, 0, len(runes))
	for pos > 0 && isWordSeparator(runes[pos-1]) {
		pos--
	}
	for pos > 0 && !isWordSeparator(runes[pos-1]) {
		pos--
	}
	return pos
}

// MoveCursorWordRight는 cursor 기준 오른쪽 다음 단어의 끝(또는 시작) rune 인덱스를 반환합니다.
func MoveCursorWordRight(text string, cursor int) int {
	runes := []rune(text)
	pos := clampRange(cursor, 0, len(runes))
	for pos < len(runes) && !isWordSeparator(runes[pos]) {
		pos++
	}
	for pos < len(runes) && isWordSeparator(runes[pos]) {
		pos++
	}
	return pos
}

func isWordSeparator(r rune) bool {
	return unicode.IsSpace(r) || r == '/' || r == ',' || r == ':' || r == '-' || r == '.'
}

func runeCellWidth(r rune) int {
	w := DisplayWidth(string(r))
	if w < 0 {
		return 0
	}
	return w
}

// ComputeTextInputView는 availW 셀 폭 안에 cursor가 항상 보이도록 수평 슬라이딩 윈도우를 계산합니다.
// 반환값은 (보이는 시작 rune 인덱스, 보이는 문자열, 시작점 대비 커서의 셀 오프셋)입니다.
func ComputeTextInputView(text string, cursor, availW int) (viewStartRune int, visible string, cursorCellOffset int) {
	if availW < 1 {
		availW = 1
	}
	runes := []rune(text)
	cursor = clampRange(cursor, 0, len(runes))

	// 커서 위치 문자(또는 끝 공백)를 표시할 여유 폭을 확보
	cursorGlyphW := 1
	if cursor < len(runes) {
		if cw := runeCellWidth(runes[cursor]); cw > 1 {
			cursorGlyphW = cw
		}
	}
	maxBeforeW := availW - cursorGlyphW
	if maxBeforeW < 0 {
		maxBeforeW = 0
	}

	// 커서 앞쪽 문자열이 maxBeforeW 이내에 들어오도록 viewStartRune을 역방향 계산
	viewStart := cursor
	usedBefore := 0
	for viewStart > 0 {
		w := runeCellWidth(runes[viewStart-1])
		if usedBefore+w > maxBeforeW {
			break
		}
		usedBefore += w
		viewStart--
	}

	var b strings.Builder
	used := 0
	for i := viewStart; i < len(runes); i++ {
		w := runeCellWidth(runes[i])
		if used+w > availW {
			break
		}
		b.WriteRune(runes[i])
		used += w
	}

	return viewStart, b.String(), usedBefore
}

// CursorIndexFromClickX는 마우스 클릭의 입력 영역 내 상대 X좌표(clickRelX)를 가장 가까운 rune 인덱스로 변환합니다.
func CursorIndexFromClickX(text string, viewStartRune, clickRelX int) int {
	runes := []rune(text)
	start := clampRange(viewStartRune, 0, len(runes))
	if clickRelX <= 0 {
		return start
	}
	cellX := 0
	for i := start; i < len(runes); i++ {
		w := runeCellWidth(runes[i])
		if w == 0 {
			continue
		}
		// 1셀 문자는 셀 클릭 시 해당 인덱스, 2셀 문자(한글 등)는 왼쪽 반이면 i, 오른쪽 반이면 i+1
		if clickRelX < cellX+(w+1)/2 {
			return i
		}
		if clickRelX < cellX+w {
			return i + 1
		}
		cellX += w
	}
	return len(runes)
}

// DrawTextInputField는 단일 줄 텍스트 입력 박스를 그리고 활성 시 커서를 시각화하며 히트 정보를 반환합니다.
func DrawTextInputField(
	screen tcell.Screen,
	rect PanelRect,
	id int,
	text string,
	cursor int,
	active bool,
	blinkOn bool,
	style tcell.Style,
	hm *HitMap,
) TextInputHit {
	FillRect(screen, rect, style)
	textStartX := rect.X + 1
	availW := maxInt(1, rect.W-2)
	runes := []rune(text)
	cur := clampRange(cursor, 0, len(runes))

	viewStart := 0
	visible := ""
	curCell := 0
	if active {
		viewStart, visible, curCell = ComputeTextInputView(text, cur, availW)
	} else {
		visible = TruncateDisplay(text, availW, "…")
	}

	DrawString(screen, textStartX, rect.Y, visible, style)

	if active && hm != nil {
		cursorX := minInt(textStartX+curCell, rect.X+rect.W-1)
		hm.CursorVisible = true
		hm.CursorX = cursorX
		hm.CursorY = rect.Y
		if blinkOn {
			curGlyph := " "
			if cur < len(runes) {
				curGlyph = string(runes[cur])
			}
			DrawString(screen, cursorX, rect.Y, curGlyph, style.Reverse(true))
		}
	}

	return TextInputHit{
		Rect:          rect,
		ID:            id,
		TextStartX:    textStartX,
		ViewStartRune: viewStart,
	}
}

func clampRange(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
