// =======================================
// @author : parkjunhong77@gmail.com
// @title : 한글 2벌식 단축키 정규화 및 키 라우팅 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package input

import (
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestTranslateKey_Korean2Set(t *testing.T) {
	evQ := tcell.NewEventKey(tcell.KeyRune, 'ㅂ', tcell.ModNone)
	if got := TranslateKey(evQ); got.Action != ActionQuit {
		t.Errorf("'ㅂ' -> Action = %v, want ActionQuit", got.Action)
	}
	evN := tcell.NewEventKey(tcell.KeyRune, 'ㅜ', tcell.ModNone)
	if got := TranslateKey(evN); got.Action != ActionEditNote {
		t.Errorf("'ㅜ' -> Action = %v, want ActionEditNote", got.Action)
	}
	evE := tcell.NewEventKey(tcell.KeyRune, 'ㄷ', tcell.ModNone)
	if got := TranslateKey(evE); got.Action != ActionExport {
		t.Errorf("'ㄷ' -> Action = %v, want ActionExport", got.Action)
	}
	evSyllable := tcell.NewEventKey(tcell.KeyRune, '가', tcell.ModNone)
	if got := TranslateKey(evSyllable); got.Action != ActionNone || got.Hint == "" {
		t.Errorf("completed Hangul syllable should be blocked with hint, got %+v", got)
	}
	if got := TranslateKey(tcell.NewEventKey(tcell.KeyLeft, 0, tcell.ModShift)); got.Action != ActionResizeLeft {
		t.Errorf("Shift+Left -> %v, want ActionResizeLeft", got.Action)
	}
	if got := TranslateKey(tcell.NewEventKey(tcell.KeyRight, 0, tcell.ModCtrl)); got.Action != ActionResizeRight {
		t.Errorf("Ctrl+Right -> %v, want ActionResizeRight", got.Action)
	}
	if got := TranslateKey(tcell.NewEventKey(tcell.KeyRune, '[', tcell.ModNone)); got.Action != ActionResizeLeft {
		t.Errorf("'[' -> %v, want ActionResizeLeft", got.Action)
	}
}
