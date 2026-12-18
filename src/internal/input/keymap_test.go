// =======================================
// @author : parkjunhong77@gmail.com
// @title : 비영문 키보드 단축키 정규화 및 키 라우팅 단위 테스트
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
	// 완성형 한글 음절('가' = ㄱ(r) + ㅏ(k))은 차단하지 않고 2벌식 키 시퀀스로 분해되어야 함
	evSyllable := tcell.NewEventKey(tcell.KeyRune, '가', tcell.ModNone)
	seq := TranslateKeys(evSyllable)
	if len(seq) != 2 || seq[0].Action != ActionRescan || seq[1].Action != ActionMoveUp {
		t.Errorf("'가' -> seq = %+v, want [ActionRescan, ActionMoveUp]", seq)
	}
	// 겹모음('ㅘ' = ㅗ(h) + ㅏ(k)) 분해 확인
	evCompound := tcell.NewEventKey(tcell.KeyRune, 'ㅘ', tcell.ModNone)
	cseq := TranslateKeys(evCompound)
	if len(cseq) != 2 || cseq[0].Action != ActionHelp || cseq[1].Action != ActionMoveUp {
		t.Errorf("'ㅘ' -> seq = %+v, want [ActionHelp, ActionMoveUp]", cseq)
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

func TestTranslateKey_NonLatinLayoutsAndCtrl(t *testing.T) {
	cases := []struct {
		name string
		r    rune
		want Action
	}{
		{"Fullwidth 3", '３', ActionTab3},
		{"Fullwidth Q", 'Ｑ', ActionQuit},
		{"Fullwidth slash", '／', ActionSearch},
		{"CJK left bracket", '「', ActionResizeLeft},
		{"CJK right bracket", '」', ActionResizeRight},
		{"Russian й -> q", 'й', ActionQuit},
		{"Russian а -> f", 'а', ActionFilterCycle},
		{"Russian о -> j", 'о', ActionMoveDown},
		{"Russian л -> k", 'л', ActionMoveUp},
		{"Greek ε -> e", 'ε', ActionExport},
		{"Greek ψ -> c", 'ψ', ActionCopy},
		{"Hebrew ד -> s", 'ד', ActionSave},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TranslateKey(tcell.NewEventKey(tcell.KeyRune, tc.r, tcell.ModNone))
			if got.Action != tc.want {
				t.Errorf("%s (%q) -> %v, want %v", tc.name, tc.r, got.Action, tc.want)
			}
		})
	}

	// 비영문 레이아웃에서 Ctrl+O 및 Ctrl+C 판별 검증
	if !IsCtrlO(tcell.NewEventKey(tcell.KeyCtrlO, 0, tcell.ModCtrl)) {
		t.Error("expected KeyCtrlO to match IsCtrlO")
	}
	if !IsCtrlO(tcell.NewEventKey(tcell.KeyRune, 'ㅐ', tcell.ModCtrl)) {
		t.Error("expected Ctrl+'ㅐ' (Korean o) to match IsCtrlO")
	}
	if !IsCtrlO(tcell.NewEventKey(tcell.KeyRune, 'щ', tcell.ModCtrl)) {
		t.Error("expected Ctrl+'щ' (Russian o) to match IsCtrlO")
	}
	if !IsCtrlC(tcell.NewEventKey(tcell.KeyRune, 'ㅊ', tcell.ModCtrl)) {
		t.Error("expected Ctrl+'ㅊ' (Korean c) to match IsCtrlC")
	}
	// Ctrl+O가 일반 정렬(ActionSortCycle)로 오인되지 않아야 함
	if got := TranslateKey(tcell.NewEventKey(tcell.KeyRune, 'ㅐ', tcell.ModCtrl)); got.Action != ActionNone {
		t.Errorf("Ctrl+'ㅐ' in TranslateKey should be ActionNone, got %v", got.Action)
	}
}

func TestTranslateKey_TabCycleMaximizeAndReset(t *testing.T) {
	cases := []struct {
		name string
		ev   *tcell.EventKey
		want Action
	}{
		{"Shift+Tab", tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModShift), ActionTabPrev},
		{"Backtab", tcell.NewEventKey(tcell.KeyBacktab, 0, tcell.ModNone), ActionTabPrev},
		{"Tab", tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone), ActionSwitchPane},
		{"Ctrl+PgUp", tcell.NewEventKey(tcell.KeyPgUp, 0, tcell.ModCtrl), ActionTabPrev},
		{"Ctrl+PgDn", tcell.NewEventKey(tcell.KeyPgDn, 0, tcell.ModCtrl), ActionTabNext},
		{"PgUp", tcell.NewEventKey(tcell.KeyPgUp, 0, tcell.ModNone), ActionPageUp},
		{"PgDn", tcell.NewEventKey(tcell.KeyPgDn, 0, tcell.ModNone), ActionPageDown},
		{"z", tcell.NewEventKey(tcell.KeyRune, 'z', tcell.ModNone), ActionToggleMaximize},
		{"Hangul ㅋ -> z", tcell.NewEventKey(tcell.KeyRune, 'ㅋ', tcell.ModNone), ActionToggleMaximize},
		{"=", tcell.NewEventKey(tcell.KeyRune, '=', tcell.ModNone), ActionResetSplit},
		{"Fullwidth ＝", tcell.NewEventKey(tcell.KeyRune, '＝', tcell.ModNone), ActionResetSplit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := TranslateKey(tc.ev); got.Action != tc.want {
				t.Errorf("%s -> %v, want %v", tc.name, got.Action, tc.want)
			}
		})
	}
}
