// =======================================
// @author : parkjunhong77@gmail.com
// @title : 한글 2벌식 자모 단축키 정규화 및 TUI 키 입력 라우팅
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package input은 TUI 워크벤치의 키 입력을 한글 2벌식 자모 및 전각 문자에서
// 대응하는 영문 ASCII 단축키로 정규화하고 논리적 Action으로 변환합니다.
package input

import "github.com/gdamore/tcell/v2"

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.17.1"

// Action은 TUI 이벤트 루프가 처리할 논리적 사용자 명령입니다.
type Action int

// 지원되는 TUI 논리적 액션 상수입니다.
const (
	ActionNone Action = iota
	ActionQuit
	ActionInterrupt
	ActionCancel
	ActionConfirm
	ActionTabNext
	ActionTabPrev
	ActionSwitchPane
	ActionTab1
	ActionTab2
	ActionTab3
	ActionTab4
	ActionTab5
	ActionMoveUp
	ActionMoveDown
	ActionMoveLeft
	ActionMoveRight
	ActionResizeLeft
	ActionResizeRight
	ActionPageUp
	ActionPageDown
	ActionHome
	ActionEnd
	ActionFilterCycle
	ActionSortCycle
	ActionSearch
	ActionEditNote
	ActionCopy
	ActionSave
	ActionExport
	ActionRescan
	ActionDiffBaseline
	ActionDiffCompare
	ActionSettings
	ActionHelp
	ActionToggleMode
	ActionDelete
)

// KeyEventResult는 tcell.EventKey를 해석한 논리적 액션 및 선택적 힌트 메시지입니다.
type KeyEventResult struct {
	Action         Action
	Hint           string
	NormalizedRune rune
}

var korean2SetToASCII = map[rune]rune{
	// 한글 2벌식 호환 자모 (U+3131~U+3163)
	'ㅂ': 'q', 'ㅃ': 'Q',
	'ㅈ': 'w', 'ㅉ': 'W',
	'ㄷ': 'e', 'ㄸ': 'E',
	'ㄱ': 'r', 'ㄲ': 'R',
	'ㅅ': 't', 'ㅆ': 'T',
	'ㅁ': 'a',
	'ㄴ': 's',
	'ㅇ': 'd',
	'ㄹ': 'f',
	'ㅎ': 'g',
	'ㅋ': 'z',
	'ㅌ': 'x',
	'ㅊ': 'c',
	'ㅍ': 'v',
	'ㅛ': 'y',
	'ㅕ': 'u',
	'ㅑ': 'i',
	'ㅐ': 'o', 'ㅒ': 'O',
	'ㅔ': 'p', 'ㅖ': 'P',
	'ㅗ': 'h',
	'ㅓ': 'j',
	'ㅏ': 'k',
	'ㅣ': 'l',
	'ㅠ': 'b',
	'ㅜ': 'n',
	'ㅡ': 'm',
	// 조합용 초/중성 자모 (macOS NFD 등 대응)
	'\u1100': 'r', '\u1101': 'R', '\u1102': 's', '\u1103': 'e', '\u1104': 'E',
	'\u1105': 'f', '\u1106': 'a', '\u1107': 'q', '\u1108': 'Q', '\u1109': 't',
	'\u110a': 'T', '\u110b': 'd', '\u110c': 'w', '\u110d': 'W', '\u110e': 'c',
	'\u110f': 'z', '\u1110': 'x', '\u1111': 'v', '\u1112': 'g',
	'\u1161': 'k', '\u1162': 'o', '\u1163': 'i', '\u1164': 'O', '\u1165': 'j',
	'\u1166': 'p', '\u1167': 'u', '\u1168': 'P', '\u1169': 'h', '\u116d': 'y',
	'\u116e': 'n', '\u1172': 'b', '\u1173': 'm', '\u1175': 'l',
}

// NormalizeShortcutRune은 한글 2벌식 자모 및 전각 문자를 영문 단축키로 정규화합니다.
func NormalizeShortcutRune(r rune) (mapped rune, blockedHint string) {
	if ascii, ok := korean2SetToASCII[r]; ok {
		return ascii, ""
	}
	if r == '\u3000' {
		return ' ', ""
	}
	if r >= 0xFF01 && r <= 0xFF5E {
		return r - 0xFEE0, ""
	}
	if r >= 0xAC00 && r <= 0xD7A3 {
		return 0, "한글 완성형 음절이 입력되었습니다. 한/영 전환 후 영문 또는 단자모 키를 사용하세요."
	}
	return r, ""
}

// IsCtrlC는 프로토콜에 무관하게 Ctrl+C 입력인지 판별합니다.
func IsCtrlC(ev *tcell.EventKey) bool {
	if ev == nil {
		return false
	}
	switch ev.Key() {
	case tcell.KeyCtrlC, tcell.KeyETX:
		return true
	case tcell.KeyRune:
		if (ev.Modifiers() & tcell.ModCtrl) != 0 {
			r := ev.Rune()
			return r == 'c' || r == 'C'
		}
	}
	return false
}

// TranslateKey는 일반 네비게이션 모드에서 tcell.EventKey를 논리적 Action으로 변환합니다.
func TranslateKey(ev *tcell.EventKey) KeyEventResult {
	if ev == nil {
		return KeyEventResult{Action: ActionNone}
	}
	if IsCtrlC(ev) {
		return KeyEventResult{Action: ActionInterrupt}
	}
	hasShift := (ev.Modifiers() & tcell.ModShift) != 0
	hasCtrl := (ev.Modifiers() & tcell.ModCtrl) != 0

	switch ev.Key() {
	case tcell.KeyEscape:
		return KeyEventResult{Action: ActionCancel}
	case tcell.KeyEnter:
		return KeyEventResult{Action: ActionConfirm}
	case tcell.KeyTab:
		if hasShift {
			return KeyEventResult{Action: ActionTabPrev}
		}
		return KeyEventResult{Action: ActionSwitchPane}
	case tcell.KeyBacktab:
		return KeyEventResult{Action: ActionTabPrev}
	case tcell.KeyUp:
		return KeyEventResult{Action: ActionMoveUp}
	case tcell.KeyDown:
		return KeyEventResult{Action: ActionMoveDown}
	case tcell.KeyLeft:
		if hasShift || hasCtrl {
			return KeyEventResult{Action: ActionResizeLeft}
		}
		return KeyEventResult{Action: ActionMoveLeft}
	case tcell.KeyRight:
		if hasShift || hasCtrl {
			return KeyEventResult{Action: ActionResizeRight}
		}
		return KeyEventResult{Action: ActionMoveRight}
	case tcell.KeyPgUp:
		return KeyEventResult{Action: ActionPageUp}
	case tcell.KeyPgDn:
		return KeyEventResult{Action: ActionPageDown}
	case tcell.KeyHome:
		return KeyEventResult{Action: ActionHome}
	case tcell.KeyEnd:
		return KeyEventResult{Action: ActionEnd}
	case tcell.KeyF1:
		return KeyEventResult{Action: ActionHelp}
	case tcell.KeyF3:
		return KeyEventResult{Action: ActionSettings}
	case tcell.KeyF5:
		return KeyEventResult{Action: ActionRescan}
	case tcell.KeyRune:
		raw := ev.Rune()
		if raw == 0 {
			return KeyEventResult{Action: ActionNone}
		}
		mapped, hint := NormalizeShortcutRune(raw)
		if hint != "" {
			return KeyEventResult{Action: ActionNone, Hint: hint}
		}
		return translateRune(mapped)
	default:
		return KeyEventResult{Action: ActionNone}
	}
}

func translateRune(r rune) KeyEventResult {
	res := KeyEventResult{NormalizedRune: r}
	switch r {
	case '1':
		res.Action = ActionTab1
	case '2':
		res.Action = ActionTab2
	case '3':
		res.Action = ActionTab3
	case '4':
		res.Action = ActionTab4
	case '5':
		res.Action = ActionTab5
	case '[':
		res.Action = ActionResizeLeft
	case ']':
		res.Action = ActionResizeRight
	case 'q', 'Q':
		res.Action = ActionQuit
	case 'j', 'J':
		res.Action = ActionMoveDown
	case 'k', 'K':
		res.Action = ActionMoveUp
	case 'f', 'F':
		res.Action = ActionFilterCycle
	case 'o', 'O':
		res.Action = ActionSortCycle
	case '/':
		res.Action = ActionSearch
	case 'n', 'N':
		res.Action = ActionEditNote
	case 'c', 'C', 'y', 'Y':
		res.Action = ActionCopy
	case 's', 'S':
		res.Action = ActionSave
	case 'e', 'E':
		res.Action = ActionExport
	case 'r', 'R':
		res.Action = ActionRescan
	case 'b', 'B':
		res.Action = ActionDiffBaseline
	case 'd', 'D':
		res.Action = ActionDiffCompare
	case 'm', 'M':
		res.Action = ActionToggleMode
	case 'x', 'X':
		res.Action = ActionDelete
	case '?':
		res.Action = ActionHelp
	case 'h', 'H':
		res.Action = ActionHelp
	default:
		res.Action = ActionNone
	}
	return res
}
