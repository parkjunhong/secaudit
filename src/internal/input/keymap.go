// =======================================
// @author : parkjunhong77@gmail.com
// @title : 비영문 키보드(한글 2벌식·다국어·전각) 단축키 정규화 및 TUI 키 입력 라우팅
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package input은 TUI 워크벤치의 키 입력을 한글 2벌식(단자모·겹자모·NFD·완성형 음절),
// 전각/CJK 기호 및 주요 비라틴 키보드 레이아웃에서 대응하는 영문 ASCII 단축키로 정규화하고
// 논리적 Action으로 변환합니다.
package input

import "github.com/gdamore/tcell/v2"

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.28.1"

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
	ActionTab6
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
	ActionSchedule
	ActionHelp
	ActionToggleMode
	ActionDelete
	ActionToggleMaximize
	ActionResetSplit
)

// KeyEventResult는 tcell.EventKey를 해석한 논리적 액션 및 선택적 힌트 메시지입니다.
type KeyEventResult struct {
	Action         Action
	Hint           string
	NormalizedRune rune
}

// 한글 2벌식 초성(19)·중성(21)·종성(28)에 대응하는 영문 QWERTY 물리 키 시퀀스입니다.
var (
	hangulChoseongKeys = [19]string{
		"r", "R", "s", "e", "E", "f", "a", "q", "Q", "t", "T", "d", "w", "W", "c", "z", "x", "v", "g",
	}
	hangulJungseongKeys = [21]string{
		"k", "o", "i", "O", "j", "p", "u", "P", "h", "hk", "ho", "hl", "y", "n", "nj", "np", "nl", "b", "m", "ml", "l",
	}
	hangulJongseongKeys = [28]string{
		"", "r", "R", "rt", "s", "sw", "sg", "e", "f", "fr", "fa", "fq", "ft", "fx", "fv", "fg",
		"a", "q", "qt", "t", "T", "d", "w", "c", "z", "x", "v", "g",
	}
)

// nonLatinToASCII는 영어가 아닌 키보드 레이아웃 문자를 대응하는 영문 QWERTY 물리 키 시퀀스로 매핑합니다.
var nonLatinToASCII = map[rune]string{
	// 한글 2벌식 호환 단자모 및 겹자모 (U+3131~U+3163)
	'ㄱ': "r", 'ㄲ': "R", 'ㄳ': "rt",
	'ㄴ': "s", 'ㄵ': "sw", 'ㄶ': "sg",
	'ㄷ': "e", 'ㄸ': "E",
	'ㄹ': "f", 'ㄺ': "fr", 'ㄻ': "fa", 'ㄼ': "fq", 'ㄽ': "ft", 'ㄾ': "fx", 'ㄿ': "fv", 'ㅀ': "fg",
	'ㅁ': "a",
	'ㅂ': "q", 'ㅃ': "Q", 'ㅄ': "qt",
	'ㅅ': "t", 'ㅆ': "T",
	'ㅇ': "d",
	'ㅈ': "w", 'ㅉ': "W",
	'ㅊ': "c",
	'ㅋ': "z",
	'ㅌ': "x",
	'ㅍ': "v",
	'ㅎ': "g",
	'ㅏ': "k", 'ㅐ': "o", 'ㅑ': "i", 'ㅒ': "O",
	'ㅓ': "j", 'ㅔ': "p", 'ㅕ': "u", 'ㅖ': "P",
	'ㅗ': "h", 'ㅘ': "hk", 'ㅙ': "ho", 'ㅚ': "hl", 'ㅛ': "y",
	'ㅜ': "n", 'ㅝ': "nj", 'ㅞ': "np", 'ㅟ': "nl", 'ㅠ': "b",
	'ㅡ': "m", 'ㅢ': "ml", 'ㅣ': "l",

	// 한글 조합용 NFD 초성 (U+1100~U+1112)
	'\u1100': "r", '\u1101': "R", '\u1102': "s", '\u1103': "e", '\u1104': "E",
	'\u1105': "f", '\u1106': "a", '\u1107': "q", '\u1108': "Q", '\u1109': "t",
	'\u110a': "T", '\u110b': "d", '\u110c': "w", '\u110d': "W", '\u110e': "c",
	'\u110f': "z", '\u1110': "x", '\u1111': "v", '\u1112': "g",

	// 한글 조합용 NFD 중성 (U+1161~U+1175)
	'\u1161': "k", '\u1162': "o", '\u1163': "i", '\u1164': "O", '\u1165': "j",
	'\u1166': "p", '\u1167': "u", '\u1168': "P", '\u1169': "h", '\u116a': "hk",
	'\u116b': "ho", '\u116c': "hl", '\u116d': "y", '\u116e': "n", '\u116f': "nj",
	'\u1170': "np", '\u1171': "nl", '\u1172': "b", '\u1173': "m", '\u1174': "ml",
	'\u1175': "l",

	// 한글 조합용 NFD 종성 (U+11A8~U+11C2)
	'\u11a8': "r", '\u11a9': "R", '\u11aa': "rt", '\u11ab': "s", '\u11ac': "sw",
	'\u11ad': "sg", '\u11ae': "e", '\u11af': "f", '\u11b0': "fr", '\u11b1': "fa",
	'\u11b2': "fq", '\u11b3': "ft", '\u11b4': "fx", '\u11b5': "fv", '\u11b6': "fg",
	'\u11b7': "a", '\u11b8': "q", '\u11b9': "qt", '\u11ba': "t", '\u11bb': "T",
	'\u11bc': "d", '\u11bd': "w", '\u11be': "c", '\u11bf': "z", '\u11c0': "x",
	'\u11c1': "v", '\u11c2': "g",

	// CJK 괄호·구두점 (일본어/중국어 IME 상태 대응)
	'「': "[", '」': "]", '『': "[", '』': "]", '【': "[", '】': "]", '・': "/", '。': ".",

	// 러시아어 키릴 표준 레이아웃 (ЙЦУКЕН ↔ QWERTY)
	'й': "q", 'Й': "Q", 'ц': "w", 'Ц': "W", 'у': "e", 'У': "E",
	'к': "r", 'К': "R", 'е': "t", 'Е': "T", 'н': "y", 'Н': "Y",
	'г': "u", 'Г': "U", 'ш': "i", 'Ш': "I", 'щ': "o", 'Щ': "O",
	'з': "p", 'З': "P", 'х': "[", 'Х': "[", 'ъ': "]", 'Ъ': "]",
	'ф': "a", 'Ф': "A", 'ы': "s", 'Ы': "S", 'в': "d", 'В': "D",
	'а': "f", 'А': "F", 'п': "g", 'П': "G", 'р': "h", 'Р': "H",
	'о': "j", 'О': "J", 'л': "k", 'Л': "K", 'д': "l", 'Д': "L",
	'я': "z", 'Я': "Z", 'ч': "x", 'Ч': "X", 'с': "c", 'С': "C",
	'м': "v", 'М': "V", 'и': "b", 'И': "B", 'т': "n", 'Т': "N",
	'ь': "m", 'Ь': "M",

	// 그리스어 표준 레이아웃 (QWERTY 물리 위치)
	'ς': "w",
	'ε': "e", 'Ε': "E", 'ρ': "r", 'Ρ': "R", 'τ': "t", 'Τ': "T",
	'υ': "y", 'Υ': "Y", 'θ': "u", 'Θ': "U", 'ι': "i", 'Ι': "I",
	'ο': "o", 'Ο': "O", 'π': "p", 'Π': "P", 'α': "a", 'Α': "A",
	'σ': "s", 'Σ': "S", 'δ': "d", 'Δ': "D", 'φ': "f", 'Φ': "F",
	'γ': "g", 'Γ': "G", 'η': "h", 'Η': "H", 'ξ': "j", 'Ξ': "J",
	'κ': "k", 'Κ': "K", 'λ': "l", 'Λ': "L", 'ζ': "z", 'Ζ': "Z",
	'χ': "x", 'Χ': "X", 'ψ': "c", 'Ψ': "C", 'ω': "v", 'Ω': "V",
	'β': "b", 'Β': "B", 'ν': "n", 'Ν': "N", 'μ': "m", 'Μ': "M",

	// 히브리어 표준 레이아웃 (QWERTY 물리 위치)
	'ק': "e", 'ר': "r", 'א': "t", 'ט': "y", 'ו': "u", 'ן': "i", 'ם': "o", 'פ': "p",
	'ש': "a", 'ד': "s", 'ג': "d", 'כ': "f", 'ע': "g", 'י': "h", 'ח': "j", 'ל': "k", 'ך': "l",
	'ז': "z", 'ס': "x", 'ב': "c", 'ה': "v", 'נ': "b", 'מ': "n", 'צ': "m",
}

// NormalizeShortcutRunes는 비영문 키보드 문자(한글 2벌식 자모/완성형 음절, 전각, 키릴·그리스어·히브리어 등)를
// 대응하는 1개 이상의 영문 ASCII 단축키 시퀀스로 정규화합니다.
func NormalizeShortcutRunes(r rune) []rune {
	if r == 0 {
		return nil
	}
	if seq, ok := nonLatinToASCII[r]; ok {
		return []rune(seq)
	}
	if r == '\u3000' {
		return []rune{' '}
	}
	if r >= 0xFF01 && r <= 0xFF5E {
		return []rune{r - 0xFEE0}
	}
	if r >= 0xAC00 && r <= 0xD7A3 {
		idx := int(r - 0xAC00)
		cho := idx / (21 * 28)
		jung := (idx % (21 * 28)) / 28
		jong := idx % 28
		seq := hangulChoseongKeys[cho] + hangulJungseongKeys[jung] + hangulJongseongKeys[jong]
		return []rune(seq)
	}
	return []rune{r}
}

// NormalizeShortcutRune은 단일 문자 또는 분해된 시퀀스의 대표 영문 단축키 문자를 반환합니다.
// 비영문 입력을 차단하지 않으므로 blockedHint는 항상 빈 문자열을 반환합니다.
func NormalizeShortcutRune(r rune) (mapped rune, blockedHint string) {
	runes := NormalizeShortcutRunes(r)
	if len(runes) == 0 {
		return 0, ""
	}
	return runes[len(runes)-1], ""
}

// IsCtrlKey는 터미널 키보드 프로토콜 및 키보드 언어(한글/비영문 레이아웃 포함)에 무관하게
// 지정된 Ctrl+<영문소문자> 단축키(예: 'c', 'o', 'a', 'e')가 눌렸는지 판별합니다.
func IsCtrlKey(ev *tcell.EventKey, asciiLower rune) bool {
	if ev == nil || asciiLower < 'a' || asciiLower > 'z' {
		return false
	}
	if ctrlKey, ok := asciiToCtrlKey(asciiLower); ok && ev.Key() == ctrlKey {
		return true
	}
	if ev.Key() == tcell.KeyRune && (ev.Modifiers()&tcell.ModCtrl) != 0 {
		for _, nr := range NormalizeShortcutRunes(ev.Rune()) {
			if toLowerASCII(nr) == asciiLower {
				return true
			}
		}
	}
	return false
}

// IsCtrlC는 프로토콜 및 키보드 언어에 무관하게 Ctrl+C 입력인지 판별합니다.
func IsCtrlC(ev *tcell.EventKey) bool {
	if ev == nil {
		return false
	}
	if ev.Key() == tcell.KeyETX {
		return true
	}
	return IsCtrlKey(ev, 'c')
}

// IsCtrlO는 프로토콜 및 키보드 언어에 무관하게 Ctrl+O 입력인지 판별합니다.
func IsCtrlO(ev *tcell.EventKey) bool {
	return IsCtrlKey(ev, 'o')
}

func asciiToCtrlKey(asciiLower rune) (tcell.Key, bool) {
	switch asciiLower {
	case 'a':
		return tcell.KeyCtrlA, true
	case 'b':
		return tcell.KeyCtrlB, true
	case 'c':
		return tcell.KeyCtrlC, true
	case 'd':
		return tcell.KeyCtrlD, true
	case 'e':
		return tcell.KeyCtrlE, true
	case 'f':
		return tcell.KeyCtrlF, true
	case 'g':
		return tcell.KeyCtrlG, true
	case 'h':
		return tcell.KeyCtrlH, true
	case 'i':
		return tcell.KeyCtrlI, true
	case 'j':
		return tcell.KeyCtrlJ, true
	case 'k':
		return tcell.KeyCtrlK, true
	case 'l':
		return tcell.KeyCtrlL, true
	case 'm':
		return tcell.KeyCtrlM, true
	case 'n':
		return tcell.KeyCtrlN, true
	case 'o':
		return tcell.KeyCtrlO, true
	case 'p':
		return tcell.KeyCtrlP, true
	case 'q':
		return tcell.KeyCtrlQ, true
	case 'r':
		return tcell.KeyCtrlR, true
	case 's':
		return tcell.KeyCtrlS, true
	case 't':
		return tcell.KeyCtrlT, true
	case 'u':
		return tcell.KeyCtrlU, true
	case 'v':
		return tcell.KeyCtrlV, true
	case 'w':
		return tcell.KeyCtrlW, true
	case 'x':
		return tcell.KeyCtrlX, true
	case 'y':
		return tcell.KeyCtrlY, true
	case 'z':
		return tcell.KeyCtrlZ, true
	default:
		return 0, false
	}
}

func toLowerASCII(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

// TranslateKeys는 일반 네비게이션 모드에서 tcell.EventKey를 1개 이상의 논리적 Action으로 변환합니다.
// 한글 완성형 음절이나 겹자모가 입력된 경우 대응하는 물리 키 시퀀스 전체를 순서대로 반환합니다.
func TranslateKeys(ev *tcell.EventKey) []KeyEventResult {
	if ev == nil {
		return nil
	}
	if IsCtrlC(ev) {
		return []KeyEventResult{{Action: ActionInterrupt}}
	}
	hasShift := (ev.Modifiers() & tcell.ModShift) != 0
	hasCtrl := (ev.Modifiers() & tcell.ModCtrl) != 0

	switch ev.Key() {
	case tcell.KeyEscape:
		return []KeyEventResult{{Action: ActionCancel}}
	case tcell.KeyEnter:
		return []KeyEventResult{{Action: ActionConfirm}}
	case tcell.KeyTab:
		if hasShift {
			return []KeyEventResult{{Action: ActionTabPrev}}
		}
		return []KeyEventResult{{Action: ActionSwitchPane}}
	case tcell.KeyBacktab:
		return []KeyEventResult{{Action: ActionTabPrev}}
	case tcell.KeyUp:
		return []KeyEventResult{{Action: ActionMoveUp}}
	case tcell.KeyDown:
		return []KeyEventResult{{Action: ActionMoveDown}}
	case tcell.KeyLeft:
		if hasShift || hasCtrl {
			return []KeyEventResult{{Action: ActionResizeLeft}}
		}
		return []KeyEventResult{{Action: ActionMoveLeft}}
	case tcell.KeyRight:
		if hasShift || hasCtrl {
			return []KeyEventResult{{Action: ActionResizeRight}}
		}
		return []KeyEventResult{{Action: ActionMoveRight}}
	case tcell.KeyPgUp:
		if hasCtrl {
			return []KeyEventResult{{Action: ActionTabPrev}}
		}
		return []KeyEventResult{{Action: ActionPageUp}}
	case tcell.KeyPgDn:
		if hasCtrl {
			return []KeyEventResult{{Action: ActionTabNext}}
		}
		return []KeyEventResult{{Action: ActionPageDown}}
	case tcell.KeyHome:
		return []KeyEventResult{{Action: ActionHome}}
	case tcell.KeyEnd:
		return []KeyEventResult{{Action: ActionEnd}}
	case tcell.KeyF1:
		return []KeyEventResult{{Action: ActionHelp}}
	case tcell.KeyF3:
		return []KeyEventResult{{Action: ActionSettings}}
	case tcell.KeyF4:
		return []KeyEventResult{{Action: ActionSchedule}}
	case tcell.KeyF5:
		return []KeyEventResult{{Action: ActionRescan}}
	case tcell.KeyRune:
		if hasCtrl {
			return []KeyEventResult{{Action: ActionNone}}
		}
		raw := ev.Rune()
		if raw == 0 {
			return []KeyEventResult{{Action: ActionNone}}
		}
		mapped := NormalizeShortcutRunes(raw)
		if len(mapped) == 0 {
			return []KeyEventResult{{Action: ActionNone}}
		}
		results := make([]KeyEventResult, 0, len(mapped))
		for _, mr := range mapped {
			results = append(results, translateRune(mr))
		}
		return results
	default:
		return []KeyEventResult{{Action: ActionNone}}
	}
}

// TranslateKey는 일반 네비게이션 모드에서 tcell.EventKey를 대표 논리적 Action 1개로 변환합니다.
func TranslateKey(ev *tcell.EventKey) KeyEventResult {
	results := TranslateKeys(ev)
	if len(results) == 0 {
		return KeyEventResult{Action: ActionNone}
	}
	for _, r := range results {
		if r.Action != ActionNone {
			return r
		}
	}
	return results[0]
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
	case '6':
		res.Action = ActionTab6
	case '[':
		res.Action = ActionResizeLeft
	case ']':
		res.Action = ActionResizeRight
	case 'z', 'Z':
		res.Action = ActionToggleMaximize
	case '=':
		res.Action = ActionResetSplit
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
