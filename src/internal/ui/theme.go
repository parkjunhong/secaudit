// =======================================
// @author : parkjunhong77@gmail.com
// @title : 24-bit TrueColor 시맨틱 테마 4종 팔레트 (dockmon 디자인 계승)
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package ui는 tcell/v2 기반 24-bit TrueColor 테마 4종, CJK/이모지 표시 폭 유틸리티,
// 5탭 Split-Pane 보안 감사 워크벤치 뷰 및 모달 렌더링 계층을 제공합니다.
package ui

import (
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/config"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.17.1"

// Theme는 워크벤치 전역 UI 요소에 적용하는 시맨틱 tcell.Style 토큰 집합입니다.
type Theme struct {
	Name            string
	Base            tcell.Style
	Header          tcell.Style
	HeaderHost      tcell.Style
	HeaderIssues    tcell.Style
	Footer          tcell.Style
	FooterAuthorCap tcell.Style
	FooterAuthor    tcell.Style
	BorderFocus     tcell.Style
	Border          tcell.Style
	TabActive       tcell.Style
	TabInactive     tcell.Style
	ColHeader       tcell.Style
	RowSelected     tcell.Style
	RowSelectedDim  tcell.Style
	StatusOK        tcell.Style
	StatusWarn      tcell.Style
	StatusErr       tcell.Style
	StatusPending   tcell.Style
	StatusWaived    tcell.Style
	SevCritical     tcell.Style
	SevHigh         tcell.Style
	SevMedium       tcell.Style
	SevLow          tcell.Style
	Accent          tcell.Style
	HighlightCVE    tcell.Style
	FilterActive    tcell.Style
	FilterInactive  tcell.Style
	ActionBar       tcell.Style
	Dim             tcell.Style
	ModalBg         tcell.Style
	InputFocused    tcell.Style
	InputNormal     tcell.Style
}

// ResolveTheme는 설정 테마 이름에 대응하는 Theme를 반환합니다.
func ResolveTheme(name string) Theme {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case config.ThemeCatppuccinMocha:
		return themeCatppuccinMocha()
	case config.ThemeHighContrast:
		return themeHighContrast()
	case config.ThemeClassic:
		return themeClassic()
	default:
		return themeTokyoNight()
	}
}

func themeTokyoNight() Theme {
	base := tcell.StyleDefault.Foreground(tcell.NewRGBColor(0xc0, 0xca, 0xf5))
	hdrBg := tcell.NewRGBColor(0x1a, 0x1b, 0x26)
	hdrFg := tcell.NewRGBColor(0x7a, 0xa2, 0xf7)
	red := tcell.NewRGBColor(0xf7, 0x76, 0x8e)
	orange := tcell.NewRGBColor(0xff, 0x9e, 0x64)
	green := tcell.NewRGBColor(0x9e, 0xce, 0x6a)
	yellow := tcell.NewRGBColor(0xe0, 0xaf, 0x68)
	cyan := tcell.NewRGBColor(0x7d, 0xcf, 0xff)
	purple := tcell.NewRGBColor(0xbb, 0x9a, 0xf7)
	dimFg := tcell.NewRGBColor(0x56, 0x5f, 0x89)
	darkFg := tcell.NewRGBColor(0x15, 0x16, 0x1e)
	selBg := tcell.NewRGBColor(0x28, 0x34, 0x57)
	selDimBg := tcell.NewRGBColor(0x24, 0x28, 0x3b)

	return Theme{
		Name:            config.ThemeTokyoNight,
		Base:            base,
		Header:          tcell.StyleDefault.Background(hdrBg).Foreground(hdrFg).Bold(true),
		HeaderHost:      tcell.StyleDefault.Background(cyan).Foreground(darkFg).Bold(true),
		HeaderIssues:    tcell.StyleDefault.Background(red).Foreground(tcell.ColorWhite).Bold(true),
		Footer:          tcell.StyleDefault.Background(hdrBg).Foreground(tcell.NewRGBColor(0xa9, 0xb1, 0xd6)),
		FooterAuthorCap: tcell.StyleDefault.Background(hdrBg).Foreground(yellow),
		FooterAuthor:    tcell.StyleDefault.Background(yellow).Foreground(darkFg).Bold(true),
		BorderFocus:     tcell.StyleDefault.Foreground(cyan).Bold(true),
		Border:          tcell.StyleDefault.Foreground(tcell.NewRGBColor(0x41, 0x48, 0x68)),
		TabActive:       tcell.StyleDefault.Background(green).Foreground(darkFg).Bold(true),
		TabInactive:     tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xa9, 0xb1, 0xd6)),
		ColHeader:       tcell.StyleDefault.Foreground(hdrFg).Bold(true),
		RowSelected:     tcell.StyleDefault.Background(selBg).Foreground(tcell.NewRGBColor(0xc0, 0xca, 0xf5)).Bold(true),
		RowSelectedDim:  tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xa9, 0xb1, 0xd6)),
		StatusOK:        tcell.StyleDefault.Foreground(green).Bold(true),
		StatusWarn:      tcell.StyleDefault.Foreground(yellow).Bold(true),
		StatusErr:       tcell.StyleDefault.Foreground(red).Bold(true),
		StatusPending:   tcell.StyleDefault.Foreground(cyan).Bold(true),
		StatusWaived:    tcell.StyleDefault.Foreground(purple).Bold(true),
		SevCritical:     tcell.StyleDefault.Foreground(red).Bold(true),
		SevHigh:         tcell.StyleDefault.Foreground(orange).Bold(true),
		SevMedium:       tcell.StyleDefault.Foreground(yellow),
		SevLow:          tcell.StyleDefault.Foreground(green),
		Accent:          tcell.StyleDefault.Foreground(cyan).Bold(true),
		HighlightCVE:    tcell.StyleDefault.Background(red).Foreground(darkFg).Bold(true),
		FilterActive:    tcell.StyleDefault.Background(hdrFg).Foreground(darkFg).Bold(true),
		FilterInactive:  tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xa9, 0xb1, 0xd6)),
		ActionBar:       tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xa9, 0xb1, 0xd6)),
		Dim:             tcell.StyleDefault.Foreground(dimFg),
		ModalBg:         tcell.StyleDefault.Background(hdrBg).Foreground(tcell.NewRGBColor(0xc0, 0xca, 0xf5)),
		InputFocused:    tcell.StyleDefault.Background(selBg).Foreground(tcell.ColorWhite).Bold(true),
		InputNormal:     tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xc0, 0xca, 0xf5)),
	}
}

func themeCatppuccinMocha() Theme {
	base := tcell.StyleDefault.Foreground(tcell.NewRGBColor(0xcd, 0xd6, 0xf4))
	hdrBg := tcell.NewRGBColor(0x1e, 0x1e, 0x2e)
	blue := tcell.NewRGBColor(0x89, 0xb4, 0xfa)
	red := tcell.NewRGBColor(0xf3, 0x8b, 0xa8)
	peach := tcell.NewRGBColor(0xfa, 0xb3, 0x87)
	green := tcell.NewRGBColor(0xa6, 0xe3, 0xa1)
	yellow := tcell.NewRGBColor(0xf9, 0xe2, 0xaf)
	sky := tcell.NewRGBColor(0x89, 0xdc, 0xeb)
	mauve := tcell.NewRGBColor(0xcb, 0xa6, 0xf7)
	dimFg := tcell.NewRGBColor(0x6c, 0x70, 0x86)
	crust := tcell.NewRGBColor(0x11, 0x11, 0x1b)
	selBg := tcell.NewRGBColor(0x31, 0x32, 0x44)
	selDimBg := tcell.NewRGBColor(0x24, 0x27, 0x3a)

	return Theme{
		Name:            config.ThemeCatppuccinMocha,
		Base:            base,
		Header:          tcell.StyleDefault.Background(hdrBg).Foreground(blue).Bold(true),
		HeaderHost:      tcell.StyleDefault.Background(sky).Foreground(crust).Bold(true),
		HeaderIssues:    tcell.StyleDefault.Background(red).Foreground(crust).Bold(true),
		Footer:          tcell.StyleDefault.Background(hdrBg).Foreground(tcell.NewRGBColor(0xba, 0xc2, 0xde)),
		FooterAuthorCap: tcell.StyleDefault.Background(hdrBg).Foreground(yellow),
		FooterAuthor:    tcell.StyleDefault.Background(yellow).Foreground(crust).Bold(true),
		BorderFocus:     tcell.StyleDefault.Foreground(sky).Bold(true),
		Border:          tcell.StyleDefault.Foreground(tcell.NewRGBColor(0x45, 0x47, 0x5a)),
		TabActive:       tcell.StyleDefault.Background(green).Foreground(crust).Bold(true),
		TabInactive:     tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xba, 0xc2, 0xde)),
		ColHeader:       tcell.StyleDefault.Foreground(blue).Bold(true),
		RowSelected:     tcell.StyleDefault.Background(selBg).Foreground(tcell.NewRGBColor(0xcd, 0xd6, 0xf4)).Bold(true),
		RowSelectedDim:  tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xba, 0xc2, 0xde)),
		StatusOK:        tcell.StyleDefault.Foreground(green).Bold(true),
		StatusWarn:      tcell.StyleDefault.Foreground(yellow).Bold(true),
		StatusErr:       tcell.StyleDefault.Foreground(red).Bold(true),
		StatusPending:   tcell.StyleDefault.Foreground(sky).Bold(true),
		StatusWaived:    tcell.StyleDefault.Foreground(mauve).Bold(true),
		SevCritical:     tcell.StyleDefault.Foreground(red).Bold(true),
		SevHigh:         tcell.StyleDefault.Foreground(peach).Bold(true),
		SevMedium:       tcell.StyleDefault.Foreground(yellow),
		SevLow:          tcell.StyleDefault.Foreground(green),
		Accent:          tcell.StyleDefault.Foreground(sky).Bold(true),
		HighlightCVE:    tcell.StyleDefault.Background(red).Foreground(crust).Bold(true),
		FilterActive:    tcell.StyleDefault.Background(blue).Foreground(crust).Bold(true),
		FilterInactive:  tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xba, 0xc2, 0xde)),
		ActionBar:       tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xba, 0xc2, 0xde)),
		Dim:             tcell.StyleDefault.Foreground(dimFg),
		ModalBg:         tcell.StyleDefault.Background(hdrBg).Foreground(tcell.NewRGBColor(0xcd, 0xd6, 0xf4)),
		InputFocused:    tcell.StyleDefault.Background(selBg).Foreground(tcell.ColorWhite).Bold(true),
		InputNormal:     tcell.StyleDefault.Background(selDimBg).Foreground(tcell.NewRGBColor(0xcd, 0xd6, 0xf4)),
	}
}

func themeHighContrast() Theme {
	return Theme{
		Name:            config.ThemeHighContrast,
		Base:            tcell.StyleDefault.Foreground(tcell.ColorWhite),
		Header:          tcell.StyleDefault.Background(tcell.ColorNavy).Foreground(tcell.ColorWhite).Bold(true),
		HeaderHost:      tcell.StyleDefault.Background(tcell.ColorAqua).Foreground(tcell.ColorBlack).Bold(true),
		HeaderIssues:    tcell.StyleDefault.Background(tcell.ColorRed).Foreground(tcell.ColorWhite).Bold(true),
		Footer:          tcell.StyleDefault.Background(tcell.ColorNavy).Foreground(tcell.ColorWhite),
		FooterAuthorCap: tcell.StyleDefault.Background(tcell.ColorNavy).Foreground(tcell.ColorYellow),
		FooterAuthor:    tcell.StyleDefault.Background(tcell.ColorYellow).Foreground(tcell.ColorBlack).Bold(true),
		BorderFocus:     tcell.StyleDefault.Foreground(tcell.ColorAqua).Bold(true),
		Border:          tcell.StyleDefault.Foreground(tcell.ColorSilver),
		TabActive:       tcell.StyleDefault.Background(tcell.ColorLime).Foreground(tcell.ColorBlack).Bold(true),
		TabInactive:     tcell.StyleDefault.Background(tcell.ColorBlack).Foreground(tcell.ColorSilver),
		ColHeader:       tcell.StyleDefault.Foreground(tcell.ColorYellow).Bold(true),
		RowSelected:     tcell.StyleDefault.Background(tcell.ColorWhite).Foreground(tcell.ColorBlack).Bold(true),
		RowSelectedDim:  tcell.StyleDefault.Background(tcell.ColorGray).Foreground(tcell.ColorWhite),
		StatusOK:        tcell.StyleDefault.Foreground(tcell.ColorLime).Bold(true),
		StatusWarn:      tcell.StyleDefault.Foreground(tcell.ColorYellow).Bold(true),
		StatusErr:       tcell.StyleDefault.Foreground(tcell.ColorRed).Bold(true),
		StatusPending:   tcell.StyleDefault.Foreground(tcell.ColorAqua).Bold(true),
		StatusWaived:    tcell.StyleDefault.Foreground(tcell.ColorFuchsia).Bold(true),
		SevCritical:     tcell.StyleDefault.Foreground(tcell.ColorRed).Bold(true),
		SevHigh:         tcell.StyleDefault.Foreground(tcell.ColorYellow).Bold(true),
		SevMedium:       tcell.StyleDefault.Foreground(tcell.ColorAqua),
		SevLow:          tcell.StyleDefault.Foreground(tcell.ColorLime),
		Accent:          tcell.StyleDefault.Foreground(tcell.ColorAqua).Bold(true),
		HighlightCVE:    tcell.StyleDefault.Background(tcell.ColorRed).Foreground(tcell.ColorWhite).Bold(true),
		FilterActive:    tcell.StyleDefault.Background(tcell.ColorYellow).Foreground(tcell.ColorBlack).Bold(true),
		FilterInactive:  tcell.StyleDefault.Background(tcell.ColorBlack).Foreground(tcell.ColorWhite),
		ActionBar:       tcell.StyleDefault.Background(tcell.ColorBlack).Foreground(tcell.ColorWhite),
		Dim:             tcell.StyleDefault.Foreground(tcell.ColorSilver),
		ModalBg:         tcell.StyleDefault.Background(tcell.ColorBlack).Foreground(tcell.ColorWhite),
		InputFocused:    tcell.StyleDefault.Background(tcell.ColorBlue).Foreground(tcell.ColorWhite).Bold(true),
		InputNormal:     tcell.StyleDefault.Background(tcell.ColorBlack).Foreground(tcell.ColorWhite),
	}
}

func themeClassic() Theme {
	return Theme{
		Name:            config.ThemeClassic,
		Base:            tcell.StyleDefault,
		Header:          tcell.StyleDefault.Background(tcell.ColorTeal).Foreground(tcell.ColorBlack).Bold(true),
		HeaderHost:      tcell.StyleDefault.Background(tcell.ColorAqua).Foreground(tcell.ColorBlack).Bold(true),
		HeaderIssues:    tcell.StyleDefault.Background(tcell.ColorMaroon).Foreground(tcell.ColorWhite).Bold(true),
		Footer:          tcell.StyleDefault.Background(tcell.ColorTeal).Foreground(tcell.ColorBlack),
		FooterAuthorCap: tcell.StyleDefault.Background(tcell.ColorTeal).Foreground(tcell.ColorOlive),
		FooterAuthor:    tcell.StyleDefault.Background(tcell.ColorOlive).Foreground(tcell.ColorBlack).Bold(true),
		BorderFocus:     tcell.StyleDefault.Foreground(tcell.ColorAqua).Bold(true),
		Border:          tcell.StyleDefault.Foreground(tcell.ColorGray),
		TabActive:       tcell.StyleDefault.Background(tcell.ColorGreen).Foreground(tcell.ColorBlack).Bold(true),
		TabInactive:     tcell.StyleDefault.Foreground(tcell.ColorGray),
		ColHeader:       tcell.StyleDefault.Foreground(tcell.ColorAqua).Bold(true),
		RowSelected:     tcell.StyleDefault.Reverse(true).Bold(true),
		RowSelectedDim:  tcell.StyleDefault.Reverse(true),
		StatusOK:        tcell.StyleDefault.Foreground(tcell.ColorGreen).Bold(true),
		StatusWarn:      tcell.StyleDefault.Foreground(tcell.ColorYellow).Bold(true),
		StatusErr:       tcell.StyleDefault.Foreground(tcell.ColorRed).Bold(true),
		StatusPending:   tcell.StyleDefault.Foreground(tcell.ColorAqua).Bold(true),
		StatusWaived:    tcell.StyleDefault.Foreground(tcell.ColorPurple).Bold(true),
		SevCritical:     tcell.StyleDefault.Foreground(tcell.ColorRed).Bold(true),
		SevHigh:         tcell.StyleDefault.Foreground(tcell.ColorYellow).Bold(true),
		SevMedium:       tcell.StyleDefault.Foreground(tcell.ColorAqua),
		SevLow:          tcell.StyleDefault.Foreground(tcell.ColorGreen),
		Accent:          tcell.StyleDefault.Foreground(tcell.ColorAqua).Bold(true),
		HighlightCVE:    tcell.StyleDefault.Background(tcell.ColorRed).Foreground(tcell.ColorWhite).Bold(true),
		FilterActive:    tcell.StyleDefault.Background(tcell.ColorAqua).Foreground(tcell.ColorBlack).Bold(true),
		FilterInactive:  tcell.StyleDefault.Foreground(tcell.ColorSilver),
		ActionBar:       tcell.StyleDefault,
		Dim:             tcell.StyleDefault.Foreground(tcell.ColorGray),
		ModalBg:         tcell.StyleDefault.Background(tcell.ColorBlack).Foreground(tcell.ColorWhite),
		InputFocused:    tcell.StyleDefault.Reverse(true).Bold(true),
		InputNormal:     tcell.StyleDefault,
	}
}
