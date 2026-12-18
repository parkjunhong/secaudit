// =======================================
// @author : parkjunhong77@gmail.com
// @title : OSC 22 마우스 커서 모양 제어 (경계선 위 좌우 화살표 ↔)
// @license : Apache License 2.0
// @since : 2026-12-18
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"io"
	"strings"
	"sync"

	"github.com/parkjunhong/secaudit/src/internal/config"
)

// 마우스 커서 모양 이름(CSS cursor 값 규약)입니다.
const (
	PointerShapeDefault  = "default"
	PointerShapeResizeEW = "ew-resize"
)

// FormatOSC22는 마우스 커서 모양 변경 시퀀스(ESC ] 22 ; <shape> ESC \)를 생성합니다.
func FormatOSC22(shape string) string {
	return "\x1b]22;" + shape + "\x1b\\"
}

// PointerSupportedByEnv는 설정값(mode)과 환경 변수(getenv)로 OSC 22 전송 여부를 판단합니다.
//
//   - mode가 "off"이면 항상 전송하지 않습니다.
//   - tmux, GNU screen 안에서는 시퀀스가 바깥 터미널로 전달되지 않으므로 전송하지 않습니다.
//   - 리눅스 콘솔(TERM=linux), dumb, 빈 TERM에서는 전송하지 않습니다.
//
// 지원하지 않는 일반 터미널(VTE 계열, xterm.js 등)은 OSC 22를 무시하므로 화면이 깨지지 않습니다.
func PointerSupportedByEnv(mode string, getenv func(string) string) bool {
	if strings.EqualFold(strings.TrimSpace(mode), config.PointerShapeOff) {
		return false
	}
	if getenv == nil {
		return false
	}
	if getenv("TMUX") != "" || getenv("STY") != "" {
		return false
	}
	term := strings.ToLower(strings.TrimSpace(getenv("TERM")))
	switch {
	case term == "", term == "dumb", term == "linux":
		return false
	case strings.HasPrefix(term, "screen"), strings.HasPrefix(term, "tmux"):
		return false
	}
	return true
}

// PointerShaper는 마우스 커서 모양을 "변경될 때만" 터미널로 전송합니다.
// 쓰기 대상이 nil이거나 비활성이면 모든 호출이 무시됩니다.
type PointerShaper struct {
	mu      sync.Mutex
	w       io.Writer
	enabled bool
	current string
}

// NewPointerShaper는 w로 OSC 22를 전송하는 PointerShaper를 생성합니다.
func NewPointerShaper(w io.Writer, enabled bool) *PointerShaper {
	return &PointerShaper{w: w, enabled: enabled && w != nil, current: PointerShapeDefault}
}

// Enabled는 전송이 활성화되어 있는지 반환합니다.
func (p *PointerShaper) Enabled() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.enabled
}

// Set은 커서 모양을 shape로 바꿉니다. 이미 같은 모양이면 아무것도 전송하지 않습니다.
// 쓰기에 실패하면 이후 전송을 중단합니다 (UI 동작에는 영향 없음).
func (p *PointerShaper) Set(shape string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.enabled || shape == p.current {
		return
	}
	if _, err := io.WriteString(p.w, FormatOSC22(shape)); err != nil {
		p.enabled = false
		return
	}
	p.current = shape
}

// Reset은 커서 모양을 기본값으로 되돌립니다 (종료 시 호출).
func (p *PointerShaper) Reset() {
	p.Set(PointerShapeDefault)
}
