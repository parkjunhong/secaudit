// =======================================
// @author : parkjunhong77@gmail.com
// @title : 클립보드 OSC 52 인코딩 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package clipboard

import (
	"strings"
	"testing"
)

func TestFormatOSC52(t *testing.T) {
	plain := FormatOSC52("hello", false, false)
	if plain != "\x1b]52;c;aGVsbG8=\x07" {
		t.Fatalf("plain OSC52 = %q", plain)
	}
	tmux := FormatOSC52("hello", true, false)
	if !strings.HasPrefix(tmux, "\x1bPtmux;\x1b") || !strings.HasSuffix(tmux, "\x1b\\") {
		t.Fatalf("tmux OSC52 = %q", tmux)
	}
}
