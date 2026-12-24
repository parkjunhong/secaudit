// =======================================
// @author : parkjunhong77@gmail.com
// @title : 클립보드 OSC 52 직접 전송 및 폴백 동작 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package clipboard

import (
	"bytes"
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

func TestCopyDetailed_SSHDirectOSC52NotVerified(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("VTE_VERSION", "7600")
	t.Setenv("TMUX", "")

	var buf bytes.Buffer
	tcellCalled := false
	res, err := CopyDetailed("sudo dnf update --advisory=RLSA-2026:115622", nil, func(_ []byte) {
		tcellCalled = true
	}, &buf)
	if err != nil {
		t.Fatalf("CopyDetailed failed: %v", err)
	}
	if res.Method != "OSC52" || res.Verified || !res.VTEWarning {
		t.Fatalf("expected unverified OSC52 with VTEWarning, got %+v", res)
	}
	if !tcellCalled {
		t.Fatalf("expected auxiliary setScreenClip to still be invoked")
	}
	if !strings.HasPrefix(buf.String(), "\x1b]52;c;") || !strings.HasSuffix(buf.String(), "\x07") {
		t.Fatalf("expected direct OSC52 sequence written to oscOut, got %q", buf.String())
	}
}
