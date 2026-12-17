// =======================================
// @author : parkjunhong77@gmail.com
// @title : 다중 백엔드 클립보드 복사 유틸리티 (로컬 도구 + 순수 Go X11 + tcell/OSC52)
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package clipboard는 로컬 도구(pbcopy/wl-copy/xclip/xsel), 순수 Go X11/XWayland(xgb) 및
// 원격 SSH/터미널(tcell SetClipboard / OSC 52)을 순차 폴백하여 텍스트를 클립보드에 복사합니다.
package clipboard

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.17.2"

// ErrEmptyPayload는 복사할 텍스트가 비어 있을 때 반환됩니다.
var ErrEmptyPayload = errors.New("복사할 텍스트가 비어 있습니다")

// FormatOSC52는 주어진 텍스트에 대한 OSC 52 시퀀스를 생성합니다 (tmux/screen 패스스루 대응).
func FormatOSC52(text string, inTmux, inScreen bool) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(text))
	seq := fmt.Sprintf("\x1b]52;c;%s\x07", b64)
	if inTmux {
		return "\x1bPtmux;\x1b" + seq + "\x1b\\"
	}
	if inScreen {
		return "\x1bP" + seq + "\x1b\\"
	}
	return seq
}

// Copy는 기본 X11 오너 없이 로컬 도구 → OSC 52 순으로 복사합니다.
func Copy(text string) (string, error) {
	return CopyWithBackends(text, nil, nil)
}

// CopyWithBackends는 로컬 클립보드 도구 → 순수 Go X11(X11Owner) → tcell SetClipboard → OSC 52 순으로 복사합니다.
func CopyWithBackends(text string, x11 *X11Owner, setScreenClip func([]byte)) (string, error) {
	if text == "" {
		return "", ErrEmptyPayload
	}
	inSSH := os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != ""
	if !inSSH {
		if method, ok := tryLocalClipboard(text); ok {
			if setScreenClip != nil {
				setScreenClip([]byte(text))
			}
			return method, nil
		}
		if x11 != nil {
			if err := x11.SetText(text); err == nil {
				if setScreenClip != nil {
					setScreenClip([]byte(text))
				}
				return "X11", nil
			}
		}
	}
	if setScreenClip != nil {
		setScreenClip([]byte(text))
		return "OSC52(tcell)", nil
	}
	if err := WriteOSC52(os.Stdout, text); err != nil {
		return "", err
	}
	return "OSC52", nil
}

// WriteOSC52는 대상 Writer로 OSC 52 시퀀스를 기록합니다.
func WriteOSC52(w io.Writer, text string) error {
	if w == nil {
		return errors.New("출력 대상이 nil 입니다")
	}
	inTmux := os.Getenv("TMUX") != ""
	inScreen := !inTmux && strings.HasPrefix(os.Getenv("TERM"), "screen")
	_, err := io.WriteString(w, FormatOSC52(text, inTmux, inScreen))
	return err
}

func tryLocalClipboard(text string) (string, bool) {
	candidates := [][]string{
		{"pbcopy"},
		{"wl-copy"},
		{"xclip", "-selection", "clipboard"},
		{"xsel", "--clipboard", "--input"},
	}
	for _, c := range candidates {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		if c[0] == "wl-copy" && os.Getenv("WAYLAND_DISPLAY") == "" {
			continue
		}
		if (c[0] == "xclip" || c[0] == "xsel") && os.Getenv("DISPLAY") == "" {
			continue
		}
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Stdin = strings.NewReader(text)
		if err := cmd.Run(); err == nil {
			return c[0], true
		}
	}
	return "", false
}
