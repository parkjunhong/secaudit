// =======================================
// @author : parkjunhong77@gmail.com
// @title : 다중 백엔드 클립보드 복사 유틸리티 (로컬 도구 + 순수 Go X11 + 직접 OSC 52)
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package clipboard는 로컬 도구(pbcopy/wl-copy/xclip/xsel), 순수 Go X11/XWayland(xgb) 및
// 원격 SSH/터미널(표준 OSC 52 직접 전송)을 순차 폴백하여 텍스트를 클립보드에 복사합니다.
package clipboard

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.25.1"

// ErrEmptyPayload는 복사할 텍스트가 비어 있을 때 반환됩니다.
var ErrEmptyPayload = errors.New("복사할 텍스트가 비어 있습니다")

// Result는 클립보드 복사 시도 결과 및 실제 반영 확정 여부를 담습니다.
type Result struct {
	Method     string // pbcopy | wl-copy | xclip | xsel | X11 | OSC52
	Verified   bool   // 로컬 도구 또는 X11 서버를 통해 클립보드 반영이 확정된 경우 true
	VTEWarning bool   // Terminator/GNOME Terminal 등 VTE 계열 환경이 감지된 경우 true
}

// IsVTE는 현재 세션이 VTE 계열 터미널(Terminator, GNOME Terminal 등)인지 반환합니다.
func IsVTE() bool {
	return strings.TrimSpace(os.Getenv("VTE_VERSION")) != ""
}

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

// CopyWithBackends는 로컬 클립보드 도구 → 순수 Go X11(X11Owner) → 직접 OSC 52 순으로 복사합니다.
func CopyWithBackends(text string, x11 *X11Owner, setScreenClip func([]byte)) (string, error) {
	res, err := CopyDetailed(text, x11, setScreenClip, os.Stdout)
	return res.Method, err
}

// CopyDetailed는 클립보드 복사를 시도하고 실제 클립보드 반영 확정 여부(Verified)를 함께 반환합니다.
// SSH 세션이라도 DISPLAY/WAYLAND_DISPLAY가 포워딩(ssh -X/-Y)되어 있으면 로컬 도구 및 X11Owner를 우선 시도하며,
// OSC 52 폴백 시에는 tcell의 무음 무시(silent no-op)를 피하기 위해 oscOut으로 직접 시퀀스를 기록합니다.
func CopyDetailed(text string, x11 *X11Owner, setScreenClip func([]byte), oscOut io.Writer) (Result, error) {
	if text == "" {
		return Result{}, ErrEmptyPayload
	}
	inSSH := os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != ""
	hasDisplay := os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""

	// 1) 로컬 세션이거나 SSH X11/Wayland 포워딩이 활성화된 경우 직접 클립보드 접근 우선 시도
	if !inSSH || hasDisplay {
		if method, ok := tryLocalClipboard(text, inSSH); ok {
			if setScreenClip != nil {
				setScreenClip([]byte(text))
			}
			return Result{Method: method, Verified: true}, nil
		}
		if x11 != nil && os.Getenv("DISPLAY") != "" {
			if err := x11.SetText(text); err == nil {
				if setScreenClip != nil {
					setScreenClip([]byte(text))
				}
				return Result{Method: "X11", Verified: true}, nil
			}
		}
	}

	// 2) 원격 SSH / 비-디스플레이 환경: 표준 OSC 52를 직접 전송 (tcell terminfo Ms 누락 시 무음 무시 방지)
	if oscOut == nil {
		oscOut = os.Stdout
	}
	if err := WriteOSC52(oscOut, text); err != nil {
		return Result{}, err
	}
	if setScreenClip != nil {
		setScreenClip([]byte(text))
	}
	return Result{
		Method:     "OSC52",
		Verified:   false,
		VTEWarning: IsVTE(),
	}, nil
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

type localClipBackend struct {
	name      string
	clipboard []string
	primary   []string
	needEnv   string
	localOnly bool
}

func tryLocalClipboard(text string, inSSH bool) (string, bool) {
	candidates := []localClipBackend{
		{
			name:      "pbcopy",
			clipboard: []string{"pbcopy"},
			localOnly: true,
		},
		{
			name:      "wl-copy",
			clipboard: []string{"wl-copy"},
			primary:   []string{"wl-copy", "--primary"},
			needEnv:   "WAYLAND_DISPLAY",
		},
		{
			name:      "xclip",
			clipboard: []string{"xclip", "-selection", "clipboard"},
			primary:   []string{"xclip", "-selection", "primary"},
			needEnv:   "DISPLAY",
		},
		{
			name:      "xsel",
			clipboard: []string{"xsel", "--clipboard", "--input"},
			primary:   []string{"xsel", "--primary", "--input"},
			needEnv:   "DISPLAY",
		},
	}
	for _, c := range candidates {
		if c.localOnly && (inSSH || runtime.GOOS != "darwin") {
			continue
		}
		if _, err := exec.LookPath(c.name); err != nil {
			continue
		}
		if c.needEnv != "" && os.Getenv(c.needEnv) == "" {
			continue
		}
		if err := runClipboardCmd(c.clipboard, text); err == nil {
			if len(c.primary) > 0 {
				// 터미널 Shift+Insert / 마우스 가운데 클릭 일관성을 위해 PRIMARY 셀렉션도 동시 동기화
				if primaryErr := runClipboardCmd(c.primary, text); primaryErr != nil {
					return c.name, true
				}
			}
			return c.name, true
		}
	}
	return "", false
}

func runClipboardCmd(args []string, text string) error {
	if len(args) == 0 {
		return errors.New("클립보드 명령이 비어 있습니다")
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}
