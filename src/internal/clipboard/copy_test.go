// =======================================
// @author : parkjunhong77@gmail.com
// @title : 클립보드 SSH 브릿지(DOCKMON1) 및 OSC 52 폴백 동작 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package clipboard

import (
	"bytes"
	"errors"
	"net"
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

func TestEncodeReadFrame(t *testing.T) {
	want := "sudo dnf update --advisory=RLSA-2026:115622"
	frame, err := EncodeFrame(want)
	if err != nil {
		t.Fatalf("EncodeFrame failed: %v", err)
	}
	got, err := ReadFrame(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if got != want {
		t.Fatalf("ReadFrame = %q, want %q", got, want)
	}

	if _, err := EncodeFrame(""); !errors.Is(err, ErrEmptyPayload) {
		t.Fatalf("expected ErrEmptyPayload, got %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte("BADMAGIC\x00\x00\x00\x01a"))); !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("expected ErrInvalidMagic, got %v", err)
	}
}

func startMockBridgeServer(t *testing.T, reply string) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	received := make(chan string, 1)
	go func() {
		defer func() {
			if closeErr := ln.Close(); closeErr != nil {
				return
			}
		}()
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil {
				return
			}
		}()
		payload, readErr := ReadFrame(conn)
		if readErr == nil {
			received <- payload
		}
		if _, writeErr := conn.Write([]byte(reply)); writeErr != nil {
			return
		}
	}()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected TCPAddr, got %T", ln.Addr())
	}
	return tcpAddr.Port, received
}

func TestCopyDetailed_SSHBridgeSuccessVerified(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("VTE_VERSION", "7600")
	t.Setenv("TMUX", "")

	port, received := startMockBridgeServer(t, BridgeResponseOK)
	want := "sudo dnf update --advisory=RLSA-2026:115622"

	var buf bytes.Buffer
	res, err := CopyDetailed(want, nil, nil, &buf, BridgeOptions{Port: port})
	if err != nil {
		t.Fatalf("CopyDetailed failed: %v", err)
	}
	if res.Method != "ssh-bridge" || !res.Verified {
		t.Fatalf("expected verified ssh-bridge, got %+v", res)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no OSC52 output when ssh-bridge succeeds, got %q", buf.String())
	}
	if got := <-received; got != want {
		t.Fatalf("bridge received %q, want %q", got, want)
	}
}

func TestCopyDetailed_SSHBridgeRejectedFallsBackToOSC52(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("VTE_VERSION", "7600")
	t.Setenv("TMUX", "")

	port, _ := startMockBridgeServer(t, BridgeResponseErr)

	var buf bytes.Buffer
	res, err := CopyDetailed("sudo apt upgrade openssl", nil, nil, &buf, BridgeOptions{Port: port})
	if err != nil {
		t.Fatalf("CopyDetailed failed: %v", err)
	}
	if res.Method != "OSC52" || res.Verified || !res.VTEWarning {
		t.Fatalf("expected unverified OSC52 fallback on bridge rejection, got %+v", res)
	}
	if res.BridgeErr == "" {
		t.Fatalf("expected non-empty BridgeErr when bridge rejects request")
	}
	if !strings.HasPrefix(buf.String(), "\x1b]52;c;") || !strings.HasSuffix(buf.String(), "\x07") {
		t.Fatalf("expected direct OSC52 sequence written to oscOut, got %q", buf.String())
	}
}

func TestCopyDetailed_SSHDirectOSC52WhenBridgeDisabled(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("VTE_VERSION", "7600")
	t.Setenv("TMUX", "")

	var buf bytes.Buffer
	tcellCalled := false
	res, err := CopyDetailed("sudo dnf update --advisory=RLSA-2026:115622", nil, func(_ []byte) {
		tcellCalled = true
	}, &buf, BridgeOptions{Port: 0})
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
