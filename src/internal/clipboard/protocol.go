// =======================================
// @author : parkjunhong77@gmail.com
// @title : DOCKMON1 Write-Only 클립보드 브릿지 바이너리 프로토콜 코덱
// @license : Apache License 2.0
// @since : 2026-12-25
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package clipboard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"
)

// DOCKMON1 Write-Only 바이너리 프로토콜 및 타임아웃 계층 상수입니다.
// dockmon 클립보드 브릿지 데몬(127.0.0.1:24891)과 100% 호환됩니다.
const (
	DefaultBridgePort     = 24891
	BridgeMagic           = "DOCKMON1"
	BridgeHeaderLen       = 12 // Magic(8B) + uint32 Big-Endian Length(4B)
	MaxBridgePayloadBytes = 2 * 1024 * 1024
	BridgeResponseOK      = "OK\n"
	BridgeResponseErr     = "ERR\n"

	ClientConnectTimeout = 400 * time.Millisecond
	ClientReadTimeout    = 4 * time.Second
	ServerClientTimeout  = 5 * time.Second
)

// 프로토콜 규격 위반 센티넬 에러입니다.
var (
	ErrPayloadTooBig  = errors.New("클립보드 페이로드가 최대 허용 크기(2 MiB)를 초과했습니다")
	ErrInvalidMagic   = errors.New("유효하지 않은 DOCKMON1 프로토콜 매직 헤더입니다")
	ErrInvalidUTF8    = errors.New("유효하지 않은 UTF-8 텍스트 페이로드입니다")
	ErrBridgeRejected = errors.New("클립보드 브릿지 서버가 요청을 거부했습니다")
)

// EncodeFrame은 UTF-8 텍스트를 DOCKMON1(8B Magic + 4B Big-Endian Length + Payload) 프레임으로 인코딩합니다.
func EncodeFrame(text string) ([]byte, error) {
	raw := []byte(text)
	if len(raw) == 0 {
		return nil, ErrEmptyPayload
	}
	if len(raw) > MaxBridgePayloadBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrPayloadTooBig, len(raw))
	}
	frame := make([]byte, BridgeHeaderLen+len(raw))
	copy(frame[:8], BridgeMagic)
	binary.BigEndian.PutUint32(frame[8:12], uint32(len(raw)))
	copy(frame[12:], raw)
	return frame, nil
}

// ReadFrame은 r로부터 DOCKMON1 프레임 1개를 읽고 매직·크기(1..2MiB)·UTF-8 정합성을 검증해 반환합니다.
func ReadFrame(r io.Reader) (string, error) {
	var hdr [BridgeHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", fmt.Errorf("DOCKMON1 헤더 수신 실패: %w", err)
	}
	if !bytes.Equal(hdr[:8], []byte(BridgeMagic)) {
		return "", ErrInvalidMagic
	}
	length := binary.BigEndian.Uint32(hdr[8:12])
	if length == 0 {
		return "", ErrEmptyPayload
	}
	if int(length) > MaxBridgePayloadBytes {
		return "", fmt.Errorf("%w: %d bytes", ErrPayloadTooBig, length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", fmt.Errorf("DOCKMON1 본문 수신 실패: %w", err)
	}
	if !utf8.Valid(payload) {
		return "", ErrInvalidUTF8
	}
	return string(payload), nil
}
