//go:build !linux

// =======================================
// @author : parkjunhong77@gmail.com
// @title : 비-Linux 플랫폼용 X11 클립보드 오너 스텁
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package clipboard

import "errors"

// ErrX11Unavailable은 비-Linux 플랫폼에서 X11 클립보드가 미지원임을 나타냅니다.
var ErrX11Unavailable = errors.New("현재 OS에서는 X11 클립보드가 지원되지 않습니다")

// X11Owner는 비-Linux 환경용 no-op 구조체입니다.
type X11Owner struct{}

// NewX11Owner는 스텁 인스턴스를 반환합니다.
func NewX11Owner() *X11Owner { return &X11Owner{} }

// SetText는 항상 ErrX11Unavailable을 반환합니다.
func (*X11Owner) SetText(_ string) error { return ErrX11Unavailable }

// Close는 아무 작업도 수행하지 않습니다.
func (*X11Owner) Close() {}
