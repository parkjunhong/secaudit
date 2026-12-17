//go:build linux

// =======================================
// @author : parkjunhong77@gmail.com
// @title : 순수 Go X11/XWayland(xgb) 단일 고루틴 CLIPBOARD 셀렉션 오너
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package clipboard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

// ErrX11Unavailable은 DISPLAY 환경변수가 없거나 X11/XWayland 서버에 접속할 수 없을 때 반환됩니다.
var ErrX11Unavailable = errors.New("X11/XWayland 디스플레이에 연결할 수 없습니다")

// X11Owner는 xclip/xsel/wl-copy 같은 외부 도구 없이 순수 Go(CGO_ENABLED=0)로
// X11/XWayland CLIPBOARD 셀렉션 소유권을 유지하며 UTF-8 텍스트를 제공합니다.
type X11Owner struct {
	mu      sync.Mutex
	conn    *xgb.Conn
	win     xproto.Window
	display string

	atomClipboard  xproto.Atom
	atomUTF8String xproto.Atom
	atomTargets    xproto.Atom
	atomString     xproto.Atom
	atomAtom       xproto.Atom

	textMu sync.RWMutex
	text   []byte

	wg sync.WaitGroup
}

// NewX11Owner는 지연 연결 방식의 순수 Go X11 CLIPBOARD 오너를 생성합니다.
func NewX11Owner() *X11Owner {
	return &X11Owner{}
}

// SetText는 최신 UTF-8 텍스트를 갱신하고 X11 CLIPBOARD 소유권을 획득합니다.
func (o *X11Owner) SetText(text string) error {
	if text == "" {
		return ErrEmptyPayload
	}
	disp := os.Getenv("DISPLAY")
	if disp == "" {
		return ErrX11Unavailable
	}

	o.textMu.Lock()
	o.text = []byte(text)
	o.textMu.Unlock()

	o.mu.Lock()
	defer o.mu.Unlock()

	if o.conn != nil && o.display != disp {
		o.closeLocked()
	}
	if o.conn == nil {
		if err := o.connectLocked(disp); err != nil {
			return err
		}
	}

	if err := xproto.SetSelectionOwnerChecked(
		o.conn, o.win, o.atomClipboard, xproto.TimeCurrentTime,
	).Check(); err != nil {
		o.closeLocked()
		if connErr := o.connectLocked(disp); connErr != nil {
			return fmt.Errorf("X11 재연결 실패: %w", connErr)
		}
		if retryErr := xproto.SetSelectionOwnerChecked(
			o.conn, o.win, o.atomClipboard, xproto.TimeCurrentTime,
		).Check(); retryErr != nil {
			return fmt.Errorf("X11 CLIPBOARD 소유권 획득 실패: %w", retryErr)
		}
	}
	return nil
}

func (o *X11Owner) connectLocked(disp string) error {
	conn, err := xgb.NewConnDisplay(disp)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrX11Unavailable, err)
	}
	setup := xproto.Setup(conn)
	if len(setup.Roots) == 0 {
		conn.Close()
		return ErrX11Unavailable
	}
	screen := setup.DefaultScreen(conn)
	wid, err := xproto.NewWindowId(conn)
	if err != nil {
		conn.Close()
		return fmt.Errorf("X11 윈도우 ID 할당 실패: %w", err)
	}
	if err := xproto.CreateWindowChecked(
		conn,
		screen.RootDepth,
		wid,
		screen.Root,
		0, 0, 1, 1, 0,
		xproto.WindowClassInputOutput,
		screen.RootVisual,
		0,
		nil,
	).Check(); err != nil {
		conn.Close()
		return fmt.Errorf("X11 숨김 윈도우 생성 실패: %w", err)
	}

	atomClipboard, err := internAtom(conn, "CLIPBOARD")
	if err != nil {
		conn.Close()
		return err
	}
	atomUTF8, err := internAtom(conn, "UTF8_STRING")
	if err != nil {
		conn.Close()
		return err
	}
	atomTargets, err := internAtom(conn, "TARGETS")
	if err != nil {
		conn.Close()
		return err
	}
	atomString, err := internAtom(conn, "STRING")
	if err != nil {
		conn.Close()
		return err
	}
	atomAtom, err := internAtom(conn, "ATOM")
	if err != nil {
		conn.Close()
		return err
	}

	o.conn = conn
	o.win = wid
	o.display = disp
	o.atomClipboard = atomClipboard
	o.atomUTF8String = atomUTF8
	o.atomTargets = atomTargets
	o.atomString = atomString
	o.atomAtom = atomAtom

	o.wg.Add(1)
	go o.serveLoop(conn)
	return nil
}

func internAtom(conn *xgb.Conn, name string) (xproto.Atom, error) {
	rep, err := xproto.InternAtom(conn, false, uint16(len(name)), name).Reply()
	if err != nil {
		return 0, fmt.Errorf("X11 Atom(%s) 조회 실패: %w", name, err)
	}
	return rep.Atom, nil
}

func (o *X11Owner) serveLoop(conn *xgb.Conn) {
	defer o.wg.Done()
	for {
		ev, xerr := conn.WaitForEvent()
		if ev == nil && xerr == nil {
			return
		}
		if ev == nil {
			continue
		}
		req, ok := ev.(xproto.SelectionRequestEvent)
		if !ok {
			continue
		}
		o.handleSelectionRequest(conn, req)
	}
}

func (o *X11Owner) handleSelectionRequest(conn *xgb.Conn, req xproto.SelectionRequestEvent) {
	prop := req.Property
	if prop == xproto.AtomNone {
		prop = req.Target
	}

	notifyProp := xproto.Atom(xproto.AtomNone)

	switch req.Target {
	case o.atomTargets:
		atoms := []xproto.Atom{o.atomTargets, o.atomUTF8String, o.atomString}
		buf := make([]byte, len(atoms)*4)
		for i, a := range atoms {
			binary.LittleEndian.PutUint32(buf[i*4:(i+1)*4], uint32(a))
		}
		if err := xproto.ChangePropertyChecked(
			conn,
			xproto.PropModeReplace,
			req.Requestor,
			prop,
			o.atomAtom,
			32,
			uint32(len(atoms)),
			buf,
		).Check(); err == nil {
			notifyProp = prop
		}
	case o.atomUTF8String, o.atomString:
		o.textMu.RLock()
		data := make([]byte, len(o.text))
		copy(data, o.text)
		o.textMu.RUnlock()

		if err := xproto.ChangePropertyChecked(
			conn,
			xproto.PropModeReplace,
			req.Requestor,
			prop,
			req.Target,
			8,
			uint32(len(data)),
			data,
		).Check(); err == nil {
			notifyProp = prop
		}
	}

	notify := xproto.SelectionNotifyEvent{
		Time:      req.Time,
		Requestor: req.Requestor,
		Selection: req.Selection,
		Target:    req.Target,
		Property:  notifyProp,
	}
	if err := xproto.SendEventChecked(
		conn, false, req.Requestor, 0, string(notify.Bytes()),
	).Check(); err != nil {
		return
	}
}

func (o *X11Owner) closeLocked() {
	if o.conn == nil {
		return
	}
	c := o.conn
	o.conn = nil
	o.win = 0
	o.display = ""
	c.Close()
	o.mu.Unlock()
	o.wg.Wait()
	o.mu.Lock()
}

// Close는 X11 연결과 백그라운드 이벤트 고루틴을 안전하게 종료합니다.
func (o *X11Owner) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closeLocked()
}
