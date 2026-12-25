// =======================================
// @author : parkjunhong77@gmail.com
// @title : DOCKMON1 Write-Only SSH 클립보드 브릿지 클라이언트
// @license : Apache License 2.0
// @since : 2026-12-25
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package clipboard

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// SendToBridge는 Unix 도메인 소켓 -> 127.0.0.1:<port> 순으로 Write-Only DOCKMON1 브릿지에
// UTF-8 텍스트를 전송하고 응답("OK\n")을 검증해 성공 여부를 반환합니다.
// connect 400ms / read 4.0s 타임아웃 계층을 준수합니다.
func SendToBridge(ctx context.Context, text, socketPath string, port int) error {
	if ctx == nil {
		ctx = context.Background()
	}
	frame, err := EncodeFrame(text)
	if err != nil {
		return err
	}

	var lastErr error
	if strings.TrimSpace(socketPath) != "" {
		if sendErr := sendFrameOverNetwork(ctx, "unix", socketPath, frame); sendErr == nil {
			return nil
		} else {
			lastErr = sendErr
		}
	}

	if port > 0 {
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		if sendErr := sendFrameOverNetwork(ctx, "tcp", addr, frame); sendErr == nil {
			return nil
		} else {
			lastErr = sendErr
		}
	}

	if lastErr != nil {
		return lastErr
	}
	return ErrBridgeRejected
}

func sendFrameOverNetwork(ctx context.Context, network, addr string, frame []byte) error {
	dialer := &net.Dialer{Timeout: ClientConnectTimeout}
	connCtx, cancel := context.WithTimeout(ctx, ClientConnectTimeout)
	conn, err := dialer.DialContext(connCtx, network, addr)
	cancel()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			return
		}
	}()

	if dlErr := conn.SetDeadline(time.Now().Add(ClientReadTimeout)); dlErr != nil {
		return dlErr
	}
	if _, writeErr := conn.Write(frame); writeErr != nil {
		return writeErr
	}

	reader := bufio.NewReader(conn)
	resp, readErr := reader.ReadString('\n')
	if readErr != nil {
		return readErr
	}
	if resp != BridgeResponseOK {
		return fmt.Errorf("%w: %s", ErrBridgeRejected, strings.TrimSpace(resp))
	}
	return nil
}
