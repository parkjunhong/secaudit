// =======================================
// @author : parkjunhong77@gmail.com
// @title : secaudit-rest-api(rec-api) HTTPS gzip 보고서 전송, Ping 및 Heartbeat 클라이언트
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package ingest는 중앙 secaudit-rest-api의 수신 전용 API(rec-api)와 통신하는
// HTTPS 클라이언트(gzip, 멱등성 키, 지수 백오프, 사설 CA) 및 내결함성 로컬 Outbox 스풀을 제공합니다.
package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/audit"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.28.2"

// rec-api 프로토콜 제한 및 기본값 상수입니다.
const (
	MaxUncompressedBytes = 16 * 1024 * 1024 // 16 MiB (압축 해제 기준)
	DefaultHTTPTimeout   = 30 * time.Second
	DefaultMaxRetries    = 3
	DefaultRetryBase     = 1 * time.Second
)

// rec-api 통신 오류 분류 센티넬입니다.
var (
	ErrInvalidConfig     = errors.New("rec-api 클라이언트 설정이 유효하지 않습니다")
	ErrPayloadTooLarge   = errors.New("보고서 페이로드가 최대 허용 크기(16 MiB)를 초과했습니다")
	ErrUnauthorized      = errors.New("유효하지 않거나 폐기된 연동 KEY입니다")
	ErrTargetDisabled    = errors.New("비활성화되었거나 접근이 차단된 연동 대상입니다")
	ErrIntegrityMismatch = errors.New("보고서 SHA-256 무결성 검증에 실패했습니다")
	ErrBadRequest        = errors.New("요청 형식이 유효하지 않습니다")
	ErrRetryable         = errors.New("일시적인 네트워크 또는 서버 오류로 재시도가 필요합니다")
)

// ClientConfig는 rec-api HTTPS 클라이언트 생성 설정입니다.
type ClientConfig struct {
	PushURL        string
	TargetID       string
	AgentKey       string
	CACertPath     string
	ToolVersion    string
	DisableGzip    bool
	Timeout        time.Duration
	MaxRetries     int
	RetryBaseDelay time.Duration
	HTTPClient     *http.Client
}

// DiffSummary는 rec-api 보고서 적재 시 서버가 산출한 직전 보고서 대비 변화 요약입니다.
type DiffSummary struct {
	Added      int `json:"added"`
	Resolved   int `json:"resolved"`
	Persisting int `json:"persisting"`
}

// IngestResponse는 POST /api/v1/ingest/reports 성공 응답 본문(data)입니다.
type IngestResponse struct {
	ReportID       string       `json:"report_id"`
	TargetID       string       `json:"target_id"`
	ReceivedAt     string       `json:"received_at"`
	VerifiedSHA256 bool         `json:"verified_sha256"`
	Duplicate      bool         `json:"duplicate"`
	DiffSummary    *DiffSummary `json:"diff_summary,omitempty"`
	Warnings       []string     `json:"warnings,omitempty"`
}

// PingResponse는 GET /api/v1/ingest/ping 성공 응답 본문(data)입니다.
type PingResponse struct {
	TargetID   string `json:"target_id"`
	TargetName string `json:"target_name"`
	KeyID      string `json:"key_id"`
	Status     string `json:"status"`
}

// HeartbeatRequest는 POST /api/v1/ingest/heartbeat 요청 페이로드입니다.
type HeartbeatRequest struct {
	MachineID     string `json:"machine_id"`
	Hostname      string `json:"hostname"`
	ToolVersion   string `json:"tool_version"`
	OutboxPending int    `json:"outbox_pending"`
	NextRunAt     string `json:"next_run_at,omitempty"`
}

// HeartbeatResponse는 POST /api/v1/ingest/heartbeat 성공 응답 본문(data)입니다.
type HeartbeatResponse struct {
	Status     string `json:"status"`
	ServerTime string `json:"server_time"`
}

type apiErrorEnvelope struct {
	Error *struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	} `json:"error"`
}

type apiDataEnvelope[T any] struct {
	Data T `json:"data"`
}

// Client는 rec-api와의 안전한 HTTPS 통신을 담당합니다.
// 설정이 불변이므로 여러 고루틴에서 안전하게 공유할 수 있습니다.
type Client struct {
	reportsURL   string
	pingURL      string
	heartbeatURL string
	targetID     string
	agentKey     string
	userAgent    string
	disableGzip  bool
	maxRetries   int
	retryBase    time.Duration
	httpClient   *http.Client
}

// ResolveEndpoints는 사용자가 지정한 PushURL로부터 reports/ping/heartbeat 전체 URL을 정규화합니다.
func ResolveEndpoints(rawURL string) (reportsURL, pingURL, heartbeatURL string, err error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", "", "", fmt.Errorf("%w: --push-url 값이 비어 있습니다", ErrInvalidConfig)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", "", fmt.Errorf("%w: 유효한 http(s) URL이 아닙니다 (%s)", ErrInvalidConfig, rawURL)
	}

	p := strings.TrimRight(u.Path, "/")
	var ingestBasePath string
	switch {
	case strings.HasSuffix(p, "/api/v1/ingest/reports"):
		ingestBasePath = strings.TrimSuffix(p, "/reports")
	case strings.HasSuffix(p, "/api/v1/ingest/ping"):
		ingestBasePath = strings.TrimSuffix(p, "/ping")
	case strings.HasSuffix(p, "/api/v1/ingest/heartbeat"):
		ingestBasePath = strings.TrimSuffix(p, "/heartbeat")
	case strings.HasSuffix(p, "/api/v1/ingest"):
		ingestBasePath = p
	case strings.HasSuffix(p, "/api/v1"):
		ingestBasePath = p + "/ingest"
	default:
		ingestBasePath = p + "/api/v1/ingest"
	}

	makeURL := func(suffix string) string {
		cp := *u
		cp.Path = ingestBasePath + suffix
		cp.RawPath = ""
		cp.RawQuery = ""
		cp.Fragment = ""
		return cp.String()
	}
	return makeURL("/reports"), makeURL("/ping"), makeURL("/heartbeat"), nil
}

// NewClient는 설정을 검증하고 rec-api 통신용 Client를 생성합니다.
func NewClient(cfg ClientConfig) (*Client, error) {
	reportsURL, pingURL, hbURL, err := ResolveEndpoints(cfg.PushURL)
	if err != nil {
		return nil, err
	}
	targetID := strings.TrimSpace(cfg.TargetID)
	if targetID == "" {
		return nil, fmt.Errorf("%w: --target-id 값이 비어 있습니다", ErrInvalidConfig)
	}
	agentKey := strings.TrimSpace(cfg.AgentKey)
	if agentKey == "" {
		return nil, fmt.Errorf("%w: 연동 KEY(--push-key / SECAUDIT_PUSH_KEY / agent.key)가 비어 있습니다", ErrInvalidConfig)
	}

	hc := cfg.HTTPClient
	if hc == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = DefaultHTTPTimeout
		}
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if caPath := strings.TrimSpace(cfg.CACertPath); caPath != "" {
			pemBytes, rErr := os.ReadFile(caPath)
			if rErr != nil {
				return nil, fmt.Errorf("%w: CA 인증서 읽기 실패 (%s): %v", ErrInvalidConfig, caPath, rErr)
			}
			pool, pErr := x509.SystemCertPool()
			if pErr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("%w: 유효한 PEM CA 인증서가 아닙니다 (%s)", ErrInvalidConfig, caPath)
			}
			tlsCfg.RootCAs = pool
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = tlsCfg
		hc = &http.Client{
			Timeout:   timeout,
			Transport: tr,
		}
	}

	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}
	retryBase := cfg.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = DefaultRetryBase
	}
	ver := strings.TrimSpace(cfg.ToolVersion)
	if ver == "" {
		ver = "dev"
	}

	return &Client{
		reportsURL:   reportsURL,
		pingURL:      pingURL,
		heartbeatURL: hbURL,
		targetID:     targetID,
		agentKey:     agentKey,
		userAgent:    "secaudit/" + ver,
		disableGzip:  cfg.DisableGzip,
		maxRetries:   maxRetries,
		retryBase:    retryBase,
		httpClient:   hc,
	}, nil
}

// ReportsURL은 정규화된 보고서 수신 엔드포인트 URL을 반환합니다.
func (c *Client) ReportsURL() string { return c.reportsURL }

// PingURL은 정규화된 연결 테스트 엔드포인트 URL을 반환합니다.
func (c *Client) PingURL() string { return c.pingURL }

// HeartbeatURL은 정규화된 생존 보고 엔드포인트 URL을 반환합니다.
func (c *Client) HeartbeatURL() string { return c.heartbeatURL }

// SendReport는 AuditReport를 직렬화하여 rec-api로 전송합니다.
func (c *Client) SendReport(ctx context.Context, rep *audit.AuditReport) (*IngestResponse, error) {
	if rep == nil {
		return nil, fmt.Errorf("%w: 보고서가 nil 입니다", ErrBadRequest)
	}
	if rep.Integrity.SHA256 == "" {
		if err := rep.SealIntegrity(); err != nil {
			return nil, fmt.Errorf("보고서 무결성 봉인 실패: %w", err)
		}
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return nil, fmt.Errorf("보고서 JSON 직렬화 실패: %w", err)
	}
	return c.SendRawReport(ctx, rep.Metadata.ReportID, raw)
}

// SendRawReport는 이미 직렬화된 AuditReport JSON 바이트열을 gzip 압축 및 멱등성 키와 함께 전송합니다.
func (c *Client) SendRawReport(ctx context.Context, reportID string, rawJSON []byte) (*IngestResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(rawJSON) == 0 {
		return nil, fmt.Errorf("%w: 보고서 본문이 비어 있습니다", ErrBadRequest)
	}
	if len(rawJSON) > MaxUncompressedBytes {
		return nil, fmt.Errorf("%w (%d bytes > %d bytes)", ErrPayloadTooLarge, len(rawJSON), MaxUncompressedBytes)
	}

	payload := rawJSON
	contentEncoding := ""
	if !c.disableGzip {
		var gzBuf bytes.Buffer
		gzw := gzip.NewWriter(&gzBuf)
		if _, err := gzw.Write(rawJSON); err != nil {
			if clErr := gzw.Close(); clErr != nil {
				return nil, fmt.Errorf("gzip 압축 실패(%v) 및 종료 실패: %w", err, clErr)
			}
			return nil, fmt.Errorf("gzip 압축 실패: %w", err)
		}
		if err := gzw.Close(); err != nil {
			return nil, fmt.Errorf("gzip 종료 실패: %w", err)
		}
		payload = gzBuf.Bytes()
		contentEncoding = "gzip"
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			wait := backoffDuration(c.retryBase, attempt)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, fmt.Errorf("%w: %v", ErrRetryable, ctx.Err())
			case <-timer.C:
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.reportsURL, bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("%w: 요청 생성 실패: %v", ErrBadRequest, err)
		}
		c.applyCommonHeaders(req)
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		if contentEncoding != "" {
			req.Header.Set("Content-Encoding", contentEncoding)
		}
		if id := strings.TrimSpace(reportID); id != "" {
			req.Header.Set("X-Idempotency-Key", id)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("%w: HTTP 전송 오류: %v", ErrRetryable, err)
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil, lastErr
			}
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		closeErr := resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("%w: 응답 읽기 실패: %v", ErrRetryable, readErr)
			continue
		}
		if closeErr != nil {
			lastErr = fmt.Errorf("%w: 응답 닫기 실패: %v", ErrRetryable, closeErr)
			continue
		}

		if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
			var env apiDataEnvelope[IngestResponse]
			if err := json.Unmarshal(body, &env); err == nil && (env.Data.ReportID != "" || env.Data.TargetID != "" || env.Data.Duplicate) {
				return &env.Data, nil
			}
			return &IngestResponse{
				ReportID: reportID,
				TargetID: c.targetID,
			}, nil
		}

		if resp.StatusCode == http.StatusConflict {
			return &IngestResponse{
				ReportID:  reportID,
				TargetID:  c.targetID,
				Duplicate: true,
			}, nil
		}

		classified := classifyHTTPError(resp.StatusCode, body)
		if errors.Is(classified, ErrRetryable) {
			lastErr = classified
			continue
		}
		return nil, classified
	}
	return nil, lastErr
}

// Ping은 GET /api/v1/ingest/ping을 호출해 서버 연결성과 Target ID / Agent Key 유효성을 검증합니다.
func (c *Client) Ping(ctx context.Context) (*PingResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.pingURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: 요청 생성 실패: %v", ErrBadRequest, err)
	}
	c.applyCommonHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: Ping 연결 실패: %v", ErrRetryable, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	closeErr := resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("%w: Ping 응답 읽기 실패: %v", ErrRetryable, readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("%w: Ping 응답 닫기 실패: %v", ErrRetryable, closeErr)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var env apiDataEnvelope[PingResponse]
		if err := json.Unmarshal(body, &env); err != nil {
			return nil, fmt.Errorf("Ping 응답 JSON 파싱 실패: %w", err)
		}
		return &env.Data, nil
	}
	return nil, classifyHTTPError(resp.StatusCode, body)
}

// SendHeartbeat는 POST /api/v1/ingest/heartbeat로 에이전트 생존·스풀 대기 상태를 보고합니다.
func (c *Client) SendHeartbeat(ctx context.Context, hb HeartbeatRequest) (*HeartbeatResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := json.Marshal(hb)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.heartbeatURL, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: 요청 생성 실패: %v", ErrBadRequest, err)
	}
	c.applyCommonHeaders(req)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: Heartbeat 전송 실패: %v", ErrRetryable, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	closeErr := resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("%w: Heartbeat 응답 읽기 실패: %v", ErrRetryable, readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("%w: Heartbeat 응답 닫기 실패: %v", ErrRetryable, closeErr)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var env apiDataEnvelope[HeartbeatResponse]
		if err := json.Unmarshal(body, &env); err != nil {
			return &HeartbeatResponse{Status: "ok"}, nil
		}
		return &env.Data, nil
	}
	return nil, classifyHTTPError(resp.StatusCode, body)
}

func (c *Client) applyCommonHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("X-Target-ID", c.targetID)
	req.Header.Set("X-Agent-Key", c.agentKey)
}

func classifyHTTPError(status int, body []byte) error {
	code, msg := "", ""
	var env apiErrorEnvelope
	if json.Unmarshal(body, &env) == nil && env.Error != nil {
		code = strings.TrimSpace(env.Error.Code)
		msg = strings.TrimSpace(env.Error.Message)
	}
	detail := fmt.Sprintf("HTTP %d", status)
	if code != "" && msg != "" {
		detail = fmt.Sprintf("HTTP %d (%s: %s)", status, code, msg)
	} else if code != "" {
		detail = fmt.Sprintf("HTTP %d (%s)", status, code)
	} else if msg != "" {
		detail = fmt.Sprintf("HTTP %d (%s)", status, msg)
	}

	switch {
	case status == http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", ErrUnauthorized, detail)
	case status == http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrTargetDisabled, detail)
	case status == http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w: %s", ErrPayloadTooLarge, detail)
	case status == http.StatusUnprocessableEntity:
		return fmt.Errorf("%w: %s", ErrIntegrityMismatch, detail)
	case status == http.StatusBadRequest:
		return fmt.Errorf("%w: %s", ErrBadRequest, detail)
	case status == http.StatusTooManyRequests || status >= 500:
		return fmt.Errorf("%w: %s", ErrRetryable, detail)
	default:
		return fmt.Errorf("%w: %s", ErrBadRequest, detail)
	}
}

func backoffDuration(base time.Duration, attempt int) time.Duration {
	if attempt <= 1 {
		return base
	}
	d := base << (attempt - 1)
	jitter := time.Duration(rand.Int64N(int64(base/2 + 1)))
	return d + jitter
}
