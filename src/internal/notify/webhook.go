// =======================================
// @author : parkjunhong77@gmail.com
// @title : 중복 알림 억제 기반 Webhook 알림 전송기
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package notify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
)

// HTTPDoer는 Webhook HTTP POST 요청을 추상화합니다.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// WebhookOptions는 알림 발송 및 중복 억제 설정입니다.
type WebhookOptions struct {
	URL       string
	StatePath string
	HTTP      HTTPDoer
}

// WebhookResult는 알림 처리 결과입니다.
type WebhookResult struct {
	Sent       bool
	Suppressed bool
	Reason     string
}

type notifyState struct {
	Digests map[string]string `json:"digests"`
}

// SendWebhook은 신규 Critical/KEV 미조치 또는 정책 위반이 있을 때만 Webhook 알림을 발송하며,
// 동일 상태가 지속되면 SHA-256 다이제스트 비교로 중복 발송을 억제합니다.
func SendWebhook(ctx context.Context, rep *audit.AuditReport, opts WebhookOptions) (WebhookResult, error) {
	if rep == nil {
		return WebhookResult{}, fmt.Errorf("보고서가 nil 입니다")
	}
	if strings.TrimSpace(opts.URL) == "" {
		return WebhookResult{}, fmt.Errorf("Webhook URL이 비어 있습니다")
	}

	var triggers []string
	for _, f := range rep.Findings {
		if f.Status != advisory.StatusActionRequired {
			continue
		}
		isKEV := f.Risk != nil && f.Risk.KEV
		if isKEV || f.Severity == advisory.SeverityCritical {
			triggers = append(triggers, fmt.Sprintf("%s|%s|%t", f.Advisory, f.Severity, isKEV))
		}
	}
	if rep.PolicyResult != nil && !rep.PolicyResult.Passed {
		for _, v := range rep.PolicyResult.Violations {
			triggers = append(triggers, "POLICY|"+v)
		}
	}
	if len(triggers) == 0 {
		return WebhookResult{Reason: "알림 조건(Critical/KEV/정책 위반)에 해당하는 항목 없음"}, nil
	}
	sort.Strings(triggers)
	sum := sha256.Sum256([]byte(rep.Metadata.Hostname + "\n" + strings.Join(triggers, "\n")))
	digest := hex.EncodeToString(sum[:])

	state := notifyState{Digests: make(map[string]string)}
	if opts.StatePath != "" {
		if raw, err := os.ReadFile(opts.StatePath); err == nil {
			if uErr := json.Unmarshal(raw, &state); uErr == nil && state.Digests == nil {
				state.Digests = make(map[string]string)
			}
		}
		if prev, ok := state.Digests[rep.Metadata.Hostname]; ok && prev == digest {
			return WebhookResult{Suppressed: true, Reason: "동일한 알림 상태 지속 (중복 억제)"}, nil
		}
	}

	text := fmt.Sprintf("[secaudit] %s 보안 경고 — 미조치 %d건 (KEV %d건, Critical %d건, 재부팅=%t)",
		rep.Metadata.Hostname, rep.Summary.ActionRequired, rep.Summary.KEVCount, rep.Summary.Critical, rep.Summary.RebootRequired)
	payload := map[string]any{
		"text": text,
		"secaudit": map[string]any{
			"hostname":        rep.Metadata.Hostname,
			"report_id":       rep.Metadata.ReportID,
			"action_required": rep.Summary.ActionRequired,
			"kev_count":       rep.Summary.KEVCount,
			"critical":        rep.Summary.Critical,
			"reboot_required": rep.Summary.RebootRequired,
			"triggers":        len(triggers),
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return WebhookResult{}, err
	}

	client := opts.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.URL, bytes.NewReader(body))
	if err != nil {
		return WebhookResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return WebhookResult{}, fmt.Errorf("Webhook 전송 실패: %w", err)
	}
	closeErr := resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if closeErr != nil {
			return WebhookResult{}, fmt.Errorf("Webhook HTTP %d (close: %v)", resp.StatusCode, closeErr)
		}
		return WebhookResult{}, fmt.Errorf("Webhook HTTP %d", resp.StatusCode)
	}
	if closeErr != nil {
		return WebhookResult{}, closeErr
	}

	if opts.StatePath != "" {
		state.Digests[rep.Metadata.Hostname] = digest
		if mkErr := os.MkdirAll(filepath.Dir(opts.StatePath), 0o700); mkErr == nil {
			if raw, mErr := json.MarshalIndent(state, "", "  "); mErr == nil {
				if wErr := os.WriteFile(opts.StatePath, raw, 0o600); wErr != nil {
					return WebhookResult{Sent: true, Reason: fmt.Sprintf("전송 완료 (상태 저장 경고: %v)", wErr)}, nil
				}
			}
		}
	}
	return WebhookResult{Sent: true, Reason: "Webhook 전송 완료"}, nil
}
