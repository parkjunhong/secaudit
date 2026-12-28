// =======================================
// @author : parkjunhong77@gmail.com
// @title : 내결함성 로컬 Outbox 스풀 저장소, FIFO 재전송 및 Dead-Letter 격리
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/audit"
)

const (
	defaultRetentionDays = 30
	defaultMaxItems      = 60
	deadLetterSubdir     = "dead-letter"
)

var safeIDRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// OutboxItemMeta는 개별 스풀 항목의 재시도 이력과 상태를 기록하는 사이드카 메타데이터입니다.
type OutboxItemMeta struct {
	ReportID      string `json:"report_id"`
	EnqueuedAt    string `json:"enqueued_at"`
	LastAttemptAt string `json:"last_attempt_at,omitempty"`
	Attempts      int    `json:"attempts"`
	Status        string `json:"status"` // pending | auth_failed | dead_letter
	LastError     string `json:"last_error,omitempty"`
}

// OutboxStats는 현재 Outbox 스풀의 대기·격리·오류 상태 요약입니다.
type OutboxStats struct {
	Dir        string    `json:"dir"`
	Pending    int       `json:"pending"`
	AuthFailed int       `json:"auth_failed"`
	DeadLetter int       `json:"dead_letter"`
	OldestAt   time.Time `json:"oldest_at,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
}

// FlushResult는 Outbox 일괄 전송 결과 요약입니다.
type FlushResult struct {
	Sent         int
	Duplicates   int
	DeadLettered int
	Pending      int
	AuthFailed   bool
	Warnings     []string
	LastError    error
}

// Outbox는 rec-api 전송 전 보고서를 원자적으로 스풀링하고 복구 시 FIFO 재전송하는 로컬 큐입니다.
type Outbox struct {
	Dir           string
	RetentionDays int
	MaxItems      int
}

// NewOutbox는 지정 디렉토리를 사용하는 Outbox 인스턴스를 생성합니다.
func NewOutbox(dir string, retentionDays, maxItems int) *Outbox {
	if retentionDays <= 0 {
		retentionDays = defaultRetentionDays
	}
	if maxItems <= 0 {
		maxItems = defaultMaxItems
	}
	return &Outbox{
		Dir:           dir,
		RetentionDays: retentionDays,
		MaxItems:      maxItems,
	}
}

// Enqueue는 보고서를 무결성 봉인 후 0600 권한의 원자적 파일로 Outbox에 추가합니다.
func (o *Outbox) Enqueue(rep *audit.AuditReport) (string, error) {
	if rep == nil {
		return "", errors.New("스풀에 적재할 보고서가 nil 입니다")
	}
	if strings.TrimSpace(o.Dir) == "" {
		return "", errors.New("Outbox 디렉토리 경로가 비어 있습니다")
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return "", fmt.Errorf("Outbox 디렉토리 생성 실패: %w", err)
	}
	if rep.Integrity.SHA256 == "" {
		if err := rep.SealIntegrity(); err != nil {
			return "", fmt.Errorf("보고서 무결성 봉인 실패: %w", err)
		}
	}

	raw, err := json.Marshal(rep)
	if err != nil {
		return "", fmt.Errorf("보고서 JSON 직렬화 실패: %w", err)
	}

	ts := time.Now().UTC().Format("20060102T150405.000Z")
	rid := sanitizeOutboxID(rep.Metadata.ReportID)
	if rid == "" {
		rid = fmt.Sprintf("rep-%d", time.Now().UnixNano())
	}
	baseName := fmt.Sprintf("%s_%s", ts, rid)
	payloadPath := filepath.Join(o.Dir, baseName+".json")
	metaPath := filepath.Join(o.Dir, baseName+".meta.json")

	if err := writeAtomic0600(payloadPath, raw); err != nil {
		return "", fmt.Errorf("Outbox 보고서 파일 저장 실패: %w", err)
	}
	meta := OutboxItemMeta{
		ReportID:   rep.Metadata.ReportID,
		EnqueuedAt: time.Now().UTC().Format(time.RFC3339),
		Status:     "pending",
	}
	if mRaw, mErr := json.MarshalIndent(meta, "", "  "); mErr == nil {
		if wErr := writeAtomic0600(metaPath, append(mRaw, '\n')); wErr != nil {
			return payloadPath, fmt.Errorf("Outbox 메타데이터 저장 실패: %w", wErr)
		}
	}
	if _, pErr := o.Prune(); pErr != nil {
		return payloadPath, nil
	}
	return payloadPath, nil
}

// Flush는 Outbox에 대기 중인 보고서를 오래된 순(FIFO)으로 rec-api에 전송합니다.
func (o *Outbox) Flush(ctx context.Context, client *Client, onProgress func(label string)) (FlushResult, error) {
	var res FlushResult
	if client == nil {
		return res, fmt.Errorf("%w: 전송 클라이언트가 nil 입니다", ErrInvalidConfig)
	}
	files, err := o.listPendingFiles()
	if err != nil {
		return res, err
	}
	if len(files) == 0 {
		return res, nil
	}

	for idx, fpath := range files {
		if ctx != nil && ctx.Err() != nil {
			res.LastError = ctx.Err()
			break
		}
		if onProgress != nil {
			onProgress(fmt.Sprintf("Outbox 보고서 전송 중 (%d/%d)", idx+1, len(files)))
		}

		raw, rErr := os.ReadFile(fpath)
		if rErr != nil {
			res.LastError = rErr
			continue
		}
		metaPath := strings.TrimSuffix(fpath, ".json") + ".meta.json"
		meta := loadOutboxMeta(metaPath)
		reportID := meta.ReportID
		if reportID == "" {
			reportID = extractReportIDFromJSON(raw)
		}

		resp, sErr := client.SendRawReport(ctx, reportID, raw)
		if sErr == nil {
			if resp != nil && resp.Duplicate {
				res.Duplicates++
			} else {
				res.Sent++
			}
			if resp != nil && len(resp.Warnings) > 0 {
				res.Warnings = append(res.Warnings, resp.Warnings...)
			}
			if rmErr := os.Remove(fpath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				res.LastError = rmErr
			}
			if rmErr := os.Remove(metaPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				res.LastError = rmErr
			}
			continue
		}

		meta.ReportID = reportID
		meta.Attempts++
		meta.LastAttemptAt = time.Now().UTC().Format(time.RFC3339)
		meta.LastError = sErr.Error()
		res.LastError = sErr

		switch {
		case errors.Is(sErr, ErrBadRequest), errors.Is(sErr, ErrPayloadTooLarge), errors.Is(sErr, ErrIntegrityMismatch):
			meta.Status = "dead_letter"
			if mErr := o.moveToDeadLetter(fpath, metaPath, meta); mErr == nil {
				res.DeadLettered++
			}
		case errors.Is(sErr, ErrUnauthorized), errors.Is(sErr, ErrTargetDisabled):
			meta.Status = "auth_failed"
			saveOutboxMeta(metaPath, meta)
			res.AuthFailed = true
			// 인증/비활성 오류 시 후속 요청 폭주를 막기 위해 루프 중단 (스풀 항목은 보존)
			remaining, _ := o.listPendingFiles()
			res.Pending = len(remaining)
			return res, sErr
		default:
			meta.Status = "pending"
			saveOutboxMeta(metaPath, meta)
			remaining, _ := o.listPendingFiles()
			res.Pending = len(remaining)
			return res, sErr
		}
	}

	remaining, _ := o.listPendingFiles()
	res.Pending = len(remaining)
	return res, nil
}

// Stats는 현재 Outbox 대기 건수, 인증 오류 건수 및 Dead-Letter 건수를 집계합니다.
func (o *Outbox) Stats() (OutboxStats, error) {
	st := OutboxStats{Dir: o.Dir}
	files, err := o.listPendingFiles()
	if err != nil {
		return st, err
	}
	st.Pending = len(files)
	for i, fpath := range files {
		if i == 0 {
			if fi, sErr := os.Stat(fpath); sErr == nil {
				st.OldestAt = fi.ModTime().UTC()
			}
		}
		meta := loadOutboxMeta(strings.TrimSuffix(fpath, ".json") + ".meta.json")
		if meta.Status == "auth_failed" {
			st.AuthFailed++
		}
		if meta.LastError != "" {
			st.LastError = meta.LastError
		}
	}

	dlDir := filepath.Join(o.Dir, deadLetterSubdir)
	if entries, rErr := os.ReadDir(dlDir); rErr == nil {
		for _, de := range entries {
			if !de.IsDir() && strings.HasSuffix(de.Name(), ".json") && !strings.HasSuffix(de.Name(), ".meta.json") {
				st.DeadLetter++
			}
		}
	}
	return st, nil
}

// Prune은 보존 기간 또는 최대 보관 개수를 초과한 오래된 스풀 파일을 정리합니다.
func (o *Outbox) Prune() (int, error) {
	files, err := o.listPendingFiles()
	if err != nil || len(files) == 0 {
		return 0, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -o.RetentionDays)
	pruned := 0
	var kept []string

	for _, fpath := range files {
		fi, sErr := os.Stat(fpath)
		if sErr == nil && o.RetentionDays > 0 && fi.ModTime().UTC().Before(cutoff) {
			if rmErr := removeOutboxPair(fpath); rmErr != nil {
				return pruned, rmErr
			}
			pruned++
			continue
		}
		kept = append(kept, fpath)
	}

	if o.MaxItems > 0 && len(kept) > o.MaxItems {
		excess := len(kept) - o.MaxItems
		for i := 0; i < excess; i++ {
			if rmErr := removeOutboxPair(kept[i]); rmErr != nil {
				return pruned, rmErr
			}
			pruned++
		}
	}
	return pruned, nil
}

func (o *Outbox) listPendingFiles() ([]string, error) {
	if strings.TrimSpace(o.Dir) == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(o.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".meta.json") {
			continue
		}
		out = append(out, filepath.Join(o.Dir, name))
	}
	sort.Strings(out) // 타임스탬프 접두어 기준 FIFO 정렬
	return out, nil
}

func (o *Outbox) moveToDeadLetter(payloadPath, metaPath string, meta OutboxItemMeta) error {
	dlDir := filepath.Join(o.Dir, deadLetterSubdir)
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		return err
	}
	dstPayload := filepath.Join(dlDir, filepath.Base(payloadPath))
	dstMeta := filepath.Join(dlDir, filepath.Base(metaPath))
	if err := os.Rename(payloadPath, dstPayload); err != nil {
		return err
	}
	if rmErr := os.Remove(metaPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return rmErr
	}
	saveOutboxMeta(dstMeta, meta)
	return nil
}

func loadOutboxMeta(path string) OutboxItemMeta {
	raw, err := os.ReadFile(path)
	if err != nil {
		return OutboxItemMeta{}
	}
	var m OutboxItemMeta
	if json.Unmarshal(raw, &m) != nil {
		return OutboxItemMeta{}
	}
	return m
}

func saveOutboxMeta(path string, meta OutboxItemMeta) {
	if raw, err := json.MarshalIndent(meta, "", "  "); err == nil {
		if wErr := writeAtomic0600(path, append(raw, '\n')); wErr != nil {
			return
		}
	}
}

func removeOutboxPair(payloadPath string) error {
	if err := os.Remove(payloadPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	metaPath := strings.TrimSuffix(payloadPath, ".json") + ".meta.json"
	if err := os.Remove(metaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func extractReportIDFromJSON(raw []byte) string {
	var partial struct {
		Metadata struct {
			ReportID string `json:"report_id"`
		} `json:"metadata"`
	}
	if json.Unmarshal(raw, &partial) == nil {
		return partial.Metadata.ReportID
	}
	return ""
}

func writeAtomic0600(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		if rmErr := os.Remove(tmp); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("권한 설정 실패(%v) 및 임시 파일 정리 실패: %w", err, rmErr)
		}
		return err
	}
	return os.Rename(tmp, path)
}

func sanitizeOutboxID(s string) string {
	return strings.Trim(safeIDRe.ReplaceAllString(strings.TrimSpace(s), "-"), "-")
}
