// =======================================
// @author : parkjunhong77@gmail.com
// @title : 파일 기반 감사 이력 저장소 (JSON 스냅샷 + index.json)
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package history는 감사 보고서(AuditReport)를 로컬 디렉토리에 파일 기반 JSON 스냅샷으로
// 저장·조회·소견 업데이트·보존 기간 정리하는 영속 이력 관리 계층을 제공합니다.
package history

import (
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

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.17.1"

var unsafeFileRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Entry는 이력 목록(index.json)에 기록되는 요약 메타데이터입니다.
type Entry struct {
	ReportID       string    `json:"report_id"`
	Filename       string    `json:"filename"`
	ScannedAt      time.Time `json:"scanned_at"`
	Hostname       string    `json:"hostname"`
	OSDesc         string    `json:"os_desc"`
	ScanType       string    `json:"scan_type"`
	Mode           string    `json:"mode"`
	Total          int       `json:"total"`
	ActionRequired int       `json:"action_required"`
	Resolved       int       `json:"resolved"`
	Waived         int       `json:"waived"`
	SHA256         string    `json:"sha256"`
}

type indexFile struct {
	SchemaVersion int     `json:"schema_version"`
	UpdatedAt     string  `json:"updated_at"`
	Entries       []Entry `json:"entries"`
}

// Store는 특정 디렉토리 내의 JSON 감사 스냅샷과 index.json을 관리합니다.
type Store struct {
	Dir string
}

// NewStore는 주어진 디렉토리 경로를 사용하는 Store를 반환합니다.
func NewStore(dir string) *Store {
	return &Store{Dir: dir}
}

// Save는 보고서에 무결성 해시를 봉인하고 새 스냅샷 파일로 저장한 뒤 인덱스를 갱신합니다.
func (s *Store) Save(rep *audit.AuditReport) (string, error) {
	if rep == nil {
		return "", errors.New("저장할 보고서가 nil 입니다")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", err
	}
	if err := rep.SealIntegrity(); err != nil {
		return "", err
	}

	ts := rep.Metadata.ScannedAt.UTC().Format("20060102-150405")
	if rep.Metadata.ScannedAt.IsZero() {
		ts = time.Now().UTC().Format("20060102-150405")
	}
	host := sanitizeName(rep.Metadata.Hostname)
	if host == "" {
		host = "localhost"
	}
	shortID := sanitizeName(rep.Metadata.ReportID)
	if len(shortID) > 12 {
		shortID = shortID[len(shortID)-8:]
	}
	if shortID == "" {
		shortID = "snap"
	}

	fname := fmt.Sprintf("%s_%s_%s.json", ts, host, shortID)
	fullPath := filepath.Join(s.Dir, fname)

	if err := writeJSONAtomic(fullPath, rep); err != nil {
		return "", err
	}
	if err := s.upsertIndexEntry(entryFromReport(rep, fname)); err != nil {
		return fullPath, err
	}
	return fullPath, nil
}

// Update는 기존 보고서 파일(소견/Waiver 수정 등)의 무결성을 재봉인하여 덮어쓰고 인덱스를 동기화합니다.
func (s *Store) Update(filePath string, rep *audit.AuditReport) error {
	if rep == nil {
		return errors.New("업데이트할 보고서가 nil 입니다")
	}
	if err := rep.SealIntegrity(); err != nil {
		return err
	}
	if err := writeJSONAtomic(filePath, rep); err != nil {
		return err
	}
	// 이력 디렉토리 내부 파일이면 인덱스도 갱신
	absDir, err1 := filepath.Abs(s.Dir)
	absFile, err2 := filepath.Abs(filePath)
	if err1 == nil && err2 == nil && filepath.Dir(absFile) == absDir {
		return s.upsertIndexEntry(entryFromReport(rep, filepath.Base(absFile)))
	}
	return nil
}

// List는 이력 디렉토리의 모든 스냅샷 요약 목록을 최신순으로 반환합니다.
func (s *Store) List() ([]Entry, error) {
	idxPath := filepath.Join(s.Dir, "index.json")
	if data, err := os.ReadFile(idxPath); err == nil {
		var idx indexFile
		if jErr := json.Unmarshal(data, &idx); jErr == nil {
			var valid []Entry
			for _, e := range idx.Entries {
				if _, statErr := os.Stat(filepath.Join(s.Dir, e.Filename)); statErr == nil {
					valid = append(valid, e)
				}
			}
			sortEntriesDesc(valid)
			return valid, nil
		}
	}
	return s.rebuildIndex()
}

// Load는 보고서 ID, 파일명 또는 전체 파일 경로로부터 AuditReport를 로드합니다.
func (s *Store) Load(idOrPath string) (*audit.AuditReport, string, error) {
	target := strings.TrimSpace(idOrPath)
	if target == "" {
		return nil, "", errors.New("보고서 경로 또는 ID가 비어 있습니다")
	}

	resolvedPath := ""
	if _, err := os.Stat(target); err == nil {
		resolvedPath = target
	} else if _, err := os.Stat(filepath.Join(s.Dir, target)); err == nil {
		resolvedPath = filepath.Join(s.Dir, target)
	} else {
		entries, listErr := s.List()
		if listErr == nil {
			for _, e := range entries {
				if e.ReportID == target || strings.HasPrefix(e.ReportID, target) || e.Filename == target {
					resolvedPath = filepath.Join(s.Dir, e.Filename)
					break
				}
			}
		}
	}

	if resolvedPath == "" {
		return nil, "", fmt.Errorf("보고서를 찾을 수 없습니다: %s", idOrPath)
	}

	data, err := os.ReadFile(resolvedPath)
	if err != nil {
		return nil, resolvedPath, err
	}
	var rep audit.AuditReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, resolvedPath, fmt.Errorf("보고서 JSON 파싱 실패: %w", err)
	}
	return &rep, resolvedPath, nil
}

// Delete는 지정한 ReportID에 해당하는 스냅샷 파일을 삭제하고 인덱스를 갱신합니다.
func (s *Store) Delete(reportID string) error {
	entries, err := s.List()
	if err != nil {
		return err
	}
	var kept []Entry
	removed := false
	for _, e := range entries {
		if e.ReportID == reportID {
			if rmErr := os.Remove(filepath.Join(s.Dir, e.Filename)); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return rmErr
			}
			removed = true
			continue
		}
		kept = append(kept, e)
	}
	if !removed {
		return fmt.Errorf("삭제할 이력을 찾을 수 없습니다: %s", reportID)
	}
	return s.saveIndex(kept)
}

// Prune은 보존 일수(retentionDays > 0)를 초과한 오래된 스냅샷을 정리하고 삭제 건수를 반환합니다.
func (s *Store) Prune(retentionDays int) (int, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	entries, err := s.List()
	if err != nil {
		return 0, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	var kept []Entry
	pruned := 0
	for _, e := range entries {
		if !e.ScannedAt.IsZero() && e.ScannedAt.Before(cutoff) {
			if rmErr := os.Remove(filepath.Join(s.Dir, e.Filename)); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
				pruned++
				continue
			}
		}
		kept = append(kept, e)
	}
	if pruned > 0 {
		if err := s.saveIndex(kept); err != nil {
			return pruned, err
		}
	}
	return pruned, nil
}

func (s *Store) rebuildIndex() ([]Entry, error) {
	dirEntries, err := os.ReadDir(s.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var entries []Entry
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") || de.Name() == "index.json" {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(s.Dir, de.Name()))
		if rErr != nil {
			continue
		}
		var rep audit.AuditReport
		if jErr := json.Unmarshal(raw, &rep); jErr != nil || rep.Metadata.ReportID == "" {
			continue
		}
		entries = append(entries, entryFromReport(&rep, de.Name()))
	}
	sortEntriesDesc(entries)
	if len(entries) > 0 {
		if saveErr := s.saveIndex(entries); saveErr != nil {
			return entries, saveErr
		}
	}
	return entries, nil
}

func (s *Store) upsertIndexEntry(entry Entry) error {
	entries, err := s.List()
	if err != nil {
		entries = nil
	}
	replaced := false
	for i := range entries {
		if entries[i].ReportID == entry.ReportID || entries[i].Filename == entry.Filename {
			entries[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		entries = append(entries, entry)
	}
	sortEntriesDesc(entries)
	return s.saveIndex(entries)
}

func (s *Store) saveIndex(entries []Entry) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	idx := indexFile{
		SchemaVersion: 1,
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
		Entries:       entries,
	}
	return writeJSONAtomic(filepath.Join(s.Dir, "index.json"), idx)
}

func entryFromReport(rep *audit.AuditReport, fname string) Entry {
	return Entry{
		ReportID:       rep.Metadata.ReportID,
		Filename:       fname,
		ScannedAt:      rep.Metadata.ScannedAt,
		Hostname:       rep.Metadata.Hostname,
		OSDesc:         rep.Metadata.OSInfo.OSDesc,
		ScanType:       rep.Metadata.ScanType,
		Mode:           rep.Metadata.Mode,
		Total:          rep.Summary.Total,
		ActionRequired: rep.Summary.ActionRequired,
		Resolved:       rep.Summary.Resolved,
		Waived:         rep.Summary.Waived,
		SHA256:         rep.Integrity.SHA256,
	}
}

func sortEntriesDesc(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ScannedAt.After(entries[j].ScannedAt)
	})
}

func writeJSONAtomic(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func sanitizeName(s string) string {
	return strings.Trim(unsafeFileRe.ReplaceAllString(strings.TrimSpace(s), "-"), "-")
}
