// =======================================
// @author : parkjunhong77@gmail.com
// @title : 패키지 기반 파일 무결성(FIM-Lite) 검증 및 경량 기준선 스냅샷 관리
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package fim은 dpkg --verify / rpm -Va 기반 시스템 바이너리 변조 탐지와
// 경량 SHA-256 기준선 스냅샷(--fim-init / --fim-check) 비교 기능을 제공합니다.
package fim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// FindingItem은 FIM 점검으로 탐지된 단일 변조/불일치 항목입니다.
type FindingItem struct {
	ID       string
	Path     string
	Kind     string // pkg_binary_modified | pkg_config_modified | baseline_modified | baseline_added | baseline_deleted
	Severity advisory.Severity
	Detail   string
}

// BaselineEntry는 기준선 스냅샷의 단일 파일 해시 및 권한 기록입니다.
type BaselineEntry struct {
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
}

// Baseline은 경량 파일 무결성 기준선 스냅샷 파일 구조입니다.
type Baseline struct {
	CreatedAt time.Time                `json:"created_at"`
	Roots     []string                 `json:"roots"`
	Files     map[string]BaselineEntry `json:"files"`
}

// VerifyPackages는 dpkg --verify 또는 rpm -Va 출력을 파싱하여 시스템 파일 변조를 탐지합니다.
func VerifyPackages(ctx context.Context, runner sysenv.CommandRunner, pkgMgr string) []FindingItem {
	if ctx == nil {
		ctx = context.Background()
	}
	if runner == nil {
		runner = sysenv.ExecRunner{}
	}
	switch pkgMgr {
	case "dpkg":
		res := runner.Run(ctx, 30*time.Second, nil, "dpkg", "--verify")
		return ParsePackageVerifyOutput(res.Stdout)
	case "rpm":
		res := runner.Run(ctx, 30*time.Second, nil, "rpm", "-Va")
		return ParsePackageVerifyOutput(res.Stdout)
	default:
		return nil
	}
}

// ParsePackageVerifyOutput은 dpkg --verify 및 rpm -Va 포맷 출력을 파싱해 실행 바이너리 변조와 설정 파일 변경을 구분합니다.
func ParsePackageVerifyOutput(output string) []FindingItem {
	var out []FindingItem
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		flags := fields[0]
		isConfig := false
		path := fields[len(fields)-1]
		if len(fields) >= 3 && fields[1] == "c" {
			isConfig = true
		}
		if !strings.HasPrefix(path, "/") {
			continue
		}
		// 해시(5/5) 또는 크기/권한 변경 여부를 확인
		hasDigestChange := strings.Contains(flags, "5")
		hasMetaChange := strings.Contains(flags, "M") || strings.Contains(flags, "S")
		if !hasDigestChange && !hasMetaChange && flags != "missing" {
			continue
		}
		sev := advisory.SeverityLow
		kind := "pkg_config_modified"
		if !isConfig && isCriticalBinaryPath(path) {
			sev = advisory.SeverityCritical
			kind = "pkg_binary_modified"
		} else if !isConfig {
			sev = advisory.SeverityMedium
			kind = "pkg_binary_modified"
		}
		out = append(out, FindingItem{
			ID:       "FIM-PKG-" + sanitizeID(path),
			Path:     path,
			Kind:     kind,
			Severity: sev,
			Detail:   fmt.Sprintf("패키지 무결성 불일치 (%s): %s", flags, path),
		})
	}
	return out
}

func isCriticalBinaryPath(p string) bool {
	for _, prefix := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/usr/lib/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// InitBaseline은 지정 디렉토리 목록의 파일 해시 스냅샷을 baselinePath에 원자적으로 저장합니다.
func InitBaseline(baselinePath string, roots []string) (*Baseline, error) {
	if strings.TrimSpace(baselinePath) == "" {
		return nil, fmt.Errorf("기준선 파일 경로가 비어 있습니다")
	}
	files, err := collectFileHashes(roots)
	if err != nil {
		return nil, err
	}
	bl := &Baseline{
		CreatedAt: time.Now().UTC(),
		Roots:     append([]string{}, roots...),
		Files:     files,
	}
	raw, err := json.MarshalIndent(bl, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(baselinePath), 0o700); err != nil {
		return nil, err
	}
	tmp := baselinePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, baselinePath); err != nil {
		return nil, err
	}
	return bl, nil
}

// CheckBaseline은 저장된 기준선 스냅샷과 현재 파일시스템 상태를 비교해 변조/추가/삭제 항목을 반환합니다.
func CheckBaseline(baselinePath string) ([]FindingItem, error) {
	raw, err := os.ReadFile(baselinePath)
	if err != nil {
		return nil, fmt.Errorf("FIM 기준선 파일 읽기 실패 (%s): %w", baselinePath, err)
	}
	var bl Baseline
	if err := json.Unmarshal(raw, &bl); err != nil {
		return nil, fmt.Errorf("FIM 기준선 파일 파싱 실패: %w", err)
	}
	cur, err := collectFileHashes(bl.Roots)
	if err != nil {
		return nil, err
	}
	var items []FindingItem
	for path, old := range bl.Files {
		now, ok := cur[path]
		if !ok {
			items = append(items, FindingItem{
				ID:       "FIM-DEL-" + sanitizeID(path),
				Path:     path,
				Kind:     "baseline_deleted",
				Severity: advisory.SeverityHigh,
				Detail:   fmt.Sprintf("기준선 파일 삭제됨: %s", path),
			})
			continue
		}
		if now.SHA256 != old.SHA256 {
			items = append(items, FindingItem{
				ID:       "FIM-MOD-" + sanitizeID(path),
				Path:     path,
				Kind:     "baseline_modified",
				Severity: advisory.SeverityHigh,
				Detail:   fmt.Sprintf("기준선 파일 해시 변조: %s", path),
			})
		} else if now.Mode != old.Mode {
			items = append(items, FindingItem{
				ID:       "FIM-PERM-" + sanitizeID(path),
				Path:     path,
				Kind:     "baseline_modified",
				Severity: advisory.SeverityMedium,
				Detail:   fmt.Sprintf("기준선 파일 권한 변경: %s (%04o -> %04o)", path, old.Mode, now.Mode),
			})
		}
	}
	for path := range cur {
		if _, ok := bl.Files[path]; !ok {
			items = append(items, FindingItem{
				ID:       "FIM-ADD-" + sanitizeID(path),
				Path:     path,
				Kind:     "baseline_added",
				Severity: advisory.SeverityMedium,
				Detail:   fmt.Sprintf("기준선 이후 신규 파일 추가됨: %s", path),
			})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	return items, nil
}

func collectFileHashes(roots []string) (map[string]BaselineEntry, error) {
	out := make(map[string]BaselineEntry)
	for _, root := range roots {
		clean := filepath.Clean(strings.TrimSpace(root))
		if clean == "" {
			continue
		}
		err := filepath.WalkDir(clean, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() {
				return nil
			}
			info, sErr := d.Info()
			if sErr != nil || !info.Mode().IsRegular() {
				return nil
			}
			sum, hErr := hashFile(path)
			if hErr != nil {
				return nil
			}
			out[path] = BaselineEntry{
				SHA256: sum,
				Mode:   uint32(info.Mode().Perm()),
				Size:   info.Size(),
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, cpErr := io.Copy(h, f)
	cErr := f.Close()
	if cpErr != nil {
		return "", cpErr
	}
	if cErr != nil {
		return "", cErr
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sanitizeID(path string) string {
	h := sha256.Sum256([]byte(path))
	return hex.EncodeToString(h[:4])
}
