// =======================================
// @author : parkjunhong77@gmail.com
// @title : 시크릿 및 SSH 개인키 권한 노출 점검기 (원문 절대 마스킹)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package secretcheck는 SSH 개인키 권한/미암호화 상태와 설정 파일(.env, 자격증명 등) 내
// 하드코딩 시크릿 패턴을 탐지합니다. 탐지된 시크릿 원문은 절대 저장·출력하지 않습니다.
package secretcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

type secretRule struct {
	Name     string
	Severity advisory.Severity
	Re       *regexp.Regexp
}

var secretRules = []secretRule{
	{Name: "aws_access_key", Severity: advisory.SeverityCritical, Re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{Name: "github_token", Severity: advisory.SeverityCritical, Re: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`)},
	{Name: "private_key_block", Severity: advisory.SeverityHigh, Re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)},
	{Name: "generic_api_token", Severity: advisory.SeverityMedium, Re: regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"]?[A-Za-z0-9/\+=._-]{20,}`)},
}

// Finding은 절대 마스킹 원칙을 준수하는 시크릿 점검 결과입니다 (원문 미포함).
type Finding struct {
	ID       string
	Path     string
	Line     int
	Rule     string
	Severity advisory.Severity
	Detail   string
}

// ScanDirs는 지정 디렉토리의 자격증명/개인키/설정 파일을 검사합니다.
func ScanDirs(dirs []string) []Finding {
	var out []Finding
	for _, dir := range dirs {
		clean := filepath.Clean(strings.TrimSpace(dir))
		if clean == "" {
			continue
		}
		walkErr := filepath.WalkDir(clean, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, sErr := d.Info()
			if sErr != nil || !info.Mode().IsRegular() || info.Size() > 2*1024*1024 {
				return nil
			}
			name := d.Name()
			if isSensitiveFile(name) && info.Mode().Perm()&0o077 != 0 {
				out = append(out, Finding{
					ID:       "SEC-PERM-" + shortID(path),
					Path:     path,
					Rule:     "sensitive_file_perm",
					Severity: advisory.SeverityHigh,
					Detail:   fmt.Sprintf("민감 파일 권한 과다 노출 (%s, 권한: %04o, 권장: 0600)", path, info.Mode().Perm()),
				})
			}
			if shouldScanContent(name) {
				raw, rErr := os.ReadFile(path)
				if rErr != nil {
					return nil
				}
				out = append(out, ScanContentMasked(path, string(raw))...)
			}
			return nil
		})
		if walkErr != nil {
			continue
		}
	}
	return out
}

// ScanContentMasked는 텍스트 내 시크릿 패턴을 탐지하되 매칭 원문은 절대 결과에 포함하지 않습니다.
func ScanContentMasked(path, content string) []Finding {
	var out []Finding
	for idx, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		for _, rule := range secretRules {
			if rule.Re.MatchString(line) {
				if rule.Name == "private_key_block" && strings.Contains(content, "ENCRYPTED") {
					continue
				}
				out = append(out, Finding{
					ID:       fmt.Sprintf("SEC-%s-%d", shortID(path+rule.Name), idx+1),
					Path:     path,
					Line:     idx + 1,
					Rule:     rule.Name,
					Severity: rule.Severity,
					Detail:   fmt.Sprintf("시크릿/키 패턴 감지 (파일: %s, 라인: %d, 규칙: %s — 원문 마스킹됨)", path, idx+1, rule.Name),
				})
				break
			}
		}
	}
	return out
}

func isSensitiveFile(name string) bool {
	low := strings.ToLower(name)
	return strings.HasPrefix(low, "id_rsa") ||
		strings.HasPrefix(low, "id_ed25519") ||
		strings.HasPrefix(low, "id_ecdsa") ||
		low == ".env" ||
		low == "credentials" ||
		low == "config" ||
		strings.HasSuffix(low, ".pem") ||
		strings.HasSuffix(low, ".key")
}

func shouldScanContent(name string) bool {
	low := strings.ToLower(name)
	return low == ".env" ||
		strings.HasSuffix(low, ".env") ||
		strings.HasSuffix(low, ".conf") ||
		strings.HasSuffix(low, ".yaml") ||
		strings.HasSuffix(low, ".yml") ||
		strings.HasSuffix(low, ".json") ||
		strings.HasSuffix(low, ".key") ||
		strings.HasPrefix(low, "id_rsa") ||
		strings.HasPrefix(low, "id_ed25519")
}

func shortID(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}
