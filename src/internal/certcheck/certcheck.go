// =======================================
// @author : parkjunhong77@gmail.com
// @title : 로컬 TLS / X.509 인증서 보안 점검기
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package certcheck는 지정 디렉토리의 X.509 PEM 인증서를 Read-Only로 검사하여
// 만료/임박, 약한 키 길이(RSA < 2048bit), SHA-1/MD5 서명 및 자체 서명 여부를 탐지합니다.
package certcheck

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// DefaultCertDirs는 기본 TLS 인증서 스캔 경로입니다.
var DefaultCertDirs = []string{"/etc/letsencrypt/live", "/etc/nginx/ssl", "/etc/apache2/ssl"}

// Issue는 탐지된 단일 인증서 보안 문제입니다.
type Issue struct {
	ID       string
	Path     string
	Subject  string
	Severity advisory.Severity
	Kind     string // expired | expiring_7d | expiring_30d | weak_key | weak_sig | self_signed
	Detail   string
}

// ScanDirs는 지정 디렉토리(비어 있으면 기본 경로)의 .pem/.crt/.cer 인증서를 점검합니다.
func ScanDirs(dirs []string, now time.Time) []Issue {
	if len(dirs) == 0 {
		dirs = DefaultCertDirs
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var issues []Issue
	for _, dir := range dirs {
		clean := filepath.Clean(strings.TrimSpace(dir))
		if clean == "" {
			continue
		}
		walkErr := filepath.WalkDir(clean, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext != ".pem" && ext != ".crt" && ext != ".cer" {
				return nil
			}
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return nil
			}
			issues = append(issues, InspectPEM(path, raw, now)...)
			return nil
		})
		if walkErr != nil {
			continue
		}
	}
	return issues
}

// InspectPEM은 PEM 데이터 내 CERTIFICATE 블록을 파싱해 보안 결함을 반환합니다.
func InspectPEM(path string, pemData []byte, now time.Time) []Issue {
	var issues []Issue
	rest := pemData
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		subj := cert.Subject.CommonName
		if subj == "" {
			subj = cert.Subject.String()
		}
		daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)
		idPrefix := shortHash(path + "|" + subj)

		switch {
		case cert.NotAfter.Before(now):
			issues = append(issues, Issue{
				ID: "CERT-EXP-" + idPrefix, Path: path, Subject: subj,
				Severity: advisory.SeverityCritical, Kind: "expired",
				Detail: fmt.Sprintf("인증서 만료됨 (%s, CN=%s)", cert.NotAfter.Format("2006-01-02"), subj),
			})
		case daysLeft <= 7:
			issues = append(issues, Issue{
				ID: "CERT-7D-" + idPrefix, Path: path, Subject: subj,
				Severity: advisory.SeverityHigh, Kind: "expiring_7d",
				Detail: fmt.Sprintf("인증서 만료 임박 (%d일 남음, %s)", daysLeft, cert.NotAfter.Format("2006-01-02")),
			})
		case daysLeft <= 30:
			issues = append(issues, Issue{
				ID: "CERT-30D-" + idPrefix, Path: path, Subject: subj,
				Severity: advisory.SeverityMedium, Kind: "expiring_30d",
				Detail: fmt.Sprintf("인증서 만료 경고 (%d일 남음, %s)", daysLeft, cert.NotAfter.Format("2006-01-02")),
			})
		}

		if rsaPub, ok := cert.PublicKey.(*rsa.PublicKey); ok && rsaPub.N.BitLen() < 2048 {
			issues = append(issues, Issue{
				ID: "CERT-KEY-" + idPrefix, Path: path, Subject: subj,
				Severity: advisory.SeverityHigh, Kind: "weak_key",
				Detail: fmt.Sprintf("약한 RSA 키 길이 (%d bit < 2048 bit)", rsaPub.N.BitLen()),
			})
		}

		switch cert.SignatureAlgorithm {
		case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			issues = append(issues, Issue{
				ID: "CERT-SIG-" + idPrefix, Path: path, Subject: subj,
				Severity: advisory.SeverityHigh, Kind: "weak_sig",
				Detail: fmt.Sprintf("취약 서명 알고리즘 (%s)", cert.SignatureAlgorithm.String()),
			})
		}

		if cert.Subject.String() == cert.Issuer.String() && !cert.IsCA {
			issues = append(issues, Issue{
				ID: "CERT-SELF-" + idPrefix, Path: path, Subject: subj,
				Severity: advisory.SeverityLow, Kind: "self_signed",
				Detail: fmt.Sprintf("자체 서명 인증서 (CN=%s)", subj),
			})
		}
	}
	return issues
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}
