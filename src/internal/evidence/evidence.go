// =======================================
// @author : parkjunhong77@gmail.com
// @title : Ed25519 디지털 서명, 위변조 검증 및 통합 감사 증적 아카이브 패키저
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package evidence는 순수 Go crypto/ed25519 기반 감사 보고서 서명·검증과
// 제출용 통합 감사 증적 패키지(.tar.gz) 생성 기능을 제공합니다.
package evidence

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/report"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

const (
	privHeader = "-----BEGIN SECAUDIT ED25519 PRIVATE KEY-----"
	privFooter = "-----END SECAUDIT ED25519 PRIVATE KEY-----"
	pubHeader  = "-----BEGIN SECAUDIT ED25519 PUBLIC KEY-----"
	pubFooter  = "-----END SECAUDIT ED25519 PUBLIC KEY-----"
)

// ErrSignatureInvalid은 보고서 무결성 또는 Ed25519 서명 검증 실패 시 반환됩니다.
var ErrSignatureInvalid = errors.New("보고서 무결성 또는 Ed25519 서명 검증 실패")

// GenerateKeyPair는 Ed25519 키쌍을 생성하여 privPath(0600)와 privPath.pub(0644)로 저장합니다.
func GenerateKeyPair(privPath string) (pubPath, keyID string, err error) {
	if strings.TrimSpace(privPath) == "" {
		return "", "", fmt.Errorf("개인키 저장 경로가 비어 있습니다")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("Ed25519 키 생성 실패: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		return "", "", fmt.Errorf("키 디렉토리 생성 실패: %w", err)
	}

	privBody := fmt.Sprintf("%s\n%s\n%s\n", privHeader, base64.StdEncoding.EncodeToString(priv), privFooter)
	if err := os.WriteFile(privPath, []byte(privBody), 0o600); err != nil {
		return "", "", fmt.Errorf("개인키 저장 실패: %w", err)
	}

	pubPath = privPath + ".pub"
	pubBody := fmt.Sprintf("%s\n%s\n%s\n", pubHeader, base64.StdEncoding.EncodeToString(pub), pubFooter)
	if err := os.WriteFile(pubPath, []byte(pubBody), 0o644); err != nil {
		return "", "", fmt.Errorf("공개키 저장 실패: %w", err)
	}
	return pubPath, computeKeyID(pub), nil
}

// SigningPayload는 보고서의 핵심 메타데이터와 SHA-256 다이제스트를 결합한 정규 서명 대상 바이트열입니다.
func SigningPayload(rep *audit.AuditReport) []byte {
	s := fmt.Sprintf("secaudit-v1|%s|%s|%s|%s",
		rep.Metadata.ReportID,
		rep.Metadata.ScannedAt.UTC().Format(time.RFC3339Nano),
		rep.Metadata.Hostname,
		rep.Integrity.SHA256,
	)
	return []byte(s)
}

// SignReport는 보고서 무결성을 봉인하고 Ed25519 서명을 기록합니다.
func SignReport(rep *audit.AuditReport, privKeyPath string) (string, error) {
	if rep == nil {
		return "", fmt.Errorf("서명할 보고서가 nil 입니다")
	}
	priv, err := loadPrivateKey(privKeyPath)
	if err != nil {
		return "", err
	}
	if err := rep.SealIntegrity(); err != nil {
		return "", fmt.Errorf("무결성 봉인 실패: %w", err)
	}
	sig := ed25519.Sign(priv, SigningPayload(rep))
	sigB64 := base64.StdEncoding.EncodeToString(sig)
	pub := priv.Public().(ed25519.PublicKey)

	rep.Integrity.Signature = sigB64
	rep.Integrity.KeyID = computeKeyID(pub)
	rep.Integrity.SignedAt = time.Now().UTC().Format(time.RFC3339)
	return sigB64, nil
}

// VerifyReport는 보고서의 SHA-256 본문 해시와 Ed25519 서명(내장 또는 분리 .sig)을 검증합니다.
func VerifyReport(rep *audit.AuditReport, pubKeyPath, detachedSigPath string) error {
	if rep == nil {
		return fmt.Errorf("%w: 보고서가 nil 입니다", ErrSignatureInvalid)
	}
	ok, err := rep.VerifyIntegrity()
	if err != nil {
		return fmt.Errorf("%w: SHA-256 계산 오류: %v", ErrSignatureInvalid, err)
	}
	if !ok {
		return fmt.Errorf("%w: SHA-256 본문 해시 불일치 (위변조 감지)", ErrSignatureInvalid)
	}

	pub, err := loadPublicKey(pubKeyPath)
	if err != nil {
		return err
	}
	sigB64 := strings.TrimSpace(rep.Integrity.Signature)
	if detachedSigPath != "" {
		raw, rErr := os.ReadFile(detachedSigPath)
		if rErr != nil {
			return fmt.Errorf("%w: 분리 서명 파일 읽기 실패: %v", ErrSignatureInvalid, rErr)
		}
		sigB64 = strings.TrimSpace(string(raw))
	}
	if sigB64 == "" {
		return fmt.Errorf("%w: 서명 값이 존재하지 않습니다", ErrSignatureInvalid)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: 서명 디코딩 오류 또는 길이 불일치", ErrSignatureInvalid)
	}
	if !ed25519.Verify(pub, SigningPayload(rep), sigBytes) {
		return fmt.Errorf("%w: 공개키로 검증되지 않은 서명", ErrSignatureInvalid)
	}
	return nil
}

// BundleEvidence는 다중 포맷 보고서, 체인지로그 증적, SHA256SUMS 및 선택적 서명 파일을 단일 .tar.gz로 패키징합니다.
func BundleEvidence(destPath string, rep *audit.AuditReport, privKeyPath string) (string, error) {
	if rep == nil {
		return "", fmt.Errorf("번들링할 보고서가 nil 입니다")
	}
	if strings.TrimSpace(destPath) == "" {
		return "", fmt.Errorf("번들 출력 경로가 비어 있습니다")
	}

	var detachedSig string
	if strings.TrimSpace(privKeyPath) != "" {
		sig, err := SignReport(rep, privKeyPath)
		if err != nil {
			return "", err
		}
		detachedSig = sig
	} else if err := rep.SealIntegrity(); err != nil {
		return "", err
	}

	files := make(map[string][]byte)
	formats := []struct {
		name string
		fmt  string
		opts report.ExportOptions
	}{
		{"report.json", "json", report.ExportOptions{}},
		{"report.html", "html", report.ExportOptions{}},
		{"report.csv", "csv", report.ExportOptions{}},
		{"report.txt", "txt", report.ExportOptions{SummaryFirst: true}},
	}
	for _, f := range formats {
		var buf bytes.Buffer
		if err := report.Export(&buf, rep, f.fmt, f.opts); err != nil {
			return "", fmt.Errorf("%s 렌더링 실패: %w", f.name, err)
		}
		files[f.name] = buf.Bytes()
	}

	if detachedSig != "" {
		files["report.json.sig"] = []byte(detachedSig + "\n")
	}

	for _, ce := range rep.ChangelogEvidence {
		if !ce.Found || len(ce.Blocks) == 0 {
			continue
		}
		safePkg := strings.ReplaceAll(ce.Package, "/", "_")
		files["changelogs/"+safePkg+".txt"] = []byte(strings.Join(ce.Blocks, "\n\n") + "\n")
	}

	// SHA256SUMS 생성 (파일명 정렬)
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	sort.Strings(names)
	var sumsBuf strings.Builder
	for _, n := range names {
		h := sha256.Sum256(files[n])
		fmt.Fprintf(&sumsBuf, "%s  %s\n", hex.EncodeToString(h[:]), n)
	}
	files["SHA256SUMS"] = []byte(sumsBuf.String())
	names = append(names, "SHA256SUMS")
	sort.Strings(names)

	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return "", fmt.Errorf("출력 디렉토리 생성 실패: %w", err)
	}
	tmpPath := destPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	gzw := gzip.NewWriter(out)
	tw := tar.NewWriter(gzw)
	now := time.Now().UTC()
	var writeErr error
	for _, n := range names {
		data := files[n]
		if hErr := tw.WriteHeader(&tar.Header{
			Name:    n,
			Mode:    0o644,
			Size:    int64(len(data)),
			ModTime: now,
		}); hErr != nil {
			writeErr = hErr
			break
		}
		if _, wErr := tw.Write(data); wErr != nil {
			writeErr = wErr
			break
		}
	}
	twErr := tw.Close()
	gzErr := gzw.Close()
	clErr := out.Close()
	if writeErr != nil || twErr != nil || gzErr != nil || clErr != nil {
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return "", fmt.Errorf("아카이브 생성 실패 및 임시 파일 정리 실패: %v / %w", writeErr, rmErr)
		}
		if writeErr != nil {
			return "", writeErr
		}
		if twErr != nil {
			return "", twErr
		}
		if gzErr != nil {
			return "", gzErr
		}
		return "", clErr
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return "", err
	}
	finalRaw, err := os.ReadFile(destPath)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(finalRaw)
	return hex.EncodeToString(sum[:]), nil
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("개인키 읽기 실패 (%s): %w", path, err)
	}
	b64 := extractKeyBody(string(raw), privHeader, privFooter)
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("유효하지 않은 Ed25519 개인키 형식 (%s)", path)
	}
	return ed25519.PrivateKey(decoded), nil
}

func loadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("공개키 읽기 실패 (%s): %w", path, err)
	}
	b64 := extractKeyBody(string(raw), pubHeader, pubFooter)
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("유효하지 않은 Ed25519 공개키 형식 (%s)", path)
	}
	return ed25519.PublicKey(decoded), nil
}

func extractKeyBody(content, hdr, ftr string) string {
	lines := strings.Split(content, "\n")
	var out strings.Builder
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || t == hdr || t == ftr {
			continue
		}
		out.WriteString(t)
	}
	return out.String()
}

func computeKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}
