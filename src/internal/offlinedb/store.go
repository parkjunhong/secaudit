// =======================================
// @author : parkjunhong77@gmail.com
// @title : 오프라인 취약점 DB 로컬 저장소, 번들 반출입 및 고속 전수 매처
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package offlinedb

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/version"
)

// ErrDBNotFound는 지정 경로에 오프라인 DB manifest가 없을 때 반환됩니다.
var ErrDBNotFound = errors.New("오프라인 취약점 DB를 찾을 수 없습니다")

// ErrIntegrityMismatch는 DB 번들의 SHA-256 검증이 실패했을 때 반환됩니다.
var ErrIntegrityMismatch = errors.New("오프라인 DB 무결성(SHA-256) 검증 실패")

// Store는 로컬 오프라인 취약점 DB 디렉토리를 관리합니다.
type Store struct {
	Dir string
}

// NewStore는 지정 디렉토리를 사용하는 Store를 생성합니다.
func NewStore(dir string) *Store {
	return &Store{Dir: strings.TrimSpace(dir)}
}

// LoadManifest는 로컬 DB의 manifest.json을 로드합니다.
func (s *Store) LoadManifest() (*Manifest, error) {
	if s == nil || s.Dir == "" {
		return nil, ErrDBNotFound
	}
	path := filepath.Join(s.Dir, "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrDBNotFound
		}
		return nil, fmt.Errorf("manifest.json 읽기 실패: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("manifest.json 파싱 실패: %w", err)
	}
	return &m, nil
}

// InspectStatus는 로컬 DB 존재 여부 및 신선도(Staleness) 상태를 반환합니다.
func (s *Store) InspectStatus(now time.Time, staleDays int) StatusMeta {
	if staleDays <= 0 {
		staleDays = DefaultStaleDays
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	meta := StatusMeta{DBDir: s.Dir}
	m, err := s.LoadManifest()
	if err != nil {
		return meta
	}
	meta.Available = true
	meta.BuiltAt = m.BuiltAt
	meta.Sources = append([]string{}, m.Sources...)
	if m.RecordCounts != nil {
		meta.KEVCount = m.RecordCounts["kev"]
		meta.EPSSCount = m.RecordCounts["epss"]
	}
	if !m.BuiltAt.IsZero() {
		age := int(now.Sub(m.BuiltAt).Hours() / 24)
		if age < 0 {
			age = 0
		}
		meta.AgeDays = age
		if age >= staleDays {
			meta.Stale = true
			meta.Warning = fmt.Sprintf("오프라인 DB가 %d일 경과되었습니다 (임계치: %d일). 최신 번들로 갱신을 권장합니다.", age, staleDays)
		}
	}
	return meta
}

// LoadSnapshot은 manifest, kev.json, epss.json을 한 번에 인메모리 조회 테이블로 적재합니다.
func (s *Store) LoadSnapshot() (*Snapshot, error) {
	m, err := s.LoadManifest()
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{
		Manifest: m,
		KEV:      make(map[string]KEVEntry),
		EPSS:     make(map[string]EPSSEntry),
	}
	if kevRaw, kErr := os.ReadFile(filepath.Join(s.Dir, "kev.json")); kErr == nil {
		var kevMap map[string]KEVEntry
		if uErr := json.Unmarshal(kevRaw, &kevMap); uErr == nil {
			snap.KEV = kevMap
		}
	}
	if epssRaw, eErr := os.ReadFile(filepath.Join(s.Dir, "epss.json")); eErr == nil {
		var epssMap map[string]EPSSEntry
		if uErr := json.Unmarshal(epssRaw, &epssMap); uErr == nil {
			snap.EPSS = epssMap
		}
	}
	return snap, nil
}

// LoadVendorDB는 현재 OS 배포판/릴리스에 해당하는 샤딩 인덱스 파일을 로드합니다.
func (s *Store) LoadVendorDB(osInfo sysenv.OSInfo) (*VendorDB, string, error) {
	if s == nil || s.Dir == "" {
		return nil, "", ErrDBNotFound
	}
	candidates := vendorCandidatePaths(osInfo)
	for _, rel := range candidates {
		full := filepath.Join(s.Dir, filepath.FromSlash(rel))
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var vdb VendorDB
		if err := json.Unmarshal(raw, &vdb); err != nil {
			return nil, rel, fmt.Errorf("벤더 DB(%s) 파싱 실패: %w", rel, err)
		}
		return &vdb, rel, nil
	}
	return nil, "", fmt.Errorf("배포판(%s/%s/%s)용 오프라인 벤더 DB가 없습니다", osInfo.DistroID, osInfo.Codename, osInfo.VersionID)
}

func vendorCandidatePaths(osInfo sysenv.OSInfo) []string {
	distro := strings.ToLower(strings.TrimSpace(osInfo.DistroID))
	codename := strings.ToLower(strings.TrimSpace(osInfo.Codename))
	ver := strings.ToLower(strings.TrimSpace(osInfo.VersionID))

	var out []string
	add := func(p string) {
		if p != "" {
			out = append(out, p)
		}
	}

	switch distro {
	case "ubuntu":
		if codename != "" {
			add("ubuntu/" + codename + ".json")
		}
		if ver != "" {
			add("ubuntu/" + ver + ".json")
		}
		add("ubuntu/default.json")
	case "debian":
		if codename != "" {
			add("debian/" + codename + ".json")
		}
		if ver != "" {
			add("debian/" + ver + ".json")
		}
		add("debian/default.json")
	case "rhel", "rocky", "almalinux", "centos", "ol":
		major := ver
		if idx := strings.IndexByte(major, '.'); idx > 0 {
			major = major[:idx]
		}
		if major != "" {
			add("rhel/rhel" + major + ".json")
		}
		add("rhel/default.json")
	case "alpine":
		parts := strings.Split(ver, ".")
		if len(parts) >= 2 {
			add("alpine/v" + parts[0] + "." + parts[1] + ".json")
		}
		add("alpine/default.json")
	case "arch":
		add("arch/avg.json")
	default:
		if distro != "" && codename != "" {
			add(distro + "/" + codename + ".json")
		}
		if distro != "" && ver != "" {
			add(distro + "/" + ver + ".json")
		}
	}
	return out
}

// MatchPackages는 설치된 패키지 목록과 오프라인 벤더 DB를 비교하여 미패치 취약점을 반환합니다.
func (s *Store) MatchPackages(osInfo sysenv.OSInfo, pkgs []sysenv.PackageInfo) ([]MatchResult, error) {
	vdb, _, err := s.LoadVendorDB(osInfo)
	if err != nil {
		return nil, err
	}
	if len(vdb.Packages) == 0 || len(pkgs) == 0 {
		return nil, nil
	}

	cmpFunc := selectVersionComparator(osInfo.PkgMgr)
	var matches []MatchResult
	seen := make(map[string]struct{})

	for _, pkg := range pkgs {
		if !pkg.Installed || pkg.Name == "" || pkg.Version == "" {
			continue
		}
		// 바이너리 패키지명과 소스 패키지명 모두 조회
		var fixes []VendorFix
		if f, ok := vdb.Packages[pkg.Name]; ok {
			fixes = append(fixes, f...)
		}
		if pkg.Source != "" && pkg.Source != pkg.Name {
			if f, ok := vdb.Packages[pkg.Source]; ok {
				fixes = append(fixes, f...)
			}
		}
		if len(fixes) == 0 {
			continue
		}

		for _, fix := range fixes {
			if fix.FixedVersion != "" && cmpFunc(pkg.Version, fix.FixedVersion) >= 0 {
				continue
			}
			key := fix.Advisory + "|" + pkg.Name
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			matches = append(matches, MatchResult{
				Advisory:         fix.Advisory,
				Package:          pkg.Name,
				InstalledVersion: pkg.Version,
				FixedVersion:     fix.FixedVersion,
				Severity:         fix.Severity,
				CVSS:             fix.CVSS,
				CVEs:             append([]string{}, fix.CVEs...),
				Title:            fix.Title,
				ReferenceURL:     fix.ReferenceURL,
			})
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Package != matches[j].Package {
			return matches[i].Package < matches[j].Package
		}
		return matches[i].Advisory < matches[j].Advisory
	})
	return matches, nil
}

func selectVersionComparator(pkgMgr string) func(a, b string) int {
	switch pkgMgr {
	case "dpkg":
		return version.CompareDeb
	case "rpm":
		return version.CompareRPM
	case "apk":
		return version.CompareAPK
	case "pacman":
		return version.CompareALPM
	default:
		return version.CompareDeb
	}
}

// ExportBundle은 로컬 오프라인 DB 전체를 .tar.gz 번들로 패키징하고 SHA-256 체크섬을 반환합니다.
// 번들 파일 옆에는 `<bundle>.sha256` 파일도 함께 기록합니다.
func (s *Store) ExportBundle(destPath string) (string, error) {
	m, err := s.LoadManifest()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(destPath) == "" {
		return "", fmt.Errorf("출력 번들 파일 경로가 비어 있습니다")
	}

	// 내보내기 전 manifest 파일별 해시 검증
	if err := verifyDirHashes(s.Dir, m); err != nil {
		return "", err
	}

	parent := filepath.Dir(destPath)
	if parent != "" && parent != "." {
		if mkErr := os.MkdirAll(parent, 0o755); mkErr != nil {
			return "", fmt.Errorf("출력 디렉토리 생성 실패: %w", mkErr)
		}
	}

	tmpPath := destPath + ".tmp"
	outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", fmt.Errorf("번들 파일 생성 실패: %w", err)
	}

	gzWriter := gzip.NewWriter(outFile)
	tarWriter := tar.NewWriter(gzWriter)

	writeErr := filepath.WalkDir(s.Dir, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			return nil
		}
		rel, rErr := filepath.Rel(s.Dir, path)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		data, fErr := os.ReadFile(path)
		if fErr != nil {
			return fErr
		}
		hdr := &tar.Header{
			Name:    relSlash,
			Mode:    0o644,
			Size:    int64(len(data)),
			ModTime: m.BuiltAt,
		}
		if hdrErr := tarWriter.WriteHeader(hdr); hdrErr != nil {
			return hdrErr
		}
		if _, cpErr := tarWriter.Write(data); cpErr != nil {
			return cpErr
		}
		return nil
	})

	closeTarErr := tarWriter.Close()
	closeGzErr := gzWriter.Close()
	closeFileErr := outFile.Close()
	if writeErr != nil || closeTarErr != nil || closeGzErr != nil || closeFileErr != nil {
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return "", fmt.Errorf("번들 생성 실패 및 임시 파일 정리 실패: %v / %w", writeErr, rmErr)
		}
		if writeErr != nil {
			return "", fmt.Errorf("번들 기록 실패: %w", writeErr)
		}
		if closeTarErr != nil {
			return "", fmt.Errorf("tar 종료 실패: %w", closeTarErr)
		}
		if closeGzErr != nil {
			return "", fmt.Errorf("gzip 종료 실패: %w", closeGzErr)
		}
		return "", fmt.Errorf("번들 파일 닫기 실패: %w", closeFileErr)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		return "", fmt.Errorf("번들 최종 이동 실패: %w", err)
	}

	sum, err := computeFileSHA256(destPath)
	if err != nil {
		return "", err
	}
	sumLine := fmt.Sprintf("%s  %s\n", sum, filepath.Base(destPath))
	if err := os.WriteFile(destPath+".sha256", []byte(sumLine), 0o644); err != nil {
		return sum, fmt.Errorf("SHA-256 체크섬 파일 저장 실패: %w", err)
	}
	return sum, nil
}

// ImportBundle은 .tar.gz 오프라인 DB 번들을 검증하고 로컬 DB 디렉토리에 원자적으로 교체 등록합니다.
// 무결성 검증 실패 시 기존 DB 디렉토리는 변경되지 않습니다.
func (s *Store) ImportBundle(bundlePath string) (*Manifest, error) {
	if s == nil || s.Dir == "" {
		return nil, fmt.Errorf("대상 오프라인 DB 경로가 비어 있습니다")
	}
	if _, err := os.Stat(bundlePath); err != nil {
		return nil, fmt.Errorf("번들 파일 확인 실패: %w", err)
	}

	// 동일 디렉토리에 <bundle>.sha256 파일이 존재하면 먼저 번들 전체 해시를 검증
	if sumBytes, err := os.ReadFile(bundlePath + ".sha256"); err == nil {
		expected := firstSHA256Field(string(sumBytes))
		if expected != "" {
			got, hErr := computeFileSHA256(bundlePath)
			if hErr != nil {
				return nil, hErr
			}
			if !strings.EqualFold(got, expected) {
				return nil, fmt.Errorf("%w: 번들 해시 불일치 (expected=%s, got=%s)", ErrIntegrityMismatch, expected, got)
			}
		}
	}

	parent := filepath.Dir(s.Dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, fmt.Errorf("DB 상위 디렉토리 생성 실패: %w", err)
	}
	stageDir, err := os.MkdirTemp(parent, ".secaudit-db-stage-*")
	if err != nil {
		return nil, fmt.Errorf("임시 스테이징 디렉토리 생성 실패: %w", err)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			if rmErr := os.RemoveAll(stageDir); rmErr != nil {
				return
			}
		}
	}()

	if err := extractTarGzSafe(bundlePath, stageDir); err != nil {
		return nil, err
	}

	stagedStore := NewStore(stageDir)
	m, err := stagedStore.LoadManifest()
	if err != nil {
		return nil, fmt.Errorf("번들 내 manifest.json 검증 실패: %w", err)
	}
	if err := verifyDirHashes(stageDir, m); err != nil {
		return nil, err
	}

	// 기존 DB 원자적 교체 (backup -> rename -> remove backup)
	backupDir := s.Dir + ".bak"
	if _, err := os.Stat(s.Dir); err == nil {
		if rmErr := os.RemoveAll(backupDir); rmErr != nil {
			return nil, fmt.Errorf("이전 백업 정리 실패: %w", rmErr)
		}
		if mvErr := os.Rename(s.Dir, backupDir); mvErr != nil {
			return nil, fmt.Errorf("기존 DB 백업 이동 실패: %w", mvErr)
		}
	}
	if err := os.Rename(stageDir, s.Dir); err != nil {
		// 롤백 시도
		if _, bErr := os.Stat(backupDir); bErr == nil {
			if rbErr := os.Rename(backupDir, s.Dir); rbErr != nil {
				return nil, fmt.Errorf("DB 교체 실패 및 롤백 실패: %w / %v", err, rbErr)
			}
		}
		return nil, fmt.Errorf("DB 교체 실패: %w", err)
	}
	cleanupStage = false
	if rmErr := os.RemoveAll(backupDir); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return m, fmt.Errorf("백업 디렉토리 정리 경고: %w", rmErr)
	}
	return m, nil
}

func extractTarGzSafe(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("번들 열기 실패: %w", err)
	}
	gzr, err := gzip.NewReader(f)
	if err != nil {
		if cErr := f.Close(); cErr != nil {
			return fmt.Errorf("gzip 헤더 오류 (%v) / 파일 닫기 실패: %w", err, cErr)
		}
		return fmt.Errorf("gzip 압축 해제 실패: %w", err)
	}
	tr := tar.NewReader(gzr)
	cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if cErr := gzr.Close(); cErr != nil {
				return fmt.Errorf("tar 읽기 실패: %w (gzip close: %v)", err, cErr)
			}
			if cErr := f.Close(); cErr != nil {
				return fmt.Errorf("tar 읽기 실패: %w (file close: %v)", err, cErr)
			}
			return fmt.Errorf("tar 아카이브 손상: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		target := filepath.Join(destDir, filepath.FromSlash(hdr.Name))
		cleanTarget := filepath.Clean(target)
		if !strings.HasPrefix(cleanTarget, cleanDest) {
			if cErr := gzr.Close(); cErr != nil {
				return fmt.Errorf("비정상 아카이브 경로 차단(%s) 및 gzip 닫기 실패: %w", hdr.Name, cErr)
			}
			if cErr := f.Close(); cErr != nil {
				return fmt.Errorf("비정상 아카이브 경로 차단(%s) 및 파일 닫기 실패: %w", hdr.Name, cErr)
			}
			return fmt.Errorf("%w: 허용되지 않은 경로 포함 (%s)", ErrIntegrityMismatch, hdr.Name)
		}
		if err := os.MkdirAll(filepath.Dir(cleanTarget), 0o755); err != nil {
			if cErr := gzr.Close(); cErr != nil {
				return fmt.Errorf("디렉토리 생성 실패: %w (gzip close: %v)", err, cErr)
			}
			if cErr := f.Close(); cErr != nil {
				return fmt.Errorf("디렉토리 생성 실패: %w (file close: %v)", err, cErr)
			}
			return fmt.Errorf("스테이징 디렉토리 생성 실패: %w", err)
		}
		out, err := os.OpenFile(cleanTarget, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			if cErr := gzr.Close(); cErr != nil {
				return fmt.Errorf("파일 생성 실패: %w (gzip close: %v)", err, cErr)
			}
			if cErr := f.Close(); cErr != nil {
				return fmt.Errorf("파일 생성 실패: %w (file close: %v)", err, cErr)
			}
			return fmt.Errorf("스테이징 파일 생성 실패: %w", err)
		}
		_, cpErr := io.Copy(out, tr)
		cErr := out.Close()
		if cpErr != nil {
			if gcErr := gzr.Close(); gcErr != nil {
				return fmt.Errorf("파일 추출 실패: %w (gzip close: %v)", cpErr, gcErr)
			}
			if fcErr := f.Close(); fcErr != nil {
				return fmt.Errorf("파일 추출 실패: %w (file close: %v)", cpErr, fcErr)
			}
			return fmt.Errorf("파일 추출 실패(%s): %w", hdr.Name, cpErr)
		}
		if cErr != nil {
			if gcErr := gzr.Close(); gcErr != nil {
				return fmt.Errorf("파일 닫기 실패: %w (gzip close: %v)", cErr, gcErr)
			}
			if fcErr := f.Close(); fcErr != nil {
				return fmt.Errorf("파일 닫기 실패: %w (file close: %v)", cErr, fcErr)
			}
			return fmt.Errorf("파일 닫기 실패(%s): %w", hdr.Name, cErr)
		}
	}

	if err := gzr.Close(); err != nil {
		if fcErr := f.Close(); fcErr != nil {
			return fmt.Errorf("gzip 닫기 실패: %w (file close: %v)", err, fcErr)
		}
		return fmt.Errorf("gzip 닫기 실패: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("번들 파일 닫기 실패: %w", err)
	}
	return nil
}

func verifyDirHashes(dir string, m *Manifest) error {
	if m == nil || len(m.SHA256Files) == 0 {
		return fmt.Errorf("%w: manifest.json에 파일 해시 목록이 없습니다", ErrIntegrityMismatch)
	}
	for rel, expected := range m.SHA256Files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if !strings.HasPrefix(filepath.Clean(full), filepath.Clean(dir)+string(os.PathSeparator)) {
			return fmt.Errorf("%w: 비정상 상대 경로 (%s)", ErrIntegrityMismatch, rel)
		}
		got, err := computeFileSHA256(full)
		if err != nil {
			return fmt.Errorf("%w: 파일 누락 또는 읽기 실패 (%s): %v", ErrIntegrityMismatch, rel, err)
		}
		if !strings.EqualFold(got, expected) {
			return fmt.Errorf("%w: 파일 변조 감지 (%s)", ErrIntegrityMismatch, rel)
		}
	}
	return nil
}

func computeFileSHA256(path string) (string, error) {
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

func firstSHA256Field(content string) string {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 1 && len(fields[0]) == 64 {
			return fields[0]
		}
	}
	return ""
}
