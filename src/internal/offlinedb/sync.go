// =======================================
// @author : parkjunhong77@gmail.com
// @title : 공식 보안 피드(CISA KEV, FIRST EPSS, 벤더 트래커) 오프라인 DB 동기화기
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package offlinedb

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// HTTPDoer는 HTTP 요청 실행을 추상화하여 테스트 모킹을 지원합니다.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// FeedEndpoints는 동기화 대상 공식 피드 URL 목록입니다.
type FeedEndpoints struct {
	CISAKEVURL       string
	EPSSCSVGZURL     string
	DebianTrackerURL string
	ArchAVGURL       string
	AlpineBaseURL    string
}

// DefaultFeedEndpoints는 공식 보안 인텔리전스 피드 URL 기본값을 반환합니다.
func DefaultFeedEndpoints() FeedEndpoints {
	return FeedEndpoints{
		CISAKEVURL:       "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EPSSCSVGZURL:     "https://epss.cyentia.com/epss_scores-current.csv.gz",
		DebianTrackerURL: "https://security-tracker.debian.org/tracker/data/json",
		ArchAVGURL:       "https://security.archlinux.org/all.json",
		AlpineBaseURL:    "https://secdb.alpinelinux.org",
	}
}

// SyncOptions는 오프라인 DB 동기화 실행 옵션입니다.
type SyncOptions struct {
	HTTP       HTTPDoer
	Endpoints  FeedEndpoints
	UserAgent  string
	OnProgress func(label string)
	Now        time.Time
}

// Sync는 공식 피드로부터 KEV, EPSS 및 벤더 보안 인덱스를 수집하여 DB 디렉토리에 원자적으로 저장합니다.
func Sync(ctx context.Context, dbDir string, opts SyncOptions) (*Manifest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(dbDir) == "" {
		return nil, fmt.Errorf("오프라인 DB 디렉토리 경로가 비어 있습니다")
	}
	httpClient := opts.HTTP
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout:   60 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
		}
	}
	ep := opts.Endpoints
	if ep.CISAKEVURL == "" {
		ep = DefaultFeedEndpoints()
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "secaudit/" + FileVersion
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	emit := func(label string) {
		if opts.OnProgress != nil {
			opts.OnProgress(label)
		}
	}

	parent := filepath.Dir(dbDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, fmt.Errorf("DB 상위 디렉토리 생성 실패: %w", err)
	}
	stageDir, err := os.MkdirTemp(parent, ".secaudit-db-sync-*")
	if err != nil {
		return nil, fmt.Errorf("동기화 스테이징 디렉토리 생성 실패: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			if rmErr := os.RemoveAll(stageDir); rmErr != nil {
				return
			}
		}
	}()

	manifest := &Manifest{
		SchemaVersion: SchemaVersion,
		BuiltAt:       now,
		SHA256Files:   make(map[string]string),
		RecordCounts:  make(map[string]int),
	}

	writeTrackedJSON := func(rel string, v any) error {
		raw, mErr := json.Marshal(v)
		if mErr != nil {
			return mErr
		}
		target := filepath.Join(stageDir, filepath.FromSlash(rel))
		if mkErr := os.MkdirAll(filepath.Dir(target), 0o755); mkErr != nil {
			return mkErr
		}
		if wErr := os.WriteFile(target, raw, 0o644); wErr != nil {
			return wErr
		}
		sum := sha256.Sum256(raw)
		manifest.SHA256Files[rel] = hex.EncodeToString(sum[:])
		return nil
	}

	successCount := 0

	// 1) CISA KEV 수집
	if ep.CISAKEVURL != "" {
		emit("CISA KEV 카탈로그 수집 중")
		kevMap, kErr := fetchCISAKEV(ctx, httpClient, ep.CISAKEVURL, ua)
		if kErr != nil {
			manifest.Warnings = append(manifest.Warnings, fmt.Sprintf("CISA KEV 수집 실패: %v", kErr))
		} else {
			if wErr := writeTrackedJSON("kev.json", kevMap); wErr != nil {
				return nil, fmt.Errorf("kev.json 저장 실패: %w", wErr)
			}
			manifest.Sources = append(manifest.Sources, "cisa-kev")
			manifest.RecordCounts["kev"] = len(kevMap)
			successCount++
		}
	}

	// 2) FIRST EPSS 수집 (0.01 이상만 보존해 인덱스 경량화)
	if ep.EPSSCSVGZURL != "" {
		emit("FIRST EPSS 점수 스냅샷 수집 중")
		epssMap, eErr := fetchEPSS(ctx, httpClient, ep.EPSSCSVGZURL, ua, 0.01)
		if eErr != nil {
			manifest.Warnings = append(manifest.Warnings, fmt.Sprintf("EPSS 수집 실패: %v", eErr))
		} else {
			if wErr := writeTrackedJSON("epss.json", epssMap); wErr != nil {
				return nil, fmt.Errorf("epss.json 저장 실패: %w", wErr)
			}
			manifest.Sources = append(manifest.Sources, "first-epss")
			manifest.RecordCounts["epss"] = len(epssMap)
			successCount++
		}
	}

	// 3) Debian Security Tracker JSON 수집
	if ep.DebianTrackerURL != "" {
		emit("Debian Security Tracker 인덱스 수집 중")
		debDBs, dErr := fetchDebianTracker(ctx, httpClient, ep.DebianTrackerURL, ua, now)
		if dErr != nil {
			manifest.Warnings = append(manifest.Warnings, fmt.Sprintf("Debian Tracker 수집 실패: %v", dErr))
		} else {
			totalFixes := 0
			for rel, vdb := range debDBs {
				if wErr := writeTrackedJSON(rel, vdb); wErr != nil {
					return nil, fmt.Errorf("%s 저장 실패: %w", rel, wErr)
				}
				for _, list := range vdb.Packages {
					totalFixes += len(list)
				}
			}
			manifest.Sources = append(manifest.Sources, "debian-tracker")
			manifest.RecordCounts["debian"] = totalFixes
			successCount++
		}
	}

	// 4) Arch Security Tracker 수집
	if ep.ArchAVGURL != "" {
		emit("Arch Security Tracker 인덱스 수집 중")
		archDB, aErr := fetchArchTracker(ctx, httpClient, ep.ArchAVGURL, ua, now)
		if aErr != nil {
			manifest.Warnings = append(manifest.Warnings, fmt.Sprintf("Arch Tracker 수집 실패: %v", aErr))
		} else {
			if wErr := writeTrackedJSON("arch/avg.json", archDB); wErr != nil {
				return nil, fmt.Errorf("arch/avg.json 저장 실패: %w", wErr)
			}
			totalFixes := 0
			for _, list := range archDB.Packages {
				totalFixes += len(list)
			}
			manifest.Sources = append(manifest.Sources, "arch-tracker")
			manifest.RecordCounts["arch"] = totalFixes
			successCount++
		}
	}

	if successCount == 0 {
		return nil, fmt.Errorf("모든 오프라인 DB 피드 동기화에 실패했습니다: %s", strings.Join(manifest.Warnings, "; "))
	}

	mRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("manifest 직렬화 실패: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "manifest.json"), mRaw, 0o644); err != nil {
		return nil, fmt.Errorf("manifest.json 저장 실패: %w", err)
	}

	// 기존 DB 디렉토리와 원자적 교체
	backupDir := dbDir + ".bak"
	if _, statErr := os.Stat(dbDir); statErr == nil {
		if rmErr := os.RemoveAll(backupDir); rmErr != nil {
			return nil, fmt.Errorf("이전 백업 정리 실패: %w", rmErr)
		}
		if mvErr := os.Rename(dbDir, backupDir); mvErr != nil {
			return nil, fmt.Errorf("기존 DB 백업 이동 실패: %w", mvErr)
		}
	}
	if err := os.Rename(stageDir, dbDir); err != nil {
		if _, bErr := os.Stat(backupDir); bErr == nil {
			if rbErr := os.Rename(backupDir, dbDir); rbErr != nil {
				return nil, fmt.Errorf("DB 교체 및 롤백 실패: %w / %v", err, rbErr)
			}
		}
		return nil, fmt.Errorf("DB 최종 교체 실패: %w", err)
	}
	cleanup = false
	if rmErr := os.RemoveAll(backupDir); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		manifest.Warnings = append(manifest.Warnings, fmt.Sprintf("백업 디렉토리 정리 경고: %v", rmErr))
	}
	return manifest, nil
}

func httpGetBody(ctx context.Context, client HTTPDoer, url, ua string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if cErr := resp.Body.Close(); cErr != nil {
			return nil, fmt.Errorf("HTTP %d (body close: %v)", resp.StatusCode, cErr)
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

func fetchCISAKEV(ctx context.Context, client HTTPDoer, url, ua string) (map[string]KEVEntry, error) {
	resp, err := httpGetBody(ctx, client, url, ua)
	if err != nil {
		return nil, err
	}
	raw, rErr := io.ReadAll(resp.Body)
	cErr := resp.Body.Close()
	if rErr != nil {
		return nil, rErr
	}
	if cErr != nil {
		return nil, cErr
	}

	var payload struct {
		Vulnerabilities []struct {
			CVEID                      string `json:"cveID"`
			VendorProject              string `json:"vendorProject"`
			Product                    string `json:"product"`
			VulnerabilityName          string `json:"vulnerabilityName"`
			DateAdded                  string `json:"dateAdded"`
			DueDate                    string `json:"dueDate"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	out := make(map[string]KEVEntry, len(payload.Vulnerabilities))
	for _, v := range payload.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id == "" {
			continue
		}
		out[id] = KEVEntry{
			CVEID:                      id,
			VendorProject:              v.VendorProject,
			Product:                    v.Product,
			VulnerabilityName:          v.VulnerabilityName,
			DateAdded:                  v.DateAdded,
			DueDate:                    v.DueDate,
			KnownRansomwareCampaignUse: v.KnownRansomwareCampaignUse,
		}
	}
	return out, nil
}

func fetchEPSS(ctx context.Context, client HTTPDoer, url, ua string, minScore float64) (map[string]EPSSEntry, error) {
	resp, err := httpGetBody(ctx, client, url, ua)
	if err != nil {
		return nil, err
	}
	var reader io.Reader = resp.Body
	var gzr *gzip.Reader
	if strings.HasSuffix(strings.ToLower(url), ".gz") || strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "gzip") {
		gz, gzErr := gzip.NewReader(resp.Body)
		if gzErr != nil {
			if cErr := resp.Body.Close(); cErr != nil {
				return nil, fmt.Errorf("EPSS gzip 헤더 오류: %w (body close: %v)", gzErr, cErr)
			}
			return nil, gzErr
		}
		gzr = gz
		reader = gz
	}

	br := bufio.NewReader(reader)
	// 첫 줄 주석("#model_version:...") 건너뛰기
	if peek, pErr := br.Peek(1); pErr == nil && len(peek) == 1 && peek[0] == '#' {
		if _, rlErr := br.ReadString('\n'); rlErr != nil && !errors.Is(rlErr, io.EOF) {
			return nil, rlErr
		}
	}

	cr := csv.NewReader(br)
	out := make(map[string]EPSSEntry)
	firstRow := true
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			continue
		}
		if firstRow {
			firstRow = false
			if len(rec) > 0 && strings.EqualFold(strings.TrimSpace(rec[0]), "cve") {
				continue
			}
		}
		if len(rec) < 3 {
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(rec[0]))
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(rec[2]), 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if score < minScore {
			continue
		}
		out[cve] = EPSSEntry{EPSS: score, Percentile: pct}
	}

	if gzr != nil {
		if err := gzr.Close(); err != nil {
			if fcErr := resp.Body.Close(); fcErr != nil {
				return nil, fmt.Errorf("EPSS gzip 닫기 실패: %w (body close: %v)", err, fcErr)
			}
			return nil, err
		}
	}
	if err := resp.Body.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

func fetchDebianTracker(ctx context.Context, client HTTPDoer, url, ua string, now time.Time) (map[string]*VendorDB, error) {
	resp, err := httpGetBody(ctx, client, url, ua)
	if err != nil {
		return nil, err
	}
	raw, rErr := io.ReadAll(resp.Body)
	cErr := resp.Body.Close()
	if rErr != nil {
		return nil, rErr
	}
	if cErr != nil {
		return nil, cErr
	}

	// pkg -> cve -> {description, releases: {codename: {status, fixed_version, urgency}}}
	var tracker map[string]map[string]struct {
		Description string `json:"description"`
		Releases    map[string]struct {
			Status       string `json:"status"`
			FixedVersion string `json:"fixed_version"`
			Urgency      string `json:"urgency"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(raw, &tracker); err != nil {
		return nil, err
	}

	targetReleases := []string{"bookworm", "bullseye", "trixie"}
	result := make(map[string]*VendorDB)
	for _, rel := range targetReleases {
		result["debian/"+rel+".json"] = &VendorDB{
			Distro:   "debian",
			Release:  rel,
			Updated:  now,
			Packages: make(map[string][]VendorFix),
		}
	}

	for pkg, issues := range tracker {
		for cve, iss := range issues {
			for _, rel := range targetReleases {
				st, ok := iss.Releases[rel]
				if !ok || st.Status != "open" && st.Status != "resolved" {
					continue
				}
				if st.FixedVersion == "" {
					continue
				}
				vdb := result["debian/"+rel+".json"]
				vdb.Packages[pkg] = append(vdb.Packages[pkg], VendorFix{
					Advisory:     cve,
					Package:      pkg,
					FixedVersion: st.FixedVersion,
					Severity:     mapDebianUrgency(st.Urgency),
					CVEs:         []string{cve},
					Title:        iss.Description,
					ReferenceURL: "https://security-tracker.debian.org/tracker/" + cve,
				})
			}
		}
	}
	return result, nil
}

func mapDebianUrgency(urgency string) string {
	u := strings.ToLower(strings.TrimSpace(urgency))
	switch {
	case strings.Contains(u, "high"):
		return "high"
	case strings.Contains(u, "medium"):
		return "medium"
	case strings.Contains(u, "low"):
		return "low"
	default:
		return "unknown"
	}
}

func fetchArchTracker(ctx context.Context, client HTTPDoer, url, ua string, now time.Time) (*VendorDB, error) {
	resp, err := httpGetBody(ctx, client, url, ua)
	if err != nil {
		return nil, err
	}
	raw, rErr := io.ReadAll(resp.Body)
	cErr := resp.Body.Close()
	if rErr != nil {
		return nil, rErr
	}
	if cErr != nil {
		return nil, cErr
	}

	var items []struct {
		Name     string   `json:"name"`
		Packages []string `json:"packages"`
		Status   string   `json:"status"`
		Severity string   `json:"severity"`
		Fixed    string   `json:"fixed"`
		Issues   []string `json:"issues"`
		Type     string   `json:"type"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	vdb := &VendorDB{
		Distro:   "arch",
		Release:  "rolling",
		Updated:  now,
		Packages: make(map[string][]VendorFix),
	}
	for _, item := range items {
		if item.Fixed == "" {
			continue
		}
		for _, pkg := range item.Packages {
			vdb.Packages[pkg] = append(vdb.Packages[pkg], VendorFix{
				Advisory:     item.Name,
				Package:      pkg,
				FixedVersion: item.Fixed,
				Severity:     strings.ToLower(item.Severity),
				CVEs:         item.Issues,
				Title:        item.Type,
				ReferenceURL: "https://security.archlinux.org/" + item.Name,
			})
		}
	}
	return vdb, nil
}
