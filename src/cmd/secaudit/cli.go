// =======================================
// @author : parkjunhong77@gmail.com
// @title : secaudit Long Option 전용 CLI 인자 파서, 버전 포맷터 및 도움말 출력기
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package main은 secaudit의 Hybrid CLI + Interactive TUI 진입점과
// Long Option 전용 인자 파서를 제공합니다.
package main

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/schedule"
)

// FileVersion은 동일 실행 진입점에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.31.2"

// 빌드 시 -ldflags로 주입되는 버전 메타데이터입니다.
var (
	Version   = "dev"
	BuildDate = ""
	Commit    = "unknown"
)

const (
	docsURL   = "https://github.com/parkjunhong/secaudit/blob/main/README.md"
	issuesURL = "https://github.com/parkjunhong/secaudit/issues"
)

// CLI 파싱 오류 센티넬입니다.
var (
	ErrInvalidOption      = errors.New("알 수 없는 옵션입니다 (Long Option만 지원)")
	ErrMissingOptionValue = errors.New("옵션 값이 누락되었습니다")
	ErrInvalidOptionValue = errors.New("옵션 값이 유효하지 않습니다")
	ErrNotTTY             = errors.New("대화형 터미널(TTY)이 아닙니다")
)

var tokenSplitRe = regexp.MustCompile(`[,|\s]+`)

// CLIOptions는 Long Option 전용 파싱 결과입니다.
type CLIOptions struct {
	TargetPackages   []string
	OSSNumbers       []string
	ShowChangelog    bool
	ScanAll          bool
	TUI              bool
	ViewTarget       string
	DiffOld          string
	DiffNew          string
	ListHistory      bool
	Format           string
	OutputFile       string
	SaveHistory      bool
	FailOn           string
	Workers          *int
	Offline          bool
	ConfigPath       string
	HistoryDir       string
	DBSync           bool
	DBExportPath     string
	DBImportPath     string
	DBPath           string
	CheckRestart     bool
	PolicyPath       string
	KeygenPath       string
	SignKeyPath      string
	VerifyReport     string
	PubKeyPath       string
	BundleEvidence   string
	AggregateDir     string
	Profiles         []string
	FIMInitDirs      []string
	FIMCheck         bool
	CertDirs         []string
	SecretDirs       []string
	ScanPath         string
	CheckContainers  bool
	InventoryPath    string
	NotifyWebhook    string
	BridgePort       *int
	BridgeSocket     string
	Daily            bool
	Push             bool
	PushReport       string
	NoPush           bool
	TargetID         string
	PushURL          string
	PushKey          string
	PushKeyFile      string
	PushCACert       string
	Tags             []string
	OutboxDir        string
	AgentConfigPath  string
	FlushOutbox      bool
	Ping             bool
	Heartbeat        bool
	SetupSchedule    bool
	ScheduleStatus   bool
	RemoveSchedule   bool
	ScheduleInterval string
	ScheduleAt       string
	RandomDelay      *int
	Scheduler        string
	UserSchedule     bool
	SkipPing         bool
	Verbose          bool
	Version          bool
	Help             bool
}

// HasHeadlessQuery는 TUI 대신 Headless CLI 동작을 트리거하는 조회/실행 옵션이 지정되었는지 반환합니다.
func (o *CLIOptions) HasHeadlessQuery() bool {
	return o.ScanAll ||
		len(o.TargetPackages) > 0 ||
		len(o.OSSNumbers) > 0 ||
		o.ShowChangelog ||
		o.ListHistory ||
		o.DiffOld != "" ||
		o.ViewTarget != "" ||
		o.DBSync ||
		o.DBExportPath != "" ||
		o.DBImportPath != "" ||
		o.CheckRestart ||
		o.KeygenPath != "" ||
		o.VerifyReport != "" ||
		o.AggregateDir != "" ||
		len(o.FIMInitDirs) > 0 ||
		o.FIMCheck ||
		len(o.CertDirs) > 0 ||
		len(o.SecretDirs) > 0 ||
		o.ScanPath != "" ||
		o.CheckContainers ||
		o.InventoryPath != "" ||
		o.Daily ||
		o.PushReport != "" ||
		o.FlushOutbox ||
		o.Ping ||
		o.Heartbeat ||
		o.SetupSchedule ||
		o.ScheduleStatus ||
		o.RemoveSchedule ||
		hasComplianceProfileCLI(o.Profiles)
}

func hasComplianceProfileCLI(profiles []string) bool {
	for _, p := range profiles {
		pl := strings.ToLower(strings.TrimSpace(p))
		if pl == "kisa" || pl == "cis" || pl == "all" || pl == "compliance" {
			return true
		}
	}
	return false
}

// FormatVersionTitle은 상단 헤더 및 --version 출력에 사용하는 표준 버전 문자열입니다.
func FormatVersionTitle() string {
	meta := strings.TrimSpace(BuildDate)
	if meta == "" {
		meta = FileVersion
	}
	commit := strings.TrimSpace(Commit)
	if commit != "" && commit != "unknown" {
		if meta != "" {
			meta = fmt.Sprintf("%s, %s", meta, commit)
		} else {
			meta = commit
		}
	}
	if meta == "" {
		return fmt.Sprintf("%s %s", config.AppName, Version)
	}
	return fmt.Sprintf("%s %s (%s)", config.AppName, Version, meta)
}

// SplitTokens는 공백, 콤마(,), 파이프(|)로 구분된 인자를 중복 없이 순서대로 분리합니다.
func SplitTokens(rawValues []string, uppercase bool) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, raw := range rawValues {
		for _, tok := range tokenSplitRe.Split(strings.TrimSpace(raw), -1) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if uppercase {
				upper := strings.ToUpper(tok)
				if strings.HasPrefix(upper, "OPENSUSE-SU-") {
					tok = "openSUSE-SU-" + upper[len("OPENSUSE-SU-"):]
				} else {
					tok = upper
				}
			}
			if _, dup := seen[tok]; !dup {
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
		}
	}
	return out
}

// ParseArgs는 Long Option 전용 규격으로 argv를 파싱하고 유효성을 검증합니다.
func ParseArgs(argv []string) (*CLIOptions, error) {
	opts := &CLIOptions{}
	var rawPkgs, rawOSS []string

	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if !strings.HasPrefix(arg, "--") || arg == "--" {
			return nil, fmt.Errorf("%w: %s", ErrInvalidOption, arg)
		}

		name := arg
		var val string
		hasEq := false
		if eqIdx := strings.IndexByte(arg, '='); eqIdx >= 0 {
			name = arg[:eqIdx]
			val = arg[eqIdx+1:]
			hasEq = true
		}

		nextSingle := func() (string, error) {
			if hasEq {
				if val == "" {
					return "", fmt.Errorf("%s 옵션에 값이 필요합니다: %w", name, ErrMissingOptionValue)
				}
				return val, nil
			}
			if i+1 >= len(argv) || strings.HasPrefix(argv[i+1], "-") {
				return "", fmt.Errorf("%s 옵션에 값이 필요합니다: %w", name, ErrMissingOptionValue)
			}
			i++
			return argv[i], nil
		}

		nextMulti := func() ([]string, error) {
			if hasEq {
				if val == "" {
					return nil, fmt.Errorf("%s 옵션에 값이 필요합니다: %w", name, ErrMissingOptionValue)
				}
				return []string{val}, nil
			}
			var vals []string
			for i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				i++
				vals = append(vals, argv[i])
			}
			if len(vals) == 0 {
				return nil, fmt.Errorf("%s 옵션에 값이 필요합니다: %w", name, ErrMissingOptionValue)
			}
			return vals, nil
		}

		requireNoVal := func() error {
			if hasEq {
				return fmt.Errorf("%s 옵션은 값을 받지 않습니다: %w", name, ErrInvalidOptionValue)
			}
			return nil
		}

		switch name {
		case "--help":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.Help = true
		case "--version":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.Version = true
		case "--verbose":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.Verbose = true
		case "--offline":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.Offline = true
		case "--show-changelog":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.ShowChangelog = true
		case "--scan":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.ScanAll = true
		case "--tui":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.TUI = true
		case "--history":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.ListHistory = true
		case "--save":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.SaveHistory = true
		case "--package":
			vals, err := nextMulti()
			if err != nil {
				return nil, err
			}
			rawPkgs = append(rawPkgs, vals...)
		case "--oss-number":
			vals, err := nextMulti()
			if err != nil {
				return nil, err
			}
			rawOSS = append(rawOSS, vals...)
		case "--output":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.OutputFile = strings.TrimSpace(v)
		case "--format":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.Format = strings.ToLower(strings.TrimSpace(v))
		case "--view":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.ViewTarget = strings.TrimSpace(v)
		case "--diff":
			vals, err := nextMulti()
			if err != nil {
				return nil, err
			}
			if len(vals) == 1 && strings.Contains(vals[0], ",") {
				vals = strings.Split(vals[0], ",")
			}
			if len(vals) != 2 {
				return nil, fmt.Errorf("--diff 옵션에는 기준(old)과 비교(new) 2개의 보고서 경로/ID가 필요합니다: %w", ErrInvalidOptionValue)
			}
			opts.DiffOld = strings.TrimSpace(vals[0])
			opts.DiffNew = strings.TrimSpace(vals[1])
		case "--fail-on":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.FailOn = strings.ToLower(strings.TrimSpace(v))
		case "--workers":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			n, convErr := strconv.Atoi(v)
			if convErr != nil || n < config.MinWorkers || n > config.MaxWorkers {
				return nil, fmt.Errorf("--workers 값은 %d ~ %d 사이 정수여야 합니다: %w", config.MinWorkers, config.MaxWorkers, ErrInvalidOptionValue)
			}
			opts.Workers = &n
		case "--config":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.ConfigPath = strings.TrimSpace(v)
		case "--history-dir":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.HistoryDir = strings.TrimSpace(v)
		case "--db-sync":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.DBSync = true
		case "--db-export":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.DBExportPath = strings.TrimSpace(v)
		case "--db-import":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.DBImportPath = strings.TrimSpace(v)
		case "--db-path":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.DBPath = strings.TrimSpace(v)
		case "--check-restart":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.CheckRestart = true
		case "--policy":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.PolicyPath = strings.TrimSpace(v)
		case "--keygen":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.KeygenPath = strings.TrimSpace(v)
		case "--sign":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.SignKeyPath = strings.TrimSpace(v)
		case "--verify-report":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.VerifyReport = strings.TrimSpace(v)
		case "--pubkey":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.PubKeyPath = strings.TrimSpace(v)
		case "--bundle-evidence":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.BundleEvidence = strings.TrimSpace(v)
		case "--aggregate":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.AggregateDir = strings.TrimSpace(v)
		case "--profile":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			for _, tok := range SplitTokens([]string{v}, false) {
				tl := strings.ToLower(tok)
				switch tl {
				case "patch", "kisa", "cis", "all", "compliance", "container":
					opts.Profiles = append(opts.Profiles, tl)
				default:
					return nil, fmt.Errorf("--profile 값은 patch|kisa|cis|container|all 중 하나여야 합니다 (%s): %w", tok, ErrInvalidOptionValue)
				}
			}
		case "--fim-init":
			vals, err := nextMulti()
			if err != nil {
				return nil, err
			}
			opts.FIMInitDirs = append(opts.FIMInitDirs, SplitTokens(vals, false)...)
		case "--fim-check":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.FIMCheck = true
		case "--cert-dirs":
			vals, err := nextMulti()
			if err != nil {
				return nil, err
			}
			opts.CertDirs = append(opts.CertDirs, SplitTokens(vals, false)...)
		case "--secret-dirs":
			vals, err := nextMulti()
			if err != nil {
				return nil, err
			}
			opts.SecretDirs = append(opts.SecretDirs, SplitTokens(vals, false)...)
		case "--scan-path":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.ScanPath = strings.TrimSpace(v)
		case "--check-containers":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.CheckContainers = true
		case "--inventory":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.InventoryPath = strings.TrimSpace(v)
		case "--notify-webhook":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.NotifyWebhook = strings.TrimSpace(v)
		case "--bridge-port":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			n, convErr := strconv.Atoi(v)
			if convErr != nil || n < 0 || n > 65535 {
				return nil, fmt.Errorf("--bridge-port 값은 0 ~ 65535 사이 정수여야 합니다: %w", ErrInvalidOptionValue)
			}
			opts.BridgePort = &n
		case "--bridge-socket":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.BridgeSocket = strings.TrimSpace(v)
		case "--daily":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.Daily = true
		case "--push":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.Push = true
		case "--push-report":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.PushReport = strings.TrimSpace(v)
		case "--no-push":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.NoPush = true
		case "--target-id":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.TargetID = strings.TrimSpace(v)
		case "--push-url":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.PushURL = strings.TrimSpace(v)
		case "--push-key":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.PushKey = strings.TrimSpace(v)
		case "--push-key-file":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.PushKeyFile = strings.TrimSpace(v)
		case "--push-ca-cert":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.PushCACert = strings.TrimSpace(v)
		case "--tags":
			vals, err := nextMulti()
			if err != nil {
				return nil, err
			}
			opts.Tags = append(opts.Tags, SplitTokens(vals, false)...)
		case "--outbox-dir":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.OutboxDir = strings.TrimSpace(v)
		case "--agent-config":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			opts.AgentConfigPath = strings.TrimSpace(v)
		case "--flush-outbox":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.FlushOutbox = true
		case "--ping":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.Ping = true
		case "--heartbeat":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.Heartbeat = true
		case "--setup-schedule":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.SetupSchedule = true
		case "--schedule-status":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.ScheduleStatus = true
		case "--remove-schedule":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.RemoveSchedule = true
		case "--interval":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			iv, iErr := schedule.ParseInterval(v)
			if iErr != nil {
				return nil, fmt.Errorf("--interval 옵션 값이 올바르지 않습니다 (%v): %w", iErr, ErrInvalidOptionValue)
			}
			opts.ScheduleInterval = iv.Raw
		case "--at":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			if _, _, tErr := schedule.ParseTimeHHMM(v); tErr != nil {
				return nil, fmt.Errorf("--at 옵션 값이 올바르지 않습니다 (%v): %w", tErr, ErrInvalidOptionValue)
			}
			opts.ScheduleAt = strings.TrimSpace(v)
		case "--random-delay":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			n, convErr := strconv.Atoi(v)
			if convErr != nil || n < 0 || n > config.MaxRandomDelayMin {
				return nil, fmt.Errorf("--random-delay 값은 0 ~ %d 사이 정수(분)여야 합니다: %w", config.MaxRandomDelayMin, ErrInvalidOptionValue)
			}
			opts.RandomDelay = &n
		case "--scheduler":
			v, err := nextSingle()
			if err != nil {
				return nil, err
			}
			b, bErr := schedule.ParseBackend(v)
			if bErr != nil {
				return nil, fmt.Errorf("--scheduler 옵션 값이 올바르지 않습니다 (%s): %w", v, ErrInvalidOptionValue)
			}
			opts.Scheduler = string(b)
		case "--user-schedule":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.UserSchedule = true
		case "--skip-ping":
			if err := requireNoVal(); err != nil {
				return nil, err
			}
			opts.SkipPing = true
		default:
			return nil, fmt.Errorf("%w: %s", ErrInvalidOption, arg)
		}
	}

	opts.TargetPackages = SplitTokens(rawPkgs, false)
	opts.OSSNumbers = SplitTokens(rawOSS, true)

	if opts.Help || opts.Version {
		return opts, nil
	}

	if opts.ShowChangelog && len(opts.TargetPackages) == 0 {
		return nil, fmt.Errorf("--show-changelog 옵션은 --package <패키지명> 옵션과 함께 사용해야 합니다: %w", ErrInvalidOptionValue)
	}
	if opts.VerifyReport != "" && opts.PubKeyPath == "" {
		return nil, fmt.Errorf("--verify-report 옵션은 --pubkey <공개키> 옵션과 함께 사용해야 합니다: %w", ErrInvalidOptionValue)
	}
	if opts.Push && opts.NoPush {
		return nil, fmt.Errorf("--push 옵션과 --no-push 옵션은 함께 사용할 수 없습니다: %w", ErrInvalidOptionValue)
	}
	if opts.Format != "" && !config.IsValidFormat(opts.Format) {
		return nil, fmt.Errorf("--format 값은 txt|json|html|md|csv|sarif|cyclonedx|spdx|prom 중 하나여야 합니다 (%s): %w", opts.Format, ErrInvalidOptionValue)
	}
	if opts.FailOn != "" {
		switch opts.FailOn {
		case "critical", "high", "medium", "low", "any":
		default:
			return nil, fmt.Errorf("--fail-on 값은 critical|high|medium|low|any 중 하나여야 합니다 (%s): %w", opts.FailOn, ErrInvalidOptionValue)
		}
	}
	return opts, nil
}

// WriteHelp는 표준 Long Option 사용법, OS 권고 규격 및 TUI 단축키 안내를 출력합니다.
func WriteHelp(w io.Writer) {
	fmt.Fprintf(w, `[사용법]
  %s [옵션]

[설명]
  다양한 Linux 배포판(Ubuntu, Debian, RHEL, Rocky, AlmaLinux, openSUSE/SLES, Arch, Alpine) 및
  macOS 환경에서 패키지 설치 검사, OS 보안 권고(USN/DSA/DLA/RHSA/RLSA/ALSA/SUSE/ASA/CVE) 정밀 감사,
  능동적 전체 보안 패치 스캔, 블록 단위 체인지로그 증적 추출 및 다중 포맷 보고서 생성을 수행하는
  Go 단일 정적 바이너리 Hybrid CLI + Interactive TUI 보안 점검 도구입니다.

  인자 없이 대화형 터미널(TTY)에서 실행하면 Interactive TUI 워크벤치가 열리며,
  --package / --oss-number / --scan 등을 지정하면 Headless CLI 모드로 즉시 실행됩니다.

[옵션 (Long Option 전용)]
  --scan                       현재 시스템의 미적용 보안 패치를 능동적으로 전수 스캔합니다 (Read-Only).
  --package <이름...>          설치 여부를 확인할 패키지명 지정 (공백·콤마 구분, 반복 가능).
  --oss-number <번호...>       감사할 OS 보안 권고번호(USN/DSA/DLA/RHSA/RLSA/ASA 등) 또는 CVE 번호.
  --show-changelog             지정 패키지의 전체 체인지로그 출력 (--package 필수).
  --tui                        감사 실행 결과 또는 --view 대상을 Interactive TUI 워크벤치로 엽니다.
  --view <파일|ID>             저장된 JSON 감사 보고서(로컬 이력 또는 타 서버 수집본)를 열람합니다.
  --diff <old> <new>           두 시점 감사 보고서(파일 경로 또는 Report ID) 간 취약점 변화를 비교합니다.
  --history                    로컬 이력 저장소에 보관된 스냅샷 목록을 출력합니다.
  --format <포맷>              출력 포맷 지정: txt | json | html | md | csv | sarif (기본값: txt).
  --output <파일 경로>         감사 보고서를 파일로 저장합니다 (txt는 요약 우선 순서로 자동 배치).
  --save                       Headless 점검 결과를 로컬 이력 저장소에 SHA-256 무결성과 함께 저장합니다.
  --fail-on <심각도>           미조치 취약점 발견 시 종료 코드 2 반환: critical | high | medium | low | any.
  --offline                    폐쇄망 환경에서 외부 API 접속을 차단하고 로컬 캐시·체인지로그만 검사합니다.
  --check-restart              패치 후 미재시작 프로세스 및 커널 재부팅 필요 여부를 함께 점검합니다.
  --db-sync                    공식 피드(CISA KEV, EPSS, 벤더 트래커)로부터 로컬 오프라인 DB를 동기화합니다.
  --db-export <파일>           폐쇄망 반입용 오프라인 DB 번들(.tar.gz + .sha256)을 생성합니다.
  --db-import <파일>           오프라인 DB 번들을 SHA-256 검증 후 로컬에 원자적으로 등록합니다.
  --db-path <경로>             사용자 지정 오프라인 DB 디렉토리 경로를 사용합니다.
  --policy <경로>              Policy-as-Code 정책 파일(YAML/JSON) 적용 (위반 시 종료 코드 2).
  --keygen <경로>              Ed25519 증적 서명 키쌍 생성 (개인키 0600 + .pub).
  --sign <개인키>              생성된 감사 보고서에 Ed25519 디지털 서명을 기록합니다.
  --verify-report <파일>       감사 보고서 SHA-256 무결성 및 Ed25519 서명을 검증합니다 (--pubkey 필수).
  --pubkey <공개키>            --verify-report 검증에 사용할 Ed25519 공개키 경로.
  --bundle-evidence <경로>     다중 포맷+체인지로그+SHA256SUMS(+서명) 통합 감사 증적 번들(.tar.gz) 생성.
  --aggregate <디렉토리>       다중 호스트 JSON 감사 보고서 디렉토리를 통합 분석합니다.
  --profile <프로파일>         진단 프로파일 선택: patch | kisa | cis | container | all (콤마 조합 가능).
  --fim-init <경로...>         FIM-Lite 기준선 해시 스냅샷 생성.
  --fim-check                  패키지 무결성(dpkg/rpm verify) 및 FIM 기준선 변조 점검.
  --cert-dirs <경로...>        TLS / X.509 인증서 보안 점검 디렉토리 지정.
  --secret-dirs <경로...>      시크릿/SSH 개인키 권한 및 노출 점검 디렉토리 지정 (원문 마스킹).
  --scan-path <디렉토리>       애플리케이션 Lockfile(go.mod/npm/pip/maven/cargo) 의존성 스캔.
  --check-containers           로컬 Docker/Podman 컨테이너 보안 설정 Read-Only 진단.
  --inventory <파일>           Agentless SSH Fleet 다중 호스트 인벤토리(YAML/JSON) 일괄 감사.
  --notify-webhook <URL>       신규 Critical/KEV/정책 위반 시 중복 억제 Webhook 알림 발송.
  --format <포맷>              출력 포맷: txt | json | html | md | csv | sarif | cyclonedx | spdx | prom.
  --workers <N>                원격 보안 권고 병렬 조회 워커 수 (기본값: 4, 범위: 1 ~ 16).
  --config <경로>              설정 파일(config.json) 경로 지정.
  --history-dir <경로>         로컬 감사 이력 저장 디렉토리 지정.
  --bridge-port <포트>         원격 공용 ssh-clip-bridge 루프백 포트 (기본값: 24891, 0: 비활성).
  --bridge-socket <경로>       원격 공용 ssh-clip-bridge Unix 도메인 소켓 경로 (지정 시 TCP보다 우선).
  --daily                      1일 1회 전체 모듈 통합 보안 감사 실행 및 설정된 rec-api로 Outbox 전송.
  --push                       수동 점검(--scan/--package/--profile 등) 결과를 설정된 rec-api로 전송.
  --push-report <파일|ID>      이미 저장된 JSON 보고서 또는 로컬 이력 ID를 rec-api로 사후 전송.
  --no-push                    --daily 실행 시 rec-api 전송을 생략하고 로컬 저장만 수행.
  --target-id <ID>             중앙 플랫폼 연동 대상 ID (tgt_...).
  --push-url <URL>             rec-api 보고서 수신 엔드포인트 URL (예: https://.../api/v1/ingest/reports).
  --push-key <KEY>             rec-api 인증용 연동 KEY (환경변수 SECAUDIT_PUSH_KEY 우선 권장).
  --push-key-file <경로>       연동 KEY가 저장된 0600 파일 경로.
  --push-ca-cert <경로>        사설 CA 인증서 PEM 파일 경로 (HTTPS 검증용).
  --tags <태그...>             에이전트 메타데이터 태그 지정 (공백·콤마 구분, 예: prod,web).
  --outbox-dir <경로>          로컬 Outbox 스풀 디렉토리 경로 지정.
  --agent-config <경로>        에이전트 연동 설정 파일(agent.json) 경로 지정.
  --flush-outbox               로컬 Outbox 스풀에 대기 중인 미전송 보고서를 rec-api로 일괄 재전송.
  --ping                       rec-api 연결성 및 Target ID / Agent Key 유효성 사전 테스트.
  --heartbeat                  에이전트 생존·스풀 대기 상태 경량 Heartbeat 보고.
  --setup-schedule             OS 스케줄러(systemd timer / cron / launchd)에 일일 자동 점검 등록.
  --schedule-status            등록된 일일 스케줄, 다음 실행 시각, 연동 대상 및 Outbox 상태 조회.
  --remove-schedule            등록된 OS 스케줄러 작업 제거.
  --interval <표현식>          자동 점검 실행 주기 ([1-9][0-9]*[m|h|d], 1m~365d, 기본값: 1d).
  --at <HH:MM>                 일일 자동 점검 실행 시각 (24시간 형식, 기본값: 03:00).
  --random-delay <분>          다수 서버 동시 요청 분산용 최대 랜덤 지연(분, 기본값: 15, 0~180).
  --scheduler <백엔드>         스케줄러 백엔드 선택: auto | systemd | cron | launchd (기본값: auto).
  --user-schedule              root 권한 없이 현재 사용자 스코프로 스케줄 등록·조회·제거.
  --skip-ping                  --setup-schedule 등록 직후 rec-api 사전 Ping 테스트 생략.
  --verbose                    상세 디버그 정보를 표준 에러(stderr)로 출력합니다.
  --version                    버전 정보 출력 후 종료합니다.
  --help                       이 도움말을 출력하고 종료합니다.

[종료 코드]
  0 : 정상 완료 (또는 --fail-on 기준 미조치 취약점 없음)
  1 : 실행/인자/입출력 오류
  2 : --fail-on 임계치 이상의 미조치 보안 취약점 발견

[사용 예시]
  # 1) Interactive TUI 워크벤치 실행 (TTY)
  %s

  # 2) 시스템 전체 미적용 보안 패치 자동 스캔 + HTML 보고서 저장 + 이력 보관
  %s --scan --format html --output ./audit-report.html --save

  # 3) 기존 patch-info 호환: 패키지 및 OS 권고번호 정밀 감사
  %s --package openssl nginx --oss-number USN-6900-1,CVE-2024-5535 --output ./audit.txt

  # 4) 폐쇄망 오프라인 모드 감사
  %s --package sudo --oss-number CVE-2024-5535 --offline

  # 5) 타 서버에서 수집한 JSON 보고서를 TUI로 열어 소견 작성 및 Diff 비교
  %s --view ./server-a.json --tui
  %s --diff ./20261201.json ./20261217.json

  # 6) CI/CD 파이프라인용 심각도 게이트
  %s --scan --format sarif --output ./secaudit.sarif --fail-on high

[문서 및 이슈]
  README : %s
  Issues : %s
`, config.AppName, config.AppName, config.AppName, config.AppName, config.AppName, config.AppName, config.AppName, config.AppName, docsURL, issuesURL)
}
