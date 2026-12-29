// =======================================
// @author : parkjunhong77@gmail.com
// @title : 크로스 플랫폼 일일 점검 OS 스케줄러(systemd/cron/launchd) 통합 오케스트레이터
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package schedule은 Linux(systemd timer, cron) 및 macOS(launchd) 환경에서
// secaudit --daily 정기 점검 스케줄의 등록, 상태 조회, 제거 기능을 제공합니다.
package schedule

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/ingest"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.29.1"

// Backend는 지원하는 OS 스케줄러 백엔드 종류입니다.
type Backend string

// 스케줄러 백엔드 상수입니다.
const (
	BackendAuto    Backend = "auto"
	BackendSystemd Backend = "systemd"
	BackendCron    Backend = "cron"
	BackendLaunchd Backend = "launchd"
)

// 스케줄러 오류 센티넬입니다.
var (
	ErrRootRequired         = errors.New("시스템 스케줄 변경에는 root(sudo) 권한이 필요합니다 (--user-schedule로 사용자 스케줄 등록 가능)")
	ErrInvalidTime          = errors.New("실행 시각은 24시간 HH:MM(00:00~23:59) 형식이어야 합니다")
	ErrInvalidInterval      = errors.New("실행 주기는 [1-9][0-9]*[m|h|d] 형식(1m ~ 365d)이어야 합니다")
	ErrUnsupportedScheduler = errors.New("현재 환경에서 지원하지 않거나 사용할 수 없는 스케줄러입니다")
)

const (
	minIntervalMinutes = 1
	maxIntervalMinutes = 365 * 24 * 60 // 525600분 (365일)
)

var intervalExprRe = regexp.MustCompile(`^([1-9][0-9]*)([mhd])$`)

// Interval은 --interval 표현식([1-9][0-9]*[m|h|d])의 정규화된 파싱 결과입니다.
type Interval struct {
	Raw     string // 정규화된 원문 (예: "30m", "6h", "1d")
	Value   int    // 양의 정수
	Unit    string // "m" | "h" | "d"
	Minutes int    // 총 분 (정수)
	Seconds int    // 총 초 (launchd StartInterval용)
}

// IsDaily는 해당 주기가 1일 1회(1d 또는 24h = 1440분) 캘린더 스케줄 대상인지 반환합니다.
func (iv Interval) IsDaily() bool {
	return iv.Minutes == 1440
}

// ParseInterval은 [1-9][0-9]*[m|h|d] 형식의 실행 주기 문자열을 파싱하고 범위(1m~365d)를 검증합니다.
// 빈 문자열이면 하위 호환 기본값("1d")을 반환합니다.
func ParseInterval(raw string) (Interval, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return Interval{
			Raw:     "1d",
			Value:   1,
			Unit:    "d",
			Minutes: 1440,
			Seconds: 86400,
		}, nil
	}
	m := intervalExprRe.FindStringSubmatch(norm)
	if len(m) != 3 {
		return Interval{}, fmt.Errorf("%w: %s", ErrInvalidInterval, raw)
	}
	val, err := strconv.Atoi(m[1])
	if err != nil || val <= 0 {
		return Interval{}, fmt.Errorf("%w: %s", ErrInvalidInterval, raw)
	}
	unit := m[2]
	var mult int
	switch unit {
	case "m":
		mult = 1
	case "h":
		mult = 60
	case "d":
		mult = 1440
	default:
		return Interval{}, fmt.Errorf("%w: %s", ErrInvalidInterval, raw)
	}
	if val > maxIntervalMinutes/mult {
		return Interval{}, fmt.Errorf("%w: %s (최대 365d 초과)", ErrInvalidInterval, raw)
	}
	mins := val * mult
	if mins < minIntervalMinutes || mins > maxIntervalMinutes {
		return Interval{}, fmt.Errorf("%w: %s", ErrInvalidInterval, raw)
	}
	return Interval{
		Raw:     norm,
		Value:   val,
		Unit:    unit,
		Minutes: mins,
		Seconds: mins * 60,
	}, nil
}

// Spec은 스케줄 등록 입력 명세입니다.
type Spec struct {
	Backend         Backend
	UserScope       bool
	Interval        string
	At              string
	RandomDelayMin  int
	BinaryPath      string
	AgentConfigPath string
	TargetID        string
	Offline         bool
}

// Status는 현재 시스템에 등록된 스케줄 및 연동 상태 요약입니다.
type Status struct {
	Installed        bool     `json:"installed"`
	Active           bool     `json:"active"`
	Backend          Backend  `json:"backend"`
	Scope            string   `json:"scope"`
	ScheduleInterval string   `json:"schedule_interval,omitempty"`
	ScheduleAt       string   `json:"schedule_at,omitempty"`
	RandomDelayMin   int      `json:"random_delay_min"`
	NextRunAt        string   `json:"next_run_at,omitempty"`
	LastRunAt        string   `json:"last_run_at,omitempty"`
	LastResult       string   `json:"last_result,omitempty"`
	UnitPaths        []string `json:"unit_paths,omitempty"`
	AgentConfigPath  string   `json:"agent_config_path,omitempty"`
	TargetID         string   `json:"target_id,omitempty"`
	PushURL          string   `json:"push_url,omitempty"`
	KeyPrefix        string   `json:"key_prefix,omitempty"`
	OutboxDir        string   `json:"outbox_dir,omitempty"`
	OutboxPending    int      `json:"outbox_pending"`
	OutboxAuthFailed int      `json:"outbox_auth_failed"`
	OutboxDeadLetter int      `json:"outbox_dead_letter"`
}

// Manager는 테스트 가능한 의존성 주입 구조로 OS별 스케줄 백엔드를 제어합니다.
type Manager struct {
	Runner             sysenv.CommandRunner
	GOOS               string
	GetEUID            func() int
	HomeDir            func() (string, error)
	SystemdSystemDir   string
	SystemdRuntimePath string
	CronDDir           string
	LaunchDaemonsDir   string
	ReadUserCrontab    func(ctx context.Context) (string, error)
	WriteUserCrontab   func(ctx context.Context, content string) error
}

// NewManager는 현재 OS 환경 기본값으로 초기화된 Manager를 반환합니다.
func NewManager(runner sysenv.CommandRunner) *Manager {
	if runner == nil {
		runner = sysenv.ExecRunner{}
	}
	return &Manager{
		Runner:             runner,
		GOOS:               runtime.GOOS,
		GetEUID:            os.Geteuid,
		HomeDir:            os.UserHomeDir,
		SystemdSystemDir:   "/etc/systemd/system",
		SystemdRuntimePath: "/run/systemd/system",
		CronDDir:           "/etc/cron.d",
		LaunchDaemonsDir:   "/Library/LaunchDaemons",
	}
}

// ParseBackend는 문자열을 Backend 열거값으로 정규화합니다.
func ParseBackend(raw string) (Backend, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return BackendAuto, nil
	case "systemd":
		return BackendSystemd, nil
	case "cron":
		return BackendCron, nil
	case "launchd":
		return BackendLaunchd, nil
	default:
		return "", fmt.Errorf("%w: %s (auto|systemd|cron|launchd 중 선택)", ErrUnsupportedScheduler, raw)
	}
}

// ParseTimeHHMM은 "HH:MM" 시각 문자열을 검증하고 시·분을 반환합니다.
func ParseTimeHHMM(s string) (hour, min int, err error) {
	trimmed := strings.TrimSpace(s)
	parts := strings.Split(trimmed, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("%w: %s", ErrInvalidTime, s)
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("%w: %s", ErrInvalidTime, s)
	}
	return h, m, nil
}

// DeterministicMinuteOffset은 다수 서버 동시 요청 분산을 위해 시드 기반 결정적 지연(분)을 계산합니다.
func DeterministicMinuteOffset(seed string, maxDelayMin int) int {
	if maxDelayMin <= 0 {
		return 0
	}
	s := strings.TrimSpace(seed)
	if s == "" {
		s = "secaudit-default"
	}
	sum := sha256.Sum256([]byte(s))
	val := binary.BigEndian.Uint32(sum[:4])
	return int(val % uint32(maxDelayMin+1))
}

// DetectBackend는 선호 백엔드와 현재 OS 환경을 바탕으로 실제 사용할 스케줄러를 판별합니다.
func (m *Manager) DetectBackend(preferred Backend) (Backend, error) {
	goos := m.goos()
	switch preferred {
	case "", BackendAuto:
		if goos == "darwin" {
			return BackendLaunchd, nil
		}
		if m.hasSystemd() {
			return BackendSystemd, nil
		}
		return BackendCron, nil
	case BackendSystemd:
		if goos == "darwin" {
			return "", fmt.Errorf("%w: macOS에서는 systemd를 사용할 수 없습니다", ErrUnsupportedScheduler)
		}
		return BackendSystemd, nil
	case BackendCron:
		return BackendCron, nil
	case BackendLaunchd:
		if goos != "darwin" {
			return "", fmt.Errorf("%w: launchd는 macOS에서만 사용할 수 있습니다", ErrUnsupportedScheduler)
		}
		return BackendLaunchd, nil
	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedScheduler, preferred)
	}
}

// Setup은 지정된 스펙으로 OS 스케줄러에 일일 점검 작업을 등록하거나 갱신합니다.
func (m *Manager) Setup(ctx context.Context, spec Spec) (Status, error) {
	if !spec.UserScope && m.euid() != 0 {
		return Status{}, ErrRootRequired
	}
	if spec.At == "" {
		spec.At = config.DefaultScheduleAt
	}
	if _, _, err := ParseTimeHHMM(spec.At); err != nil {
		return Status{}, err
	}
	iv, err := ParseInterval(spec.Interval)
	if err != nil {
		return Status{}, err
	}
	spec.Interval = iv.Raw
	if spec.RandomDelayMin < 0 {
		spec.RandomDelayMin = 0
	}
	if spec.RandomDelayMin > config.MaxRandomDelayMin {
		spec.RandomDelayMin = config.MaxRandomDelayMin
	}
	if strings.TrimSpace(spec.BinaryPath) == "" {
		bin, err := ResolveExecutablePath()
		if err != nil {
			return Status{}, fmt.Errorf("실행 바이너리 경로 확인 실패: %w", err)
		}
		spec.BinaryPath = bin
	}

	backend, err := m.DetectBackend(spec.Backend)
	if err != nil {
		return Status{}, err
	}
	spec.Backend = backend

	switch backend {
	case BackendSystemd:
		if err := m.setupSystemd(ctx, spec); err != nil {
			return Status{}, err
		}
	case BackendCron:
		if err := m.setupCron(ctx, spec); err != nil {
			return Status{}, err
		}
	case BackendLaunchd:
		if err := m.setupLaunchd(ctx, spec); err != nil {
			return Status{}, err
		}
	default:
		return Status{}, fmt.Errorf("%w: %s", ErrUnsupportedScheduler, backend)
	}
	return m.Status(ctx, backend, spec.UserScope, spec.AgentConfigPath)
}

// Status는 현재 스케줄 등록/활성 상태, 에이전트 연동 메타데이터, Outbox 통계를 통합 조회합니다.
func (m *Manager) Status(ctx context.Context, preferred Backend, userScope bool, agentCfgPath string) (Status, error) {
	cfgPath := config.ResolveAgentConfigPathForRead(agentCfgPath, userScope)
	agentCfg, _, _ := config.LoadAgentConfig(cfgPath, userScope)

	backend, err := m.DetectBackend(preferred)
	if err != nil {
		backend = BackendCron
		if m.goos() == "darwin" {
			backend = BackendLaunchd
		}
	}

	// auto인 경우 실제 설치된 백엔드를 우선 탐색
	if preferred == "" || preferred == BackendAuto {
		if installed := m.findInstalledBackend(ctx, userScope); installed != "" {
			backend = installed
		}
	}

	st := Status{
		Backend:          backend,
		Scope:            scopeName(userScope),
		ScheduleInterval: agentCfg.ScheduleInterval,
		ScheduleAt:       agentCfg.ScheduleAt,
		RandomDelayMin:   agentCfg.RandomDelayMin,
		AgentConfigPath:  cfgPath,
		TargetID:         agentCfg.TargetID,
		PushURL:          agentCfg.PushURL,
		KeyPrefix:        agentCfg.KeyPrefix,
		OutboxDir:        agentCfg.OutboxDir,
	}

	switch backend {
	case BackendSystemd:
		m.inspectSystemd(ctx, userScope, &st)
	case BackendCron:
		m.inspectCron(ctx, userScope, &st)
	case BackendLaunchd:
		m.inspectLaunchd(ctx, userScope, &st)
	}

	if st.OutboxDir != "" {
		ob := ingest.NewOutbox(st.OutboxDir, agentCfg.OutboxRetentionDays, agentCfg.OutboxMaxItems)
		if obSt, obErr := ob.Stats(); obErr == nil {
			st.OutboxPending = obSt.Pending
			st.OutboxAuthFailed = obSt.AuthFailed
			st.OutboxDeadLetter = obSt.DeadLetter
		}
	}
	return st, nil
}

// Remove는 등록된 스케줄 유닛/크론/plist를 비활성화하고 삭제합니다.
func (m *Manager) Remove(ctx context.Context, preferred Backend, userScope bool) ([]string, error) {
	if !userScope && m.euid() != 0 {
		return nil, ErrRootRequired
	}
	var targets []Backend
	if preferred == "" || preferred == BackendAuto {
		if m.goos() == "darwin" {
			targets = []Backend{BackendLaunchd, BackendCron}
		} else {
			targets = []Backend{BackendSystemd, BackendCron}
		}
	} else {
		b, err := m.DetectBackend(preferred)
		if err != nil {
			return nil, err
		}
		targets = []Backend{b}
	}

	var removed []string
	for _, b := range targets {
		switch b {
		case BackendSystemd:
			r, err := m.removeSystemd(ctx, userScope)
			if err != nil {
				return removed, err
			}
			removed = append(removed, r...)
		case BackendCron:
			r, err := m.removeCron(ctx, userScope)
			if err != nil {
				return removed, err
			}
			removed = append(removed, r...)
		case BackendLaunchd:
			r, err := m.removeLaunchd(ctx, userScope)
			if err != nil {
				return removed, err
			}
			removed = append(removed, r...)
		}
	}
	return removed, nil
}

// ResolveExecutablePath는 현재 실행 중인 secaudit 바이너리의 절대 경로를 해석합니다.
func ResolveExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, rErr := filepath.EvalSymlinks(exe); rErr == nil && real != "" {
		return real, nil
	}
	return exe, nil
}

// FormatSetupCommand는 비루트 사용자나 외부 가이드용 CLI 등록 명령어를 생성합니다.
// 보안상 평문 키가 입력된 경우 마스킹 대신 호출자 판단에 따라 placeholder 또는 환경변수를 안내합니다.
func FormatSetupCommand(targetID, pushURL, pushKey, interval, at string, delayMin int, scheduler Backend, userScope bool, tags []string) string {
	var parts []string
	if !userScope {
		parts = append(parts, "sudo")
	}
	parts = append(parts, "secaudit", "--setup-schedule")
	if userScope {
		parts = append(parts, "--user-schedule")
	}
	if t := strings.TrimSpace(targetID); t != "" {
		parts = append(parts, "--target-id", shellQuote(t))
	}
	if u := strings.TrimSpace(pushURL); u != "" {
		parts = append(parts, "--push-url", shellQuote(u))
	}
	if k := strings.TrimSpace(pushKey); k != "" {
		parts = append(parts, "--push-key", shellQuote(k))
	}
	if iv := strings.ToLower(strings.TrimSpace(interval)); iv != "" {
		parts = append(parts, "--interval", shellQuote(iv))
	}
	if a := strings.TrimSpace(at); a != "" {
		parts = append(parts, "--at", shellQuote(a))
	}
	if delayMin >= 0 && delayMin != config.DefaultRandomDelayMin {
		parts = append(parts, "--random-delay", strconv.Itoa(delayMin))
	}
	if scheduler != "" && scheduler != BackendAuto {
		parts = append(parts, "--scheduler", string(scheduler))
	}
	if len(tags) > 0 {
		parts = append(parts, "--tags", shellQuote(strings.Join(tags, ",")))
	}
	return strings.Join(parts, " ")
}

func (m *Manager) findInstalledBackend(ctx context.Context, userScope bool) Backend {
	if m.goos() == "darwin" {
		var st Status
		m.inspectLaunchd(ctx, userScope, &st)
		if st.Installed {
			return BackendLaunchd
		}
		m.inspectCron(ctx, userScope, &st)
		if st.Installed {
			return BackendCron
		}
		return ""
	}
	var st Status
	m.inspectSystemd(ctx, userScope, &st)
	if st.Installed {
		return BackendSystemd
	}
	m.inspectCron(ctx, userScope, &st)
	if st.Installed {
		return BackendCron
	}
	return ""
}

func (m *Manager) hasSystemd() bool {
	if m.goos() == "darwin" {
		return false
	}
	if m.Runner == nil || !sysenv.HasCommand(m.Runner, "systemctl") {
		return false
	}
	if m.SystemdRuntimePath != "" {
		if st, err := os.Stat(m.SystemdRuntimePath); err != nil || !st.IsDir() {
			return false
		}
	}
	return true
}

func (m *Manager) goos() string {
	if m.GOOS != "" {
		return m.GOOS
	}
	return runtime.GOOS
}

func (m *Manager) euid() int {
	if m.GetEUID != nil {
		return m.GetEUID()
	}
	return os.Geteuid()
}

func (m *Manager) homeDir() (string, error) {
	if m.HomeDir != nil {
		return m.HomeDir()
	}
	return os.UserHomeDir()
}

func scopeName(userScope bool) string {
	if userScope {
		return "user"
	}
	return "system"
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == ',' || r == '@' || r == '=') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
