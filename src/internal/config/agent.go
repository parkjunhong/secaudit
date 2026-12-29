// =======================================
// @author : parkjunhong77@gmail.com
// @title : 에이전트 중앙 연동 설정(agent.json) 및 분리 자격증명(agent.key) 관리
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 에이전트 연동 설정 스키마 및 기본값 상수입니다.
const (
	AgentSchemaVersion         = 1
	DefaultScheduleAt          = "03:00"
	DefaultScheduleInterval    = "1d"
	DefaultRandomDelayMin      = 15
	MaxRandomDelayMin          = 180
	DefaultOutboxRetentionDays = 30
	DefaultOutboxMaxItems      = 60

	SystemAgentConfigPath = "/etc/secaudit/agent.json"
	SystemAgentKeyPath    = "/etc/secaudit/agent.key"
	SystemOutboxDir       = "/var/spool/secaudit/outbox"
	SystemHistoryDir      = "/var/lib/secaudit/history"

	EnvPushKey      = "SECAUDIT_PUSH_KEY"
	EnvScheduleMode = "SECAUDIT_SCHEDULE_MODE"
)

// AgentConfig는 중앙 플랫폼 연동 및 일일 스케줄 실행 메타데이터입니다.
// 평문 API 키는 저장하지 않으며 별도 0600 파일(KeyFile)과 접두어(KeyPrefix)로 분리 관리합니다.
type AgentConfig struct {
	SchemaVersion       int      `json:"schema_version"`
	TargetID            string   `json:"target_id,omitempty"`
	PushURL             string   `json:"push_url,omitempty"`
	KeyFile             string   `json:"key_file,omitempty"`
	KeyPrefix           string   `json:"key_prefix,omitempty"`
	CACertPath          string   `json:"ca_cert_path,omitempty"`
	Tags                []string `json:"tags,omitempty"`
	ScheduleInterval    string   `json:"schedule_interval,omitempty"`
	ScheduleAt          string   `json:"schedule_at,omitempty"`
	RandomDelayMin      int      `json:"random_delay_min"`
	Scheduler           string   `json:"scheduler,omitempty"`
	OutboxDir           string   `json:"outbox_dir,omitempty"`
	OutboxRetentionDays int      `json:"outbox_retention_days"`
	OutboxMaxItems      int      `json:"outbox_max_items"`
	HistoryDir          string   `json:"history_dir,omitempty"`
	CertDirs            []string `json:"cert_dirs,omitempty"`
	SecretDirs          []string `json:"secret_dirs,omitempty"`
	Offline             bool     `json:"offline,omitempty"`
	UpdatedAt           string   `json:"updated_at,omitempty"`
}

// DefaultAgentConfig는 스코프(system/user)에 맞는 기본 AgentConfig를 반환합니다.
func DefaultAgentConfig(userScope bool) AgentConfig {
	isSystem := !userScope && os.Geteuid() == 0
	cfg := AgentConfig{
		SchemaVersion:       AgentSchemaVersion,
		ScheduleInterval:    DefaultScheduleInterval,
		ScheduleAt:          DefaultScheduleAt,
		RandomDelayMin:      DefaultRandomDelayMin,
		Scheduler:           "auto",
		OutboxRetentionDays: DefaultOutboxRetentionDays,
		OutboxMaxItems:      DefaultOutboxMaxItems,
	}
	if isSystem {
		cfg.KeyFile = SystemAgentKeyPath
		cfg.OutboxDir = SystemOutboxDir
		cfg.HistoryDir = SystemHistoryDir
	} else {
		cfg.KeyFile = ResolveUserAgentKeyPath()
		cfg.OutboxDir = ResolveUserOutboxDir()
		cfg.HistoryDir = ResolveDefaultHistoryDir()
	}
	return cfg
}

// Normalize는 AgentConfig 필드를 안전 범위로 보정합니다.
func (c *AgentConfig) Normalize(userScope bool) {
	def := DefaultAgentConfig(userScope)
	c.SchemaVersion = AgentSchemaVersion
	c.TargetID = strings.TrimSpace(c.TargetID)
	c.PushURL = strings.TrimSpace(c.PushURL)
	c.KeyPrefix = strings.TrimSpace(c.KeyPrefix)
	c.CACertPath = ExpandPath(c.CACertPath)
	if strings.TrimSpace(c.KeyFile) == "" {
		c.KeyFile = def.KeyFile
	} else {
		c.KeyFile = ExpandPath(c.KeyFile)
	}
	if strings.TrimSpace(c.ScheduleInterval) == "" {
		c.ScheduleInterval = DefaultScheduleInterval
	} else {
		c.ScheduleInterval = strings.ToLower(strings.TrimSpace(c.ScheduleInterval))
	}
	if strings.TrimSpace(c.ScheduleAt) == "" {
		c.ScheduleAt = DefaultScheduleAt
	} else {
		c.ScheduleAt = strings.TrimSpace(c.ScheduleAt)
	}
	if c.RandomDelayMin < 0 {
		c.RandomDelayMin = 0
	} else if c.RandomDelayMin > MaxRandomDelayMin {
		c.RandomDelayMin = MaxRandomDelayMin
	}
	switch strings.ToLower(strings.TrimSpace(c.Scheduler)) {
	case "systemd", "cron", "launchd", "auto":
		c.Scheduler = strings.ToLower(strings.TrimSpace(c.Scheduler))
	default:
		c.Scheduler = "auto"
	}
	if strings.TrimSpace(c.OutboxDir) == "" {
		c.OutboxDir = def.OutboxDir
	} else {
		c.OutboxDir = ExpandPath(c.OutboxDir)
	}
	if c.OutboxRetentionDays <= 0 {
		c.OutboxRetentionDays = DefaultOutboxRetentionDays
	}
	if c.OutboxMaxItems <= 0 {
		c.OutboxMaxItems = DefaultOutboxMaxItems
	}
	if strings.TrimSpace(c.HistoryDir) == "" {
		c.HistoryDir = def.HistoryDir
	} else {
		c.HistoryDir = ExpandPath(c.HistoryDir)
	}
	c.Tags = dedupeTrimmed(c.Tags)
	c.CertDirs = dedupeExpanded(c.CertDirs)
	c.SecretDirs = dedupeExpanded(c.SecretDirs)
}

// ResolveUserAgentConfigPath는 사용자 스코프 agent.json 기본 경로를 반환합니다.
func ResolveUserAgentConfigPath() string {
	return filepath.Join(filepath.Dir(ResolveDefaultConfigPath()), "agent.json")
}

// ResolveUserAgentKeyPath는 사용자 스코프 agent.key 기본 경로를 반환합니다.
func ResolveUserAgentKeyPath() string {
	return filepath.Join(filepath.Dir(ResolveDefaultConfigPath()), "agent.key")
}

// ResolveUserOutboxDir는 사용자 스코프 Outbox 스풀 디렉토리 경로를 반환합니다.
func ResolveUserOutboxDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName, "outbox")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "share", AppName, "outbox")
	}
	return filepath.Join(home, ".local", "share", AppName, "outbox")
}

// ResolveDefaultOutboxDir는 현재 권한/스코프에 따른 기본 Outbox 디렉토리를 반환합니다.
func ResolveDefaultOutboxDir(userScope bool) string {
	if !userScope && os.Geteuid() == 0 {
		return SystemOutboxDir
	}
	return ResolveUserOutboxDir()
}

// ResolveAgentConfigPathForWrite는 설정 저장 대상 agent.json 경로와 시스템 스코프 여부를 반환합니다.
func ResolveAgentConfigPathForWrite(explicitPath string, userScope bool) (path string, isSystem bool) {
	if trimmed := ExpandPath(explicitPath); trimmed != "" {
		return trimmed, strings.HasPrefix(trimmed, "/etc/")
	}
	if !userScope && os.Geteuid() == 0 {
		return SystemAgentConfigPath, true
	}
	return ResolveUserAgentConfigPath(), false
}

// ResolveAgentConfigPathForRead는 조회 시 우선순위에 따라 읽을 agent.json 경로를 결정합니다.
// 명시 경로가 없고 비루트 상태라도 /etc/secaudit/agent.json이 존재하면(사용자 설정이 없을 때) 읽기용으로 활용합니다.
func ResolveAgentConfigPathForRead(explicitPath string, userScope bool) string {
	if trimmed := ExpandPath(explicitPath); trimmed != "" {
		return trimmed
	}
	if userScope {
		return ResolveUserAgentConfigPath()
	}
	if os.Geteuid() == 0 {
		return SystemAgentConfigPath
	}
	userPath := ResolveUserAgentConfigPath()
	if _, err := os.Stat(userPath); err == nil {
		return userPath
	}
	if _, err := os.Stat(SystemAgentConfigPath); err == nil {
		return SystemAgentConfigPath
	}
	return userPath
}

// LoadAgentConfig는 지정 경로에서 AgentConfig를 로드합니다. 파일이 없으면 기본값과 found=false를 반환합니다.
func LoadAgentConfig(path string, userScope bool) (AgentConfig, bool, error) {
	cfg := DefaultAgentConfig(userScope)
	p := ExpandPath(path)
	if p == "" {
		p = ResolveAgentConfigPathForRead("", userScope)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg.Normalize(userScope)
			return cfg, false, nil
		}
		return cfg, false, fmt.Errorf("에이전트 설정 읽기 실패 (%s): %w", p, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, false, fmt.Errorf("에이전트 설정 JSON 파싱 실패 (%s): %w", p, err)
	}
	cfg.Normalize(userScope)
	return cfg, true, nil
}

// SaveAgentConfig는 AgentConfig 메타데이터를 원자적으로 저장합니다.
// 시스템 스코프는 비루트 상태 조회를 허용하도록 0644, 사용자 스코프는 0600 권한으로 저장합니다.
func SaveAgentConfig(path string, cfg AgentConfig, isSystem bool) error {
	p := ExpandPath(path)
	if p == "" {
		return errors.New("저장할 에이전트 설정 경로가 비어 있습니다")
	}
	cfg.Normalize(!isSystem)
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	dirMode := os.FileMode(0o700)
	fileMode := os.FileMode(0o600)
	if isSystem {
		dirMode = 0o755
		fileMode = 0o644
	}
	if err := os.MkdirAll(filepath.Dir(p), dirMode); err != nil {
		return fmt.Errorf("에이전트 설정 디렉토리 생성 실패: %w", err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmpPath := p + ".tmp"
	if err := os.WriteFile(tmpPath, raw, fileMode); err != nil {
		return fmt.Errorf("에이전트 설정 임시 파일 저장 실패: %w", err)
	}
	if err := os.Chmod(tmpPath, fileMode); err != nil {
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("에이전트 설정 권한 설정 실패(%v) 및 임시 파일 정리 실패: %w", err, rmErr)
		}
		return fmt.Errorf("에이전트 설정 권한 설정 실패: %w", err)
	}
	return os.Rename(tmpPath, p)
}

// SaveAgentKey는 평문 연동 KEY를 항상 0600 권한으로 원자적 저장합니다.
func SaveAgentKey(path, rawKey string) error {
	p := ExpandPath(path)
	key := strings.TrimSpace(rawKey)
	if p == "" {
		return errors.New("키 파일 경로가 비어 있습니다")
	}
	if key == "" {
		return errors.New("저장할 연동 KEY가 비어 있습니다")
	}
	dirMode := os.FileMode(0o700)
	if strings.HasPrefix(p, "/etc/") {
		dirMode = 0o755
	}
	if err := os.MkdirAll(filepath.Dir(p), dirMode); err != nil {
		return fmt.Errorf("키 디렉토리 생성 실패: %w", err)
	}
	tmpPath := p + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(key+"\n"), 0o600); err != nil {
		return fmt.Errorf("연동 KEY 임시 파일 저장 실패: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("연동 KEY 권한 설정 실패(%v) 및 임시 파일 정리 실패: %w", err, rmErr)
		}
		return fmt.Errorf("연동 KEY 권한 설정 실패: %w", err)
	}
	return os.Rename(tmpPath, p)
}

// ResolvePushKey는 CLI 인자 → 키 파일 → 환경변수(SECAUDIT_PUSH_KEY) → 설정 KeyFile 순으로 API 키를 해석합니다.
func ResolvePushKey(cliKey, cliKeyFile string, cfg AgentConfig) (string, error) {
	if k := strings.TrimSpace(cliKey); k != "" {
		return k, nil
	}
	if kf := ExpandPath(cliKeyFile); kf != "" {
		raw, err := os.ReadFile(kf)
		if err != nil {
			return "", fmt.Errorf("--push-key-file 읽기 실패 (%s): %w", kf, err)
		}
		k := strings.TrimSpace(string(raw))
		if k == "" {
			return "", fmt.Errorf("--push-key-file 내용이 비어 있습니다: %s", kf)
		}
		return k, nil
	}
	if envK := strings.TrimSpace(os.Getenv(EnvPushKey)); envK != "" {
		return envK, nil
	}
	if kf := ExpandPath(cfg.KeyFile); kf != "" {
		raw, err := os.ReadFile(kf)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", nil
			}
			return "", fmt.Errorf("에이전트 키 파일 읽기 실패 (%s): %w", kf, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return "", nil
}

// ExtractKeyPrefix는 로그·UI 식별용 키 접두어를 안전하게 추출합니다 (원문 전체 미노출).
func ExtractKeyPrefix(rawKey string) string {
	k := strings.TrimSpace(rawKey)
	if k == "" {
		return ""
	}
	if strings.HasPrefix(k, "sa_live_") || strings.HasPrefix(k, "sa_test_") {
		if len(k) >= 12 {
			return k[:12]
		}
		return k
	}
	if len(k) >= 8 {
		return k[:8]
	}
	if len(k) >= 4 {
		return k[:4]
	}
	return k[:1]
}

// MaskAPIKey는 연동 KEY를 접두어 + 마스킹 문자로 변환합니다.
func MaskAPIKey(rawKey string) string {
	pfx := ExtractKeyPrefix(rawKey)
	if pfx == "" {
		return "(미설정)"
	}
	return pfx + "••••••••"
}

// DefaultDailyCertDirs는 --daily 모드에서 CertDirs가 미지정일 때 존재하는 표준 서비스 인증서 디렉토리를 선별합니다.
func DefaultDailyCertDirs() []string {
	candidates := []string{
		"/etc/nginx/ssl",
		"/etc/httpd/ssl",
		"/etc/apache2/ssl",
		"/etc/letsencrypt/live",
	}
	var existing []string
	for _, d := range candidates {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			existing = append(existing, d)
		}
	}
	return existing
}

func dedupeTrimmed(in []string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

func dedupeExpanded(in []string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, s := range in {
		t := ExpandPath(s)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}
