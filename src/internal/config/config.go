// =======================================
// @author : parkjunhong77@gmail.com
// @title : secaudit 설정 스키마, 기본값, XDG 경로 해석 및 원자적 저장 관리자
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package config는 secaudit의 전역 설정 스키마(config.json), 4종 테마 상수,
// XDG 표준 경로 해석 및 0600 권한 원자적 파일 저장 기능을 제공합니다.
package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/parkjunhong/ssh-clip-bridge/src/clipbridge"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.28.1"

// 애플리케이션 식별자 및 메타데이터 상수입니다.
const (
	AppName       = "secaudit"
	AuthorEmail   = "parkjunhong77@gmail.com"
	SchemaVersion = 1
)

// 4종 테마 프리셋 상수입니다 (dockmon 디자인 시스템 계승).
const (
	ThemeTokyoNight      = "tokyo-night"
	ThemeCatppuccinMocha = "catppuccin-mocha"
	ThemeHighContrast    = "high-contrast"
	ThemeClassic         = "classic"
	DefaultTheme         = ThemeTokyoNight
)

// 설정 수치 범위 및 기본값 상수입니다.
const (
	MinMouseScrollLines     = 1
	MaxMouseScrollLines     = 20
	DefaultMouseScrollLines = 3

	MinWorkers     = 1
	MaxWorkers     = 16
	DefaultWorkers = 4

	MinSplitRatio     = 0.25
	MaxSplitRatio     = 0.75
	DefaultSplitRatio = 0.45

	DefaultRetentionDays       = 90
	DefaultDBStaleDays         = 14
	DefaultExportFormat        = "json"
	DefaultClipboardBridgePort = clipbridge.DefaultPort
)

// 탭별 패널 폭 비율(split_ratios) 키 및 커서 모양(pointer_shape) 설정값 상수입니다.
const (
	SplitKeyFindings = "findings"
	SplitKeyPackages = "packages"
	SplitKeyHistory  = "history"

	PointerShapeAuto = "auto"
	PointerShapeOff  = "off"
)

// Config는 ~/.config/secaudit/config.json 에 영속화되는 프로그램 설정입니다.
type Config struct {
	SchemaVersion    int     `json:"schema_version"`
	Theme            string  `json:"theme"`
	MouseScrollLines int     `json:"mouse_scroll_lines"`
	SplitRatio       float64 `json:"split_ratio"`
	// SplitRatios는 탭별 좌측 패널 폭 비율입니다 (키: findings, packages, history).
	// 값이 없는 탭은 SplitRatio(기본값)를 사용합니다.
	SplitRatios map[string]float64 `json:"split_ratios,omitempty"`
	// PointerShape는 경계선 위 마우스 커서 모양(OSC 22) 제어: "auto"(기본) 또는 "off".
	PointerShape          string `json:"pointer_shape"`
	DefaultFormat         string `json:"default_format"`
	DefaultOutputDir      string `json:"default_output_dir"`
	HistoryDir            string `json:"history_dir"`
	HistoryRetentionDays  int    `json:"history_retention_days"`
	AutoSaveHistory       bool   `json:"auto_save_history"`
	OfflineDBDir          string `json:"offline_db_dir,omitempty"`
	DBStaleDays           int    `json:"db_stale_days,omitempty"`
	PolicyPath            string `json:"policy_path,omitempty"`
	MaxWorkers            int    `json:"max_workers"`
	ClipboardBridgePort   int    `json:"clipboard_bridge_port"`
	ClipboardBridgeSocket string `json:"clipboard_bridge_socket,omitempty"`
}

// DefaultConfig는 표준 기본값이 채워진 Config를 반환합니다.
func DefaultConfig() Config {
	return Config{
		SchemaVersion:        SchemaVersion,
		Theme:                DefaultTheme,
		MouseScrollLines:     DefaultMouseScrollLines,
		SplitRatio:           DefaultSplitRatio,
		PointerShape:         PointerShapeAuto,
		DefaultFormat:        DefaultExportFormat,
		DefaultOutputDir:     ResolveDefaultExportDir(),
		HistoryDir:           ResolveDefaultHistoryDir(),
		HistoryRetentionDays: DefaultRetentionDays,
		AutoSaveHistory:      true,
		OfflineDBDir:         ResolveDefaultOfflineDBDir(),
		DBStaleDays:          DefaultDBStaleDays,
		PolicyPath:           ResolveDefaultPolicyPath(),
		MaxWorkers:           DefaultWorkers,
		ClipboardBridgePort:  DefaultClipboardBridgePort,
	}
}

// Normalize는 모든 필드를 허용 범위로 클램핑하고 유효하지 않은 열거값을 기본값으로 보정합니다.
func (c *Config) Normalize() {
	c.SchemaVersion = SchemaVersion
	if !IsValidTheme(c.Theme) {
		c.Theme = DefaultTheme
	}
	if c.MouseScrollLines < MinMouseScrollLines {
		c.MouseScrollLines = MinMouseScrollLines
	} else if c.MouseScrollLines > MaxMouseScrollLines {
		c.MouseScrollLines = MaxMouseScrollLines
	}
	if c.SplitRatio < MinSplitRatio {
		c.SplitRatio = DefaultSplitRatio
	} else if c.SplitRatio > MaxSplitRatio {
		c.SplitRatio = MaxSplitRatio
	}
	for key, ratio := range c.SplitRatios {
		if !IsValidSplitKey(key) || ratio < MinSplitRatio || ratio > MaxSplitRatio {
			delete(c.SplitRatios, key)
		}
	}
	if len(c.SplitRatios) == 0 {
		c.SplitRatios = nil
	}
	switch strings.ToLower(strings.TrimSpace(c.PointerShape)) {
	case PointerShapeOff:
		c.PointerShape = PointerShapeOff
	default:
		c.PointerShape = PointerShapeAuto
	}
	if !IsValidFormat(c.DefaultFormat) {
		c.DefaultFormat = DefaultExportFormat
	}
	if trimmed := strings.TrimSpace(c.DefaultOutputDir); trimmed == "" || trimmed == "." {
		c.DefaultOutputDir = ResolveDefaultExportDir()
	} else {
		c.DefaultOutputDir = ExpandPath(trimmed)
	}
	if strings.TrimSpace(c.HistoryDir) == "" {
		c.HistoryDir = ResolveDefaultHistoryDir()
	} else {
		c.HistoryDir = ExpandPath(c.HistoryDir)
	}
	if c.HistoryRetentionDays < 0 {
		c.HistoryRetentionDays = 0
	}
	if strings.TrimSpace(c.OfflineDBDir) == "" {
		c.OfflineDBDir = ResolveDefaultOfflineDBDir()
	} else {
		c.OfflineDBDir = ExpandPath(c.OfflineDBDir)
	}
	if c.DBStaleDays <= 0 {
		c.DBStaleDays = DefaultDBStaleDays
	}
	if strings.TrimSpace(c.PolicyPath) == "" {
		c.PolicyPath = ResolveDefaultPolicyPath()
	} else {
		c.PolicyPath = ExpandPath(c.PolicyPath)
	}
	if c.MaxWorkers < MinWorkers {
		c.MaxWorkers = DefaultWorkers
	} else if c.MaxWorkers > MaxWorkers {
		c.MaxWorkers = MaxWorkers
	}
	if c.ClipboardBridgePort < 0 || c.ClipboardBridgePort > 65535 {
		c.ClipboardBridgePort = DefaultClipboardBridgePort
	}
	if trimmed := strings.TrimSpace(c.ClipboardBridgeSocket); trimmed != "" {
		c.ClipboardBridgeSocket = ExpandPath(trimmed)
	} else {
		c.ClipboardBridgeSocket = ""
	}
}

// IsValidSplitKey는 split_ratios 맵에서 허용하는 탭 키인지 확인합니다.
func IsValidSplitKey(key string) bool {
	switch key {
	case SplitKeyFindings, SplitKeyPackages, SplitKeyHistory:
		return true
	default:
		return false
	}
}

// SplitRatioFor는 지정 탭 키의 패널 폭 비율을 반환합니다. 탭별 값이 없으면 기본값(SplitRatio)을 사용합니다.
func (c Config) SplitRatioFor(key string) float64 {
	if r, ok := c.SplitRatios[key]; ok && r >= MinSplitRatio && r <= MaxSplitRatio {
		return r
	}
	if c.SplitRatio >= MinSplitRatio && c.SplitRatio <= MaxSplitRatio {
		return c.SplitRatio
	}
	return DefaultSplitRatio
}

// clone은 SplitRatios 맵까지 복사한 Config를 반환합니다 (호출자 간 맵 공유 방지).
func (c Config) clone() Config {
	if c.SplitRatios != nil {
		cp := make(map[string]float64, len(c.SplitRatios))
		for k, v := range c.SplitRatios {
			cp[k] = v
		}
		c.SplitRatios = cp
	}
	return c
}

// IsValidTheme는 theme가 지원 테마 프리셋 중 하나인지 확인합니다.
func IsValidTheme(theme string) bool {
	switch theme {
	case ThemeTokyoNight, ThemeCatppuccinMocha, ThemeHighContrast, ThemeClassic:
		return true
	default:
		return false
	}
}

// AllThemes는 설정 UI에서 순환 선택할 수 있는 전체 테마 목록을 반환합니다.
func AllThemes() []string {
	return []string{ThemeTokyoNight, ThemeCatppuccinMocha, ThemeHighContrast, ThemeClassic}
}

// IsValidFormat은 내보내기 포맷 문자열이 유효한지 반환합니다.
func IsValidFormat(f string) bool {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "txt", "json", "html", "md", "csv", "sarif", "cyclonedx", "spdx", "prom":
		return true
	default:
		return false
	}
}

// ResolveDefaultConfigPath는 XDG_CONFIG_HOME 또는 ~/.config 기준 config.json 경로를 반환합니다.
func ResolveDefaultConfigPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName, "config.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".config", AppName, "config.json")
	}
	return filepath.Join(home, ".config", AppName, "config.json")
}

// ResolveDefaultHistoryDir는 XDG_DATA_HOME 또는 ~/.local/share 기준 이력 디렉토리 경로를 반환합니다.
func ResolveDefaultHistoryDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName, "history")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "share", AppName, "history")
	}
	return filepath.Join(home, ".local", "share", AppName, "history")
}

// ResolveDefaultExportDir는 XDG_DATA_HOME 또는 $HOME/.local/share 기준 기본 Export 디렉토리 경로를 반환합니다.
func ResolveDefaultExportDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName, "export")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "share", AppName, "export")
	}
	return filepath.Join(home, ".local", "share", AppName, "export")
}

// ResolveDefaultOfflineDBDir는 XDG_DATA_HOME 또는 $HOME/.local/share 기준 오프라인 취약점 DB 기본 경로를 반환합니다.
func ResolveDefaultOfflineDBDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName, "db")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "share", AppName, "db")
	}
	return filepath.Join(home, ".local", "share", AppName, "db")
}

// ResolveDefaultPolicyPath는 XDG_CONFIG_HOME 또는 ~/.config 기준 기본 Policy-as-Code 파일 경로를 반환합니다.
func ResolveDefaultPolicyPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName, "policy.yaml")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".config", AppName, "policy.yaml")
	}
	return filepath.Join(home, ".config", AppName, "policy.yaml")
}

// ResolveDefaultFIMBaselinePath는 FIM 경량 기준선 스냅샷 기본 파일 경로를 반환합니다.
func ResolveDefaultFIMBaselinePath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName, "fim-baseline.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "share", AppName, "fim-baseline.json")
	}
	return filepath.Join(home, ".local", "share", AppName, "fim-baseline.json")
}

// ResolveDefaultNotifyStatePath는 Webhook 중복 알림 억제 상태 파일 기본 경로를 반환합니다.
func ResolveDefaultNotifyStatePath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName, "notify-state.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "share", AppName, "notify-state.json")
	}
	return filepath.Join(home, ".local", "share", AppName, "notify-state.json")
}

// ExpandPath는 선두 '~' 표기를 사용자 홈 디렉토리로 확장합니다.
func ExpandPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// Manager는 config.json 로드·갱신·원자적 저장을 스레드 안전하게 관리합니다.
type Manager struct {
	mu      sync.RWMutex
	path    string
	cfg     Config
	loadErr error
}

// NewManager는 지정 경로(비어 있으면 기본 경로)에서 설정을 로드해 Manager를 생성합니다.
func NewManager(configPath string) *Manager {
	resolved := ExpandPath(configPath)
	if resolved == "" {
		resolved = ResolveDefaultConfigPath()
	}
	m := &Manager{
		path: resolved,
		cfg:  DefaultConfig(),
	}
	m.load()
	return m
}

func (m *Manager) load() {
	data, err := os.ReadFile(m.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			m.loadErr = err
		}
		m.cfg.Normalize()
		return
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(data, &cfg); err != nil {
		m.loadErr = err
		m.cfg = DefaultConfig()
		return
	}
	cfg.Normalize()
	m.cfg = cfg
}

// ConfigPath는 현재 사용 중인 설정 파일 경로를 반환합니다.
func (m *Manager) ConfigPath() string {
	return m.path
}

// LastLoadError는 초기 로드 시 발생한 오류(파일 없음 제외)를 반환합니다.
func (m *Manager) LastLoadError() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.loadErr
}

// Get은 현재 설정의 복사본을 반환합니다.
func (m *Manager) Get() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.clone()
}

// Update는 콜백으로 설정을 수정하고 정규화합니다 (디스크 자동 저장 안 함).
func (m *Manager) Update(fn func(*Config)) Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(&m.cfg)
	m.cfg.Normalize()
	return m.cfg.clone()
}

// Save는 현재 설정을 0600 권한으로 원자적(tmp + rename) 저장합니다.
func (m *Manager) Save() error {
	m.mu.RLock()
	cfg := m.cfg.clone()
	m.mu.RUnlock()

	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	tmpPath := m.path + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, m.path)
}
