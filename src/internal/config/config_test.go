// =======================================
// @author : parkjunhong77@gmail.com
// @title : 설정 스키마 및 원자적 저장 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManager_SaveLoadAndClamp(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	mgr := NewManager(cfgPath)
	mgr.Update(func(c *Config) {
		c.Theme = ThemeCatppuccinMocha
		c.MouseScrollLines = 999 // Max(20)으로 클램핑되어야 함
		c.MaxWorkers = 8
		c.DefaultFormat = "html"
	})
	if err := mgr.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded := NewManager(cfgPath)
	if reloaded.LastLoadError() != nil {
		t.Fatalf("unexpected load error: %v", reloaded.LastLoadError())
	}
	got := reloaded.Get()
	if got.Theme != ThemeCatppuccinMocha {
		t.Errorf("Theme = %q, want %q", got.Theme, ThemeCatppuccinMocha)
	}
	if got.MouseScrollLines != MaxMouseScrollLines {
		t.Errorf("MouseScrollLines = %d, want %d", got.MouseScrollLines, MaxMouseScrollLines)
	}
	if got.MaxWorkers != 8 || got.DefaultFormat != "html" {
		t.Errorf("unexpected reloaded config: %+v", got)
	}
}

func TestResolveDefaultExportDirAndMigration(t *testing.T) {
	defaultDir := ResolveDefaultExportDir()
	wantSuffix := filepath.Join("secaudit", "export")
	if !strings.HasSuffix(defaultDir, wantSuffix) {
		t.Fatalf("ResolveDefaultExportDir() = %q, want suffix %q", defaultDir, wantSuffix)
	}

	// 기존 config.json에 default_output_dir가 "."로 남아 있는 경우 새 기본 경로로 자동 마이그레이션되어야 함
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	legacyJSON := `{"schema_version":1,"default_output_dir":"."}`
	if err := os.WriteFile(cfgPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	mgr := NewManager(cfgPath)
	if got := mgr.Get().DefaultOutputDir; got != defaultDir {
		t.Errorf("migrated DefaultOutputDir = %q, want %q", got, defaultDir)
	}

	// 사용자가 명시적으로 별도 절대경로를 지정한 경우에는 보존되어야 함
	customDir := filepath.Join(dir, "custom-exports")
	mgr.Update(func(c *Config) {
		c.DefaultOutputDir = customDir
	})
	if err := mgr.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	reloaded := NewManager(cfgPath)
	if got := reloaded.Get().DefaultOutputDir; got != customDir {
		t.Errorf("custom DefaultOutputDir = %q, want %q", got, customDir)
	}
}
