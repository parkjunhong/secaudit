// =======================================
// @author : parkjunhong77@gmail.com
// @title : 설정 스키마 및 원자적 저장 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package config

import (
	"path/filepath"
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
