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

func TestConfig_SplitRatiosAndPointerShape(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	// 기존(레거시) 설정: split_ratio만 있고 split_ratios/pointer_shape가 없는 파일은 기본값으로 이어받아야 함
	legacy := `{"schema_version":1,"split_ratio":0.6}`
	if err := os.WriteFile(cfgPath, []byte(legacy), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	mgr := NewManager(cfgPath)
	got := mgr.Get()
	for _, key := range []string{SplitKeyFindings, SplitKeyPackages, SplitKeyHistory} {
		if r := got.SplitRatioFor(key); r != 0.6 {
			t.Errorf("SplitRatioFor(%q) = %v, want 0.6 (legacy split_ratio 상속)", key, r)
		}
	}
	if got.PointerShape != PointerShapeAuto {
		t.Errorf("PointerShape = %q, want %q", got.PointerShape, PointerShapeAuto)
	}

	// 탭별 값 저장 → 재로드, 잘못된 키/범위 값은 제거, 다른 탭은 기본값 유지
	mgr.Update(func(c *Config) {
		c.SplitRatios = map[string]float64{
			SplitKeyPackages: 0.3,
			SplitKeyHistory:  0.99, // 범위 초과 → 제거
			"unknown":        0.5,  // 허용되지 않는 키 → 제거
		}
		c.PointerShape = "OFF"
	})
	if err := mgr.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	re := NewManager(cfgPath).Get()
	if r := re.SplitRatioFor(SplitKeyPackages); r != 0.3 {
		t.Errorf("packages ratio = %v, want 0.3", r)
	}
	if r := re.SplitRatioFor(SplitKeyHistory); r != 0.6 {
		t.Errorf("history ratio = %v, want 0.6 (잘못된 값 제거 후 기본값)", r)
	}
	if _, ok := re.SplitRatios["unknown"]; ok {
		t.Error("unknown split key should be dropped")
	}
	if re.PointerShape != PointerShapeOff {
		t.Errorf("PointerShape = %q, want %q", re.PointerShape, PointerShapeOff)
	}

	// Get()이 반환한 맵을 수정해도 Manager 내부 설정에 영향을 주지 않아야 함
	snap := mgr.Get()
	snap.SplitRatios[SplitKeyPackages] = 0.7
	if r := mgr.Get().SplitRatioFor(SplitKeyPackages); r != 0.3 {
		t.Errorf("Get() snapshot mutation leaked into manager: %v", r)
	}
}
