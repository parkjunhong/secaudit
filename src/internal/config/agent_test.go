// =======================================
// @author : parkjunhong77@gmail.com
// @title : 에이전트 연동 설정 및 자격증명 분리 저장 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveAndLoadAgentConfigAndKeyPermissions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	keyPath := filepath.Join(dir, "agent.key")

	rawKey := "sa_live_9a4f8c2e1b7ddeadbeef123456"
	if err := SaveAgentKey(keyPath, rawKey); err != nil {
		t.Fatalf("SaveAgentKey failed: %v", err)
	}
	kInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat keyPath: %v", err)
	}
	if perm := kInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected key perm 0600, got %o", perm)
	}

	cfg := DefaultAgentConfig(true)
	cfg.TargetID = "tgt_01J8K9M2N3P4Q5R6S7T8"
	cfg.PushURL = "https://sec-api.example.com/api/v1/ingest/reports"
	cfg.KeyFile = keyPath
	cfg.KeyPrefix = ExtractKeyPrefix(rawKey)
	cfg.Tags = []string{"prod", "web", "prod"}

	if err := SaveAgentConfig(cfgPath, cfg, false); err != nil {
		t.Fatalf("SaveAgentConfig failed: %v", err)
	}
	rawCfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read agent.json: %v", err)
	}
	if strings.Contains(string(rawCfgBytes), rawKey) {
		t.Fatal("agent.json must never contain raw API key")
	}

	loaded, found, err := LoadAgentConfig(cfgPath, true)
	if err != nil || !found {
		t.Fatalf("LoadAgentConfig failed: found=%t err=%v", found, err)
	}
	if loaded.TargetID != cfg.TargetID || loaded.KeyPrefix != "sa_live_9a4f" || len(loaded.Tags) != 2 {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	// 키 해석 우선순위 검증: KeyFile → Env → CLI
	resolved, err := ResolvePushKey("", "", loaded)
	if err != nil || resolved != rawKey {
		t.Fatalf("ResolvePushKey from file = %q, err=%v", resolved, err)
	}
	t.Setenv(EnvPushKey, "sa_live_env_override_9999")
	resolved, err = ResolvePushKey("", "", loaded)
	if err != nil || resolved != "sa_live_env_override_9999" {
		t.Fatalf("ResolvePushKey from env = %q, err=%v", resolved, err)
	}
	resolved, err = ResolvePushKey("sa_live_cli_override_1111", "", loaded)
	if err != nil || resolved != "sa_live_cli_override_1111" {
		t.Fatalf("ResolvePushKey from cli = %q, err=%v", resolved, err)
	}
}

func TestMaskAPIKeyAndPrefix(t *testing.T) {
	if got := ExtractKeyPrefix("sa_live_9a4f8c2e1b7d"); got != "sa_live_9a4f" {
		t.Fatalf("ExtractKeyPrefix = %q", got)
	}
	if got := MaskAPIKey("sa_live_9a4f8c2e1b7d"); got != "sa_live_9a4f••••••••" {
		t.Fatalf("MaskAPIKey = %q", got)
	}
	if got := MaskAPIKey(""); got != "(미설정)" {
		t.Fatalf("MaskAPIKey(empty) = %q", got)
	}
}
