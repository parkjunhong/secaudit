// =======================================
// @author : parkjunhong77@gmail.com
// @title : OS 환경 감지 및 패키지 조회 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package sysenv

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mockRunner struct {
	cmds  map[string]CmdResult
	paths map[string]bool
}

func (m *mockRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) CmdResult {
	key := name + " " + strings.Join(args, " ")
	if res, ok := m.cmds[key]; ok {
		return res
	}
	if res, ok := m.cmds[name]; ok {
		return res
	}
	return CmdResult{ExitCode: 1, Err: errors.New("not mocked: " + key)}
}

func (m *mockRunner) LookPath(file string) (string, error) {
	if m.paths[file] {
		return "/usr/bin/" + file, nil
	}
	return "", errors.New("not found")
}

func TestDetectOS_Ubuntu(t *testing.T) {
	dir := t.TempDir()
	relPath := filepath.Join(dir, "os-release")
	content := "ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_CODENAME=noble\nVERSION_ID=\"24.04\"\n"
	if err := os.WriteFile(relPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write os-release: %v", err)
	}

	runner := &mockRunner{
		paths: map[string]bool{"dpkg-query": true},
		cmds: map[string]CmdResult{
			"uname -srm": {Stdout: "Linux 6.8.0-51-generic x86_64\n", ExitCode: 0},
		},
	}

	info := DetectOSWithReleaseFile(context.Background(), runner, relPath, "linux")
	if info.OSType != "debian" || info.PkgMgr != "dpkg" || info.DistroID != "ubuntu" || info.Codename != "noble" {
		t.Fatalf("unexpected OSInfo: %+v", info)
	}
	if info.OSDesc != "Ubuntu 24.04.1 LTS" {
		t.Errorf("OSDesc = %q, want Ubuntu 24.04.1 LTS", info.OSDesc)
	}
}

func TestDpkgInstalledMap_KernelMaxAndNormalMin(t *testing.T) {
	dpkgOut := strings.Join([]string{
		"linux-image-6.8.0-49-generic\tlinux\t6.8.0-49.49\tamd64\tinstall ok installed",
		"linux-image-6.8.0-51-generic\tlinux\t6.8.0-51.52\tamd64\tinstall ok installed",
		"libssl3\topenssl\t3.0.2-0ubuntu1.18\tamd64\tinstall ok installed",
		"openssl\topenssl\t3.0.2-0ubuntu1.15\tamd64\tinstall ok installed",
		"removed-pkg\tremoved-pkg\t1.0\tamd64\tdeinstall ok config-files",
	}, "\n")

	runner := &mockRunner{
		cmds: map[string]CmdResult{
			"dpkg-query": {Stdout: dpkgOut, ExitCode: 0},
		},
	}

	dmap := BuildDpkgInstalledMap(context.Background(), runner)

	// 커널 소스 패키지는 최신(max) 버전을 채택해야 함
	kVer, ok := IsDpkgInstalled(context.Background(), runner, "linux", dmap)
	if !ok || kVer != "6.8.0-51.52" {
		t.Errorf("linux source ver = (%q, %v), want (6.8.0-51.52, true)", kVer, ok)
	}

	// 일반 바이너리 직접 매칭
	oVer, ok := IsDpkgInstalled(context.Background(), runner, "openssl", dmap)
	if !ok || oVer != "3.0.2-0ubuntu1.15" {
		t.Errorf("openssl bin ver = (%q, %v), want (3.0.2-0ubuntu1.15, true)", oVer, ok)
	}

	// 제거된 패키지는 미설치 처리
	if _, ok := IsDpkgInstalled(context.Background(), runner, "removed-pkg", dmap); ok {
		t.Error("expected deinstalled package to report not installed")
	}
}
