// =======================================
// @author : parkjunhong77@gmail.com
// @title : AgentIdentity 수집 및 Machine ID SHA-256 해싱 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package sysenv

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type identityMockRunner struct {
	results map[string]CmdResult
}

func (m identityMockRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) CmdResult {
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	if res, ok := m.results[key]; ok {
		return res
	}
	return CmdResult{ExitCode: 1}
}

func (m identityMockRunner) LookPath(file string) (string, error) {
	return "/usr/bin/" + file, nil
}

func TestCollectAgentIdentity_LinuxMachineIDAndMetadata(t *testing.T) {
	osInfo := OSInfo{
		OSType:   "rhel",
		DistroID: "rocky",
		OSDesc:   "Rocky Linux 10.3 (Red Quartz)",
		Arch:     "amd64",
		Kernel:   "Linux 6.12.0-264.27.1.el10_3.x86_64 x86_64",
		Hostname: "prod-web-01",
	}

	id := CollectAgentIdentityWithDeps(context.Background(), osInfo, IdentityOptions{
		TargetID:     "tgt_01J8K9M2N3P4Q5R6S7T8",
		ToolVersion:  "v1.4.0",
		ScheduleMode: "daily_systemd",
		Tags:         []string{"prod", "web", "prod", " "},
	}, IdentityDeps{
		GOOS: "linux",
		ReadFile: func(path string) ([]byte, error) {
			if path == "/etc/machine-id" {
				return []byte("9f86d081884c7d659a2feaa0c55ad015\n"), nil
			}
			return nil, errors.New("not found")
		},
		Runner: identityMockRunner{results: map[string]CmdResult{
			"hostname -f": {Stdout: "prod-web-01.corp.local\n", ExitCode: 0},
		}},
		DetectPrimaryIP: func() string { return "10.11.1.65" },
		ListIPsAndMACs: func() ([]string, []string) {
			return []string{"10.11.1.65", "192.168.10.5"}, []string{"aa:bb:cc:dd:ee:ff"}
		},
	})

	if id.TargetID != "tgt_01J8K9M2N3P4Q5R6S7T8" {
		t.Fatalf("unexpected target_id: %s", id.TargetID)
	}
	wantHash := HashMachineID("9f86d081884c7d659a2feaa0c55ad015")
	if id.MachineID != wantHash || !strings.HasPrefix(id.MachineID, "sha256:") {
		t.Fatalf("machine_id = %q, want %q", id.MachineID, wantHash)
	}
	if strings.Contains(id.MachineID, "9f86d081884c7d659a2feaa0c55ad015") {
		t.Fatal("raw machine_id must never be exposed")
	}
	if id.FQDN != "prod-web-01.corp.local" || id.PrimaryIP != "10.11.1.65" {
		t.Fatalf("unexpected network identity: fqdn=%s ip=%s", id.FQDN, id.PrimaryIP)
	}
	if id.Kernel != "6.12.0-264.27.1.el10_3.x86_64" {
		t.Fatalf("expected normalized kernel release, got %q", id.Kernel)
	}
	if id.OSID != "rocky" || id.ScheduleMode != "daily_systemd" || len(id.Tags) != 2 {
		t.Fatalf("unexpected fields: %+v", id)
	}
}

func TestCollectAgentIdentity_DarwinIOPlatformUUID(t *testing.T) {
	osInfo := OSInfo{
		OSType:   "darwin",
		DistroID: "macos",
		OSDesc:   "macOS 15.2",
		Arch:     "arm64",
		Kernel:   "Darwin 24.2.0 arm64",
		Hostname: "dev-mac",
	}

	id := CollectAgentIdentityWithDeps(context.Background(), osInfo, IdentityOptions{
		ToolVersion: "v1.4.0",
	}, IdentityDeps{
		GOOS: "darwin",
		Runner: identityMockRunner{results: map[string]CmdResult{
			"ioreg -rd1 -c IOPlatformExpertDevice": {
				Stdout:   `"IOPlatformUUID" = "12345678-AAAA-BBBB-CCCC-1234567890AB"`,
				ExitCode: 0,
			},
		}},
		DetectPrimaryIP: func() string { return "" },
		ListIPsAndMACs:  func() ([]string, []string) { return []string{"192.168.0.10"}, nil },
	})

	wantHash := HashMachineID("12345678-AAAA-BBBB-CCCC-1234567890AB")
	if id.MachineID != wantHash {
		t.Fatalf("darwin machine_id = %q, want %q", id.MachineID, wantHash)
	}
	if id.PrimaryIP != "192.168.0.10" || id.FQDN != "dev-mac" {
		t.Fatalf("unexpected fallback ip/fqdn: %+v", id)
	}
	if id.Kernel != "24.2.0" {
		t.Fatalf("expected kernel 24.2.0, got %q", id.Kernel)
	}
}

func TestResolveHashedMachineID_FallbackDeterministic(t *testing.T) {
	deps := IdentityDeps{
		GOOS:     "linux",
		ReadFile: func(string) ([]byte, error) { return nil, errors.New("missing") },
	}
	h1 := ResolveHashedMachineID(context.Background(), deps, "host-a", []string{"bb:bb", "aa:aa"})
	h2 := ResolveHashedMachineID(context.Background(), deps, "host-a", []string{"aa:aa", "bb:bb"})
	if h1 == "" || h1 != h2 {
		t.Fatalf("expected deterministic fallback hash, got %q vs %q", h1, h2)
	}
}
