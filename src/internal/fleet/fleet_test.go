// =======================================
// @author : parkjunhong77@gmail.com
// @title : Agentless SSH Fleet 오케스트레이터 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package fleet

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

type mockSSHRunner struct{}

func (mockSSHRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) sysenv.CmdResult {
	joined := strings.Join(args, " ")
	if name != "ssh" {
		return sysenv.CmdResult{ExitCode: 1}
	}
	if strings.Contains(joined, "10.0.1.99") {
		return sysenv.CmdResult{ExitCode: 255, Stderr: "connection refused"}
	}
	rep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:      "rep-web-01",
			SchemaVersion: audit.SchemaVersion,
			ScannedAt:     time.Now().UTC(),
			Hostname:      "web-01",
			OSInfo:        sysenv.OSInfo{OSDesc: "Ubuntu 24.04"},
		},
		Findings: []audit.Finding{
			{Module: "patch", Advisory: "USN-6900-1", Package: "openssl", Severity: advisory.SeverityCritical, Status: advisory.StatusActionRequired},
		},
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return sysenv.CmdResult{ExitCode: 1, Stderr: err.Error()}
	}
	return sysenv.CmdResult{ExitCode: 0, Stdout: string(raw)}
}

func (mockSSHRunner) LookPath(file string) (string, error) { return "/usr/bin/" + file, nil }

func TestParseInventoryAndRunPartialFailure(t *testing.T) {
	yamlInv := `
workers: 2
timeout_seconds: 30
hosts:
  - name: web-01
    address: 10.0.1.10
    user: auditor
    port: 2222
  - name: down-01
    address: 10.0.1.99
`
	inv, err := ParseInventoryYAML(yamlInv)
	if err != nil {
		t.Fatalf("ParseInventoryYAML failed: %v", err)
	}
	if inv.Workers != 2 || len(inv.Hosts) != 2 || inv.Hosts[0].Port != 2222 {
		t.Fatalf("unexpected inventory: %+v", inv)
	}

	res, err := Run(context.Background(), mockSSHRunner{}, inv, 2, []string{"--check-restart"}, nil)
	if err != nil {
		t.Fatalf("fleet.Run failed: %v", err)
	}
	defer func() {
		if rmErr := os.RemoveAll(res.CollectDir); rmErr != nil {
			t.Errorf("cleanup temp dir failed: %v", rmErr)
		}
	}()

	if res.Report.TotalHosts != 1 || len(res.FailedHosts) != 1 || res.FailedHosts[0].Host != "down-01" {
		t.Fatalf("expected 1 success and 1 isolated failure, got hosts=%d failures=%+v", res.Report.TotalHosts, res.FailedHosts)
	}
}
