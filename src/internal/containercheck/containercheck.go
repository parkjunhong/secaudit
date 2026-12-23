// =======================================
// @author : parkjunhong77@gmail.com
// @title : 로컬 Docker / Podman 컨테이너 보안 설정 진단기 (Read-Only)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package containercheck는 실행 중인 Docker / Podman 컨테이너의 inspect JSON을 Read-Only로 분석해
// privileged, docker.sock 마운트, host 네임스페이스, 위험 Capability, root UID, 읽기 전용 미적용을 탐지합니다.
package containercheck

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// Issue는 탐지된 컨테이너 보안 설정 결함입니다.
type Issue struct {
	ID          string
	Container   string
	Severity    advisory.Severity
	Kind        string
	Detail      string
	Remediation string
}

type inspectItem struct {
	Name   string `json:"Name"`
	Config struct {
		User string `json:"User"`
	} `json:"Config"`
	HostConfig struct {
		Privileged     bool     `json:"Privileged"`
		NetworkMode    string   `json:"NetworkMode"`
		PidMode        string   `json:"PidMode"`
		CapAdd         []string `json:"CapAdd"`
		ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
	} `json:"HostConfig"`
	Mounts []struct {
		Source string `json:"Source"`
	} `json:"Mounts"`
}

// Check는 로컬 docker 또는 podman CLI가 있는 경우 실행 중인 컨테이너 설정을 진단합니다.
func Check(ctx context.Context, runner sysenv.CommandRunner) ([]Issue, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	if runner == nil {
		runner = sysenv.ExecRunner{}
	}
	runtimeBin := ""
	for _, bin := range []string{"docker", "podman"} {
		if sysenv.HasCommand(runner, bin) {
			runtimeBin = bin
			break
		}
	}
	if runtimeBin == "" {
		return nil, ""
	}
	psRes := runner.Run(ctx, 10*time.Second, nil, runtimeBin, "ps", "-q")
	if psRes.ExitCode != 0 || strings.TrimSpace(psRes.Stdout) == "" {
		return nil, runtimeBin
	}
	ids := strings.Fields(psRes.Stdout)
	args := append([]string{"inspect"}, ids...)
	insRes := runner.Run(ctx, 15*time.Second, nil, runtimeBin, args...)
	if insRes.ExitCode != 0 || strings.TrimSpace(insRes.Stdout) == "" {
		return nil, runtimeBin
	}
	return AnalyzeInspectJSON([]byte(insRes.Stdout)), runtimeBin
}

// AnalyzeInspectJSON은 docker/podman inspect JSON 배열을 파싱해 보안 결함 목록을 반환합니다.
func AnalyzeInspectJSON(raw []byte) []Issue {
	var items []inspectItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil
	}
	var out []Issue
	for _, it := range items {
		name := strings.TrimPrefix(strings.TrimSpace(it.Name), "/")
		if name == "" {
			name = "unknown"
		}
		if it.HostConfig.Privileged {
			out = append(out, Issue{
				ID: "CTR-PRIV-" + name, Container: name, Severity: advisory.SeverityCritical, Kind: "privileged",
				Detail:      fmt.Sprintf("컨테이너 '%s'가 --privileged 모드로 실행 중입니다.", name),
				Remediation: "--privileged 옵션을 제거하고 최소 Linux Capability만 부여하세요.",
			})
		}
		for _, m := range it.Mounts {
			if strings.Contains(m.Source, "docker.sock") {
				out = append(out, Issue{
					ID: "CTR-SOCK-" + name, Container: name, Severity: advisory.SeverityCritical, Kind: "docker_sock_mount",
					Detail:      fmt.Sprintf("컨테이너 '%s'에 Docker 소켓(%s)이 마운트되어 있습니다.", name, m.Source),
					Remediation: "불필요한 docker.sock 마운트를 제거하거나 읽기 전용 소켓 프록시를 사용하세요.",
				})
				break
			}
		}
		if strings.EqualFold(it.HostConfig.NetworkMode, "host") {
			out = append(out, Issue{
				ID: "CTR-NET-" + name, Container: name, Severity: advisory.SeverityHigh, Kind: "host_network",
				Detail:      fmt.Sprintf("컨테이너 '%s'가 호스트 네트워크(--net=host)를 공유합니다.", name),
				Remediation: "브리지 네트워크와 명시적 포트 매핑을 사용하세요.",
			})
		}
		if strings.EqualFold(it.HostConfig.PidMode, "host") {
			out = append(out, Issue{
				ID: "CTR-PID-" + name, Container: name, Severity: advisory.SeverityHigh, Kind: "host_pid",
				Detail:      fmt.Sprintf("컨테이너 '%s'가 호스트 PID 네임스페이스(--pid=host)를 공유합니다.", name),
				Remediation: "--pid=host 옵션을 제거하세요.",
			})
		}
		for _, capName := range it.HostConfig.CapAdd {
			uc := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(capName), "CAP_"))
			if uc == "SYS_ADMIN" || uc == "NET_ADMIN" || uc == "SYS_PTRACE" || uc == "ALL" {
				out = append(out, Issue{
					ID: "CTR-CAP-" + name + "-" + uc, Container: name, Severity: advisory.SeverityHigh, Kind: "dangerous_cap",
					Detail:      fmt.Sprintf("컨테이너 '%s'에 위험 Capability(%s)가 추가되었습니다.", name, uc),
					Remediation: "cap-drop ALL 후 필요한 최소 Capability만 허용하세요.",
				})
			}
		}
		u := strings.TrimSpace(it.Config.User)
		if u == "" || u == "0" || u == "root" || strings.HasPrefix(u, "0:") {
			out = append(out, Issue{
				ID: "CTR-ROOT-" + name, Container: name, Severity: advisory.SeverityMedium, Kind: "root_user",
				Detail:      fmt.Sprintf("컨테이너 '%s'가 root 사용자로 실행 중입니다.", name),
				Remediation: "Dockerfile USER 지시어 또는 --user로 비특권 계정을 지정하세요.",
			})
		}
		if !it.HostConfig.ReadonlyRootfs {
			out = append(out, Issue{
				ID: "CTR-RO-" + name, Container: name, Severity: advisory.SeverityLow, Kind: "writable_rootfs",
				Detail:      fmt.Sprintf("컨테이너 '%s'에 읽기 전용 루트 파일시스템(--read-only)이 미적용되었습니다.", name),
				Remediation: "--read-only 옵션과 쓰기 필요 경로만 tmpfs/볼륨으로 분리하세요.",
			})
		}
	}
	return out
}
