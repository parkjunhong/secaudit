// =======================================
// @author : parkjunhong77@gmail.com
// @title : 에이전트 자체 식별 정보(AgentIdentity) 수집 및 Machine ID SHA-256 해싱
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package sysenv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// AgentIdentity는 중앙 secaudit 플랫폼(rec-api)으로 전송되는 에이전트 자체 식별 메타데이터입니다.
// machine_id는 호스트 고유 식별자 원문을 노출하지 않고 "sha256:<hex>" 형식으로 해싱해 기록합니다.
type AgentIdentity struct {
	TargetID     string   `json:"target_id,omitempty"`
	MachineID    string   `json:"machine_id"`
	Hostname     string   `json:"hostname"`
	FQDN         string   `json:"fqdn,omitempty"`
	PrimaryIP    string   `json:"primary_ip,omitempty"`
	IPAddresses  []string `json:"ip_addresses,omitempty"`
	OSID         string   `json:"os_id"`
	OSDesc       string   `json:"os_desc"`
	Arch         string   `json:"arch"`
	Kernel       string   `json:"kernel"`
	ToolVersion  string   `json:"tool_version"`
	ScheduleMode string   `json:"schedule_mode,omitempty"`
	Tags         []string `json:"tags,omitempty"`
}

// IdentityOptions는 AgentIdentity 수집 시 외부에서 주입하는 선택적 메타데이터입니다.
type IdentityOptions struct {
	TargetID     string
	ToolVersion  string
	ScheduleMode string
	Tags         []string
}

// IdentityDeps는 테스트 용이성을 위해 OS 파일·네트워크·런타임 의존성을 추상화합니다.
type IdentityDeps struct {
	GOOS            string
	ReadFile        func(path string) ([]byte, error)
	Runner          CommandRunner
	DetectPrimaryIP func() string
	ListIPsAndMACs  func() (ips []string, macs []string)
}

var ioPlatformUUIDRe = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)

// CollectAgentIdentity는 현재 호스트 환경에서 AgentIdentity v2.1 블록을 수집합니다.
func CollectAgentIdentity(ctx context.Context, runner CommandRunner, osInfo OSInfo, opts IdentityOptions) *AgentIdentity {
	return CollectAgentIdentityWithDeps(ctx, osInfo, opts, IdentityDeps{
		GOOS:            runtime.GOOS,
		ReadFile:        os.ReadFile,
		Runner:          runner,
		DetectPrimaryIP: detectOutboundPrimaryIP,
		ListIPsAndMACs:  listLocalIPsAndMACs,
	})
}

// CollectAgentIdentityWithDeps는 의존성을 주입받아 AgentIdentity를 수집합니다.
func CollectAgentIdentityWithDeps(ctx context.Context, osInfo OSInfo, opts IdentityOptions, deps IdentityDeps) *AgentIdentity {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.GOOS == "" {
		deps.GOOS = runtime.GOOS
	}
	if deps.ReadFile == nil {
		deps.ReadFile = os.ReadFile
	}
	if deps.Runner == nil {
		deps.Runner = ExecRunner{}
	}
	if deps.DetectPrimaryIP == nil {
		deps.DetectPrimaryIP = detectOutboundPrimaryIP
	}
	if deps.ListIPsAndMACs == nil {
		deps.ListIPsAndMACs = listLocalIPsAndMACs
	}

	hostname := strings.TrimSpace(osInfo.Hostname)
	if hostname == "" {
		if h, err := os.Hostname(); err == nil {
			hostname = strings.TrimSpace(h)
		}
	}

	ips, macs := deps.ListIPsAndMACs()
	primaryIP := strings.TrimSpace(deps.DetectPrimaryIP())
	if primaryIP == "" && len(ips) > 0 {
		primaryIP = ips[0]
	}
	if primaryIP != "" && !containsString(ips, primaryIP) {
		ips = append([]string{primaryIP}, ips...)
	}

	fqdn := detectFQDN(ctx, deps.Runner, hostname)
	machineID := ResolveHashedMachineID(ctx, deps, hostname, macs)

	osID := strings.TrimSpace(osInfo.DistroID)
	if osID == "" {
		osID = strings.TrimSpace(osInfo.OSType)
	}
	arch := strings.TrimSpace(osInfo.Arch)
	if arch == "" {
		arch = runtime.GOARCH
	}

	var cleanTags []string
	seenTags := make(map[string]struct{})
	for _, t := range opts.Tags {
		tt := strings.TrimSpace(t)
		if tt == "" {
			continue
		}
		if _, dup := seenTags[tt]; !dup {
			seenTags[tt] = struct{}{}
			cleanTags = append(cleanTags, tt)
		}
	}

	return &AgentIdentity{
		TargetID:     strings.TrimSpace(opts.TargetID),
		MachineID:    machineID,
		Hostname:     hostname,
		FQDN:         fqdn,
		PrimaryIP:    primaryIP,
		IPAddresses:  ips,
		OSID:         osID,
		OSDesc:       strings.TrimSpace(osInfo.OSDesc),
		Arch:         arch,
		Kernel:       normalizeKernelRelease(osInfo.Kernel),
		ToolVersion:  strings.TrimSpace(opts.ToolVersion),
		ScheduleMode: strings.TrimSpace(opts.ScheduleMode),
		Tags:         cleanTags,
	}
}

// HashMachineID는 원문 식별자를 소문자·트림 정규화 후 "sha256:<hex>" 형식으로 해싱합니다.
func HashMachineID(raw string) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(norm))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ResolveHashedMachineID는 OS 표준 기계 식별자를 읽어 SHA-256 해시("sha256:<hex>")를 반환합니다.
func ResolveHashedMachineID(ctx context.Context, deps IdentityDeps, hostname string, macs []string) string {
	if deps.GOOS == "darwin" {
		if deps.Runner != nil {
			res := deps.Runner.Run(ctx, 3*time.Second, nil, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
			if res.ExitCode == 0 {
				if m := ioPlatformUUIDRe.FindStringSubmatch(res.Stdout); len(m) >= 2 && strings.TrimSpace(m[1]) != "" {
					return HashMachineID(m[1])
				}
			}
		}
	} else if deps.ReadFile != nil {
		candidates := []string{
			"/etc/machine-id",
			"/var/lib/dbus/machine-id",
			"/sys/class/dmi/id/product_uuid",
		}
		for _, p := range candidates {
			if data, err := deps.ReadFile(p); err == nil {
				if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
					return HashMachineID(trimmed)
				}
			}
		}
	}

	// 폴백: 호스트명 + 정렬된 비루프백 MAC 주소 조합 해시
	parts := []string{strings.ToLower(strings.TrimSpace(hostname))}
	sortedMACs := append([]string{}, macs...)
	sort.Strings(sortedMACs)
	parts = append(parts, sortedMACs...)
	fallback := strings.TrimSpace(strings.Join(parts, "|"))
	if fallback == "" {
		fallback = "unknown-host"
	}
	return HashMachineID("fallback:" + fallback)
}

func detectFQDN(ctx context.Context, runner CommandRunner, fallbackHost string) string {
	if runner != nil {
		res := runner.Run(ctx, 2*time.Second, nil, "hostname", "-f")
		if res.ExitCode == 0 {
			if f := strings.TrimSpace(res.Stdout); f != "" && !strings.ContainsAny(f, " \t\n\r") {
				return f
			}
		}
	}
	return fallbackHost
}

func normalizeKernelRelease(k string) string {
	trimmed := strings.TrimSpace(k)
	fields := strings.Fields(trimmed)
	if len(fields) == 3 && (fields[0] == "Linux" || fields[0] == "Darwin") {
		return fields[1]
	}
	return trimmed
}

func detectOutboundPrimaryIP() string {
	conn, err := net.DialTimeout("udp4", "1.1.1.1:80", 500*time.Millisecond)
	if err != nil {
		return ""
	}
	defer func() {
		if err := conn.Close(); err != nil {
			return
		}
	}()
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || localAddr.IP == nil || localAddr.IP.IsLoopback() {
		return ""
	}
	return localAddr.IP.String()
}

func listLocalIPsAndMACs() (ips []string, macs []string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	var v4s, v6s []string
	seenIP := make(map[string]struct{})
	seenMAC := make(map[string]struct{})

	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		if hw := strings.ToLower(strings.TrimSpace(iface.HardwareAddr.String())); hw != "" {
			if _, dup := seenMAC[hw]; !dup {
				seenMAC[hw] = struct{}{}
				macs = append(macs, hw)
			}
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				continue
			}
			s := ip.String()
			if _, dup := seenIP[s]; dup {
				continue
			}
			seenIP[s] = struct{}{}
			if ip.To4() != nil {
				v4s = append(v4s, s)
			} else {
				v6s = append(v6s, s)
			}
		}
	}
	sort.Strings(v4s)
	sort.Strings(v6s)
	sort.Strings(macs)
	ips = append(v4s, v6s...)
	return ips, macs
}
