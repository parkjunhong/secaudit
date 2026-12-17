// =======================================
// @author : parkjunhong77@gmail.com
// @title : OS 환경 감지, Read-Only 외부 명령 실행기 및 패키지 인벤토리 조회
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package sysenv는 대상 호스트의 OS·배포판·커널·패키지 매니저 감지,
// Read-Only 원칙을 준수하는 외부 명령 실행 추상화 및 패키지 설치 상태 조회 기능을 제공합니다.
package sysenv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/version"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.17.1"

var dpkgInstalledRe = regexp.MustCompile(`install\s+ok\s+installed`)

// CmdResult는 외부 명령어 실행 결과를 담습니다.
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

// CommandRunner는 외부 OS 명령 실행 및 바이너리 탐색을 추상화하는 Read-Only 인터페이스입니다.
type CommandRunner interface {
	Run(ctx context.Context, timeout time.Duration, envExtra map[string]string, name string, args ...string) CmdResult
	LookPath(file string) (string, error)
}

// ExecRunner는 실제 OS 서브프로세스를 실행하는 기본 CommandRunner 구현체입니다.
type ExecRunner struct{}

// Run은 셸을 거치지 않고(exec 직접 호출) 안전하게 Read-Only 명령을 실행합니다.
func (ExecRunner) Run(ctx context.Context, timeout time.Duration, envExtra map[string]string, name string, args ...string) CmdResult {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Stdin = nil
	if len(envExtra) > 0 {
		env := os.Environ()
		for k, v := range envExtra {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := CmdResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
		Err:    err,
	}
	if err == nil {
		res.ExitCode = 0
		return res
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.ExitCode = 124
		return res
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res
	}
	var execErr *exec.Error
	if errors.As(err, &execErr) {
		res.ExitCode = 127
		return res
	}
	res.ExitCode = 1
	return res
}

// LookPath는 PATH에서 실행 파일 위치를 조회합니다.
func (ExecRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

// HasCommand는 runner를 통해 지정한 명령어가 시스템에 설치되어 있는지 확인합니다.
func HasCommand(runner CommandRunner, name string) bool {
	if runner == nil {
		return false
	}
	_, err := runner.LookPath(name)
	return err == nil
}

// OSInfo는 감지된 호스트 OS 및 배포판 메타데이터입니다.
type OSInfo struct {
	OSType    string `json:"os_type"`
	PkgMgr    string `json:"pkg_mgr"`
	OSDesc    string `json:"os_desc"`
	DistroID  string `json:"distro_id"`
	Codename  string `json:"codename,omitempty"`
	VersionID string `json:"version_id,omitempty"`
	Kernel    string `json:"kernel"`
	Arch      string `json:"arch"`
	Hostname  string `json:"hostname"`
	Operator  string `json:"operator"`
}

// PackageInfo는 시스템 패키지 조회 결과입니다.
type PackageInfo struct {
	Name      string `json:"name"`
	Source    string `json:"source,omitempty"`
	Version   string `json:"version,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Installed bool   `json:"installed"`
}

// DpkgPackageMap은 설치된 dpkg 패키지의 바이너리·소스 매핑 1회 스냅샷 캐시입니다.
type DpkgPackageMap struct {
	BinMap   map[string]string
	SrcMap   map[string][]string
	Packages []PackageInfo
}

// DetectOS는 현재 시스템의 OS, 배포판, 패키지 매니저, 커널 및 호스트 정보를 수집합니다.
func DetectOS(ctx context.Context, runner CommandRunner) OSInfo {
	return DetectOSWithReleaseFile(ctx, runner, "/etc/os-release", runtime.GOOS)
}

// DetectOSWithReleaseFile은 테스트 가능하도록 os-release 경로와 GOOS를 주입받아 OS 정보를 감지합니다.
func DetectOSWithReleaseFile(ctx context.Context, runner CommandRunner, osReleasePath, goos string) OSInfo {
	if runner == nil {
		runner = ExecRunner{}
	}
	info := OSInfo{
		OSType: "unknown",
		PkgMgr: "unknown",
		OSDesc: goos,
		Arch:   runtime.GOARCH,
	}

	if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	if u, err := user.Current(); err == nil && u != nil {
		info.Operator = u.Username
	} else if envUser := strings.TrimSpace(os.Getenv("USER")); envUser != "" {
		info.Operator = envUser
	}

	if uRes := runner.Run(ctx, 5*time.Second, nil, "uname", "-srm"); uRes.ExitCode == 0 && strings.TrimSpace(uRes.Stdout) != "" {
		info.Kernel = strings.TrimSpace(uRes.Stdout)
	} else {
		info.Kernel = fmt.Sprintf("%s %s", goos, runtime.GOARCH)
	}

	if goos == "darwin" {
		info.OSType = "darwin"
		info.DistroID = "macos"
		res := runner.Run(ctx, 5*time.Second, nil, "sw_vers", "-productVersion")
		ver := strings.TrimSpace(res.Stdout)
		info.VersionID = ver
		if ver != "" {
			info.OSDesc = "macOS " + ver
		} else {
			info.OSDesc = "macOS"
		}
		if HasCommand(runner, "brew") {
			info.PkgMgr = "brew"
		} else if HasCommand(runner, "port") {
			info.PkgMgr = "port"
		}
	} else if data, err := os.ReadFile(osReleasePath); err == nil {
		rel := parseOSRelease(string(data))
		osID := strings.ToLower(rel["ID"])
		idLike := strings.ToLower(rel["ID_LIKE"])
		info.DistroID = osID
		info.Codename = strings.ToLower(rel["VERSION_CODENAME"])
		info.VersionID = rel["VERSION_ID"]
		if rel["PRETTY_NAME"] != "" {
			info.OSDesc = rel["PRETTY_NAME"]
		} else if osID != "" {
			info.OSDesc = osID
		}

		switch {
		case osID == "ubuntu" || osID == "debian" || osID == "linuxmint" || osID == "pop" ||
			strings.Contains(idLike, "debian") || strings.Contains(idLike, "ubuntu"):
			info.OSType = "debian"
			if HasCommand(runner, "dpkg-query") {
				info.PkgMgr = "dpkg"
			}
		case osID == "rhel" || osID == "rocky" || osID == "almalinux" || osID == "centos" || osID == "fedora" || osID == "ol" ||
			strings.Contains(idLike, "rhel") || strings.Contains(idLike, "fedora") || strings.Contains(idLike, "centos"):
			info.OSType = "rhel"
			if HasCommand(runner, "rpm") {
				info.PkgMgr = "rpm"
			}
		case osID == "sles" || strings.HasPrefix(osID, "opensuse") || strings.Contains(idLike, "suse"):
			info.OSType = "suse"
			if HasCommand(runner, "zypper") || HasCommand(runner, "rpm") {
				info.PkgMgr = "zypper"
			}
		case osID == "arch" || osID == "manjaro" || osID == "endeavouros" || strings.Contains(idLike, "arch"):
			info.OSType = "arch"
			if HasCommand(runner, "pacman") {
				info.PkgMgr = "pacman"
			}
		case osID == "alpine":
			info.OSType = "alpine"
			if HasCommand(runner, "apk") {
				info.PkgMgr = "apk"
			}
		}
	}

	if info.PkgMgr == "unknown" {
		switch {
		case HasCommand(runner, "dpkg-query"):
			info.OSType, info.PkgMgr = "debian", "dpkg"
		case HasCommand(runner, "rpm"):
			info.OSType, info.PkgMgr = "rhel", "rpm"
		case HasCommand(runner, "pacman"):
			info.OSType, info.PkgMgr = "arch", "pacman"
		case HasCommand(runner, "apk"):
			info.OSType, info.PkgMgr = "alpine", "apk"
		case HasCommand(runner, "brew"):
			info.OSType, info.PkgMgr = "darwin", "brew"
		}
	}

	return info
}

func parseOSRelease(content string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		out[k] = v
	}
	return out
}

// GetPackageInfo는 단일 패키지의 설치 상태, 버전, 아키텍처를 조회합니다.
func GetPackageInfo(ctx context.Context, runner CommandRunner, pkg, pkgMgr string) PackageInfo {
	info := PackageInfo{Name: pkg, Installed: false}
	if runner == nil || pkg == "" {
		return info
	}

	switch pkgMgr {
	case "dpkg":
		res := runner.Run(ctx, 5*time.Second, nil, "dpkg-query", "-W", "-f=${Package}\t${source:Package}\t${Version}\t${Architecture}\t${Status}\n", pkg)
		out := strings.TrimSpace(res.Stdout)
		if out != "" && dpkgInstalledRe.MatchString(out) {
			parts := strings.Split(strings.Split(out, "\n")[0], "\t")
			if len(parts) >= 5 {
				info.Name = strings.TrimSpace(parts[0])
				info.Source = strings.TrimSpace(parts[1])
				if info.Source == "" {
					info.Source = info.Name
				}
				info.Version = strings.TrimSpace(parts[2])
				info.Arch = strings.TrimSpace(parts[3])
				info.Installed = true
			}
		}
	case "rpm", "zypper":
		res := runner.Run(ctx, 5*time.Second, nil, "rpm", "-q", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n", pkg)
		out := strings.TrimSpace(res.Stdout)
		if res.ExitCode == 0 && out != "" && !strings.Contains(out, "is not installed") {
			parts := strings.Split(strings.Split(out, "\n")[0], "\t")
			if len(parts) >= 2 {
				info.Name = strings.TrimSpace(parts[0])
				info.Version = strings.TrimSpace(parts[1])
				if len(parts) >= 3 {
					info.Arch = strings.TrimSpace(parts[2])
				}
				info.Installed = true
			}
		}
	case "pacman":
		res := runner.Run(ctx, 5*time.Second, nil, "pacman", "-Q", pkg)
		out := strings.TrimSpace(res.Stdout)
		if res.ExitCode == 0 && out != "" {
			fields := strings.Fields(strings.Split(out, "\n")[0])
			if len(fields) >= 2 {
				info.Name = fields[0]
				info.Version = fields[1]
				info.Installed = true
			}
		}
	case "apk":
		res := runner.Run(ctx, 5*time.Second, nil, "apk", "info", "-v", pkg)
		out := strings.TrimSpace(res.Stdout)
		if res.ExitCode == 0 && out != "" {
			line := strings.Split(out, "\n")[0]
			info.Name = pkg
			info.Version = strings.TrimPrefix(line, pkg+"-")
			info.Installed = true
		}
	case "brew":
		res := runner.Run(ctx, 10*time.Second, nil, "brew", "list", "--versions", pkg)
		out := strings.TrimSpace(res.Stdout)
		if res.ExitCode == 0 && out != "" {
			fields := strings.Fields(strings.Split(out, "\n")[0])
			if len(fields) >= 2 {
				info.Name = fields[0]
				info.Version = strings.Join(fields[1:], ", ")
				info.Installed = true
			}
		}
	}
	return info
}

// BuildDpkgInstalledMap은 설치된 모든 dpkg 패키지의 바이너리/소스 매핑을 1회 조회로 구축합니다.
func BuildDpkgInstalledMap(ctx context.Context, runner CommandRunner) *DpkgPackageMap {
	dmap := &DpkgPackageMap{
		BinMap: make(map[string]string),
		SrcMap: make(map[string][]string),
	}
	if runner == nil {
		return dmap
	}
	res := runner.Run(ctx, 15*time.Second, nil, "dpkg-query", "-W", "-f=${Package}\t${source:Package}\t${Version}\t${Architecture}\t${Status}\n")
	if res.ExitCode != 0 {
		return dmap
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 5 {
			continue
		}
		pkgName := strings.TrimSpace(parts[0])
		srcName := strings.TrimSpace(parts[1])
		ver := strings.TrimSpace(parts[2])
		arch := strings.TrimSpace(parts[3])
		status := strings.TrimSpace(parts[4])
		if !dpkgInstalledRe.MatchString(status) || pkgName == "" || ver == "" {
			continue
		}
		if srcName == "" {
			srcName = pkgName
		}
		dmap.BinMap[pkgName] = ver
		dmap.Packages = append(dmap.Packages, PackageInfo{
			Name:      pkgName,
			Source:    srcName,
			Version:   ver,
			Arch:      arch,
			Installed: true,
		})
		if !containsString(dmap.SrcMap[srcName], ver) {
			dmap.SrcMap[srcName] = append(dmap.SrcMap[srcName], ver)
		}
	}
	sort.Slice(dmap.Packages, func(i, j int) bool {
		return dmap.Packages[i].Name < dmap.Packages[j].Name
	})
	return dmap
}

// IsDpkgInstalled는 dpkg 바이너리 또는 소스 패키지가 설치되어 있는지 확인하고 대표 버전을 반환합니다.
// 커널 계열(linux, linux-*)은 구버전 공존 시 최신 설치 버전(max)을, 일반 패키지는 보수적 최소 버전(min)을 반환합니다.
func IsDpkgInstalled(ctx context.Context, runner CommandRunner, pkg string, dmap *DpkgPackageMap) (string, bool) {
	if dmap != nil {
		if v, ok := dmap.BinMap[pkg]; ok {
			return v, true
		}
		if vers, ok := dmap.SrcMap[pkg]; ok && len(vers) > 0 {
			if len(vers) == 1 {
				return vers[0], true
			}
			isKernel := pkg == "linux" || strings.HasPrefix(pkg, "linux-")
			target := vers[0]
			for _, v := range vers[1:] {
				cmp := version.CompareDeb(v, target)
				if (isKernel && cmp > 0) || (!isKernel && cmp < 0) {
					target = v
				}
			}
			return target, true
		}
		return "", false
	}

	if runner == nil {
		return "", false
	}
	res := runner.Run(ctx, 5*time.Second, nil, "dpkg-query", "-W", "-f=${Status}\t${Version}", pkg)
	if res.ExitCode != 0 {
		return "", false
	}
	status, ver, ok := strings.Cut(strings.TrimSpace(res.Stdout), "\t")
	if ok && dpkgInstalledRe.MatchString(status) {
		return strings.TrimSpace(ver), true
	}
	return "", false
}

// ListInstalledPackages는 시스템에 설치된 전체 패키지 목록을 조회합니다.
func ListInstalledPackages(ctx context.Context, runner CommandRunner, pkgMgr string) []PackageInfo {
	if runner == nil {
		return nil
	}
	switch pkgMgr {
	case "dpkg":
		return BuildDpkgInstalledMap(ctx, runner).Packages
	case "rpm", "zypper":
		res := runner.Run(ctx, 15*time.Second, nil, "rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n")
		if res.ExitCode != 0 {
			return nil
		}
		var out []PackageInfo
		for _, line := range strings.Split(res.Stdout, "\n") {
			parts := strings.Split(line, "\t")
			if len(parts) < 2 || strings.TrimSpace(parts[0]) == "" {
				continue
			}
			arch := ""
			if len(parts) >= 3 {
				arch = strings.TrimSpace(parts[2])
			}
			out = append(out, PackageInfo{
				Name:      strings.TrimSpace(parts[0]),
				Version:   strings.TrimSpace(parts[1]),
				Arch:      arch,
				Installed: true,
			})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out
	case "pacman":
		res := runner.Run(ctx, 15*time.Second, nil, "pacman", "-Q")
		if res.ExitCode != 0 {
			return nil
		}
		var out []PackageInfo
		for _, line := range strings.Split(res.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				out = append(out, PackageInfo{Name: fields[0], Version: fields[1], Installed: true})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out
	case "apk":
		res := runner.Run(ctx, 15*time.Second, nil, "apk", "info", "-vv")
		if res.ExitCode != 0 {
			return nil
		}
		var out []PackageInfo
		for _, line := range strings.Split(res.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			name, ver := splitAPKNameVersion(fields[0])
			if name != "" {
				out = append(out, PackageInfo{Name: name, Version: ver, Installed: true})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out
	case "brew":
		res := runner.Run(ctx, 20*time.Second, nil, "brew", "list", "--versions")
		if res.ExitCode != 0 {
			return nil
		}
		var out []PackageInfo
		for _, line := range strings.Split(res.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				out = append(out, PackageInfo{Name: fields[0], Version: fields[len(fields)-1], Installed: true})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out
	default:
		return nil
	}
}

func splitAPKNameVersion(nv string) (string, string) {
	// 예: openssl-3.1.4-r5 -> name=openssl, ver=3.1.4-r5
	idx := strings.LastIndex(nv, "-")
	if idx <= 0 {
		return nv, ""
	}
	prev := strings.LastIndex(nv[:idx], "-")
	if prev <= 0 {
		return nv[:idx], nv[idx+1:]
	}
	return nv[:prev], nv[prev+1:]
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
