// =======================================
// @author : parkjunhong77@gmail.com
// @title : 패치 후 미재시작 프로세스 및 커널 재부팅 필요 여부 탐지 모듈
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package runtimecheck는 보안 패치 적용 후 데몬을 재시작하지 않았거나
// 커널 업데이트 후 재부팅하지 않아 구버전 바이너리/공유 라이브러리가 메모리에 상주 중인 상태를 Read-Only로 탐지합니다.
package runtimecheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/version"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

var (
	systemdUnitRe   = regexp.MustCompile(`([A-Za-z0-9_.@-]+\.service)\b`)
	dpkgKernelPkgRe = regexp.MustCompile(`^linux-image-([0-9][^\s]+)$`)
	rpmKernelPkgRe  = regexp.MustCompile(`^kernel(?:-core)?-([0-9][^\s]+)`)
)

// ProcFS는 /proc 파일시스템 접근을 추상화하여 Mock 픽스처 기반 테스트를 지원합니다.
type ProcFS interface {
	ReadDir(name string) ([]fs.DirEntry, error)
	ReadFile(name string) ([]byte, error)
}

// OSProcFS는 실제 호스트의 지정 루트(기본 /proc)를 읽는 Read-Only ProcFS 구현체입니다.
type OSProcFS struct {
	Root string
}

// ReadDir은 Root 기준 상대 디렉토리 엔트리를 반환합니다.
func (p OSProcFS) ReadDir(name string) ([]fs.DirEntry, error) {
	root := p.Root
	if root == "" {
		root = "/proc"
	}
	target := root
	if name != "" && name != "." {
		target = filepath.Join(root, name)
	}
	return os.ReadDir(target)
}

// ReadFile은 Root 기준 상대 파일 내용을 반환합니다.
func (p OSProcFS) ReadFile(name string) ([]byte, error) {
	root := p.Root
	if root == "" {
		root = "/proc"
	}
	return os.ReadFile(filepath.Join(root, name))
}

// KernelStatus는 실행 중 커널과 설치된 최신 커널 패키지 비교 결과입니다.
type KernelStatus struct {
	Checked         bool   `json:"checked"`
	Running         string `json:"running,omitempty"`
	LatestInstalled string `json:"latest_installed,omitempty"`
	RebootRequired  bool   `json:"reboot_required"`
	Detail          string `json:"detail,omitempty"`
}

// StaleProcess는 삭제된(업데이트된) 공유 라이브러리나 실행 바이너리를 메모리에 유지 중인 프로세스 정보입니다.
type StaleProcess struct {
	PID          int      `json:"pid"`
	Comm         string   `json:"comm"`
	Unit         string   `json:"unit,omitempty"`
	DeletedFiles []string `json:"deleted_files"`
	Remediation  string   `json:"remediation,omitempty"`
}

// Result는 패치 후 재시작/재부팅 점검의 전체 결과입니다.
type Result struct {
	CheckedAt         time.Time      `json:"checked_at"`
	Kernel            KernelStatus   `json:"kernel"`
	Processes         []StaleProcess `json:"processes,omitempty"`
	PermissionSkipped int            `json:"permission_skipped,omitempty"`
	Notes             []string       `json:"notes,omitempty"`
}

// HasPendingAction은 커널 재부팅 또는 데몬 재시작이 필요한 항목이 있는지 반환합니다.
func (r *Result) HasPendingAction() bool {
	if r == nil {
		return false
	}
	return r.Kernel.RebootRequired || len(r.Processes) > 0
}

// AffectedPackagesHint는 삭제된 라이브러리 경로에서 추정 가능한 패키지/컴포넌트 이름 목록을 반환합니다.
func (r *Result) AffectedPackagesHint() map[string]struct{} {
	out := make(map[string]struct{})
	if r == nil {
		return out
	}
	for _, proc := range r.Processes {
		if proc.Comm != "" {
			out[strings.ToLower(proc.Comm)] = struct{}{}
		}
		for _, f := range proc.DeletedFiles {
			base := strings.ToLower(filepath.Base(f))
			if strings.HasPrefix(base, "lib") {
				trimmed := strings.TrimPrefix(base, "lib")
				if idx := strings.Index(trimmed, ".so"); idx > 0 {
					out[trimmed[:idx]] = struct{}{}
				}
			} else if base != "" {
				out[base] = struct{}{}
			}
		}
	}
	return out
}

// Check는 현재 OS 환경에서 커널 불일치 및 삭제된 공유 라이브러리 매핑 프로세스를 Read-Only로 점검합니다.
func Check(ctx context.Context, runner sysenv.CommandRunner, osInfo sysenv.OSInfo, procFS ProcFS) *Result {
	if ctx == nil {
		ctx = context.Background()
	}
	if runner == nil {
		runner = sysenv.ExecRunner{}
	}
	res := &Result{
		CheckedAt: time.Now().UTC(),
	}

	res.Kernel = checkKernel(ctx, runner, osInfo)

	if osInfo.OSType == "darwin" {
		res.Notes = append(res.Notes, "macOS 환경에서는 /proc 기반 미재시작 프로세스 스캔을 지원하지 않습니다.")
		return res
	}

	if procFS == nil {
		procFS = OSProcFS{Root: "/proc"}
	}
	procs, skipped, err := scanStaleProcesses(ctx, procFS)
	res.Processes = procs
	res.PermissionSkipped = skipped
	if err != nil {
		res.Notes = append(res.Notes, fmt.Sprintf("/proc 스캔 중 오류: %v", err))
	}
	if skipped > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("권한 부족으로 %d개 프로세스의 /proc/<pid>/maps를 점검하지 못했습니다 (전체 점검 시 sudo 권장).", skipped))
	}
	return res
}

func checkKernel(ctx context.Context, runner sysenv.CommandRunner, osInfo sysenv.OSInfo) KernelStatus {
	if osInfo.OSType == "darwin" {
		return KernelStatus{
			Checked: false,
			Running: osInfo.Kernel,
			Detail:  "macOS 커널 불일치 점검 미지원",
		}
	}

	uRes := runner.Run(ctx, 5*time.Second, nil, "uname", "-r")
	running := strings.TrimSpace(uRes.Stdout)
	if uRes.ExitCode != 0 || running == "" {
		return KernelStatus{
			Checked: false,
			Detail:  "실행 중인 커널 버전(uname -r)을 확인할 수 없습니다",
		}
	}

	switch osInfo.PkgMgr {
	case "dpkg":
		return checkDebianKernel(ctx, runner, running)
	case "rpm":
		return checkRPMKernel(ctx, runner, running)
	default:
		return KernelStatus{
			Checked: false,
			Running: running,
			Detail:  fmt.Sprintf("패키지 백엔드(%s)의 커널 비교 미지원", osInfo.PkgMgr),
		}
	}
}

func checkDebianKernel(ctx context.Context, runner sysenv.CommandRunner, running string) KernelStatus {
	st := KernelStatus{Running: running}
	qRes := runner.Run(ctx, 10*time.Second, nil, "dpkg-query", "-W", "-f=${Package}\t${db:Status-Status}\n")
	if qRes.ExitCode != 0 || strings.TrimSpace(qRes.Stdout) == "" {
		st.Detail = "설치된 linux-image 패키지 목록을 조회할 수 없습니다"
		return st
	}

	var candidates []string
	for _, line := range strings.Split(qRes.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 || strings.TrimSpace(parts[1]) != "installed" {
			continue
		}
		pkg := strings.TrimSpace(parts[0])
		if m := dpkgKernelPkgRe.FindStringSubmatch(pkg); m != nil {
			ver := m[1]
			// unsigned/extra 보조 패키지명 제외 (예: linux-image-6.8.0-49-generic)
			candidates = append(candidates, ver)
		}
	}
	if len(candidates) == 0 {
		st.Detail = "설치된 linux-image-[0-9]* 패키지가 없습니다"
		return st
	}

	latest := candidates[0]
	for _, c := range candidates[1:] {
		if version.CompareDeb(c, latest) > 0 {
			latest = c
		}
	}
	st.Checked = true
	st.LatestInstalled = latest
	if version.CompareDeb(latest, running) > 0 {
		st.RebootRequired = true
		st.Detail = fmt.Sprintf("실행 커널(%s)보다 최신 커널(%s)이 설치되어 있어 재부팅이 필요합니다", running, latest)
	} else {
		st.Detail = fmt.Sprintf("실행 커널(%s)이 최신 상태입니다", running)
	}
	return st
}

func checkRPMKernel(ctx context.Context, runner sysenv.CommandRunner, running string) KernelStatus {
	st := KernelStatus{Running: running}
	qRes := runner.Run(ctx, 10*time.Second, nil, "rpm", "-q", "--last", "kernel-core")
	if qRes.ExitCode != 0 || strings.TrimSpace(qRes.Stdout) == "" {
		qRes = runner.Run(ctx, 10*time.Second, nil, "rpm", "-q", "--last", "kernel")
	}
	if qRes.ExitCode != 0 || strings.TrimSpace(qRes.Stdout) == "" {
		st.Detail = "설치된 kernel 패키지를 조회할 수 없습니다"
		return st
	}

	var candidates []string
	for _, line := range strings.Split(qRes.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if m := rpmKernelPkgRe.FindStringSubmatch(fields[0]); m != nil {
			candidates = append(candidates, m[1])
		}
	}
	if len(candidates) == 0 {
		st.Detail = "설치된 kernel 버전 파싱 실패"
		return st
	}

	latest := candidates[0]
	for _, c := range candidates[1:] {
		if version.CompareRPM(c, latest) > 0 {
			latest = c
		}
	}
	st.Checked = true
	st.LatestInstalled = latest
	if latest != running && version.CompareRPM(latest, running) > 0 {
		st.RebootRequired = true
		st.Detail = fmt.Sprintf("실행 커널(%s)보다 최신 커널(%s)이 설치되어 있어 재부팅이 필요합니다", running, latest)
	} else {
		st.Detail = fmt.Sprintf("실행 커널(%s)이 최신 상태입니다", running)
	}
	return st
}

func scanStaleProcesses(ctx context.Context, procFS ProcFS) ([]StaleProcess, int, error) {
	entries, err := procFS.ReadDir(".")
	if err != nil {
		return nil, 0, err
	}

	var procs []StaleProcess
	skipped := 0

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return procs, skipped, err
		}
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}

		mapsPath := filepath.Join(entry.Name(), "maps")
		rawMaps, err := procFS.ReadFile(mapsPath)
		if err != nil {
			if errors.Is(err, os.ErrPermission) || errors.Is(err, fs.ErrPermission) {
				skipped++
			}
			continue
		}

		deleted := parseDeletedMappings(string(rawMaps))
		if len(deleted) == 0 {
			continue
		}

		comm := ""
		if rawComm, err := procFS.ReadFile(filepath.Join(entry.Name(), "comm")); err == nil {
			comm = strings.TrimSpace(string(rawComm))
		}
		unit := ""
		if rawCG, err := procFS.ReadFile(filepath.Join(entry.Name(), "cgroup")); err == nil {
			unit = extractSystemdUnit(string(rawCG))
		}

		remediation := fmt.Sprintf("프로세스 PID %d (%s)를 재시작하세요", pid, comm)
		if unit != "" {
			remediation = fmt.Sprintf("sudo systemctl restart %s", unit)
		}

		procs = append(procs, StaleProcess{
			PID:          pid,
			Comm:         comm,
			Unit:         unit,
			DeletedFiles: deleted,
			Remediation:  remediation,
		})
	}

	sort.Slice(procs, func(i, j int) bool {
		if procs[i].Unit != procs[j].Unit {
			return procs[i].Unit < procs[j].Unit
		}
		return procs[i].PID < procs[j].PID
	})
	return procs, skipped, nil
}

func parseDeletedMappings(mapsContent string) []string {
	seen := make(map[string]struct{})
	var out []string

	for _, line := range strings.Split(mapsContent, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasSuffix(line, "(deleted)") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		// 6번째 필드 이후가 경로 + "(deleted)"
		pathPart := strings.Join(fields[5:len(fields)-1], " ")
		if !isSecurityRelevantBinaryPath(pathPart) {
			continue
		}
		if _, dup := seen[pathPart]; !dup {
			seen[pathPart] = struct{}{}
			out = append(out, pathPart)
		}
	}
	sort.Strings(out)
	return out
}

func isSecurityRelevantBinaryPath(path string) bool {
	if path == "" || !strings.HasPrefix(path, "/") {
		return false
	}
	// 일시 메모리/공유메모리/임시 파일 오탐 제거
	for _, ignore := range []string{"/memfd:", "/dev/shm/", "/tmp/", "/var/tmp/", "/run/"} {
		if strings.HasPrefix(path, ignore) {
			return false
		}
	}
	if strings.Contains(path, ".so") {
		return true
	}
	for _, prefix := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func extractSystemdUnit(cgroupContent string) string {
	for _, line := range strings.Split(cgroupContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := systemdUnitRe.FindStringSubmatch(line); m != nil {
			unit := m[1]
			if unit == "init.scope" {
				continue
			}
			return unit
		}
	}
	return ""
}
