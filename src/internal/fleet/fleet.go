// =======================================
// @author : parkjunhong77@gmail.com
// @title : Agentless SSH Fleet 오케스트레이터 및 인벤토리 파서
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package fleet는 hosts.yaml / hosts.json 인벤토리를 읽어 시스템 ssh로 다중 원격 서버를 병렬 점검하고
// 수집된 AuditReport JSON을 aggregate.FleetReport로 통합합니다.
package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/aggregate"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// HostSpec은 원격 점검 대상 단일 호스트 정의입니다.
type HostSpec struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	User      string `json:"user,omitempty"`
	Port      int    `json:"port,omitempty"`
	RemoteBin string `json:"remote_bin,omitempty"`
}

// Inventory는 다중 호스트 SSH 감사 인벤토리 설정입니다.
type Inventory struct {
	Workers        int        `json:"workers,omitempty"`
	TimeoutSeconds int        `json:"timeout_seconds,omitempty"`
	Hosts          []HostSpec `json:"hosts"`
}

// HostFailure는 개별 호스트 SSH 수집 실패 기록입니다.
type HostFailure struct {
	Host   string `json:"host"`
	Reason string `json:"reason"`
}

// RunResult는 Fleet 원격 일괄 감사 실행 결과입니다.
type RunResult struct {
	Report      *aggregate.FleetReport
	FailedHosts []HostFailure
	CollectDir  string
}

// LoadInventory는 YAML 또는 JSON 형식 호스트 인벤토리 파일을 로드합니다.
func LoadInventory(path string) (*Inventory, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("인벤토리 파일 읽기 실패 (%s): %w", path, err)
	}
	if strings.EqualFold(filepath.Ext(path), ".json") {
		var inv Inventory
		if err := json.Unmarshal(raw, &inv); err != nil {
			return nil, fmt.Errorf("인벤토리 JSON 파싱 실패: %w", err)
		}
		normalizeInventory(&inv)
		return &inv, nil
	}
	return ParseInventoryYAML(string(raw))
}

// ParseInventoryYAML은 외부 의존성 없이 hosts.yaml 서브셋을 파싱합니다.
func ParseInventoryYAML(src string) (*Inventory, error) {
	inv := &Inventory{}
	inHosts := false
	var cur *HostSpec
	flush := func() {
		if cur != nil && (cur.Name != "" || cur.Address != "") {
			inv.Hosts = append(inv.Hosts, *cur)
		}
		cur = nil
	}
	for lineNo, rawLine := range strings.Split(src, "\n") {
		line := stripComment(rawLine)
		t := strings.TrimSpace(line)
		if t == "" || t == "---" {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			flush()
			inHosts = false
			k, v, ok := splitKV(t)
			if !ok {
				return nil, fmt.Errorf("line %d: 잘못된 인벤토리 구문 (%s)", lineNo+1, t)
			}
			switch k {
			case "workers":
				n, err := strconv.Atoi(unquote(v))
				if err != nil {
					return nil, fmt.Errorf("line %d: workers 정수 오류: %w", lineNo+1, err)
				}
				inv.Workers = n
			case "timeout_seconds":
				n, err := strconv.Atoi(unquote(v))
				if err != nil {
					return nil, fmt.Errorf("line %d: timeout_seconds 정수 오류: %w", lineNo+1, err)
				}
				inv.TimeoutSeconds = n
			case "hosts":
				inHosts = true
			}
			continue
		}
		if !inHosts {
			continue
		}
		if strings.HasPrefix(t, "-") {
			flush()
			cur = &HostSpec{}
			rest := strings.TrimSpace(strings.TrimPrefix(t, "-"))
			if rest != "" {
				if k, v, ok := splitKV(rest); ok {
					assignHostField(cur, k, unquote(v))
				}
			}
			continue
		}
		if cur != nil {
			if k, v, ok := splitKV(t); ok {
				assignHostField(cur, k, unquote(v))
			}
		}
	}
	flush()
	normalizeInventory(inv)
	return inv, nil
}

func assignHostField(h *HostSpec, k, v string) {
	switch k {
	case "name":
		h.Name = v
	case "address":
		h.Address = v
	case "user":
		h.User = v
	case "port":
		if n, err := strconv.Atoi(v); err == nil {
			h.Port = n
		}
	case "remote_bin":
		h.RemoteBin = v
	}
}

func normalizeInventory(inv *Inventory) {
	if inv.Workers <= 0 {
		inv.Workers = 4
	}
	if inv.TimeoutSeconds <= 0 {
		inv.TimeoutSeconds = 60
	}
	for i := range inv.Hosts {
		h := &inv.Hosts[i]
		if h.Address == "" {
			h.Address = h.Name
		}
		if h.Name == "" {
			h.Name = h.Address
		}
		if h.RemoteBin == "" {
			h.RemoteBin = "secaudit"
		}
	}
}

// Run은 워커 풀로 원격 호스트들에 ssh 접속해 AuditReport JSON을 수집하고 FleetReport로 집계합니다.
func Run(ctx context.Context, runner sysenv.CommandRunner, inv *Inventory, workers int, remoteArgs []string, onProgress func(string)) (*RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if runner == nil {
		runner = sysenv.ExecRunner{}
	}
	if inv == nil || len(inv.Hosts) == 0 {
		return nil, fmt.Errorf("인벤토리에 점검 대상 호스트가 없습니다")
	}
	if workers <= 0 {
		workers = inv.Workers
	}
	if workers <= 0 {
		workers = 4
	}
	if workers > len(inv.Hosts) {
		workers = len(inv.Hosts)
	}
	timeout := time.Duration(inv.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	collectDir, err := os.MkdirTemp("", "secaudit-fleet-*")
	if err != nil {
		return nil, fmt.Errorf("임시 수집 디렉토리 생성 실패: %w", err)
	}

	jobs := make(chan HostSpec, len(inv.Hosts))
	for _, h := range inv.Hosts {
		jobs <- h
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		failures []HostFailure
		doneCnt  int
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				if ctx.Err() != nil {
					return
				}
				target := h.Address
				if h.User != "" {
					target = h.User + "@" + h.Address
				}
				sshArgs := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10"}
				if h.Port > 0 {
					sshArgs = append(sshArgs, "-p", strconv.Itoa(h.Port))
				}
				remoteCmd := buildRemoteCmd(h.RemoteBin, remoteArgs)
				sshArgs = append(sshArgs, target, remoteCmd)

				res := runner.Run(ctx, timeout, nil, "ssh", sshArgs...)
				mu.Lock()
				doneCnt++
				curDone := doneCnt
				if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
					reason := strings.TrimSpace(res.Stderr)
					if reason == "" {
						reason = fmt.Sprintf("exit=%d", res.ExitCode)
					}
					failures = append(failures, HostFailure{Host: h.Name, Reason: reason})
				} else {
					safeName := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(h.Name)
					outPath := filepath.Join(collectDir, safeName+".json")
					if wErr := os.WriteFile(outPath, []byte(res.Stdout), 0o600); wErr != nil {
						failures = append(failures, HostFailure{Host: h.Name, Reason: wErr.Error()})
					}
				}
				mu.Unlock()
				if onProgress != nil {
					onProgress(fmt.Sprintf("SSH Fleet 점검 진행 중 (%d/%d 완료 - %s)", curDone, len(inv.Hosts), h.Name))
				}
			}
		}()
	}
	wg.Wait()

	fleetRep, aggErr := aggregate.LoadAndAggregate(collectDir, 20)
	if aggErr != nil {
		return nil, aggErr
	}
	return &RunResult{
		Report:      fleetRep,
		FailedHosts: failures,
		CollectDir:  collectDir,
	}, nil
}

func buildRemoteCmd(remoteBin string, extra []string) string {
	parts := []string{remoteBin, "--scan", "--format", "json"}
	parts = append(parts, extra...)
	return strings.Join(parts, " ")
}

func stripComment(line string) string {
	inS, inD := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inD {
				inS = !inS
			}
		case '"':
			if !inS {
				inD = !inD
			}
		case '#':
			if !inS && !inD {
				return line[:i]
			}
		}
	}
	return line
}

func splitKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
