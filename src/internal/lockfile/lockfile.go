// =======================================
// @author : parkjunhong77@gmail.com
// @title : 애플리케이션 의존성 Lockfile 파서 (go.mod/npm/pip/maven/cargo)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package lockfile은 지정 디렉토리 내 주요 언어 생태계의 Lockfile 5종을
// 외부 패키지 없이 파싱하여 표준 PackageInfo 목록으로 반환합니다.
package lockfile

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

var (
	reqLineRe  = regexp.MustCompile(`^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)`)
	mavenDepRe = regexp.MustCompile(`(?s)<dependency>.*?<groupId>([^<]+)</groupId>.*?<artifactId>([^<]+)</artifactId>.*?<version>([^<]+)</version>.*?</dependency>`)
	cargoPkgRe = regexp.MustCompile(`(?s)\[\[package\]\].*?name\s*=\s*"([^"]+)".*?version\s*=\s*"([^"]+)"`)
)

// ScanPath는 root 아래의 Lockfile(go.mod, package-lock.json, requirements.txt, pom.xml, Cargo.lock)을 파싱합니다.
func ScanPath(root string) ([]sysenv.PackageInfo, error) {
	clean := filepath.Clean(strings.TrimSpace(root))
	var out []sysenv.PackageInfo
	err := filepath.WalkDir(clean, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			if d != nil && d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		switch name {
		case "go.mod", "package-lock.json", "requirements.txt", "pom.xml", "Cargo.lock":
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return nil
			}
			out = append(out, ParseFile(name, raw)...)
		}
		return nil
	})
	return out, err
}

// ParseFile은 파일명과 내용에 따라 해당 생태계 Lockfile을 파싱합니다.
func ParseFile(fileName string, raw []byte) []sysenv.PackageInfo {
	switch fileName {
	case "go.mod":
		return parseGoMod(string(raw))
	case "package-lock.json":
		return parsePackageLockJSON(raw)
	case "requirements.txt":
		return parseRequirements(string(raw))
	case "pom.xml":
		return parsePomXML(string(raw))
	case "Cargo.lock":
		return parseCargoLock(string(raw))
	default:
		return nil
	}
}

func parseGoMod(content string) []sysenv.PackageInfo {
	var out []sysenv.PackageInfo
	inBlock := false
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if idx := strings.Index(t, "//"); idx >= 0 {
			t = strings.TrimSpace(t[:idx])
		}
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "require (") || t == "require(" {
			inBlock = true
			continue
		}
		if inBlock && t == ")" {
			inBlock = false
			continue
		}
		if strings.HasPrefix(t, "require ") {
			t = strings.TrimSpace(strings.TrimPrefix(t, "require "))
		} else if !inBlock {
			continue
		}
		f := strings.Fields(t)
		if len(f) >= 2 {
			out = append(out, sysenv.PackageInfo{Name: f[0], Version: f[1], Arch: "golang", Installed: true})
		}
	}
	return out
}

func parsePackageLockJSON(raw []byte) []sysenv.PackageInfo {
	var doc struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var out []sysenv.PackageInfo
	seen := make(map[string]struct{})
	for k, v := range doc.Packages {
		if k == "" || v.Version == "" {
			continue
		}
		name := k
		if idx := strings.LastIndex(name, "node_modules/"); idx >= 0 {
			name = name[idx+len("node_modules/"):]
		}
		key := name + "@" + v.Version
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, sysenv.PackageInfo{Name: name, Version: v.Version, Arch: "npm", Installed: true})
	}
	for name, v := range doc.Dependencies {
		if name == "" || v.Version == "" {
			continue
		}
		key := name + "@" + v.Version
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, sysenv.PackageInfo{Name: name, Version: v.Version, Arch: "npm", Installed: true})
	}
	return out
}

func parseRequirements(content string) []sysenv.PackageInfo {
	var out []sysenv.PackageInfo
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if m := reqLineRe.FindStringSubmatch(t); m != nil {
			out = append(out, sysenv.PackageInfo{Name: m[1], Version: m[2], Arch: "pypi", Installed: true})
		}
	}
	return out
}

func parsePomXML(content string) []sysenv.PackageInfo {
	var out []sysenv.PackageInfo
	for _, m := range mavenDepRe.FindAllStringSubmatch(content, -1) {
		if len(m) == 4 {
			out = append(out, sysenv.PackageInfo{
				Name:      strings.TrimSpace(m[1]) + ":" + strings.TrimSpace(m[2]),
				Version:   strings.TrimSpace(m[3]),
				Arch:      "maven",
				Installed: true,
			})
		}
	}
	return out
}

func parseCargoLock(content string) []sysenv.PackageInfo {
	var out []sysenv.PackageInfo
	for _, m := range cargoPkgRe.FindAllStringSubmatch(content, -1) {
		if len(m) == 3 {
			out = append(out, sysenv.PackageInfo{Name: m[1], Version: m[2], Arch: "cargo", Installed: true})
		}
	}
	return out
}
