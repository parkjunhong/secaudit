// =======================================
// @author : parkjunhong77@gmail.com
// @title : 패키지 체인지로그 수집 및 블록 단위 정밀 증적 추출기
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package changelog은 설치된 OS 패키지의 체인지로그(gzip/평문/rpm/pacman/apk/brew)를
// 수집하고, 특정 CVE 목록에 일치하는 완전한 보안 패치 블록을 증적 단위로 정밀 추출합니다.
package changelog

import (
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.17.1"

var (
	blockStartRe = regexp.MustCompile(`^\s*\*\s`)
	rpmItemRe    = regexp.MustCompile(`^\s*-\s`)
	blankLineRe  = regexp.MustCompile(`^\s*$`)
	debEndRe     = regexp.MustCompile(`^\s*--\s+`)
	headerStarRe = regexp.MustCompile(`^\s*\*\s*`)
)

// Fetch는 지정 패키지의 체인지로그 원문과 출처 설명을 반환합니다.
func Fetch(ctx context.Context, runner sysenv.CommandRunner, pkg, pkgMgr string, online bool) (string, string) {
	return FetchWithDocRoot(ctx, runner, "/usr/share/doc", pkg, pkgMgr, online)
}

// FetchWithDocRoot는 테스트 가능하도록 문서 루트 경로를 주입받아 체인지로그를 조회합니다.
func FetchWithDocRoot(ctx context.Context, runner sysenv.CommandRunner, docRoot, pkg, pkgMgr string, online bool) (string, string) {
	if pkg == "" {
		return "", ""
	}
	switch pkgMgr {
	case "dpkg":
		candidates := collectDebChangelogCandidates(docRoot, pkg)
		for _, target := range candidates {
			content, err := readMaybeGzip(target)
			if err == nil && content != "" {
				return content, target
			}
		}
		if online && sysenv.HasCommand(runner, "apt-get") {
			res := runner.Run(ctx, 20*time.Second, map[string]string{"PAGER": "cat"}, "apt-get", "changelog", pkg)
			if res.Stdout != "" {
				return res.Stdout, "apt-get changelog"
			}
		}
	case "rpm", "zypper":
		if runner != nil {
			res := runner.Run(ctx, 10*time.Second, nil, "rpm", "-q", "--changelog", pkg)
			if res.ExitCode == 0 && res.Stdout != "" {
				return res.Stdout, "rpm -q --changelog"
			}
		}
	case "pacman":
		if runner != nil {
			res := runner.Run(ctx, 10*time.Second, nil, "pacman", "-Qc", pkg)
			if res.ExitCode == 0 && res.Stdout != "" {
				return res.Stdout, "pacman -Qc"
			}
		}
	case "apk":
		if runner != nil {
			res := runner.Run(ctx, 10*time.Second, nil, "apk", "info", "-a", pkg)
			if res.ExitCode == 0 && res.Stdout != "" {
				return res.Stdout, "apk info -a"
			}
		}
	case "brew":
		if runner != nil {
			res := runner.Run(ctx, 10*time.Second, nil, "brew", "info", pkg)
			if res.ExitCode == 0 && res.Stdout != "" {
				return res.Stdout, "brew info"
			}
		}
	}
	return "", ""
}

func collectDebChangelogCandidates(docRoot, pkg string) []string {
	base := []string{
		filepath.Join(docRoot, pkg, "changelog.Debian.gz"),
		filepath.Join(docRoot, pkg, "changelog.gz"),
		filepath.Join(docRoot, pkg, "changelog.Debian"),
		filepath.Join(docRoot, pkg, "changelog"),
	}
	seen := make(map[string]struct{}, len(base))
	out := make([]string, 0, len(base))
	for _, p := range base {
		seen[p] = struct{}{}
		out = append(out, p)
	}

	entries, err := os.ReadDir(docRoot)
	if err != nil {
		return out
	}
	var matchingDirs []string
	for _, ent := range entries {
		if ent.IsDir() && strings.HasPrefix(ent.Name(), pkg) {
			matchingDirs = append(matchingDirs, ent.Name())
		}
	}
	sort.Strings(matchingDirs)
	for _, d := range matchingDirs {
		for _, fname := range []string{"changelog.Debian.gz", "changelog.gz"} {
			p := filepath.Join(docRoot, d, fname)
			if _, dup := seen[p]; !dup {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	return out
}

func readMaybeGzip(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			return
		}
	}()

	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return "", err
		}
		defer func() {
			if cerr := gz.Close(); cerr != nil {
				return
			}
		}()
		data, err := io.ReadAll(gz)
		if err != nil {
			return "", err
		}
		return string(data), nil
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ExtractBlocksList는 체인지로그에서 대상 CVE 목록에 일치하는 완전한 보안 패치 블록 목록을 중복 제거하여 반환합니다.
func ExtractBlocksList(changelogText string, cveList []string, pkgMgr string) []string {
	if changelogText == "" || len(cveList) == 0 {
		return nil
	}
	escaped := make([]string, 0, len(cveList))
	for _, c := range cveList {
		c = strings.TrimSpace(c)
		if c != "" {
			escaped = append(escaped, regexp.QuoteMeta(c))
		}
	}
	if len(escaped) == 0 {
		return nil
	}
	pattern, err := regexp.Compile("(?i)(" + strings.Join(escaped, "|") + ")")
	if err != nil {
		return nil
	}

	isRPM := pkgMgr == "rpm" || pkgMgr == "zypper"
	var blocks []string
	seen := make(map[string]struct{})

	inBlock := false
	blockHeader := ""
	var curLines []string
	curItem := ""
	var matchedItems []string

	flushRPMItem := func() {
		if curItem != "" && pattern.MatchString(curItem) {
			matchedItems = append(matchedItems, curItem)
		}
		curItem = ""
	}

	flushBlock := func() {
		if !inBlock {
			return
		}
		var block string
		if isRPM {
			flushRPMItem()
			if len(matchedItems) > 0 {
				hdr := headerStarRe.ReplaceAllString(blockHeader, "  🔒 ")
				block = hdr + "\n" + strings.Join(matchedItems, "\n") + "\n"
			}
		} else {
			fullBlock := strings.Join(curLines, "\n")
			if pattern.MatchString(fullBlock) {
				hdr := headerStarRe.ReplaceAllString(curLines[0], "  🔒 ")
				if len(curLines) > 1 {
					block = hdr + "\n" + strings.Join(curLines[1:], "\n") + "\n"
				} else {
					block = hdr + "\n"
				}
			}
		}
		if block != "" {
			if _, dup := seen[block]; !dup {
				seen[block] = struct{}{}
				blocks = append(blocks, block)
			}
		}
		inBlock = false
		blockHeader = ""
		curLines = nil
		matchedItems = nil
	}

	lines := strings.Split(strings.ReplaceAll(changelogText, "\r\n", "\n"), "\n")
	for _, line := range lines {
		if blockStartRe.MatchString(line) {
			flushBlock()
			inBlock = true
			blockHeader = line
			curLines = []string{line}
		} else if inBlock {
			if isRPM {
				if rpmItemRe.MatchString(line) {
					flushRPMItem()
					curItem = line
				} else if blankLineRe.MatchString(line) {
					flushBlock()
				} else if curItem != "" {
					curItem += "\n" + line
				}
			} else {
				if debEndRe.MatchString(line) {
					flushBlock()
				} else {
					curLines = append(curLines, line)
				}
			}
		}
	}
	flushBlock()
	return blocks
}

// ExtractBlocks는 매칭된 체인지로그 블록 목록을 개행으로 결합해 반환합니다.
func ExtractBlocks(changelogText string, cveList []string, pkgMgr string) string {
	blocks := ExtractBlocksList(changelogText, cveList, pkgMgr)
	if len(blocks) == 0 {
		return ""
	}
	return strings.Join(blocks, "\n")
}
