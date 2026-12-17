// =======================================
// @author : parkjunhong77@gmail.com
// @title : 벤더 보안 권고 어댑터 및 능동 스캔 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package advisory

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

type stubRunner struct {
	cmds  map[string]sysenv.CmdResult
	paths map[string]bool
}

func (s *stubRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) sysenv.CmdResult {
	key := name + " " + strings.Join(args, " ")
	if res, ok := s.cmds[key]; ok {
		return res
	}
	if res, ok := s.cmds[name]; ok {
		return res
	}
	return sysenv.CmdResult{ExitCode: 1, Err: errors.New("not mocked: " + key)}
}

func (s *stubRunner) LookPath(file string) (string, error) {
	if s.paths[file] {
		return "/usr/bin/" + file, nil
	}
	return "", errors.New("not found")
}

func TestExtractIdentifiers(t *testing.T) {
	raw := `
	보안 공지: USN-9159-1, RHSA-2024:1234, dsa-5480-1, DLA-3600-1
	추가 확인: CVE-2024-5535 및 openSUSE-SU-2024:0123-1, ASA-202403-1, HT214106
	중복 테스트: usn-9159-1, CVE-2024-5535
	`
	ids := ExtractIdentifiers(raw)
	want := []string{
		"USN-9159-1",
		"RHSA-2024:1234",
		"DSA-5480-1",
		"DLA-3600-1",
		"CVE-2024-5535",
		"openSUSE-SU-2024:0123-1",
		"ASA-202403-1",
		"HT214106",
	}
	if len(ids) != len(want) {
		t.Fatalf("got %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Errorf("ids[%d] = %q, want %q", i, ids[i], want[i])
		}
	}
}

func TestResolveUSN_And_UbuntuCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/notices/USN-6900-1.json":
			_, err := w.Write([]byte(`{
				"id": "USN-6900-1",
				"title": "OpenSSL vulnerability",
				"cves_ids": ["CVE-2024-5535"],
				"release_packages": {
					"noble": [
						{"name": "openssl", "version": "3.0.13-0ubuntu3.2", "is_source": true}
					]
				}
			}`))
			if err != nil {
				t.Errorf("write response: %v", err)
			}
		case "/cves/CVE-2024-5535.json":
			_, err := w.Write([]byte(`{
				"id": "CVE-2024-5535",
				"priority": "high",
				"cvss3": 7.5,
				"notices_ids": ["USN-6900-1"],
				"packages": [{
					"name": "openssl",
					"statuses": [{
						"release_codename": "noble",
						"status": "released",
						"description": "3.0.13-0ubuntu3.2"
					}]
				}]
			}`))
			if err != nil {
				t.Errorf("write response: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	resv := NewResolver(&stubRunner{}, "test")
	resv.HTTP = srv.Client()
	resv.Endpoints.UbuntuBaseURL = srv.URL

	osInfo := sysenv.OSInfo{OSType: "debian", PkgMgr: "dpkg", DistroID: "ubuntu", Codename: "noble"}
	dmap := &sysenv.DpkgPackageMap{
		BinMap: map[string]string{"openssl": "3.0.13-0ubuntu3.1"},
		SrcMap: map[string][]string{"openssl": {"3.0.13-0ubuntu3.1"}},
	}

	usnRes := resv.Resolve(context.Background(), "USN-6900-1", osInfo, true, dmap)
	if usnRes.Status != StatusActionRequired {
		t.Fatalf("USN status = %s, want action_required", usnRes.Status)
	}
	if usnRes.Package != "openssl" || usnRes.FixedVersion != "3.0.13-0ubuntu3.2" {
		t.Errorf("unexpected USN fields: %+v", usnRes)
	}
	if usnRes.Remediation == "" {
		t.Error("expected non-empty remediation command")
	}

	// 패치 완료 버전으로 상향 후 CVE 재검사
	dmap.BinMap["openssl"] = "3.0.13-0ubuntu3.2"
	dmap.SrcMap["openssl"] = []string{"3.0.13-0ubuntu3.2"}
	cveRes := resv.Resolve(context.Background(), "CVE-2024-5535", osInfo, true, dmap)
	if cveRes.Status != StatusResolved || cveRes.Severity != SeverityHigh {
		t.Fatalf("CVE status/sev = (%s, %s), want (resolved, high)", cveRes.Status, cveRes.Severity)
	}
}

func TestResolveDebianDSA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write([]byte(`{
			"openssl": {
				"DSA-5700-1": {
					"description": "OpenSSL security update",
					"releases": {
						"bookworm": {"status": "resolved", "fixed_version": "3.0.13-1~deb12u1", "urgency": "high"}
					}
				},
				"CVE-2024-5535": {
					"description": "ALPN buffer overread",
					"releases": {
						"bookworm": {"status": "resolved", "fixed_version": "3.0.13-1~deb12u1", "urgency": "high"}
					}
				}
			}
		}`))
		if err != nil {
			t.Errorf("write tracker: %v", err)
		}
	}))
	defer srv.Close()

	resv := NewResolver(&stubRunner{}, "test")
	resv.HTTP = srv.Client()
	resv.Endpoints.DebianTrackerURL = srv.URL

	osInfo := sysenv.OSInfo{OSType: "debian", PkgMgr: "dpkg", DistroID: "debian", Codename: "bookworm"}
	dmap := &sysenv.DpkgPackageMap{
		BinMap: map[string]string{"openssl": "3.0.11-1~deb12u2"},
		SrcMap: map[string][]string{"openssl": {"3.0.11-1~deb12u2"}},
	}

	dsaRes := resv.Resolve(context.Background(), "DSA-5700-1", osInfo, true, dmap)
	if dsaRes.Status != StatusActionRequired || dsaRes.Package != "openssl" {
		t.Fatalf("unexpected DSA result: %+v", dsaRes)
	}
	if len(dsaRes.CVEs) != 1 || dsaRes.CVEs[0] != "CVE-2024-5535" {
		t.Errorf("DSA CVEs = %v, want [CVE-2024-5535]", dsaRes.CVEs)
	}
}

func TestResolveRHEL_And_SUSE_And_Scan(t *testing.T) {
	dnfInfoOut := `===============================================================================
  Important: openssl security update
===============================================================================
  Update ID : RHSA-2024:1234
       Type : security
   Severity : Important
  Installed : false
       CVEs : CVE-2024-5535
   Packages :
      openssl-3.0.7-28.el9.x86_64
`
	zypperOut := `Information for patch openSUSE-SU-2024:0123-1:
Summary     : Security update for openssl
Severity    : important
Status      : applied
Description : Fixes CVE-2024-5535
`
	aptSimOut := `NOTE: This is only a simulation!
Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.2 Ubuntu:24.04/noble-security [amd64])
Inst curl [8.5.0-2ubuntu10] (8.5.0-2ubuntu10.1 Ubuntu:24.04/noble-updates [amd64])
`
	runner := &stubRunner{
		paths: map[string]bool{"dnf": true, "zypper": true, "apt-get": true},
		cmds: map[string]sysenv.CmdResult{
			"dnf":     {Stdout: dnfInfoOut, ExitCode: 0},
			"zypper":  {Stdout: zypperOut, ExitCode: 0},
			"apt-get": {Stdout: aptSimOut, ExitCode: 0},
		},
	}

	resv := NewResolver(runner, "test")

	rhsa := resv.Resolve(context.Background(), "RHSA-2024:1234", sysenv.OSInfo{OSType: "rhel", PkgMgr: "rpm"}, true, nil)
	if rhsa.Status != StatusActionRequired || rhsa.Severity != SeverityHigh || len(rhsa.CVEs) != 1 {
		t.Fatalf("unexpected RHSA result: %+v", rhsa)
	}

	suse := resv.Resolve(context.Background(), "openSUSE-SU-2024:0123-1", sysenv.OSInfo{OSType: "suse", PkgMgr: "zypper"}, true, nil)
	if suse.Status != StatusResolved || suse.Severity != SeverityHigh {
		t.Fatalf("unexpected SUSE result: %+v", suse)
	}

	scanned, err := resv.ScanSystem(context.Background(), sysenv.OSInfo{OSType: "debian", PkgMgr: "dpkg"}, false)
	if err != nil {
		t.Fatalf("ScanSystem failed: %v", err)
	}
	if len(scanned) != 1 || scanned[0].Package != "openssl" {
		t.Fatalf("expected only security update openssl, got: %+v", scanned)
	}
}
