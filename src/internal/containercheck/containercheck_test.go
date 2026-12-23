// =======================================
// @author : parkjunhong77@gmail.com
// @title : 로컬 Docker / Podman 컨테이너 보안 설정 진단기 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package containercheck

import "testing"

func TestAnalyzeInspectJSONAllRisks(t *testing.T) {
	raw := []byte(`[
  {
    "Name": "/insecure-app",
    "Config": {"User": "root"},
    "HostConfig": {
      "Privileged": true,
      "NetworkMode": "host",
      "PidMode": "host",
      "CapAdd": ["SYS_ADMIN"],
      "ReadonlyRootfs": false
    },
    "Mounts": [{"Source": "/var/run/docker.sock"}]
  },
  {
    "Name": "/hardened-app",
    "Config": {"User": "1000:1000"},
    "HostConfig": {
      "Privileged": false,
      "NetworkMode": "bridge",
      "PidMode": "",
      "CapAdd": [],
      "ReadonlyRootfs": true
    },
    "Mounts": []
  }
]`)
	issues := AnalyzeInspectJSON(raw)
	if len(issues) != 7 {
		t.Fatalf("expected 7 issues on insecure-app and 0 on hardened-app, got %d (%+v)", len(issues), issues)
	}
}
