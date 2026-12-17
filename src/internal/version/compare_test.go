// =======================================
// @author : parkjunhong77@gmail.com
// @title : 네이티브 패키지 버전 비교기 단위 테스트 (deb/rpm/apk/alpm)
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package version

import "testing"

func TestCompareDeb(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0-1", "1.0-2", -1},
		{"1.0-10", "1.0-2", 1},
		{"1:1.0-1", "2.0-1", 1},
		{"3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.15", 1},
		{"1.18.0-6ubuntu14.5", "1.18.0-6ubuntu14.5", 0},
		{"1.0~beta1", "1.0", -1},
		{"1.0~rc1", "1.0~beta2", 1},
		{"1.0~~", "1.0~", -1},
		{"6.8.0-51.52", "6.8.0-49.49", 1},
		{"2.35-0ubuntu3.8", "2.35-0ubuntu3.9", -1},
		{"1.2.3+deb12u1", "1.2.3", 1},
		{"0:1.0", "1.0", 0},
		{"1.01", "1.1", 0},
	}

	for _, tc := range cases {
		got := CompareDeb(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareDeb(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		rev := CompareDeb(tc.b, tc.a)
		if rev != -tc.want {
			t.Errorf("CompareDeb symmetry (%q, %q) = %d, want %d", tc.b, tc.a, rev, -tc.want)
		}
	}
}

func TestCompareRPM(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"3.0.7-24.el9", "3.0.7-28.el9", -1},
		{"3.0.7-28.el9_4", "3.0.7-28.el9", 1},
		{"1:3.0.7-1.el9", "4.0.0-1.el9", 1},
		{"1.0~rc1-1.el9", "1.0-1.el9", -1},
		{"1.0^20240101-1.el9", "1.0-1.el9", 1},
		{"1.0^20240101-1.el9", "1.0.1-1.el9", -1},
		{"5.14.0-427.13.1.el9_4", "5.14.0-427.13.1.el9_4", 0},
		{"1.0a", "1.0.1", -1},
	}

	for _, tc := range cases {
		got := CompareRPM(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareRPM(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompareAPK(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"3.1.4-r5", "3.1.4-r6", -1},
		{"3.1.4-r10", "3.1.4-r2", 1},
		{"1.0_rc1-r0", "1.0-r0", -1},
		{"1.0_alpha1-r0", "1.0_beta1-r0", -1},
		{"1.0_p1-r0", "1.0-r0", 1},
		{"3.3.1-r0", "3.3.1-r0", 0},
	}

	for _, tc := range cases {
		got := CompareAPK(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareAPK(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompareALPM(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"3.2.1-1", "3.2.1-2", -1},
		{"1:1.0-1", "2.0-1", 1},
		{"1.0a-1", "1.0-1", -1},
		{"1.0.1-1", "1.0-1", 1},
		{"6.11.5.arch1-1", "6.11.5.arch1-1", 0},
	}

	for _, tc := range cases {
		got := CompareALPM(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareALPM(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompareGE(t *testing.T) {
	if !CompareGE("dpkg", "3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.18") {
		t.Error("expected equal deb versions to satisfy GE")
	}
	if CompareGE("dpkg", "", "1.0") {
		t.Error("expected empty version to return false")
	}
	if !CompareGE("rpm", "3.0.7-28.el9", "3.0.7-24.el9") {
		t.Error("expected higher rpm version to satisfy GE")
	}
	if !CompareGE("apk", "3.1.4-r6", "3.1.4-r5") {
		t.Error("expected higher apk version to satisfy GE")
	}
	if !CompareGE("pacman", "3.2.1-2", "3.2.1-1") {
		t.Error("expected higher pacman version to satisfy GE")
	}
}
