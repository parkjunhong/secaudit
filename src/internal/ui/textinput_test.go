// =======================================
// @author : parkjunhong77@gmail.com
// @title : 단일 줄 텍스트 입력 커서 편집 및 CJK 클릭 좌표 매핑 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-18
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import "testing"

func TestTextInputEditOperations(t *testing.T) {
	s, cur := InsertRuneAt("USN-1", 3, 'X')
	if s != "USNX-1" || cur != 4 {
		t.Fatalf("InsertRuneAt = (%q, %d), want (%q, 4)", s, cur, "USNX-1")
	}
	s, cur = BackspaceAt(s, cur)
	if s != "USN-1" || cur != 3 {
		t.Fatalf("BackspaceAt = (%q, %d), want (%q, 3)", s, cur, "USN-1")
	}
	s, cur = DeleteAt(s, cur)
	if s != "USN1" || cur != 3 {
		t.Fatalf("DeleteAt = (%q, %d), want (%q, 3)", s, cur, "USN1")
	}
	// 맨 앞 Backspace 및 맨 끝 Delete는 안전하게 no-op
	if ns, nc := BackspaceAt("abc", 0); ns != "abc" || nc != 0 {
		t.Fatalf("BackspaceAt(0) = (%q, %d)", ns, nc)
	}
	if ns, nc := DeleteAt("abc", 3); ns != "abc" || nc != 3 {
		t.Fatalf("DeleteAt(end) = (%q, %d)", ns, nc)
	}
}

func TestTextInputViewportAndClickIndex(t *testing.T) {
	// ASCII 클릭 좌표 매핑
	if idx := CursorIndexFromClickX("openssl", 0, 0); idx != 0 {
		t.Errorf("clickRelX=0 -> %d, want 0", idx)
	}
	if idx := CursorIndexFromClickX("openssl", 0, 4); idx != 4 {
		t.Errorf("clickRelX=4 -> %d, want 4", idx)
	}
	if idx := CursorIndexFromClickX("openssl", 0, 99); idx != 7 {
		t.Errorf("clickRelX=99 -> %d, want 7", idx)
	}

	// 한글(2셀 폭) + ASCII 혼합 클릭 좌표 매핑: "가a나" -> 셀 0-1('가'), 2('a'), 3-4('나')
	mixed := "가a나"
	if idx := CursorIndexFromClickX(mixed, 0, 0); idx != 0 {
		t.Errorf("mixed click 0 -> %d, want 0", idx)
	}
	if idx := CursorIndexFromClickX(mixed, 0, 1); idx != 1 {
		t.Errorf("mixed click 1 (right half of '가') -> %d, want 1", idx)
	}
	if idx := CursorIndexFromClickX(mixed, 0, 2); idx != 1 {
		t.Errorf("mixed click 2 ('a') -> %d, want 1", idx)
	}
	if idx := CursorIndexFromClickX(mixed, 0, 3); idx != 2 {
		t.Errorf("mixed click 3 (left half of '나') -> %d, want 2", idx)
	}
	if idx := CursorIndexFromClickX(mixed, 0, 4); idx != 3 {
		t.Errorf("mixed click 4 (right half of '나') -> %d, want 3", idx)
	}

	// 긴 경로 수평 스크롤 시 커서가 가시 범위 안에 유지되어야 함
	longPath := "/home/user/.local/share/secaudit/export/secaudit-host-20261218.json"
	vs, vis, curCell := ComputeTextInputView(longPath, len([]rune(longPath)), 20)
	if vs <= 0 || DisplayWidth(vis) > 20 || curCell >= 20 {
		t.Errorf("unexpected long view: viewStart=%d vis=%q curCell=%d", vs, vis, curCell)
	}
}
