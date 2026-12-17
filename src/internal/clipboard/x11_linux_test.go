//go:build linux

// =======================================
// @author : parkjunhong77@gmail.com
// @title : X11Owner MIME 타깃 및 CLIPBOARD/PRIMARY 지원 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-18
// @desc : support Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package clipboard

import (
	"testing"

	"github.com/jezek/xgb/xproto"
)

func TestX11Owner_SupportedTargets(t *testing.T) {
	o := &X11Owner{
		atomTargets:       10,
		atomUTF8String:    11,
		atomString:        12,
		atomText:          13,
		atomTextPlain:     14,
		atomTextPlainUTF8: 15,
	}

	atoms := o.supportedTargetAtoms()
	if len(atoms) != 6 {
		t.Fatalf("supportedTargetAtoms() len = %d, want 6", len(atoms))
	}
	for _, want := range []xproto.Atom{11, 12, 13, 14, 15} {
		if !o.isTextTarget(want) {
			t.Errorf("expected atom %d to be recognized as text target", want)
		}
	}
	if o.isTextTarget(xproto.AtomNone) || o.isTextTarget(999) {
		t.Errorf("unexpected text target match for AtomNone or unknown atom")
	}
}
