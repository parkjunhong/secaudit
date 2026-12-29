// =======================================
// @author : parkjunhong77@gmail.com
// @title : TUI [F4] 중앙 플랫폼 연동 및 일일 스케줄 관리 모달 렌더러
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ui

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
)

// ScheduleModalFieldCount는 [F4] 스케줄 관리 모달의 전체 포커스 가능 항목 수(입력 6 + 토글 2 + 버튼 5)입니다.
const ScheduleModalFieldCount = 13

// ScheduleModalState는 [F4] 에이전트 연동 및 일일 스케줄 관리 모달의 표시·편집 상태입니다.
type ScheduleModalState struct {
	Installed        bool
	Active           bool
	Backend          string
	Scope            string
	NextRunAt        string
	LastRunAt        string
	LastResult       string
	MachineIDShort   string
	AgentConfigPath  string
	OutboxPending    int
	OutboxAuthFailed int
	OutboxDeadLetter int

	Field                  int // 0:TargetID, 1:PushURL, 2:PushKey, 3:Interval, 4:At, 5:Tags, 6:Scheduler, 7:Scope, 8:Ping, 9:PushCurrent, 10:Flush, 11:Save, 12:Remove
	TargetID               string
	TargetIDCursor         int
	PushURL                string
	PushURLCursor          int
	PushKey                string
	PushKeyCursor          int
	KeyPrefix              string
	ScheduleInterval       string
	ScheduleIntervalCursor int
	ScheduleAt             string
	ScheduleAtCursor       int
	Tags                   string
	TagsCursor             int
	Scheduler              string // auto | systemd | cron | launchd
	UserScope              bool

	StatusMsg   string
	StatusIsErr bool
}

func renderScheduleModal(screen tcell.Screen, w, h int, st RenderState, hm *HitMap) {
	sm := st.ScheduleModal
	if sm == nil {
		return
	}

	mw := minInt(w-6, 94)
	mh := minInt(h-4, 25)
	if mw < 50 {
		mw = maxInt(36, w-2)
	}
	if mh < 18 {
		mh = maxInt(12, h-2)
	}
	rect := PanelRect{X: (w - mw) / 2, Y: (h - mh) / 2, W: mw, H: mh}
	FillRect(screen, rect, st.Theme.ModalBg)
	DrawBox(screen, rect, st.Theme.BorderFocus, "⏰ 중앙 플랫폼 연동 및 일일 스케줄 관리 (F4)", st.Theme.BorderFocus)

	x := rect.X + 2
	innerW := rect.W - 4
	y := rect.Y + 1

	// 1) 상단 실시간 상태 요약
	stateStr := "미등록"
	stateStyle := st.Theme.StatusWarn
	if sm.Installed {
		if sm.Active {
			stateStr = "활성 (Active)"
			stateStyle = st.Theme.StatusOK
		} else {
			stateStr = "등록됨 (비활성)"
		}
	}
	summary1 := fmt.Sprintf("상태: %s │ 백엔드: %s (%s) │ MachineID: %s",
		stateStr, dashEmpty(sm.Backend), dashEmpty(sm.Scope), dashEmpty(sm.MachineIDShort))
	DrawString(screen, x, y, TruncateDisplay(summary1, innerW, "…"), stateStyle)
	y++

	nextRun := dashEmpty(sm.NextRunAt)
	summary2 := fmt.Sprintf("다음 실행: %s │ Outbox 대기: %d (인증오류: %d, 격리: %d)",
		nextRun, sm.OutboxPending, sm.OutboxAuthFailed, sm.OutboxDeadLetter)
	obStyle := st.Theme.Dim
	if sm.OutboxAuthFailed > 0 || sm.OutboxDeadLetter > 0 {
		obStyle = st.Theme.StatusErr
	} else if sm.OutboxPending > 0 {
		obStyle = st.Theme.StatusWarn
	}
	DrawString(screen, x, y, TruncateDisplay(summary2, innerW, "…"), obStyle)
	y++
	DrawString(screen, x, y, strings.Repeat("─", innerW), st.Theme.Dim)
	y++

	// 2) 입력 필드 5종
	labelW := 16
	inputW := maxInt(16, innerW-labelW-1)
	renderInputRow := func(fieldID int, label, value string, cursor int, placeholder string) {
		if y >= rect.Y+rect.H-5 {
			return
		}
		lStyle := st.Theme.ColHeader
		iStyle := st.Theme.InputNormal
		if sm.Field == fieldID {
			lStyle = st.Theme.Accent
			iStyle = st.Theme.InputFocused
		}
		DrawString(screen, x, y, PadDisplay(label, labelW), lStyle)
		ir := PanelRect{X: x + labelW + 1, Y: y, W: inputW, H: 1}
		if value == "" && sm.Field != fieldID && placeholder != "" {
			FillRect(screen, ir, iStyle)
			DrawString(screen, ir.X+1, ir.Y, TruncateDisplay(placeholder, maxInt(1, ir.W-2), "…"), st.Theme.Dim)
			hm.ScheduleTextInputs = append(hm.ScheduleTextInputs, TextInputHit{
				ID:            fieldID,
				Rect:          ir,
				TextStartX:    ir.X + 1,
				ViewStartRune: 0,
			})
		} else {
			hit := DrawTextInputField(screen, ir, fieldID, value, cursor, sm.Field == fieldID, st.CursorBlinkOn, iStyle, hm)
			hm.ScheduleTextInputs = append(hm.ScheduleTextInputs, hit)
		}
		y++
	}

	renderInputRow(0, "Target ID", sm.TargetID, sm.TargetIDCursor, "tgt_01J8K9M2...")
	renderInputRow(1, "Push URL", sm.PushURL, sm.PushURLCursor, "https://sec-api.example.com/api/v1/ingest/reports")

	keyDisplay := ""
	if sm.PushKey != "" {
		keyDisplay = strings.Repeat("•", len([]rune(sm.PushKey)))
	}
	keyPlaceholder := "(미설정 — 새 키 입력)"
	if sm.KeyPrefix != "" {
		keyPlaceholder = sm.KeyPrefix + "•••••••• (변경 시에만 입력)"
	}
	renderInputRow(2, "Push Key", keyDisplay, sm.PushKeyCursor, keyPlaceholder)
	renderInputRow(3, "실행 주기", sm.ScheduleInterval, sm.ScheduleIntervalCursor, "1d (예: 30m, 6h, 1d, 7d)")
	renderInputRow(4, "실행 시각 (--at)", sm.ScheduleAt, sm.ScheduleAtCursor, "03:00")
	renderInputRow(5, "태그 (Tags)", sm.Tags, sm.TagsCursor, "prod,web")

	// 3) 선택 토글 2종 (스케줄러 / 스코프)
	y++
	if y < rect.Y+rect.H-5 {
		schedStyle := st.Theme.ModalBg
		if sm.Field == 6 {
			schedStyle = st.Theme.RowSelected
		}
		scopeStyle := st.Theme.ModalBg
		if sm.Field == 7 {
			scopeStyle = st.Theme.RowSelected
		}
		scopeLabel := "system (root/sudo)"
		if sm.UserScope {
			scopeLabel = "user (현재 사용자)"
		}
		DrawString(screen, x, y, PadDisplay("스케줄러", labelW), st.Theme.ColHeader)
		schedVal := fmt.Sprintf(" < %s > ", dashEmpty(sm.Scheduler))
		schedRect := PanelRect{X: x + labelW + 1, Y: y, W: DisplayWidth(schedVal), H: 1}
		DrawString(screen, schedRect.X, y, schedVal, schedStyle)
		hm.ScheduleButtons = append(hm.ScheduleButtons, HitRegion{Rect: schedRect, ID: 6})

		sx := schedRect.X + schedRect.W + 3
		if sx+24 < rect.X+rect.W-2 {
			DrawString(screen, sx, y, "스코프: ", st.Theme.ColHeader)
			scopeVal := fmt.Sprintf(" < %s > ", scopeLabel)
			scopeRect := PanelRect{X: sx + 8, Y: y, W: DisplayWidth(scopeVal), H: 1}
			DrawString(screen, scopeRect.X, y, scopeVal, scopeStyle)
			hm.ScheduleButtons = append(hm.ScheduleButtons, HitRegion{Rect: scopeRect, ID: 7})
		}
		y += 2
	}

	// 4) 액션 버튼 5종
	btnY := minInt(y, rect.Y+rect.H-4)
	buttons := []struct {
		id    int
		label string
	}{
		{8, " [🔌 Ping] "},
		{9, " [📨 현재보고서] "},
		{10, " [📤 Outbox] "},
		{11, " [💾 등록/갱신] "},
		{12, " [🗑️ 해제] "},
	}
	bx := x
	for _, b := range buttons {
		bw := DisplayWidth(b.label)
		if bx+bw > rect.X+rect.W-2 {
			break
		}
		bStyle := st.Theme.FilterInactive
		if sm.Field == b.id {
			bStyle = st.Theme.TabActive
		}
		DrawString(screen, bx, btnY, b.label, bStyle)
		hm.ScheduleButtons = append(hm.ScheduleButtons, HitRegion{
			Rect: PanelRect{X: bx, Y: btnY, W: bw, H: 1},
			ID:   b.id,
		})
		bx += bw + 1
	}

	// 5) 하단 실행 피드백 및 단축키 안내
	msgY := rect.Y + rect.H - 3
	if sm.StatusMsg != "" && msgY > btnY {
		ms := st.Theme.StatusOK
		if sm.StatusIsErr {
			ms = st.Theme.StatusErr
		}
		DrawString(screen, x, msgY, TruncateDisplay(sm.StatusMsg, innerW, "…"), ms)
	}
	hint := "[Tab/↑↓]이동 [←→/Space]토글·커서 [Enter/클릭]실행 [Esc]닫기"
	DrawString(screen, x, rect.Y+rect.H-2, TruncateDisplay(hint, innerW, "…"), st.Theme.Dim)
}
