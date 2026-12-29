// =======================================
// @author : parkjunhong77@gmail.com
// @title : TUI [F4] 에이전트 연동 및 일일 스케줄 관리 모달 컨트롤러
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/ingest"
	"github.com/parkjunhong/secaudit/src/internal/schedule"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/ui"
)

var schedulerChoices = []string{"auto", "systemd", "cron", "launchd"}

func (a *App) scheduleMgr() *schedule.Manager {
	if a.schedMgr != nil {
		return a.schedMgr
	}
	a.schedMgr = schedule.NewManager(a.engine.Runner)
	return a.schedMgr
}

func (a *App) refreshScheduleSummary(ctx context.Context) {
	userScope := os.Geteuid() != 0
	// 시스템 스케줄이 설치되어 있으면 우선 상태를 표시
	mgr := a.scheduleMgr()
	st, err := mgr.Status(ctx, schedule.BackendAuto, false, a.agentConfigPath)
	if err != nil || (!st.Installed && userScope) {
		if ust, uErr := mgr.Status(ctx, schedule.BackendAuto, true, a.agentConfigPath); uErr == nil && (ust.Installed || !st.Installed) {
			st = ust
		}
	}
	a.state.OutboxPending = st.OutboxPending
	if st.Installed && st.Active {
		iv, ivErr := schedule.ParseInterval(st.ScheduleInterval)
		if ivErr == nil && !iv.IsDaily() {
			a.state.ScheduleBadgeText = "⏰ " + iv.Raw
		} else {
			at := st.ScheduleAt
			if at == "" {
				at = config.DefaultScheduleAt
			}
			a.state.ScheduleBadgeText = "⏰ " + at
		}
	} else if st.Installed {
		a.state.ScheduleBadgeText = "⏰ 비활성"
	} else {
		a.state.ScheduleBadgeText = ""
	}
}

func (a *App) openScheduleModal(ctx context.Context) {
	mgr := a.scheduleMgr()
	userScope := os.Geteuid() != 0
	st, err := mgr.Status(ctx, schedule.BackendAuto, false, a.agentConfigPath)
	if err != nil || (!st.Installed && userScope) {
		if ust, uErr := mgr.Status(ctx, schedule.BackendAuto, true, a.agentConfigPath); uErr == nil {
			if ust.Installed || !st.Installed {
				st = ust
			}
		}
	}
	if st.Scope == "user" {
		userScope = true
	} else if st.Installed && st.Scope == "system" {
		userScope = false
	}

	cfg, _, _ := config.LoadAgentConfig(st.AgentConfigPath, userScope)
	agentID := sysenv.CollectAgentIdentity(ctx, a.engine.Runner, a.osInfo, sysenv.IdentityOptions{
		TargetID:    cfg.TargetID,
		ToolVersion: a.versionTitle,
	})
	midShort := agentID.MachineID
	if len(midShort) > 20 {
		midShort = midShort[:20] + "…"
	}
	tagsStr := strings.Join(cfg.Tags, ",")
	sched := cfg.Scheduler
	if sched == "" {
		sched = "auto"
	}

	a.state.ScheduleModal = &ui.ScheduleModalState{
		Installed:              st.Installed,
		Active:                 st.Active,
		Backend:                string(st.Backend),
		Scope:                  st.Scope,
		NextRunAt:              st.NextRunAt,
		LastRunAt:              st.LastRunAt,
		LastResult:             st.LastResult,
		MachineIDShort:         midShort,
		AgentConfigPath:        st.AgentConfigPath,
		OutboxPending:          st.OutboxPending,
		OutboxAuthFailed:       st.OutboxAuthFailed,
		OutboxDeadLetter:       st.OutboxDeadLetter,
		Field:                  0,
		TargetID:               cfg.TargetID,
		TargetIDCursor:         len([]rune(cfg.TargetID)),
		PushURL:                cfg.PushURL,
		PushURLCursor:          len([]rune(cfg.PushURL)),
		PushKey:                "",
		PushKeyCursor:          0,
		KeyPrefix:              cfg.KeyPrefix,
		ScheduleInterval:       cfg.ScheduleInterval,
		ScheduleIntervalCursor: len([]rune(cfg.ScheduleInterval)),
		ScheduleAt:             cfg.ScheduleAt,
		ScheduleAtCursor:       len([]rune(cfg.ScheduleAt)),
		Tags:                   tagsStr,
		TagsCursor:             len([]rune(tagsStr)),
		Scheduler:              sched,
		UserScope:              userScope,
	}
	a.state.Modal = ui.ModalSchedule
	a.state.CursorBlinkOn = true
	a.blinkTicks = 0
}

func (a *App) handleScheduleModalKey(ctx context.Context, ev *tcell.EventKey) {
	sm := a.state.ScheduleModal
	if sm == nil {
		a.state.Modal = ui.ModalNone
		return
	}

	// 텍스트 입력 필드(0~5) 편집 우선 처리
	if sm.Field >= 0 && sm.Field <= 5 {
		var target *string
		var cursor *int
		switch sm.Field {
		case 0:
			target, cursor = &sm.TargetID, &sm.TargetIDCursor
		case 1:
			target, cursor = &sm.PushURL, &sm.PushURLCursor
		case 2:
			target, cursor = &sm.PushKey, &sm.PushKeyCursor
		case 3:
			target, cursor = &sm.ScheduleInterval, &sm.ScheduleIntervalCursor
		case 4:
			target, cursor = &sm.ScheduleAt, &sm.ScheduleAtCursor
		case 5:
			target, cursor = &sm.Tags, &sm.TagsCursor
		}
		if a.handleSingleLineEditKey(ev, target, cursor) {
			return
		}
	}

	switch ev.Key() {
	case tcell.KeyEscape:
		a.state.Modal = ui.ModalNone
		a.refreshScheduleSummary(ctx)
	case tcell.KeyTab, tcell.KeyDown:
		sm.Field = (sm.Field + 1) % ui.ScheduleModalFieldCount
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
	case tcell.KeyBacktab, tcell.KeyUp:
		sm.Field = (sm.Field + ui.ScheduleModalFieldCount - 1) % ui.ScheduleModalFieldCount
		a.state.CursorBlinkOn = true
		a.blinkTicks = 0
	case tcell.KeyLeft:
		if sm.Field == 6 {
			sm.Scheduler = cycleScheduler(sm.Scheduler, -1)
		} else if sm.Field == 7 {
			sm.UserScope = !sm.UserScope
		} else if sm.Field >= 8 {
			sm.Field = 8 + ((sm.Field - 8 + 4) % 5)
		}
	case tcell.KeyRight:
		if sm.Field == 6 {
			sm.Scheduler = cycleScheduler(sm.Scheduler, 1)
		} else if sm.Field == 7 {
			sm.UserScope = !sm.UserScope
		} else if sm.Field >= 8 {
			sm.Field = 8 + ((sm.Field - 8 + 1) % 5)
		}
	case tcell.KeyEnter:
		a.activateScheduleModalField(ctx, sm.Field)
	case tcell.KeyRune:
		if ev.Rune() == ' ' || ev.Rune() == '\u3000' {
			if sm.Field == 6 {
				sm.Scheduler = cycleScheduler(sm.Scheduler, 1)
			} else if sm.Field == 7 {
				sm.UserScope = !sm.UserScope
			} else if sm.Field >= 8 {
				a.activateScheduleModalField(ctx, sm.Field)
			}
		}
	}
}

func (a *App) handleScheduleModalMouse(ctx context.Context, ev *tcell.EventMouse) {
	sm := a.state.ScheduleModal
	if sm == nil || ev.Buttons()&tcell.Button1 == 0 {
		return
	}
	mx, my := ev.Position()
	for _, ti := range a.hitMap.ScheduleTextInputs {
		if ti.Rect.Contains(mx, my) {
			sm.Field = ti.ID
			a.state.CursorBlinkOn = true
			a.blinkTicks = 0
			relX := mx - ti.TextStartX
			switch ti.ID {
			case 0:
				sm.TargetIDCursor = ui.CursorIndexFromClickX(sm.TargetID, ti.ViewStartRune, relX)
			case 1:
				sm.PushURLCursor = ui.CursorIndexFromClickX(sm.PushURL, ti.ViewStartRune, relX)
			case 2:
				masked := strings.Repeat("•", len([]rune(sm.PushKey)))
				sm.PushKeyCursor = ui.CursorIndexFromClickX(masked, ti.ViewStartRune, relX)
			case 3:
				sm.ScheduleIntervalCursor = ui.CursorIndexFromClickX(sm.ScheduleInterval, ti.ViewStartRune, relX)
			case 4:
				sm.ScheduleAtCursor = ui.CursorIndexFromClickX(sm.ScheduleAt, ti.ViewStartRune, relX)
			case 5:
				sm.TagsCursor = ui.CursorIndexFromClickX(sm.Tags, ti.ViewStartRune, relX)
			}
			return
		}
	}
	for _, btn := range a.hitMap.ScheduleButtons {
		if btn.Rect.Contains(mx, my) {
			sm.Field = btn.ID
			switch btn.ID {
			case 6:
				sm.Scheduler = cycleScheduler(sm.Scheduler, 1)
			case 7:
				sm.UserScope = !sm.UserScope
			default:
				a.activateScheduleModalField(ctx, btn.ID)
			}
			return
		}
	}
}

func (a *App) activateScheduleModalField(ctx context.Context, field int) {
	sm := a.state.ScheduleModal
	if sm == nil {
		return
	}
	switch field {
	case 6:
		sm.Scheduler = cycleScheduler(sm.Scheduler, 1)
	case 7:
		sm.UserScope = !sm.UserScope
	case 8:
		a.startSchedulePingAsync(ctx)
	case 9:
		a.startSchedulePushCurrentAsync(ctx)
	case 10:
		a.startScheduleFlushAsync(ctx)
	case 11:
		a.applyScheduleFromModal(ctx)
	case 12:
		a.removeScheduleFromModal(ctx)
	default:
		// 입력 필드에서 Enter 누르면 다음 항목으로 이동
		sm.Field = (sm.Field + 1) % ui.ScheduleModalFieldCount
	}
}

func (a *App) resolveModalPushKey(sm *ui.ScheduleModalState) (string, config.AgentConfig, error) {
	cfg, _, err := config.LoadAgentConfig(sm.AgentConfigPath, sm.UserScope)
	if err != nil {
		return "", cfg, err
	}
	cfg.TargetID = strings.TrimSpace(sm.TargetID)
	cfg.PushURL = strings.TrimSpace(sm.PushURL)
	cfg.ScheduleInterval = strings.ToLower(strings.TrimSpace(sm.ScheduleInterval))
	cfg.ScheduleAt = strings.TrimSpace(sm.ScheduleAt)
	cfg.Scheduler = sm.Scheduler
	cfg.Tags = splitModalTags(sm.Tags)
	cfg.Normalize(sm.UserScope)

	rawKey, kErr := config.ResolvePushKey(sm.PushKey, "", cfg)
	if kErr != nil {
		return "", cfg, kErr
	}
	return rawKey, cfg, nil
}

func (a *App) startSchedulePingAsync(ctx context.Context) {
	sm := a.state.ScheduleModal
	if sm == nil || a.state.Busy {
		return
	}
	rawKey, cfg, err := a.resolveModalPushKey(sm)
	if err != nil {
		sm.StatusMsg = "키 해석 실패: " + err.Error()
		sm.StatusIsErr = true
		return
	}
	client, err := ingest.NewClient(ingest.ClientConfig{
		PushURL:     cfg.PushURL,
		TargetID:    cfg.TargetID,
		AgentKey:    rawKey,
		CACertPath:  cfg.CACertPath,
		ToolVersion: a.versionTitle,
	})
	if err != nil {
		sm.StatusMsg = "연결 설정 오류: " + err.Error()
		sm.StatusIsErr = true
		return
	}

	a.state.Busy = true
	a.state.BusyMessage = "rec-api Ping 테스트 중..."
	sm.StatusMsg = "rec-api 연결 테스트(Ping) 진행 중..."
	sm.StatusIsErr = false

	go func() {
		resp, pErr := client.Ping(ctx)
		msg := asyncResultMsg{kind: "schedule_ping", err: pErr}
		if pErr == nil && resp != nil {
			msg.clText = fmt.Sprintf("✓ 연결 성공: %s (target=%s, status=%s, key=%s)", resp.TargetName, resp.TargetID, resp.Status, resp.KeyID)
		}
		select {
		case a.asyncCh <- msg:
		case <-ctx.Done():
		}
	}()
}

func (a *App) startSchedulePushCurrentAsync(ctx context.Context) {
	sm := a.state.ScheduleModal
	if sm == nil || a.state.Busy {
		return
	}
	if a.state.Report == nil {
		sm.StatusMsg = "전송할 현재 보고서가 없습니다. 먼저 감사를 실행하거나 이력을 여세요."
		sm.StatusIsErr = true
		return
	}
	rawKey, cfg, err := a.resolveModalPushKey(sm)
	if err != nil {
		sm.StatusMsg = "키 해석 실패: " + err.Error()
		sm.StatusIsErr = true
		return
	}
	client, err := ingest.NewClient(ingest.ClientConfig{
		PushURL:     cfg.PushURL,
		TargetID:    cfg.TargetID,
		AgentKey:    rawKey,
		CACertPath:  cfg.CACertPath,
		ToolVersion: a.versionTitle,
	})
	if err != nil {
		sm.StatusMsg = "전송 설정 오류: " + err.Error()
		sm.StatusIsErr = true
		return
	}

	rep := a.state.Report
	ob := ingest.NewOutbox(cfg.OutboxDir, cfg.OutboxRetentionDays, cfg.OutboxMaxItems)
	a.state.Busy = true
	a.state.BusyMessage = "현재 보고서 rec-api 전송 중..."
	sm.StatusMsg = fmt.Sprintf("보고서(%s) rec-api 전송 중...", rep.Metadata.ReportID)
	sm.StatusIsErr = false

	go func() {
		if _, eErr := ob.Enqueue(rep); eErr != nil {
			select {
			case a.asyncCh <- asyncResultMsg{kind: "schedule_push_current", err: eErr}:
			case <-ctx.Done():
			}
			return
		}
		res, fErr := ob.Flush(ctx, client, nil)
		msg := asyncResultMsg{
			kind: "schedule_push_current",
			err:  fErr,
			clText: fmt.Sprintf("현재 보고서 전송 완료 (전송=%d, 중복=%d, 잔여=%d)",
				res.Sent, res.Duplicates, res.Pending),
		}
		select {
		case a.asyncCh <- msg:
		case <-ctx.Done():
		}
	}()
}

func (a *App) startScheduleFlushAsync(ctx context.Context) {
	sm := a.state.ScheduleModal
	if sm == nil || a.state.Busy {
		return
	}
	rawKey, cfg, err := a.resolveModalPushKey(sm)
	if err != nil {
		sm.StatusMsg = "키 해석 실패: " + err.Error()
		sm.StatusIsErr = true
		return
	}
	ob := ingest.NewOutbox(cfg.OutboxDir, cfg.OutboxRetentionDays, cfg.OutboxMaxItems)
	st, _ := ob.Stats()
	if st.Pending == 0 {
		sm.StatusMsg = "전송할 Outbox 대기 보고서가 없습니다."
		sm.StatusIsErr = false
		return
	}
	client, err := ingest.NewClient(ingest.ClientConfig{
		PushURL:     cfg.PushURL,
		TargetID:    cfg.TargetID,
		AgentKey:    rawKey,
		CACertPath:  cfg.CACertPath,
		ToolVersion: a.versionTitle,
	})
	if err != nil {
		sm.StatusMsg = "전송 설정 오류: " + err.Error()
		sm.StatusIsErr = true
		return
	}

	a.state.Busy = true
	a.state.BusyMessage = "Outbox 미전송 보고서 전송 중..."
	sm.StatusMsg = fmt.Sprintf("Outbox %d건 전송 중...", st.Pending)
	sm.StatusIsErr = false

	go func() {
		res, fErr := ob.Flush(ctx, client, nil)
		msg := asyncResultMsg{
			kind: "schedule_flush",
			err:  fErr,
			clText: fmt.Sprintf("Outbox 전송 완료 (전송=%d, 중복=%d, 격리=%d, 잔여=%d)",
				res.Sent, res.Duplicates, res.DeadLettered, res.Pending),
		}
		select {
		case a.asyncCh <- msg:
		case <-ctx.Done():
		}
	}()
}

func (a *App) applyScheduleFromModal(ctx context.Context) {
	sm := a.state.ScheduleModal
	if sm == nil {
		return
	}
	iv, err := schedule.ParseInterval(sm.ScheduleInterval)
	if err != nil {
		sm.StatusMsg = err.Error()
		sm.StatusIsErr = true
		return
	}
	sm.ScheduleInterval = iv.Raw
	if _, _, err := schedule.ParseTimeHHMM(sm.ScheduleAt); err != nil {
		sm.StatusMsg = err.Error()
		sm.StatusIsErr = true
		return
	}
	if strings.TrimSpace(sm.PushURL) != "" {
		if _, _, _, err := ingest.ResolveEndpoints(sm.PushURL); err != nil {
			sm.StatusMsg = err.Error()
			sm.StatusIsErr = true
			return
		}
	}
	backend, err := schedule.ParseBackend(sm.Scheduler)
	if err != nil {
		sm.StatusMsg = err.Error()
		sm.StatusIsErr = true
		return
	}

	// 비루트 사용자가 시스템 스코프 등록 시: sudo 명령어를 클립보드/복사 모달로 즉시 제공
	if !sm.UserScope && os.Geteuid() != 0 {
		keyPlaceholder := sm.PushKey
		if keyPlaceholder == "" {
			keyPlaceholder = "<YOUR_AGENT_KEY>"
		}
		cmd := schedule.FormatSetupCommand(
			strings.TrimSpace(sm.TargetID),
			strings.TrimSpace(sm.PushURL),
			keyPlaceholder,
			iv.Raw,
			strings.TrimSpace(sm.ScheduleAt),
			config.DefaultRandomDelayMin,
			backend,
			false,
			splitModalTags(sm.Tags),
		)
		sm.StatusMsg = "root 권한 필요 — sudo 등록 명령 복사 완료 (또는 스코프를 user로 변경)"
		sm.StatusIsErr = false
		a.copyText("스케줄 등록 명령(sudo)", cmd)
		return
	}

	writePath, isSystem := config.ResolveAgentConfigPathForWrite(a.agentConfigPath, sm.UserScope)
	rawKey, cfg, err := a.resolveModalPushKey(sm)
	if err != nil {
		sm.StatusMsg = "설정 확인 실패: " + err.Error()
		sm.StatusIsErr = true
		return
	}
	if rawKey != "" {
		keyPath := cfg.KeyFile
		if keyPath == "" {
			keyPath = filepath.Join(filepath.Dir(writePath), "agent.key")
		}
		if err := config.SaveAgentKey(keyPath, rawKey); err != nil {
			sm.StatusMsg = "키 저장 실패: " + err.Error()
			sm.StatusIsErr = true
			return
		}
		cfg.KeyFile = keyPath
		cfg.KeyPrefix = config.ExtractKeyPrefix(rawKey)
		sm.KeyPrefix = cfg.KeyPrefix
		sm.PushKey = ""
		sm.PushKeyCursor = 0
	}
	if err := config.SaveAgentConfig(writePath, cfg, isSystem); err != nil {
		sm.StatusMsg = "설정 저장 실패: " + err.Error()
		sm.StatusIsErr = true
		return
	}

	st, sErr := a.scheduleMgr().Setup(ctx, schedule.Spec{
		Backend:         backend,
		UserScope:       sm.UserScope,
		Interval:        cfg.ScheduleInterval,
		At:              cfg.ScheduleAt,
		RandomDelayMin:  cfg.RandomDelayMin,
		AgentConfigPath: writePath,
		TargetID:        cfg.TargetID,
		Offline:         cfg.Offline,
	})
	if sErr != nil {
		sm.StatusMsg = "스케줄 등록 실패: " + sErr.Error()
		sm.StatusIsErr = true
		return
	}
	sm.Installed = st.Installed
	sm.Active = st.Active
	sm.Backend = string(st.Backend)
	sm.Scope = st.Scope
	sm.NextRunAt = st.NextRunAt
	sm.AgentConfigPath = writePath
	sm.StatusMsg = fmt.Sprintf("✓ 스케줄 등록 완료 (%s/%s, 주기 %s)", st.Backend, st.Scope, cfg.ScheduleInterval)
	sm.StatusIsErr = false
	a.refreshScheduleSummary(ctx)
	a.setToast(sm.StatusMsg, false)
}

func (a *App) removeScheduleFromModal(ctx context.Context) {
	sm := a.state.ScheduleModal
	if sm == nil {
		return
	}
	if !sm.UserScope && os.Geteuid() != 0 {
		cmd := "sudo secaudit --remove-schedule"
		sm.StatusMsg = "root 권한 필요 — sudo 제거 명령을 복사했습니다."
		sm.StatusIsErr = false
		a.copyText("스케줄 제거 명령(sudo)", cmd)
		return
	}
	backend, _ := schedule.ParseBackend(sm.Scheduler)
	removed, err := a.scheduleMgr().Remove(ctx, backend, sm.UserScope)
	if err != nil {
		sm.StatusMsg = "스케줄 제거 실패: " + err.Error()
		sm.StatusIsErr = true
		return
	}
	sm.Installed = false
	sm.Active = false
	sm.NextRunAt = ""
	if len(removed) == 0 {
		sm.StatusMsg = "제거할 등록된 스케줄이 없습니다."
	} else {
		sm.StatusMsg = fmt.Sprintf("✓ 스케줄 제거 완료 (%d개 항목)", len(removed))
	}
	sm.StatusIsErr = false
	a.refreshScheduleSummary(ctx)
	a.setToast(sm.StatusMsg, false)
}

func cycleScheduler(cur string, dir int) string {
	idx := 0
	for i, c := range schedulerChoices {
		if c == cur {
			idx = i
			break
		}
	}
	return schedulerChoices[(idx+dir+len(schedulerChoices))%len(schedulerChoices)]
}

func splitModalTags(raw string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		if t := strings.TrimSpace(tok); t != "" {
			out = append(out, t)
		}
	}
	return out
}
