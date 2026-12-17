// =======================================
// @author : parkjunhong77@gmail.com
// @title : Headless CLI 실시간 회전 스피너 및 병렬 진행률 표시기
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package main

import (
	"fmt"
	"io"
	"sync"
	"time"
)

var cliSpinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// StepSpinner는 stderr TTY에서 단일 진행 줄에 회전 스피너와 경과 시간을 표시합니다.
type StepSpinner struct {
	w       io.Writer
	enabled bool
	mu      sync.Mutex
	label   string
	start   time.Time
	stopCh  chan struct{}
	doneCh  chan struct{}
	running bool
}

// NewStepSpinner는 지정 Writer로 스피너를 생성합니다.
func NewStepSpinner(w io.Writer, enabled bool) *StepSpinner {
	return &StepSpinner{w: w, enabled: enabled && w != nil}
}

// Start는 새 작업 라벨로 스피너를 시작합니다.
func (s *StepSpinner) Start(label string) {
	s.mu.Lock()
	if s.running {
		s.label = label
		s.mu.Unlock()
		return
	}
	s.label = label
	s.start = time.Now()
	if !s.enabled {
		s.mu.Unlock()
		return
	}
	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	s.running = true
	stopCh := s.stopCh
	doneCh := s.doneCh
	s.mu.Unlock()

	go func() {
		defer close(doneCh)
		idx := 0
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		for {
			s.mu.Lock()
			lbl := s.label
			elapsed := int(time.Since(s.start).Seconds())
			s.mu.Unlock()
			frame := cliSpinnerFrames[idx%len(cliSpinnerFrames)]
			if _, err := fmt.Fprintf(s.w, "\r\033[K  \033[36m%s\033[0m %s: \033[2m진행 중... (%ds)\033[0m", frame, lbl, elapsed); err != nil {
				return
			}
			idx++
			select {
			case <-stopCh:
				return
			case <-ticker.C:
			}
		}
	}()
}

// UpdateLabel은 실행 중인 스피너의 안내 문구를 갱신합니다.
func (s *StepSpinner) UpdateLabel(label string) {
	s.mu.Lock()
	s.label = label
	s.mu.Unlock()
}

// Clear는 스피너를 중지하고 현재 줄을 깨끗이 지웁니다.
func (s *StepSpinner) Clear() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	stopCh := s.stopCh
	doneCh := s.doneCh
	s.running = false
	s.mu.Unlock()

	close(stopCh)
	<-doneCh
	if s.enabled {
		if _, err := fmt.Fprint(s.w, "\r\033[K"); err != nil {
			return
		}
	}
}
