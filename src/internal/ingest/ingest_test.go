// =======================================
// @author : parkjunhong77@gmail.com
// @title : Mock rec-api HTTP 서버 기반 전송 클라이언트 및 Outbox 스풀 통합 테스트
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package ingest

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func sampleReport(id string) *audit.AuditReport {
	rep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:      id,
			SchemaVersion: audit.SchemaVersion,
			ToolVersion:   "v1.4.0-test",
			ScannedAt:     time.Now().UTC(),
			Hostname:      "prod-web-01",
			OSInfo:        sysenv.OSInfo{OSType: "rhel", DistroID: "rocky", PkgMgr: "rpm", OSDesc: "Rocky Linux 10.3"},
			Mode:          "online",
			ScanType:      "daily_full",
			Agent: &sysenv.AgentIdentity{
				TargetID:     "tgt_01J8K9M2N3P4Q5R6S7T8",
				MachineID:    sysenv.HashMachineID("test-machine-uuid"),
				Hostname:     "prod-web-01",
				OSID:         "rocky",
				OSDesc:       "Rocky Linux 10.3",
				Arch:         "amd64",
				Kernel:       "6.12.0",
				ToolVersion:  "v1.4.0-test",
				ScheduleMode: "daily_systemd",
			},
		},
		Findings: []audit.Finding{},
	}
	if err := rep.SealIntegrity(); err != nil {
		panic(err)
	}
	return rep
}

func TestResolveEndpoints(t *testing.T) {
	cases := []struct {
		in      string
		reports string
		ping    string
		hb      string
	}{
		{
			"https://sec-api.example.com/api/v1/ingest/reports",
			"https://sec-api.example.com/api/v1/ingest/reports",
			"https://sec-api.example.com/api/v1/ingest/ping",
			"https://sec-api.example.com/api/v1/ingest/heartbeat",
		},
		{
			"https://sec-api.example.com",
			"https://sec-api.example.com/api/v1/ingest/reports",
			"https://sec-api.example.com/api/v1/ingest/ping",
			"https://sec-api.example.com/api/v1/ingest/heartbeat",
		},
		{
			"https://sec-api.example.com/prefix/api/v1/ingest/",
			"https://sec-api.example.com/prefix/api/v1/ingest/reports",
			"https://sec-api.example.com/prefix/api/v1/ingest/ping",
			"https://sec-api.example.com/prefix/api/v1/ingest/heartbeat",
		},
	}
	for _, tc := range cases {
		r, p, h, err := ResolveEndpoints(tc.in)
		if err != nil {
			t.Fatalf("ResolveEndpoints(%s) err=%v", tc.in, err)
		}
		if r != tc.reports || p != tc.ping || h != tc.hb {
			t.Fatalf("ResolveEndpoints(%s) = (%s, %s, %s)", tc.in, r, p, h)
		}
	}
}

func TestClient_SendReportGzipIntegrityPingAndHeartbeat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Target-ID") != "tgt_01J8K9M2N3P4Q5R6S7T8" || r.Header.Get("X-Agent-Key") != "sa_live_testsecret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"INVALID_AGENT_KEY","message":"invalid key"}}`))
			return
		}
		switch r.URL.Path {
		case "/api/v1/ingest/reports":
			if r.Header.Get("Content-Encoding") != "gzip" {
				t.Errorf("expected gzip encoding, got %q", r.Header.Get("Content-Encoding"))
			}
			if r.Header.Get("X-Idempotency-Key") != "20261228-030411-prod-web-01" {
				t.Errorf("unexpected idempotency key: %q", r.Header.Get("X-Idempotency-Key"))
			}
			gzr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer func() { _ = gzr.Close() }()
			raw, _ := io.ReadAll(gzr)
			var rep audit.AuditReport
			if err := json.Unmarshal(raw, &rep); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			ok, err := rep.VerifyIntegrity()
			if err != nil || !ok {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"error":{"code":"INTEGRITY_MISMATCH","message":"sha256 mismatch"}}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"report_id":"20261228-030411-prod-web-01","target_id":"tgt_01J8K9M2N3P4Q5R6S7T8","verified_sha256":true,"duplicate":false,"warnings":["MACHINE_ID_CHANGED"]}}`))
		case "/api/v1/ingest/ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"target_id":"tgt_01J8K9M2N3P4Q5R6S7T8","target_name":"prod-web-01","key_id":"key_123","status":"active"}}`))
		case "/api/v1/ingest/heartbeat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"status":"ok","server_time":"2026-12-28T03:05:00Z"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		PushURL:        srv.URL + "/api/v1/ingest/reports",
		TargetID:       "tgt_01J8K9M2N3P4Q5R6S7T8",
		AgentKey:       "sa_live_testsecret",
		ToolVersion:    "v1.4.0-test",
		RetryBaseDelay: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	pingResp, err := client.Ping(context.Background())
	if err != nil || pingResp.TargetName != "prod-web-01" || pingResp.Status != "active" {
		t.Fatalf("Ping failed: resp=%+v err=%v", pingResp, err)
	}

	ingResp, err := client.SendReport(context.Background(), sampleReport("20261228-030411-prod-web-01"))
	if err != nil || !ingResp.VerifiedSHA256 || len(ingResp.Warnings) != 1 {
		t.Fatalf("SendReport failed: resp=%+v err=%v", ingResp, err)
	}

	hbResp, err := client.SendHeartbeat(context.Background(), HeartbeatRequest{
		MachineID:     sysenv.HashMachineID("test-machine-uuid"),
		Hostname:      "prod-web-01",
		ToolVersion:   "v1.4.0-test",
		OutboxPending: 0,
	})
	if err != nil || hbResp.Status != "ok" {
		t.Fatalf("SendHeartbeat failed: resp=%+v err=%v", hbResp, err)
	}
}

func TestOutbox_RetryRecoveryDuplicateAuthAndDeadLetter(t *testing.T) {
	var mode atomic.Int32
	// 0: 500 장애 → 1: 정상(201) → 2: 409 중복 → 3: 401 인증실패 → 4: 422 무결성오류
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL_ERROR","message":"db down"}}`))
		case 1:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"report_id":"` + r.Header.Get("X-Idempotency-Key") + `","verified_sha256":true,"duplicate":false}}`))
		case 2:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":{"code":"DUPLICATE_REPORT","message":"already exists"}}`))
		case 3:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"INVALID_AGENT_KEY","message":"revoked"}}`))
		case 4:
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":{"code":"INTEGRITY_MISMATCH","message":"bad hash"}}`))
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		PushURL:        srv.URL + "/api/v1/ingest/reports",
		TargetID:       "tgt_01",
		AgentKey:       "sa_live_key",
		MaxRetries:     1,
		RetryBaseDelay: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ob := NewOutbox(t.TempDir(), 30, 10)
	if _, err := ob.Enqueue(sampleReport("rep-001")); err != nil {
		t.Fatalf("Enqueue rep-001: %v", err)
	}

	// 1) 서버 500 장애 시 스풀 보존
	mode.Store(0)
	res, err := ob.Flush(context.Background(), client, nil)
	if !errors.Is(err, ErrRetryable) || res.Pending != 1 {
		t.Fatalf("expected retryable error with 1 pending, res=%+v err=%v", res, err)
	}

	// 2) 서버 복구 시 정상 전송 후 스풀 비워짐
	mode.Store(1)
	res, err = ob.Flush(context.Background(), client, nil)
	if err != nil || res.Sent != 1 || res.Pending != 0 {
		t.Fatalf("expected flush recovery success, res=%+v err=%v", res, err)
	}

	// 3) 409 중복 응답도 안전 제거
	_, _ = ob.Enqueue(sampleReport("rep-002"))
	mode.Store(2)
	res, err = ob.Flush(context.Background(), client, nil)
	if err != nil || res.Duplicates != 1 || res.Pending != 0 {
		t.Fatalf("expected 409 duplicate cleared, res=%+v err=%v", res, err)
	}

	// 4) 401 인증 실패 시 스풀 유지 + auth_failed 상태 기록
	_, _ = ob.Enqueue(sampleReport("rep-003"))
	mode.Store(3)
	res, err = ob.Flush(context.Background(), client, nil)
	if !errors.Is(err, ErrUnauthorized) || !res.AuthFailed || res.Pending != 1 {
		t.Fatalf("expected auth_failed preserved, res=%+v err=%v", res, err)
	}
	st, _ := ob.Stats()
	if st.Pending != 1 || st.AuthFailed != 1 {
		t.Fatalf("unexpected stats after 401: %+v", st)
	}

	// 5) 422 무결성 오류 시 dead-letter로 격리하여 큐 막힘 해소
	mode.Store(4)
	res, err = ob.Flush(context.Background(), client, nil)
	if err != nil || res.DeadLettered != 1 || res.Pending != 0 {
		t.Fatalf("expected dead-letter isolation, res=%+v err=%v", res, err)
	}
	st, _ = ob.Stats()
	if st.Pending != 0 || st.DeadLetter != 1 {
		t.Fatalf("unexpected stats after dead-letter: %+v", st)
	}
}
