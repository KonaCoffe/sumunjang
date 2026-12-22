package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
)

// 시험 실행 파일을 보조 프로그램으로 다시 띄운다.
func TestMain(m *testing.M) {
	if os.Getenv("SUMUNJANG_TS_TEST_HELPER") != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

func writeFrame(t *testing.T, w io.Writer, payload string) {
	t.Helper()
	var hdr [5]byte
	hdr[0] = kindJSON
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(append(hdr[:], payload...)); err != nil {
		t.Fatal(err)
	}
}

// 자체 제어 서버(Headscale과 같은 자리)에 key로 등록해 보고, done이 참인 상태가 올 때까지 상태를 읽는다.
func register(t *testing.T, key string, done func(Status) bool) Status {
	t.Helper()
	control := &testcontrol.Server{RequireAuthKey: "good-key", DERPMap: &tailcfg.DERPMap{}, Logf: func(string, ...any) {}}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)

	args := []string{"--state-dir", t.TempDir(), "--hostname", "pc", "--control-url", control.HTTPTestServer.URL, "--auth-key-stdin"}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "SUMUNJANG_TS_TEST_HELPER=1")
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		timer := time.AfterFunc(10*time.Second, func() { cmd.Process.Kill() })
		cmd.Wait()
		timer.Stop()
		if strings.Contains(stderr.String(), key) {
			t.Errorf("기록에 인증 키가 남았습니다:\n%s", stderr.String())
		}
	})
	writeFrame(t, stdin, `{"cmd":"auth_key","key":"`+key+`"}`)

	states := make(chan Status)
	go func() {
		defer close(states)
		r := bufio.NewReader(stdout)
		buf := make([]byte, maxFrame)
		for {
			kind, payload, err := readFrame(r, buf)
			if err != nil {
				return
			}
			var s Status
			if kind == kindJSON && json.Unmarshal(payload, &s) == nil {
				states <- s
			}
		}
	}()
	var last Status
	limit := time.After(25 * time.Second)
	for {
		select {
		case s, ok := <-states:
			if !ok {
				t.Fatalf("보조 프로그램이 끝났습니다. 마지막 상태 %+v", last)
			}
			last = s
			if done(s) {
				go func() {
					for range states {
					}
				}()
				return s
			}
		case <-limit:
			t.Fatalf("기다린 상태가 오지 않았습니다. 마지막 상태 %+v", last)
		}
	}
}

func TestRegistersWithAuthKeyFromStdin(t *testing.T) {
	s := register(t, "good-key", func(s Status) bool { return len(s.Addresses) > 0 })
	if s.Phase != "connecting" && s.Phase != "running" {
		t.Fatalf("등록되지 않았습니다: %+v", s)
	}
}

func TestReportsRefusedAuthKey(t *testing.T) {
	s := register(t, "bad-key", func(s Status) bool { return s.Error != "" })
	if s.Phase != "needs_login" || !strings.Contains(s.Error, "invalid authkey") {
		t.Fatalf("거절 이유가 보이지 않습니다: %+v", s)
	}
}
