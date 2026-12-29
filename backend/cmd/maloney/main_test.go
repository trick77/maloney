package main

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/config"
)

const adminToken = "admin-token-0123456789abcdefghij" //nolint:gosec // G101: a made-up value

const teamsYAML = `teams:
  - slug: payments
    projects: [{key: PAY}]
    bitbucket: {url: https://bitbucket.example.com, token_env: BB_TOKEN, username: maloney}
    webhook_secret_env: HOOK_SECRET
    model: mimo-v2.6-pro
`

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func lookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// serve boots against a fresh data dir, answers readiness, and returns nil
// once its context ends.
func TestServe(t *testing.T) {
	dir := t.TempDir()
	teams := filepath.Join(dir, "teams.yaml")
	if err := os.WriteFile(teams, []byte(teamsYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	env := map[string]string{
		config.EnvAddr:        addr,
		config.EnvAdminToken:  adminToken,
		config.EnvDataDir:     filepath.Join(dir, "data"),
		config.EnvTeamsConfig: teams,
		"BB_TOKEN":            "t",
		"HOOK_SECRET":         "s",
	}
	ctx, cancel := context.WithCancel(waittest.Context(t))
	done := make(chan error, 1)
	go func() { done <- serve(ctx, lookup(env)) }()

	getenv := func(k string) string { return env[k] }
	// Watching done too: a port another process took between freeAddr and the
	// bind fails here at once, with serve's error, not as a hung wait.
	var exited bool
	var early error
	waittest.For(t, "readiness or serve's exit", func() bool {
		select {
		case early = <-done:
			exited = true
			return true
		default:
		}
		return healthcheck(getenv) == 0
	})
	if exited {
		t.Fatalf("serve returned before ready: %v", early)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", config.DBFile)); err != nil {
		t.Errorf("database file: %v", err)
	}
	cancel()
	if err := waittest.Recv(t, "serve to return", done); err != nil {
		t.Errorf("serve = %v, want nil", err)
	}
}

// A taken port is a failed start: serve returns the error, no line claims the
// service came up.
func TestServePortTakenLogsNoStart(t *testing.T) {
	dir := t.TempDir()
	teams := filepath.Join(dir, "teams.yaml")
	if err := os.WriteFile(teams, []byte(teamsYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	f, err := os.Create(filepath.Join(dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	stderr, logger := os.Stderr, slog.Default()
	os.Stderr = f
	defer func() {
		os.Stderr = stderr
		slog.SetDefault(logger)
	}()

	err = serve(waittest.Context(t), lookup(map[string]string{
		config.EnvAddr:        ln.Addr().String(),
		config.EnvAdminToken:  adminToken,
		config.EnvDataDir:     filepath.Join(dir, "data"),
		config.EnvTeamsConfig: teams,
		"BB_TOKEN":            "t",
		"HOOK_SECRET":         "s",
	}))
	if err == nil {
		t.Error("serve on a taken port = nil")
	}
	out, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	// "starting" proves the log is captured.
	if !bytes.Contains(out, []byte(`"starting"`)) || bytes.Contains(out, []byte(`"started"`)) {
		t.Errorf("want starting and no started, got %s", out)
	}
}

func TestServeConfigError(t *testing.T) {
	err := serve(t.Context(), lookup(map[string]string{config.EnvScanMaxCalls: "0"}))
	if err == nil || !strings.Contains(err.Error(), config.EnvScanMaxCalls) {
		t.Errorf("serve = %v", err)
	}
}

func TestDispatch(t *testing.T) {
	for _, tc := range []struct {
		args        []string
		code        int
		out, stderr string
	}{
		{[]string{"version"}, 0, "dev", ""},
		{[]string{"help"}, 0, "", "usage"},
		{[]string{"nope"}, 2, "", `unknown command "nope"`},
	} {
		var out, errOut bytes.Buffer
		if code := dispatch(tc.args, &out, &errOut); code != tc.code {
			t.Errorf("%v: code %d, want %d", tc.args, code, tc.code)
		}
		if !strings.Contains(out.String(), tc.out) || !strings.Contains(errOut.String(), tc.stderr) {
			t.Errorf("%v: stdout %q stderr %q", tc.args, out.String(), errOut.String())
		}
	}
}

func TestHealthcheckFailsWhenNothingListens(t *testing.T) {
	// Port 1 on loopback: reserved and never served.
	if healthcheck(func(string) string { return "127.0.0.1:1" }) == 0 {
		t.Error("healthcheck passed with nothing listening")
	}
}
