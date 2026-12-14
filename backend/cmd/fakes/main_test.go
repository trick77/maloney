package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

func TestRun(t *testing.T) {
	gittest.Bin(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	ctx, cancel := context.WithCancel(waittest.Context(t))
	done := make(chan error, 1)
	var logs bytes.Buffer
	go func() {
		done <- run(ctx, []string{"-addr", addr, "-dir", filepath.Join(t.TempDir(), "d")}, &logs)
	}()
	url := "http://" + addr + "/rest/api/1.0/projects/" + fakes.SeedProject
	// No keep-alive: a connection left open with an unread body is not idle,
	// and the server's shutdown would wait out its whole grace period on it.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	waittest.For(t, "the fake to answer or run to return", func() bool {
		if len(done) > 0 {
			return true
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		req.Header.Set("Authorization", "Bearer "+fakes.BotToken)
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	if len(done) > 0 {
		t.Fatalf("run returned early: %v", <-done)
	}
	if err := run(ctx, []string{"-healthcheck", "-addr", addr}, &logs); err != nil {
		t.Errorf("healthcheck on the running fake = %v", err)
	}
	cancel()
	if err := waittest.Recv(t, "run to return", done); err != nil {
		t.Errorf("run = %v", err)
	}
}

func TestRunBadFlag(t *testing.T) {
	var out bytes.Buffer
	if err := run(t.Context(), []string{"-nope"}, &out); err == nil {
		t.Error("unknown flag accepted")
	}
	// Nothing listens on port 1.
	if err := run(t.Context(), []string{"-healthcheck", "-addr", "127.0.0.1:1"}, &out); err == nil {
		t.Error("healthcheck with nothing listening = nil")
	}
}
