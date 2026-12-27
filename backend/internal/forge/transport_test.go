package forge

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"
)

// statusServer answers /<status> with that status and the body "answer".
func statusServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			t.Errorf("path %q: %v", r.URL.Path, err)
			status = http.StatusTeapot
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "answer")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// recorded is a Transport for team red and the failures it reported. The
// callback runs in RoundTrip, so the slice is complete once a request is.
func recorded() (*Transport, *[]Failure) {
	var got []Failure
	tr := NewTransport(&http.Transport{}, "red")
	tr.OnFailure(func(_ context.Context, f Failure) { got = append(got, f) })
	return tr, &got
}

// roundTrip sends one request through tr and returns the status, 0 for none,
// and the body.
func roundTrip(ctx context.Context, t *testing.T, tr http.RoundTripper, method, url string) (int, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body), nil
}

func TestTransportStatuses(t *testing.T) {
	srv := statusServer(t)
	for status, want := range map[int]bool{
		500: true, 503: true, 401: true, 403: true, 429: true,
		200: false, 302: false, 400: false, 404: false, 409: false,
	} {
		tr, got := recorded()
		code, body, err := roundTrip(waittest.Context(t), t, tr, http.MethodPost, srv.URL+"/"+strconv.Itoa(status))
		if err != nil || code != status || body != "answer" {
			t.Errorf("%d: answer = %d %q, %v; want it untouched", status, code, body, err)
		}
		if !want {
			if len(*got) != 0 {
				t.Errorf("%d: failures = %+v, want none", status, *got)
			}
			continue
		}
		if len(*got) != 1 || (*got)[0] != (Failure{Team: "red", Method: http.MethodPost, Status: status}) {
			t.Errorf("%d: failures = %+v, want the one", status, *got)
		}
	}
}

// On a caller's own token a refusal is an answer; the forge's own failures
// count as ever, and so do the refusals of the account beside it.
func TestTransportForCaller(t *testing.T) {
	srv := statusServer(t)
	tr, got := recorded()
	ctx := waittest.Context(t)
	for _, status := range []int{401, 403, 429, 500} {
		code, body, err := roundTrip(ctx, t, tr.ForCaller(), http.MethodGet, srv.URL+"/"+strconv.Itoa(status))
		if err != nil || code != status || body != "answer" {
			t.Errorf("%d: answer = %d %q, %v; want it untouched", status, code, body, err)
		}
	}
	if _, _, err := roundTrip(ctx, t, tr, http.MethodGet, srv.URL+"/403"); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if _, _, err := roundTrip(ctx, t, tr.ForCaller(), http.MethodGet, srv.URL+"/200"); err == nil {
		t.Fatal("a closed server answered")
	}

	statuses := make([]int, 0, len(*got))
	for _, f := range *got {
		statuses = append(statuses, f.Status)
	}
	if !slices.Equal(statuses, []int{429, 500, 403, 0}) {
		t.Errorf("reported %v, want the caller's 429 and 500, the account's 403, the lost connection", statuses)
	}
}

func TestTransportUnreachable(t *testing.T) {
	srv := statusServer(t)
	url := srv.URL + "/200"
	srv.Close()
	tr, got := recorded()

	if _, _, err := roundTrip(waittest.Context(t), t, tr, "", url); err == nil {
		t.Fatal("a closed server answered")
	}

	if len(*got) != 1 || (*got)[0] != (Failure{Team: "red", Method: http.MethodGet}) {
		t.Errorf("failures = %+v, want one GET with status 0", *got)
	}
}

func TestTransportCancelled(t *testing.T) {
	srv := statusServer(t)
	tr, got := recorded()
	ctx, cancel := context.WithCancel(waittest.Context(t))
	cancel()

	if _, _, err := roundTrip(ctx, t, tr, http.MethodGet, srv.URL+"/500"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}

	if len(*got) != 0 {
		t.Errorf("failures = %+v, want none for a cancelled request", *got)
	}
}

func TestTransportScan(t *testing.T) {
	srv := statusServer(t)
	tr, got := recorded()

	if _, _, err := roundTrip(WithScan(waittest.Context(t), 7), t, tr, http.MethodGet, srv.URL+"/500"); err != nil {
		t.Fatal(err)
	}

	if len(*got) != 1 || (*got)[0].ScanID == nil || *(*got)[0].ScanID != 7 {
		t.Errorf("failures = %+v, want one of scan 7", *got)
	}
	if id, ok := ScanFrom(t.Context()); ok {
		t.Errorf("ScanFrom(bare ctx) = %d, want none", id)
	}
}

func TestTransportNoCallback(t *testing.T) {
	srv := statusServer(t)
	tr, got := recorded()
	tr.OnFailure(nil)
	for name, tr := range map[string]*Transport{"never set": NewTransport(&http.Transport{}, "red"), "unset": tr} {
		if code, _, err := roundTrip(waittest.Context(t), t, tr, http.MethodGet, srv.URL+"/500"); err != nil || code != 500 {
			t.Errorf("%s: answer = %d, %v; want the 500", name, code, err)
		}
	}
	if len(*got) != 0 {
		t.Errorf("failures = %+v, want none once unset", *got)
	}
}
