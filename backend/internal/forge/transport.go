package forge

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"sync/atomic"
)

// Failure is one failed API request: no response at all (Status 0), or one
// that says the forge or the credential failed (401, 403, 429, 5xx). ScanID is
// nil outside a scan (WithScan). No path and no body: they name repos, users
// and code.
type Failure struct {
	Team   string
	ScanID *int64
	Method string
	Status int
}

// FailureFunc is told every Failure, with the request's context, before the
// caller sees the answer. Requests run at the same time call it at the same
// time.
type FailureFunc func(ctx context.Context, f Failure)

type scanKey struct{}

// WithScan marks the requests made under ctx as the scan's.
func WithScan(ctx context.Context, scanID int64) context.Context {
	return context.WithValue(ctx, scanKey{}, scanID)
}

// ScanFrom is the scan ctx is marked with (WithScan); false for none.
func ScanFrom(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(scanKey{}).(int64)
	return id, ok
}

// Transport reports one team's failed requests on their way through base.
type Transport struct {
	base      http.RoundTripper
	team      string
	onFailure atomic.Pointer[FailureFunc]
}

// NewTransport wraps base for team; nothing is reported before OnFailure.
func NewTransport(base http.RoundTripper, team string) *Transport {
	return &Transport{base: base, team: team}
}

// OnFailure sets who is told of the failures, nil for nobody. Safe while
// requests run.
func (t *Transport) OnFailure(fn FailureFunc) {
	if fn == nil {
		t.onFailure.Store(nil)
		return
	}
	t.onFailure.Store(&fn)
}

// RoundTrip hands base's answer through untouched, its body unread.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.roundTrip(req, false)
}

// ForCaller is t for requests on a caller's own token (Admin). Their 401 and
// 403 are no Failure: they answer what that caller may do.
func (t *Transport) ForCaller() http.RoundTripper { return callerTransport{t} }

type callerTransport struct{ t *Transport }

func (c callerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return c.t.roundTrip(req, true)
}

func (t *Transport) roundTrip(req *http.Request, caller bool) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	fn := t.onFailure.Load()
	if fn == nil {
		return resp, err
	}
	ctx := req.Context()
	status := 0
	switch {
	case err == nil:
		status = resp.StatusCode
		if !failed(status) || caller && (status == http.StatusUnauthorized || status == http.StatusForbidden) {
			return resp, nil
		}
	case errors.Is(ctx.Err(), context.Canceled):
		// A shutdown or a caller that left, not the forge.
		return resp, err
	}
	// "" is GET to net/http.
	f := Failure{Team: t.team, Method: cmp.Or(req.Method, http.MethodGet), Status: status}
	if id, ok := ScanFrom(ctx); ok {
		f.ScanID = &id
	}
	(*fn)(ctx, f)
	return resp, err
}

// failed reports a status that is the forge's or the credential's fault. A
// 404 is an answer: callers read it as gone.
func failed(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return true
	}
	return status >= http.StatusInternalServerError
}
