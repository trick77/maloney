package forge

import (
	"errors"
	"fmt"
	"testing"
)

func TestStatus(t *testing.T) {
	se := &StatusError{Method: "GET", Path: "/x", Status: 404, Body: "gone"}
	if got := se.Error(); got != "GET /x: HTTP 404: gone" {
		t.Errorf("message = %q", got)
	}
	bare := &StatusError{Method: "GET", Path: "/x", Status: 500}
	if got := bare.Error(); got != "GET /x: HTTP 500" {
		t.Errorf("bare message = %q", got)
	}
	if got := Status(fmt.Errorf("read: %w", se)); got != 404 {
		t.Errorf("Status(wrapped) = %d, want 404", got)
	}
	if Status(errors.New("other")) != 0 || Status(nil) != 0 {
		t.Error("Status of a non-StatusError must be 0")
	}
}
