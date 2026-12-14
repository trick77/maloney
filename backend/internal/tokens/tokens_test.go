package tokens

import (
	"sync"
	"testing"
)

// counter loads the vocabulary once per test binary: it is the slow part.
var counter = sync.OnceValues(New)

func newCounter(t *testing.T) *Counter {
	t.Helper()
	c, err := counter()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// Counts pinned against o200k_base. They are literals on purpose: a library
// upgrade that shifts tokenization has to fail here rather than silently
// resize every chunk.
func TestCountIsPinned(t *testing.T) {
	c := newCounter(t)
	c.Warm()

	cases := []struct {
		name string
		text string
		want int
	}{
		{"empty", "", 0},
		{"ascii", "The quick brown fox jumps over the lazy dog.", 10},
		{"diff_header", "diff --git a/internal/diff/parse.go b/internal/diff/parse.go", 17},
		{"german_umlaut", "Große Straße, außen heißt es kalt: Bär, Tür, Über, Maß.", 18},
		{"cjk", "你好世界。こんにちは世界。안녕하세요 세계.", 10},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.Count(tc.text); got != tc.want {
				t.Errorf("Count() = %d, want %d (pinned)", got, tc.want)
			}
		})
	}
}

// The codec is shared across scan goroutines, so concurrent Count must be safe.
func TestCountConcurrent(t *testing.T) {
	c := newCounter(t)
	const text = "func main() { fmt.Println(\"hi\") }"
	want := c.Count(text)

	done := make(chan int, 8)
	for range 8 {
		go func() { done <- c.Count(text) }()
	}
	for range 8 {
		if got := <-done; got != want {
			t.Errorf("concurrent Count() = %d, want %d", got, want)
		}
	}
}
