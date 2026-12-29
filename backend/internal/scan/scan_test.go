package scan

import (
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/toolkit/llmwire/llmwiretest"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/prompts"
)

func scanClient(t *testing.T, reply string) (*llm.Client, *llmwiretest.Server) {
	t.Helper()
	srv := llmwiretest.NewServer(t)
	srv.SetReply(reply)
	c, err := llm.New(llm.Options{Model: llmwiretest.ChatModel, ReasoningEffort: llmwiretest.DeepSent,
		Registry: llmwiretest.Registry(), Env: srv.Lookup, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return c, srv
}

func scanFindingJSON(i int) string {
	return fmt.Sprintf(`{"file":"a.go","line":%d,"end_line":%d,"category":"injection","headline":"h%d",`+
		`"explanation":"e","attack":"a","evidence":["x"]}`, i, i, i)
}

func TestScanCall(t *testing.T) {
	t.Run("strict schema, parsed findings", func(t *testing.T) {
		c, srv := scanClient(t, `{"findings":[{"file":"a.go","line":3,"end_line":4,"category":"ssrf",`+
			`"headline":" Fetches any URL ","explanation":"e","attack":"a","evidence":["http.Get(u)"]}]}`)
		got := Scan(t.Context(), c, Request{Prompt: "PROMPT"})
		if got.Outcome != llm.OutcomeOK || len(got.Findings) != 1 || got.Err != nil {
			t.Fatalf("got %+v", got)
		}
		want := Finding{File: "a.go", Line: 3, EndLine: 4, Category: "ssrf", Headline: "Fetches any URL",
			Explanation: "e", Attack: "a", Evidence: []string{"http.Get(u)"}}
		if fmt.Sprint(got.Findings[0]) != fmt.Sprint(want) {
			t.Errorf("finding = %+v, want %+v", got.Findings[0], want)
		}
		if !got.Cost.Answered || got.Cost.Profile != llmwiretest.ChatModel {
			t.Errorf("cost = %+v", got.Cost)
		}
		last := srv.Last()
		msgs, _ := last.Body["messages"].([]any)
		sys, _ := msgs[0].(map[string]any)
		user, _ := msgs[1].(map[string]any)
		if sys["role"] != "system" || sys["content"] != SystemMessage || user["content"] != "PROMPT" {
			t.Errorf("messages = %v", msgs)
		}
		rf, _ := last.Body["response_format"].(map[string]any)
		js, _ := rf["json_schema"].(map[string]any)
		if js["name"] != SchemaName || js["strict"] != true {
			t.Errorf("response_format = %v", rf)
		}
		if last.Model() != llmwiretest.ChatModel || last.Reasoning() != llmwiretest.DeepSent {
			t.Errorf("model %q reasoning %q", last.Model(), last.Reasoning())
		}
		// The schema carries the category enum and the cap, and no severity.
		schema := fmt.Sprint(js["schema"])
		if strings.Contains(schema, "severity") || !strings.Contains(schema, "unsafe_deserialization") ||
			!strings.Contains(schema, "maxItems:20") {
			t.Errorf("schema = %s", schema)
		}
	})

	t.Run("unparseable", func(t *testing.T) {
		for name, body := range map[string]string{
			"garbled":  "not json",
			"empty":    "",
			"cut":      `{"findings":[{"file":"a.go","line":3,"end_line":4,"category":"ss`,
			"no array": `{"other":[]}`,
			"null":     `{"findings":null}`,
		} {
			c, _ := scanClient(t, body)
			got := Scan(t.Context(), c, Request{Prompt: "p"})
			if got.Outcome != llm.OutcomeUnparseable || got.Findings != nil || !got.Cost.Answered {
				t.Errorf("%s: got %+v, want unparseable with its cost", name, got)
			}
		}
	})

	t.Run("empty findings is a clean chunk, fenced or not", func(t *testing.T) {
		for _, body := range []string{"```json\n{\"findings\":[]}\n```", `Here: {"findings":[]}`} {
			c, _ := scanClient(t, body)
			got := Scan(t.Context(), c, Request{Prompt: "p"})
			if got.Outcome != llm.OutcomeOK || got.Findings == nil || len(got.Findings) != 0 {
				t.Errorf("%q: got %+v", body, got)
			}
		}
	})

	t.Run("cap at 20", func(t *testing.T) {
		var items []string
		for i := 1; i <= MaxFindings+3; i++ {
			items = append(items, scanFindingJSON(i))
		}
		c, _ := scanClient(t, `{"findings":[`+strings.Join(items, ",")+`]}`)
		got := Scan(t.Context(), c, Request{Prompt: "p"})
		if len(got.Findings) != MaxFindings || got.Findings[0].Line != 1 || got.Findings[MaxFindings-1].Line != MaxFindings {
			t.Errorf("kept %d findings, want the first %d", len(got.Findings), MaxFindings)
		}
	})

	t.Run("failed call", func(t *testing.T) {
		// A server already closed: the dial fails.
		srv := llmwiretest.NewServer(t)
		srv.Close()
		c, err := llm.New(llm.Options{Model: llmwiretest.ChatModel, Registry: llmwiretest.Registry(),
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Env: srv.Lookup})
		if err != nil {
			t.Fatal(err)
		}
		got := Scan(t.Context(), c, Request{Prompt: "p"})
		if got.Outcome != llm.OutcomeError || got.Err == nil || got.Findings != nil {
			t.Errorf("got %+v", got)
		}
	})

	t.Run("any asker", func(t *testing.T) {
		s := &script{replies: []reply{ok(`{"findings":[]}`), {outcome: llm.OutcomeTimedOut}}}
		got := Scan(t.Context(), s, Request{Prompt: "P"})
		if got.Outcome != llm.OutcomeOK || got.Findings == nil || len(got.Findings) != 0 {
			t.Errorf("clean answer: got %+v", got)
		}
		if s.systems[0] != SystemMessage || s.prompts[0] != "P" || s.schemas[0].Name != SchemaName {
			t.Errorf("call = %q %q %q", s.systems[0], s.prompts[0], s.schemas[0].Name)
		}
		got = Scan(t.Context(), s, Request{Prompt: "P"})
		if got.Outcome != llm.OutcomeTimedOut || got.Err == nil || !got.Cost.Answered {
			t.Errorf("timed out: got %+v", got)
		}
	})
}

func TestParseSecurityScanIntegralLines(t *testing.T) {
	got, ok := ParseSecurityScan(`{"findings":[{"file":"a.go","line":12.0,"end_line":"x","category":"xss","headline":"h","explanation":"","attack":"","evidence":["y"]}]}`)
	if !ok || got[0].Line != 12 || got[0].EndLine != 0 {
		t.Errorf("got %+v, %v", got, ok)
	}
	got, ok = ParseSecurityScan(`{"findings":[{"file":"a.go","line":1.5,"end_line":1e12,"category":"xss","headline":"h","evidence":["y"]}]}`)
	if !ok || got[0].Line != 0 || got[0].EndLine != 0 {
		t.Errorf("got %+v, %v", got, ok)
	}
}

// Related names are model text: capped in count and length, cleaned, never
// required of an older answer.
func TestParseSecurityScanRelated(t *testing.T) {
	long := strings.Repeat("x", MaxNameLen+1)
	lineSep := string(rune(0x2028))
	got, ok := ParseSecurityScan(`{"findings":[{"file":"a.go","line":1,"end_line":1,"category":"xss","headline":"h",` +
		`"evidence":["y"],"related":[" UserService ","","UserService","a` + lineSep + `b","` + long + `","repo/UserRepository.java",` +
		`"auth.middleware","check_owner","Extra","More"]},` +
		`{"file":"a.go","line":2,"end_line":2,"category":"xss","headline":"h","evidence":["y"]}]}`)
	if !ok {
		t.Fatal("unparseable")
	}
	want := []string{"UserService", "repo/UserRepository.java", "auth.middleware", "check_owner", "Extra"}
	if !slices.Equal(got[0].Related, want) {
		t.Errorf("related = %q, want %q", got[0].Related, want)
	}
	if got[1].Related != nil {
		t.Errorf("no related = %q", got[1].Related)
	}
	schema := fmt.Sprint(Schema().Schema)
	if !strings.Contains(schema, "related:map[items:map[type:string] maxItems:5 type:array]") ||
		!strings.Contains(schema, "evidence related]") {
		t.Errorf("schema = %s", schema)
	}
}

// The list matches the prompt's own, in order: the schema enum is it.
func TestCategoriesMatchThePrompt(t *testing.T) {
	sec := prompts.SecurityScan[strings.Index(prompts.SecurityScan, "## Categories"):]
	sec = sec[:strings.Index(sec, "## What NOT")]
	var got []string
	for _, m := range regexp.MustCompile("(?m)^- `([a-z_]+)`:").FindAllStringSubmatch(sec, -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, Categories) {
		t.Errorf("security_scan.txt categories = %v, Categories = %v", got, Categories)
	}
}

// One substitution pass: a file naming a placeholder stays literal, and
// each real block appears exactly once.
func TestRenderScanPromptIsOnePass(t *testing.T) {
	evil := []chunk.File{{Path: "evil.py", Content: "# {scan_files} {scan_repo} {scan_profile} {scan_languages}\n"}}
	got := RenderScanPrompt("L={scan_languages}R={scan_repo}\nP={scan_profile}F={scan_files}", "PROJ/repo @ abc",
		"uses Flask", Notes{}, []files.Ecosystem{files.Python}, evil)
	if n := strings.Count(got, "## File: evil.py"); n != 1 {
		t.Errorf("the files block appears %d times:\n%s", n, got)
	}
	if strings.Count(got, "PROJ/repo @ abc") != 1 || strings.Count(got, "uses Flask") != 1 ||
		strings.Count(got, "### Python") != 1 || !strings.Contains(got, "# {scan_files} {scan_repo} {scan_profile} {scan_languages}") {
		t.Errorf("the hostile file was expanded:\n%s", got)
	}
}

// Against the real template nothing of the form {placeholder} is left,
// with and without the optional blocks, and empty blocks leave no blank-line
// debris.
func TestRenderScanPromptFillsTheRealTemplate(t *testing.T) {
	left := regexp.MustCompile(`\{[a-z_]+\}`)
	f := []chunk.File{{Path: "a.go", Content: "package a\n"}}
	for name, got := range map[string]string{
		"blocks":    RenderScanPrompt(prompts.SecurityScan, "PROJ/repo @ abc", "Spring Boot, JWT filter", Notes{}, []files.Ecosystem{files.Java}, f),
		"no blocks": RenderScanPrompt(prompts.SecurityScan, "PROJ/repo @ abc", "", Notes{}, nil, f),
	} {
		if m := left.FindString(got); m != "" {
			t.Errorf("%s: prompt keeps %s", name, m)
		}
		if !strings.Contains(got, "    1  package a") {
			t.Errorf("%s: the files block is missing", name)
		}
		if strings.Contains(got, "\n\n\n") {
			t.Errorf("%s: blank-line debris", name)
		}
	}
	with := RenderScanPrompt(prompts.SecurityScan, "R", " Spring Boot \n", Notes{}, []files.Ecosystem{files.Java}, f)
	if !strings.Contains(with, "\n\n## Repository profile\n\nSpring Boot\n\n## Files\n") {
		t.Error("the profile section is not where it belongs")
	}
	untrusted := strings.Index(with, "## Untrusted input")
	if i := strings.Index(with, "## Language notes"); i < 0 || i > untrusted {
		t.Error("the language notes are not above the untrusted input line")
	}
}

// Two chunks of one scan share the fixed text byte for byte up to the
// first block that changes between chunks: the prefix the endpoint caches.
func TestRenderScanPromptKeepsTheCacheablePrefix(t *testing.T) {
	a := RenderScanPrompt(prompts.SecurityScan, "PROJ/repo @ abc", "profile", Notes{}, []files.Ecosystem{files.Go},
		[]chunk.File{{Path: "a.go", Content: "package a\n"}})
	b := RenderScanPrompt(prompts.SecurityScan, "PROJ/repo @ abc", "profile", Notes{}, []files.Ecosystem{files.React, files.TSJS},
		[]chunk.File{{Path: "web/app.tsx", Content: "export const x = 1\n", StartLine: 40}})
	prefix := strings.Replace(prompts.SecurityScan[:strings.Index(prompts.SecurityScan, prompts.ScanLanguages)],
		prompts.ScanNotesRules, "", 1)
	if len(prefix) < 4000 || !strings.HasPrefix(a, prefix) || !strings.HasPrefix(b, prefix) {
		t.Errorf("the fixed text (%d bytes) is not a common prefix", len(prefix))
	}
	// The same chunk renders the same bytes.
	if a != RenderScanPrompt(prompts.SecurityScan, "PROJ/repo @ abc", "profile", Notes{}, []files.Ecosystem{files.Go},
		[]chunk.File{{Path: "a.go", Content: "package a\n"}}) {
		t.Error("a chunk rendered twice differs")
	}
}
