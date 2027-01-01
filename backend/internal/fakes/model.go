package fakes

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/trick77/maloney/internal/scan"
)

var (
	fileHead = regexp.MustCompile(`^## File: (.+)$`)
	numbered = regexp.MustCompile(`^\s*(\d+)  (.*)$`)
	// flawLine is what the fake model calls an SQL injection: a query
	// string concatenated with a value.
	flawLine = regexp.MustCompile(`"SELECT [^"]*'"\s*\+`)
)

// What the fake model calls a missing owner check: FlawIDOR's two lines, one
// right after the other. A line between them is the fix.
const (
	idorRead = `id := r.URL.Query().Get("id")`
	idorUse  = `return repo.Find(id)`
	// FlawIDOR is the flaw as a file holds it.
	FlawIDOR = "\t" + idorRead + "\n\t" + idorUse + "\n"
)

// SetBlind makes the fake model find nothing in any scan call, or see again.
func (s *Server) SetBlind(blind bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blind = blind
}

// Calls are the model calls answered so far, oldest first.
func (s *Server) Calls() []ModelCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// shownFiles are the files a prompt shows.
func shownFiles(prompt string) []string {
	var out []string
	for _, line := range strings.Split(prompt, "\n") {
		if g := fileHead.FindStringSubmatch(line); g != nil {
			out = append(out, g[1])
		}
	}
	return out
}

// chat is an OpenAI-compatible /chat/completions, streaming or not. It
// answers by response_format.json_schema.name: a fixed repo profile, a scan
// reporting every flawLine of the shown files, a judge rating every
// candidate critical with its evidence as proof unless its file no longer
// has the flaw (verdicts), a fix marking the finding's line as fixed.
func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		writeError(w, http.StatusUnauthorized, "missing key")
		return
	}
	var req struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		ResponseFormat struct {
			JSONSchema struct {
				Name string `json:"name"`
			} `json:"json_schema"`
		} `json:"response_format"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	var user strings.Builder
	for _, m := range req.Messages {
		if m.Role == "user" {
			user.WriteString(text(m.Content))
			user.WriteString("\n")
		}
	}
	s.mu.Lock()
	blind := s.blind
	s.mu.Unlock()
	reply, err := answer(req.ResponseFormat.JSONSchema.Name, user.String(), blind)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	s.calls = append(s.calls, ModelCall{Schema: req.ResponseFormat.JSONSchema.Name, Files: shownFiles(user.String())})
	s.mu.Unlock()
	usage := map[string]any{"prompt_tokens": len(user.String()) / 4, "completion_tokens": len(reply) / 4,
		"total_tokens": (len(user.String()) + len(reply)) / 4}
	if !req.Stream {
		writeJSON(w, http.StatusOK, map[string]any{"model": req.Model, "object": "chat.completion",
			"choices": []any{map[string]any{"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": reply}}},
			"usage": usage})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	frame := func(v any) {
		raw, _ := json.Marshal(v)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
	}
	frame(map[string]any{"model": req.Model, "choices": []any{map[string]any{"index": 0,
		"delta": map[string]any{"role": "assistant", "content": reply}}}})
	frame(map[string]any{"model": req.Model, "choices": []any{map[string]any{"index": 0,
		"delta": map[string]any{}, "finish_reason": "stop"}}, "usage": usage})
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

// text is a message's content: a string, or the text of its parts.
func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	_ = json.Unmarshal(raw, &parts)
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

func answer(schema, prompt string, blind bool) (string, error) {
	var v any
	switch schema {
	case scan.ProfileSchemaName:
		v = map[string]any{"frameworks": []string{"net/http"},
			"auth":       map[string]any{"mechanism": "none", "enforced_by": []string{}, "public_routes": "all"},
			"validation": []string{}, "data_stores": []string{"sql"}, "notes": "demo service"}
	case scan.SchemaName:
		found := []any{}
		if !blind {
			found = findings(prompt)
		}
		v = map[string]any{"findings": found}
	case scan.JudgeSchemaName:
		v = map[string]any{"verdicts": verdicts(prompt), "needs": []any{}}
	case scan.FixSchemaName:
		v = fix(prompt)
	default:
		return "", fmt.Errorf("unknown response schema %q", schema)
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// findings reports every flawLine and FlawIDOR of the files the scan prompt
// shows, quoting the lines as rendered.
func findings(prompt string) []any {
	out := []any{}
	file, before := "", ""
	for _, line := range strings.Split(prompt, "\n") {
		if g := fileHead.FindStringSubmatch(line); g != nil {
			file, before = g[1], ""
			continue
		}
		g := numbered.FindStringSubmatch(line)
		if g == nil || file == "" {
			continue
		}
		n, _ := strconv.Atoi(g[1])
		last := before
		before = g[2]
		if strings.TrimSpace(last) == idorRead && strings.TrimSpace(g[2]) == idorUse {
			out = append(out, map[string]any{
				"file": file, "line": n - 1, "end_line": n, "category": "auth_bypass",
				"headline":    "Datensatz ohne Besitzpruefung geladen",
				"explanation": "Die id aus der Anfrage wird geladen, ohne den Besitzer zu pruefen.",
				"attack":      "GET /invoice?id=2 liefert die Rechnung eines anderen Kunden.",
				"evidence":    []string{last, g[2]}, "related": []string{},
			})
		}
		if !flawLine.MatchString(g[2]) {
			continue
		}
		out = append(out, map[string]any{
			"file": file, "line": n, "end_line": n, "category": "injection",
			"headline":    "SQL-Abfrage aus Benutzereingabe zusammengesetzt",
			"explanation": "Der Parameter name wird ungeprueft in die SQL-Abfrage eingefuegt.",
			"attack":      "GET /customers?name=x' OR '1'='1 liefert alle Kunden.",
			"evidence":    []string{g[2]}, "related": []string{},
		})
	}
	return out
}

// fix proposes the finding's first line again with a comment behind it: no
// real fix, but one the validation takes. Only a hint when the prompt shows
// no such line.
func fix(prompt string) map[string]any {
	hintOnly := map[string]any{"line": 0, "end_line": 0, "replacement": "",
		"hint": "Validate the input before it is used."}
	_, input, _ := strings.Cut(prompt, "\n## Finding\n")
	raw, file, _ := strings.Cut(strings.TrimSpace(input), "\n")
	var f struct {
		Line int `json:"line"`
	}
	if json.Unmarshal([]byte(raw), &f) != nil || f.Line < 1 {
		return hintOnly
	}
	for _, line := range strings.Split(file, "\n") {
		if g := numbered.FindStringSubmatch(line); g != nil && g[1] == strconv.Itoa(f.Line) {
			return map[string]any{"line": f.Line, "end_line": f.Line, "replacement": g[2] + " // fixed",
				"hint": "Bind the value as a query parameter instead of concatenating it."}
		}
	}
	return hintOnly
}

// verdicts rates every candidate line of the judge prompt critical, its
// evidence as proof; one whose file the prompt shows without a flaw of its
// category (findings) is dropped as fixed.
func verdicts(prompt string) []any {
	out := []any{}
	type flaw struct{ file, category string }
	flaws := map[flaw]bool{}
	for _, f := range findings(prompt) {
		m := f.(map[string]any)
		flaws[flaw{m["file"].(string), m["category"].(string)}] = true
	}
	shown := shownFiles(prompt)
	for _, line := range strings.Split(prompt, "\n") {
		if !strings.HasPrefix(line, `{"id":`) {
			continue
		}
		var c struct {
			ID       int      `json:"id"`
			File     string   `json:"file"`
			Category string   `json:"category"`
			Evidence []string `json:"evidence"`
		}
		if json.Unmarshal([]byte(line), &c) != nil {
			continue
		}
		if slices.Contains(shown, c.File) && !flaws[flaw{c.File, c.Category}] {
			out = append(out, map[string]any{"id": c.ID, "verdict": scan.VerdictDropped, "reason": "not_a_vulnerability",
				"proof": []string{}})
			continue
		}
		out = append(out, map[string]any{"id": c.ID, "verdict": scan.VerdictCritical, "reason": scan.VerdictCritical,
			"proof": c.Evidence})
	}
	return out
}
