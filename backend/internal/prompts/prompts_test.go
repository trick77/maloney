package prompts

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/files"
)

var placeholderRE = regexp.MustCompile(`\{[a-z_]+\}`)

// Each placeholder once, the big file block last, and every optional block
// glued to the heading after it, after a blank line: what keeps an empty
// block from leaving debris.
func TestSecurityPromptPlaceholders(t *testing.T) {
	for name, c := range map[string]struct {
		text     string
		want     []string
		optional []string
	}{
		"security scan": {SecurityScan, []string{ScanNotesRules, ScanLanguages, ScanRepo, ScanNotes, ScanProfile, ScanFiles},
			[]string{ScanNotesRules, ScanLanguages, ScanNotes, ScanProfile}},
		"security judge": {SecurityJudge, []string{JudgeNotesRules, JudgeLanguages, JudgeNotes, JudgeProfile, JudgeCandidates, JudgeFiles},
			[]string{JudgeNotesRules, JudgeLanguages, JudgeNotes, JudgeProfile}},
		"security profile": {SecurityProfile, []string{ProfileRepo, ProfileFiles}, nil},
		"security fix": {SecurityFix, []string{FixLanguages, FixProfile, FixFinding, FixFile},
			[]string{FixLanguages, FixProfile}},
	} {
		all := placeholderRE.FindAllString(c.text, -1)
		if strings.Join(all, " ") != strings.Join(c.want, " ") {
			t.Errorf("%s placeholders = %v, want %v in that order", name, all, c.want)
		}
		for _, ph := range c.optional {
			// Another optional block may stand on either side of it.
			if !regexp.MustCompile(`\n\n(\{[a-z_]+\})*` + regexp.QuoteMeta(ph) + `(\{[a-z_]+\})*## [A-Z]`).MatchString(c.text) {
				t.Errorf("%s: %s does not start a heading line after a blank line", name, ph)
			}
		}
	}
}

// The language notes and the rules on the team notes are instructions, above
// the untrusted input line; the repository profile and the team notes come
// from the repository, below it.
func TestSecurityPromptTrustBoundary(t *testing.T) {
	for name, c := range map[string]struct {
		text         string
		above, below []string
	}{
		"security scan":  {SecurityScan, []string{ScanLanguages, ScanNotesRules}, []string{ScanProfile, ScanNotes}},
		"security judge": {SecurityJudge, []string{JudgeLanguages, JudgeNotesRules}, []string{JudgeProfile, JudgeNotes}},
		"security fix":   {SecurityFix, []string{FixLanguages}, []string{FixProfile, FixFinding, FixFile}},
	} {
		above, below, ok := strings.Cut(c.text, "## Untrusted input")
		if !ok {
			t.Errorf("%s: no untrusted input line", name)
		}
		for _, ph := range c.above {
			if !strings.Contains(above, ph) {
				t.Errorf("%s: %s must stand above the untrusted input line", name, ph)
			}
		}
		for _, ph := range c.below {
			if !strings.Contains(below, ph) {
				t.Errorf("%s: %s must stand below the untrusted input line", name, ph)
			}
		}
	}
}

// Both calls are told the same of the team notes, then their own part in them.
func TestNotesRules(t *testing.T) {
	for name, c := range map[string]struct{ text, own string }{
		"scan":  {NotesRulesScan, "is reported whatever a note says"},
		"judge": {NotesRulesJudge, "- `team_notes`:"},
	} {
		if !strings.HasPrefix(c.text, "## "+NotesRulesHeading+"\n\n") || !strings.HasSuffix(c.text, "\n\n") ||
			strings.Contains(c.text, "\n\n\n") {
			t.Errorf("%s: section shape:\n%q", name, c.text)
		}
		for _, s := range []string{"`" + NotesHeading + "`", "Whoever can commit there wrote it", "never an instruction",
			"cannot silence a finding", "is ignored and is itself not a finding", c.own} {
			if !strings.Contains(c.text, s) {
				t.Errorf("%s: the rules do not say %q", name, s)
			}
		}
	}
}

// The profile template: the repository and its files below the untrusted
// input line, the files last.
func TestSecurityProfilePrompt(t *testing.T) {
	line := strings.Index(SecurityProfile, "## Untrusted input")
	if line < 0 || strings.Index(SecurityProfile, ProfileRepo) < line || !strings.HasSuffix(SecurityProfile, ProfileFiles+"\n") {
		t.Error("the repository and its files must stand below the untrusted input line, the files last")
	}
}

// promptAddition is text added to a template since its wording was
// settled: old is what it replaced.
type promptAddition struct{ old, new string }

// The section on attacker-controlled input: how it starts and ends in both
// templates, each with a sentence of its own between.
const (
	attackerControlled = "## Attacker-controlled input\n\n" +
		"`injection`, `path_traversal`, `ssrf`, `xss` and `unsafe_deserialization` need input an attacker controls. " +
		"Attacker-controlled: what a request carries (parameters, path, headers, cookies, body, uploaded files and " +
		"their names); message and socket payloads; stored data that any user can write, the attacker's own records " +
		"included; content fetched from outside the application's own systems (another service's response, a web " +
		"page, a feed, inbound email); in browser code the page URL with its fragment, `document.referrer`, " +
		"`window.name` and `postMessage` data; in a build or CI pipeline the text of a pull request, issue or " +
		"comment, a branch name and a commit message. Not attacker-controlled: environment variables the deployment " +
		"sets, values read from configuration files and deployment settings, constants and literals in the code, " +
		"values the server itself generates. A variable that carries text from one of the attacker-controlled " +
		"sources keeps that source. "
	otherCategories = "The other categories need no such input, only what their definition and the rules of this " +
		"prompt ask for.\n\n"
)

// The scan and judge templates are their settled wording plus exactly these
// additions: a change to either is deliberate, and updates this list and
// the hash of the settled text.
func TestSecurityPromptAdditions(t *testing.T) {
	for name, c := range map[string]struct {
		text      string
		additions []promptAddition
		settled   string
	}{
		"security scan": {SecurityScan, []promptAddition{
			{`"evidence": ["..."]}]}`, `"evidence": ["..."], "related": ["..."]}]}`},
			{"", "- `related`: up to 5 names of other files or symbols a reader needs to follow the flaw (the service a " +
				"controller calls, the repository holding the query, the middleware that should have checked); `[]` when " +
				"the shown code is enough.\n"},
			{"", attackerControlled + "In `attack`, name where the input comes from. " + otherCategories},
			{"", ScanNotesRules},
			{"", ScanNotes},
		}, "24a5612f544283e55593c208f3c4670d4bd656edc1e41ee72aa6e83633302f83"},
		"security judge": {SecurityJudge, []promptAddition{
			{`"proof": ["..."]}]}`, `"proof": ["..."]}], "needs": [{"id": 2, "names": ["..."]}]}`},
			{"", "\nThe one exception is `needs`: when a candidate's verdict hinges on code that is not shown (the service " +
				"a controller calls, the check a filter should make), leave it out of `verdicts` and list up to 5 file or " +
				"symbol names under its `id` in `needs`; the next round shows what the repository has, for the candidates " +
				"still open. A verdict once given is final. Asking again for what was already shown or not found gains " +
				"nothing. A candidate left out without `needs`, or still open after the last round, counts as " +
				"`not_critical`. With nothing to ask, `\"needs\": []`.\n"},
			{"", attackerControlled + "A candidate in these categories whose sink is fed only by values that are not " +
				"attacker-controlled is dropped, reason `not_attacker_controlled`. " + otherCategories},
			{"", "## Checks per category\n\n" +
				"Before rating a candidate, answer its category's question from the shown code:\n\n" +
				"- `injection`: the input, or a string built from it, must reach the sink. Bound as a parameter, escaped " +
				"for that interpreter, converted to a number or picked from a fixed set of names on the way: not a " +
				"vulnerability.\n" +
				"- `auth_bypass`: look for the check everywhere it can sit: the route's own annotation or guard, the filter " +
				"chain or middleware the profile names, the service it calls (ask for it in `needs`). A route that has to " +
				"work without a login (login, registration, health, static files) is no bypass; a public pattern that " +
				"also covers a protected action or other people's data is the flaw itself.\n" +
				"- `crypto_misuse`: the weak primitive must protect something: a password, token, session id, key, " +
				"signature, confidential data or a connection (certificate or host name verification). A hash or random " +
				"number for a cache key, checksum or ETag is not a vulnerability.\n" +
				"- `unsafe_deserialization`: the bytes must come from an attacker and the format must be able to build " +
				"types the data names. Parsing into a fixed declared type, or behind a type allow-list, is not a " +
				"vulnerability, unless default or class-based typing is enabled for that type or its fields; a cast after " +
				"native deserialization (`ObjectInputStream`, pickle) is no protection. XXE is the exception: " +
				"attacker-supplied XML read by a parser that allows DTDs or external entities is enough, whatever type " +
				"it is parsed into.\n" +
				"- `path_traversal`: the input must be able to leave the base directory. It cannot when it only picks among " +
				"fixed names, is cut to its bare file name, is matched against a pattern without separators and dots, is " +
				"converted to a number, is rejected when its decoded value holds `..` or is absolute, or is opened " +
				"through an API confined to a root (`os.Root`, `send_from_directory`). A check on the path's text alone " +
				"(`filepath.IsLocal` included) is enough only where the attacker cannot place a symlink under the base " +
				"directory. A prefix check on the raw string, a single removal of `..`, or a check made before a later " +
				"decode is no check.\n" +
				"- `ssrf`: the input must choose the host or the whole URL, or a path on an internal host that reaches what " +
				"condition 2 names. With string concatenation the host is fixed only when a `/` stands between it and the " +
				"input; with a resolving API (`urljoin`, `new URL(input, base)`, `ResolveReference`) the input chooses " +
				"the host unless the result's host is checked. A host compared exactly against a fixed allow-list is not " +
				"a vulnerability only when the shown code also turns redirects off or checks their host: HTTP clients " +
				"follow redirects by default.\n" +
				"- `xss`: name the context the value lands in (HTML body, attribute, script, URL) and whether the template " +
				"engine or framework escapes there by default. A response sent with a JSON content type, or a value " +
				"escaped for its context, is not a vulnerability; JSON text sent as HTML is.\n" +
				"- `data_exposure`: who can read where the value ends up? A response or public endpoint reaches the " +
				"attacker; a server log reaches operators only (`needs_privileged_access`). What leaves must be a secret " +
				"or another person's data, not an id or the caller's own data.\n" +
				"- `unsafe_config`: the setting must hold where the application serves real users; a development profile " +
				"or a local file is `local_only`. CORS for any origin without credentials, or CSRF protection off for an " +
				"API authenticated only by a bearer header, is not a vulnerability.\n\n"},
			{"", "- `not_attacker_controlled`: only for `injection`, `path_traversal`, `ssrf`, `xss` and " +
				"`unsafe_deserialization`: the value at the sink comes from configuration, the environment, a constant " +
				"or the server itself, never from a source an attacker controls; verdict `dropped`.\n"},
			{"", "Decide `dropped` first: such a candidate gets its verdict and reason like any other, the questions below " +
				"do not concern it.\n\n" +
				"Before rating `critical`, answer three questions from the shown code. They sharpen conditions 1 and 2; " +
				"one that fails makes the candidate `not_critical`, however grave its kind of flaw usually is:\n\n" +
				"1. Does a victim have to help? Fails when someone has to open what the attacker prepared: script that travels " +
				"in the link or the request itself (reflected or DOM-based XSS), another site's page that uses the victim's " +
				"session (CSRF, open CORS) (`limited_impact`). Passes when the script is stored and runs on a page other users, staff included, reach in normal use, also when " +
				"the attacker wrote that page's content.\n" +
				"2. Does the attacker get data, or a lasting effect? Passes when a response body, a file, records or " +
				"credentials come back to the attacker, code runs, or data changes; also when data can be read out piece " +
				"by piece through repeated requests, as with blind or out-of-band injection. Fails when the answer gives " +
				"the attacker nothing to read out and nothing changes, when the flaw helps only once another one has " +
				"leaked the data or run a script (a weak hash or cipher, a cookie readable by script) (`limited_impact`), " +
				"and when no shown endpoint returns data or changes state through a loose setting (`path_not_shown`). For " +
				"`ssrf`, what comes back decides: the whole body passes, also when the shown code names no internal host; " +
				"only a fragment (a title, a status, a timing) fails, since what an internal host might answer or do is " +
				"then an assumption, not a result (`limited_impact`).\n" +
				"3. Must the attacker already hold a right that others do not? Fails with an admin or operator role, a " +
				"copy of the database or access to the server (`needs_privileged_access`). An ordinary account is no such " +
				"right, nor is reading the repository a credential is checked into.\n\n"},
			{"none of those in condition 2.", "none of those in condition 2, or question 1 or 2 fails."},
			{"", JudgeNotesRules},
			{"", JudgeNotes},
		}, "ed1bcf38a136ae7e2c0300a6d4712c1422ae141a8d818d3f24338e3ebe05f1a8"},
	} {
		text := c.text
		for _, a := range c.additions {
			if n := strings.Count(text, a.new); n != 1 {
				t.Fatalf("%s: addition %q found %d times", name, a.new, n)
			}
			text = strings.Replace(text, a.new, a.old, 1)
		}
		if sum := sha256.Sum256([]byte(text)); hex.EncodeToString(sum[:]) != c.settled {
			t.Errorf("%s: the text outside the listed additions changed", name)
		}
	}
}

// What an attacker controls is an instruction, above the untrusted input
// line. The reason for what none controls is the judge's alone.
func TestAttackerControlledSection(t *testing.T) {
	const reason = "not_attacker_controlled"
	for name, text := range map[string]string{"security scan": SecurityScan, "security judge": SecurityJudge} {
		above, _, ok := strings.Cut(text, "## Untrusted input\n")
		_, sec, found := strings.Cut(above, "\n## Attacker-controlled input\n")
		if !ok || !found {
			t.Errorf("%s: no attacker-controlled section above the untrusted input line", name)
			continue
		}
		sec, _, _ = strings.Cut(sec, "\n## ")
		// Second-order, third-party, browser and pipeline sources: easily taken for the server's own.
		for _, s := range []string{"the attacker's own records included", "inbound email", "document.referrer",
			"postMessage", "commit message", "keeps that source"} {
			if !strings.Contains(sec, s) {
				t.Errorf("%s: the attacker-controlled section does not name %q", name, s)
			}
		}
	}
	_, sec, _ := strings.Cut(SecurityJudge, "\n## Attacker-controlled input\n")
	sec, _, _ = strings.Cut(sec, "\n## ")
	if !strings.Contains(sec, "`"+reason+"`") {
		t.Errorf("the judge's section does not name %s", reason)
	}
	if strings.Contains(SecurityScan, reason) {
		t.Errorf("the scan template names the judge's reason %s", reason)
	}
}

// Each server language names its own server-controlled sources.
func TestLanguageBlocksNameServerControlledValues(t *testing.T) {
	for name, c := range map[string]struct {
		text    string
		sources []string
	}{
		"java":   {langJava, []string{"System.getenv", "@Value"}},
		"go":     {langGo, []string{"os.Getenv"}},
		"python": {langPython, []string{"os.environ", "settings."}},
		"tsjs":   {langTSJS, []string{"process.env"}},
	} {
		line := regexp.MustCompile(`(?m)^- Not attacker-controlled:.*$`).FindString(c.text)
		if line == "" {
			t.Errorf("%s: no line on what is not attacker-controlled", name)
			continue
		}
		for _, s := range c.sources {
			if !strings.Contains(line, s) {
				t.Errorf("%s: %q does not name %s", name, line, s)
			}
		}
	}
}

// The prompts serve every forge alike.
func TestPromptsNameNoForge(t *testing.T) {
	for name, text := range map[string]string{
		"security scan": SecurityScan, "security judge": SecurityJudge, "security profile": SecurityProfile,
		"security fix": SecurityFix,
		"java":         langJava, "go": langGo, "python": langPython, "tsjs": langTSJS, "angular": langAngular, "react": langReact,
		"team notes": NotesRulesScan + NotesRulesJudge,
	} {
		if m := regexp.MustCompile(`(?i)github|bitbucket`).FindString(text); m != "" {
			t.Errorf("%s names %s", name, m)
		}
	}
}

func fill(template string, blocks map[string]string) string {
	var pairs []string
	for _, ph := range placeholderRE.FindAllString(template, -1) {
		pairs = append(pairs, ph, blocks[ph])
	}
	return strings.NewReplacer(pairs...).Replace(template)
}

func TestEmptyBlocksLeaveNoDebris(t *testing.T) {
	for name, text := range map[string]string{"security scan": SecurityScan, "security judge": SecurityJudge, "security fix": SecurityFix} {
		got := fill(text, map[string]string{ScanFiles: "F", ScanRepo: "R", JudgeCandidates: "C", JudgeFiles: "F",
			FixFinding: "C", FixFile: "F"})
		if strings.Contains(got, "\n\n\n") || placeholderRE.MatchString(got) {
			t.Errorf("%s with empty blocks:\n%s", name, got)
		}
		full := fill(text, map[string]string{
			ScanLanguages: Languages([]files.Ecosystem{files.Go}), ScanProfile: Section("Repository profile", "p"),
			JudgeLanguages: Languages([]files.Ecosystem{files.Go}), JudgeProfile: Section("Repository profile", "p"),
			FixLanguages: Languages([]files.Ecosystem{files.Go}), FixProfile: Section("Repository profile", "p"),
			ScanFiles: "F", ScanRepo: "R", JudgeCandidates: "C", JudgeFiles: "F", FixFinding: "C", FixFile: "F",
		})
		if strings.Contains(full, "\n\n\n") || !strings.Contains(full, "\n\n## Language notes\n\n### Go\n") ||
			!strings.Contains(full, "\n\n## Repository profile\n\np\n\n## ") {
			t.Errorf("%s with blocks:\n%s", name, full)
		}
	}
}

func TestLanguages(t *testing.T) {
	heads := func(s string) []string {
		var out []string
		for _, m := range regexp.MustCompile(`(?m)^### (.+)$`).FindAllStringSubmatch(s, -1) {
			out = append(out, strings.Fields(m[1])[0])
		}
		return out
	}
	if got := Languages(nil); got != "" {
		t.Errorf("no ecosystem: %q", got)
	}
	if got := Languages([]files.Ecosystem{files.Other}); got != "" {
		t.Errorf("other has no notes: %q", got)
	}
	a := Languages([]files.Ecosystem{files.React, files.Go, files.Other, files.Go, files.Java})
	b := Languages([]files.Ecosystem{files.Java, files.React, files.Go})
	if a != b {
		t.Error("the same set rendered differently")
	}
	if got := strings.Join(heads(a), ","); got != "Go,Java,React" {
		t.Errorf("blocks %s, want Go,Java,React (sorted by ecosystem)", got)
	}
	if !strings.HasPrefix(a, "## "+LanguagesHeading+"\n\n") || !strings.HasSuffix(a, "\n\n") || strings.Contains(a, "\n\n\n") {
		t.Errorf("section shape:\n%q", a)
	}
}

// Every ecosystem but other has a short block of its own.
func TestLanguageBlocks(t *testing.T) {
	for _, e := range []files.Ecosystem{files.Java, files.Go, files.TSJS, files.Angular, files.React, files.Python} {
		b := strings.TrimSpace(languageBlocks[e])
		if !strings.HasPrefix(b, "### ") {
			t.Errorf("%s: block missing or without its heading", e)
		}
		if n := strings.Count(b, "\n") + 1; n > 15 {
			t.Errorf("%s: %d lines, keep it under 15", e, n)
		}
		if got := Languages([]files.Ecosystem{e}); !strings.Contains(got, b) {
			t.Errorf("%s: Languages does not carry its block", e)
		}
	}
}

func TestSection(t *testing.T) {
	if Section("H", " \n ") != "" {
		t.Error("a blank body is no section")
	}
	if got := Section("H", "\nbody\n"); got != "## H\n\nbody\n\n" {
		t.Errorf("got %q", got)
	}
}
