package scan

import (
	"regexp"
	"slices"
	"strings"
)

// tokenRunRE is a run of 20 or more token characters with no space or dot:
// a dot ends a run, so dotted code (`base64.RawURLEncoding.EncodeToString`)
// is judged by its names, each a word. ASCII on purpose: credentials are
// ASCII, and a run that a non-ASCII letter breaks is a word, not a key.
var tokenRunRE = regexp.MustCompile(`[A-Za-z0-9_+/=-]{20,}`)

// knownSecretRE is a credential by its shape: an AWS key id, a GitHub or
// Slack token, an OpenAI or Stripe-style key, a PEM private key.
var knownSecretRE = regexp.MustCompile(`AKIA[0-9A-Z]{16}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY`)

// credentialRE is a credential by where it sits: a secret-named key given a
// quoted literal (`password = "admin123"`, `"token": "x"`), or a whole
// properties/YAML line with an unquoted value (`db.password=admin123`). The
// shapes above miss a short default password, the commonest committed one.
// A value read at runtime (`getenv(...)`, `${...}` lines) or an empty one
// does not match.
var credentialRE = regexp.MustCompile(`(?i)(?:passw(?:or)?d|pwd|secret|token|api_?key)[\w.-]*["']?\s*(?::=|[:=])\s*(?:"[^"\s]+"|'[^'\s]+')|(?im)^\s*[\w.-]*(?:passw(?:or)?d|pwd|secret|token|api_?key)[\w.-]*\s*[:=]\s*[^\s"'$<{#;()]+\s*$`)

// minSecretAlnum and minSecretShifts make a long run secret-like: random
// text (a key, a hash, base64) flips between upper case, lower case and
// digits at almost every other character; an identifier, a path or a
// German compound flips at its word boundaries only
// ("handleConnectionRecoveryTimeout": 6 in 31, "Sha256DigestCalculator": 6 in
// 22). Characters that are neither are skipped, so a path's slashes do not
// count.
const (
	minSecretAlnum  = 20
	minSecretShifts = 0.3
)

// wordsRE is a run made of whole words: camel case or separated, a word at
// least two lower-case letters. Short words shift as often as a key does
// ("ByteArrayInputStream": 7 in 20), and that class name in an explanation
// once dropped a critical finding. No digits but in the names of an encoding
// or a hash: "SqlAppUserProdPass123" is a password, and prose is posted
// unmasked.
var wordsRE = regexp.MustCompile(`^(?:[A-Z]*[a-z]{2,}|Base64|Utf8|Sha256|[_/-])+$`)

// ProseSecretLike is SecretLike for the model's own prose, where a long
// class name is common: a run made of words (wordsRE) passes. Only for
// deciding whether a finding is dropped. What gets masked or blanked asks
// SecretLike: there a wrong yes costs a readable line, a wrong no a secret.
func ProseSecretLike(texts ...string) bool {
	return slices.ContainsFunc(texts, func(t string) bool { return secretLike(t, wordsRE.MatchString) })
}

// SecretLike reports a secret-like token in model text: a known credential
// shape, a literal given to a secret-named key, or a long run that shifts
// character class as random text does. Blunt, like every validation rule: a
// commit hash or a UUID counts too, and a short or unusually regular key
// outside a secret-named assignment passes.
func SecretLike(s string) bool {
	return secretLike(s, func(string) bool { return false })
}

// secretLike is the rule behind both; a run exempt says yes to passes.
func secretLike(s string, exempt func(run string) bool) bool {
	if knownSecretRE.MatchString(s) || credentialRE.MatchString(s) {
		return true
	}
	for _, run := range tokenRunRE.FindAllString(s, -1) {
		if shifting(run) && !exempt(run) {
			return true
		}
	}
	return false
}

// shifting reports a run that changes character class as random text does
// (minSecretAlnum, minSecretShifts).
func shifting(run string) bool {
	alnum, shifts, prev := 0, 0, 0
	for _, r := range run {
		c := 0
		switch {
		case r >= 'a' && r <= 'z':
			c = 1
		case r >= 'A' && r <= 'Z':
			c = 2
		case r >= '0' && r <= '9':
			c = 3
		default:
			continue
		}
		alnum++
		if prev != 0 && c != prev {
			shifts++
		}
		prev = c
	}
	return alnum >= minSecretAlnum && float64(shifts) >= minSecretShifts*float64(alnum)
}

// codeCredentialRE is a secret-named key given a quoted literal in source code,
// the literal's inside in one of the four groups. Wider than credentialRE where
// code is: a type between key and value (`password: string = "x"`), a subscript
// (`cfg["token"] = "x"`), `=>`, a prefixed literal (`b"x"`), backticks. Not its
// unquoted form: in code that is an identifier (`password: hash,`).
var codeCredentialRE = regexp.MustCompile(`(?i:passw(?:or)?d|pwd|secret|token|api[_-]?key)[\w.-]*` +
	`(?:["'\])]+|[ \t]*:[ \t]*[\w.<>\[\]&|? \t]+|[ \t]+[\w.*\[\]]+)?` +
	`\s*(?::=|=>|[:=])\s*[@$A-Za-z]{0,2}` +
	`(?:"""([^"]*)"""|"([^"\n]*)"|'([^'\n]*)'|` + "`([^`]*)`)")

// codeLiteralRE is a quoted string literal. One that does not end, cut by the
// edge of a patch, goes on to the line's end, a multi-line one to the text's.
var codeLiteralRE = regexp.MustCompile(`(?s:""".*?(?:"""|\z))|(?s:'''.*?(?:'''|\z))|` +
	`(?m:"(?:\\.|[^"\n])*(?:"|$))|(?m:'(?:\\.|[^'\n])*(?:'|$))|` + "`[^`]*(?:`|\\z)")

// interpolationRE is the part of a literal that is filled in at runtime. Nothing
// but a name inside: a default (`${PW:-admin123}`) is a literal again.
var interpolationRE = regexp.MustCompile(`[$#]?\{\{?\s*[\w.]*\s*\}?\}|%[sdvq]|\$[A-Za-z_]+\b|\$[A-Z_][A-Z0-9_]*\b|\$[0-9]+\b`)

// placeholderRE is a literal that stands for a value, or names an HTTP scheme.
var placeholderRE = regexp.MustCompile(`(?i)^(?:<[^<>]+>|x{3,}|change[-_]?me|your[-_][a-z_-]+|placeholder|redacted|example|dummy|todo|none|null|bearer|basic)$`)

// alnumRE is a character a value has to have.
var alnumRE = regexp.MustCompile(`[\pL\pN]`)

// secretLiteral reports whether a literal given to a secret-named key is a
// value: not empty, not filled in at runtime, no placeholder, no prose (a label
// or a message has spaces), and not the code between two literals
// (`'" + token + "'` in a statement put together from strings).
func secretLiteral(v string) bool {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, " \t\n") || strings.HasPrefix(v, `"`) || strings.HasPrefix(v, `'`) || placeholderRE.MatchString(v) {
		return false
	}
	return alnumRE.MatchString(interpolationRE.ReplaceAllString(v, ""))
}

// codeSecrets is where source code holds a secret, as byte ranges: a known
// credential shape anywhere, a secret-named key with its literal
// (codeCredentialRE), and a random run inside a literal. SecretLike, made for
// masking, takes plain code for one: a class name (`ByteArrayInputStream`), a
// field read (`password = settings.DB_PASSWORD`), a type (`token: string,`). A
// patch refused for that is a finding without its fix. Blind, like every rule
// here, to a secret that looks like a word and has no secret-named key.
func codeSecrets(code string) [][2]int {
	var out [][2]int
	for _, m := range knownSecretRE.FindAllStringIndex(code, -1) {
		out = append(out, [2]int{m[0], m[1]})
	}
	for _, m := range codeCredentialRE.FindAllStringSubmatchIndex(code, -1) {
		for g := 2; g < len(m); g += 2 {
			if m[g] >= 0 && secretLiteral(code[m[g]:m[g+1]]) {
				out = append(out, [2]int{m[0], m[1]})
			}
		}
	}
	for _, lit := range codeLiteralRE.FindAllStringIndex(code, -1) {
		for _, m := range tokenRunRE.FindAllStringIndex(code[lit[0]:lit[1]], -1) {
			from, to := lit[0]+m[0], lit[0]+m[1]
			if run := code[from:to]; shifting(run) && !wordsRE.MatchString(run) {
				out = append(out, [2]int{from, to})
			}
		}
	}
	return out
}

// AnySecretLike is SecretLike over several texts.
func AnySecretLike(texts ...string) bool {
	for _, t := range texts {
		if SecretLike(t) {
			return true
		}
	}
	return false
}
