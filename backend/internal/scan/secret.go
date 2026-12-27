package scan

import "regexp"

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
// least two lower-case letters, up to three digits after it. Short words
// shift as often as a key does ("ByteArrayInputStream": 7 in 20), and that
// class name in an explanation once dropped a critical finding. Measured on
// random base62: 0.44% of 20-character keys pass as words or by few shifts,
// 0.24% without this; no difference from 32 characters on.
var wordsRE = regexp.MustCompile(`^(?:[A-Z]*[a-z]{2,}[0-9]{0,3}|[_/-])+$`)

// SecretLike reports a secret-like token in model text: a known credential
// shape, a literal given to a secret-named key, or a long run that shifts
// character class as random text does and is not made of words (wordsRE).
// Blunt, like every validation rule: a
// commit hash or a UUID counts too, and a short or unusually regular key
// outside a secret-named assignment passes.
func SecretLike(s string) bool {
	if knownSecretRE.MatchString(s) || credentialRE.MatchString(s) {
		return true
	}
	for _, run := range tokenRunRE.FindAllString(s, -1) {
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
		if alnum >= minSecretAlnum && float64(shifts) >= minSecretShifts*float64(alnum) && !wordsRE.MatchString(run) {
			return true
		}
	}
	return false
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
