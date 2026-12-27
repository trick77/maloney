package scan

import (
	"regexp"
	"slices"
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
// least two lower-case letters, one group of digits in the whole run. Short
// words shift as often as a key does ("ByteArrayInputStream": 7 in 20), and
// that class name in an explanation once dropped a critical finding. One
// digit group only: with more, keys of lower case and digits pass as words,
// and so does "Admin123Root456Test789".
var wordsRE = regexp.MustCompile(`^(?:[A-Z]*[a-z]{2,}|[_/-])*(?:[a-z][0-9]{1,3})?(?:[A-Z]*[a-z]{2,}|[_/-])*$`)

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
		if alnum >= minSecretAlnum && float64(shifts) >= minSecretShifts*float64(alnum) && !exempt(run) {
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
