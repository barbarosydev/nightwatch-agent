package redaction

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strings"
)

var (
	// 1. Tokens & credentials (linear-time RE2 patterns).
	digestAuthRe = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*Digest\s+)(?:[A-Za-z0-9_.\-]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)(?:\s*,\s*)?)+`)
	authHeaderRe = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*[A-Za-z][A-Za-z0-9._\-]*\s+)([^\s"',;\}]{4,})`)
	bearerRe     = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._\-+/=]{8,})`)
	prefixedRe   = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_\-]{16,}|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b`)

	secretKeyPat  = `(?:[A-Za-z0-9_]*[_-])?(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?(?:token|secret|key)|cookie|token|secret|password|passwd)`
	kvSecretDblRe = regexp.MustCompile(`(?i)\b(` + secretKeyPat + `)(["']?\s*[=:]\s*)"([^"\r\n]{4,})"`)
	kvSecretSglRe = regexp.MustCompile(`(?i)\b(` + secretKeyPat + `)(["']?\s*[=:]\s*)'([^'\r\n]{4,})'`)
	kvSecretRawRe = regexp.MustCompile(`(?i)\b(` + secretKeyPat + `)(["']?\s*[=:]\s*)([^\s"',;\}]{4,})`)

	// 2. Emails.
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b`)

	// 3. VINs (ISO 3779 17-char excluding I/O/Q, plus vin=KV).
	kvVinRe     = regexp.MustCompile(`(?i)\b(vin["']?\s*[=:]\s*["']?)([A-HJ-NPR-Za-hj-npr-z0-9]{11,17})\b`)
	vinTokenRe  = regexp.MustCompile(`[A-Za-z0-9\-]+`)
	vinStrictRe = regexp.MustCompile(`^[A-HJ-NPR-Z0-9]{17}$`)

	// 4. IPv4 and IPv6 candidates.
	ipv4Re = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	ipv6Re = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[A-Za-z0-9._\-]+)?`)

	// 5. Usernames.
	sshUserRe  = regexp.MustCompile(`(?i)\b(invalid user|for user|Accepted (?:publickey|password|keyboard-interactive) for|Failed (?:password|publickey) for(?: invalid user)?)\s+([A-Za-z0-9._\-]+)`)
	kvUserRe   = regexp.MustCompile(`(?i)\b(user|username|operator)(["']?\s*[=:]\s*["']?)([A-Za-z0-9._\-]+)`)
	homeUserRe = regexp.MustCompile(`(/home/)([A-Za-z0-9._\-]+)`)

	// 6. Phone numbers / MSISDNs.
	kvPhoneRe   = regexp.MustCompile(`(?i)\b(phone|tel|msisdn|oncall|mobile)(["']?\s*[=:]\s*["']?)(\+?[1-9][0-9\-\s()]{7,18}\d)`)
	e164PhoneRe = regexp.MustCompile(`(^|[^A-Za-z0-9_+])(\+[1-9]\d{7,14})\b`)
)

// Result holds redacted text and non-zero category counts.
type Result struct {
	Text   string            `json:"text"`
	Counts map[string]uint32 `json:"counts"`
}

func isAlreadyRedacted(val string) bool {
	return strings.HasPrefix(val, "[REDACTED_")
}

func replaceWithSkip(re *regexp.Regexp, src string, fn func(submatches []string) (string, bool)) (string, uint32) {
	var count uint32
	var b strings.Builder
	last := 0
	for _, loc := range re.FindAllStringSubmatchIndex(src, -1) {
		b.WriteString(src[last:loc[0]])
		subs := make([]string, len(loc)/2)
		for i := range subs {
			if loc[2*i] >= 0 && loc[2*i+1] >= 0 {
				subs[i] = src[loc[2*i]:loc[2*i+1]]
			}
		}
		repl, matched := fn(subs)
		if matched {
			count++
			b.WriteString(repl)
		} else {
			b.WriteString(src[loc[0]:loc[1]])
		}
		last = loc[1]
	}
	b.WriteString(src[last:])
	return b.String(), count
}

// RedactText scrubs tokens, emails, VINs, IPv4/IPv6 addresses, usernames, and phone numbers.
func RedactText(text string) Result {
	counts := map[string]uint32{
		"token": 0,
		"email": 0,
		"vin":   0,
		"ip":    0,
		"user":  0,
		"phone": 0,
	}
	cur := text
	var n uint32

	// 1. Tokens & secrets.
	cur, n = replaceWithSkip(digestAuthRe, cur, func(s []string) (string, bool) {
		if strings.Contains(s[0], "[REDACTED_") {
			return "", false
		}
		return s[1] + "[REDACTED_TOKEN]", true
	})
	counts["token"] += n

	cur, n = replaceWithSkip(authHeaderRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[2]) {
			return "", false
		}
		return s[1] + "[REDACTED_TOKEN]", true
	})
	counts["token"] += n

	cur, n = replaceWithSkip(bearerRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[2]) {
			return "", false
		}
		return s[1] + " [REDACTED_TOKEN]", true
	})
	counts["token"] += n

	cur, n = replaceWithSkip(prefixedRe, cur, func(_ []string) (string, bool) {
		return "[REDACTED_TOKEN]", true
	})
	counts["token"] += n

	cur, n = replaceWithSkip(kvSecretDblRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[3]) {
			return "", false
		}
		return s[1] + s[2] + `"[REDACTED_TOKEN]"`, true
	})
	counts["token"] += n

	cur, n = replaceWithSkip(kvSecretSglRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[3]) {
			return "", false
		}
		return s[1] + s[2] + `'[REDACTED_TOKEN]'`, true
	})
	counts["token"] += n

	cur, n = replaceWithSkip(kvSecretRawRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[3]) {
			return "", false
		}
		return s[1] + s[2] + "[REDACTED_TOKEN]", true
	})
	counts["token"] += n

	// 2. Emails.
	cur, n = replaceWithSkip(emailRe, cur, func(_ []string) (string, bool) {
		return "[REDACTED_EMAIL]", true
	})
	counts["email"] += n

	// 3. VINs.
	cur, n = replaceWithSkip(kvVinRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[2]) {
			return "", false
		}
		return s[1] + "[REDACTED_VIN]", true
	})
	counts["vin"] += n

	cur, n = replaceWithSkip(vinTokenRe, cur, func(s []string) (string, bool) {
		tok := s[0]
		if !vinStrictRe.MatchString(tok) {
			return "", false
		}
		var letters, digits int
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			if c >= 'A' && c <= 'Z' {
				letters++
			} else if c >= '0' && c <= '9' {
				digits++
			}
		}
		if letters >= 3 && digits >= 4 {
			return "[REDACTED_VIN]", true
		}
		return "", false
	})
	counts["vin"] += n

	// 4. IPs (IPv4 + validated IPv6, skipping HH:MM:SS timestamps).
	cur, n = replaceWithSkip(ipv4Re, cur, func(_ []string) (string, bool) {
		return "[REDACTED_IP]", true
	})
	counts["ip"] += n

	cur, n = replaceWithSkip(ipv6Re, cur, func(s []string) (string, bool) {
		raw := s[0]
		addr := raw
		if idx := strings.IndexByte(raw, '%'); idx >= 0 {
			addr = raw[:idx]
		}
		if !strings.Contains(addr, "::") && strings.Count(addr, ":") < 7 {
			return "", false
		}
		ip, err := netip.ParseAddr(addr)
		if err != nil || !ip.Is6() {
			return "", false
		}
		return "[REDACTED_IP]", true
	})
	counts["ip"] += n

	// 5. Usernames.
	cur, n = replaceWithSkip(sshUserRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[2]) {
			return "", false
		}
		return s[1] + " [REDACTED_USER]", true
	})
	counts["user"] += n

	cur, n = replaceWithSkip(kvUserRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[3]) {
			return "", false
		}
		return s[1] + s[2] + "[REDACTED_USER]", true
	})
	counts["user"] += n

	cur, n = replaceWithSkip(homeUserRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[2]) {
			return "", false
		}
		return s[1] + "[REDACTED_USER]", true
	})
	counts["user"] += n

	// 6. Phone numbers.
	cur, n = replaceWithSkip(kvPhoneRe, cur, func(s []string) (string, bool) {
		if isAlreadyRedacted(s[3]) {
			return "", false
		}
		return s[1] + s[2] + "[REDACTED_PHONE]", true
	})
	counts["phone"] += n

	cur, n = replaceWithSkip(e164PhoneRe, cur, func(s []string) (string, bool) {
		return s[1] + "[REDACTED_PHONE]", true
	})
	counts["phone"] += n

	nonZero := make(map[string]uint32)
	for k, v := range counts {
		if v > 0 {
			nonZero[k] = v
		}
	}
	return Result{Text: cur, Counts: nonZero}
}

// RedactMap deep-copies a JSON-like map, scrubbing all string values and accumulating counts.
func RedactMap(in map[string]any, totals map[string]uint32) map[string]any {
	if totals == nil {
		totals = map[string]uint32{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = redactValue(v, totals)
	}
	return out
}

func redactValue(v any, totals map[string]uint32) any {
	switch tv := v.(type) {
	case string:
		res := RedactText(tv)
		for k, c := range res.Counts {
			totals[k] += c
		}
		return res.Text
	case map[string]any:
		return RedactMap(tv, totals)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = redactValue(elem, totals)
		}
		return out
	default:
		return v
	}
}

// SHA256Hex computes the lowercase hex SHA-256 digest of text.
func SHA256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
