package threats

import (
	"hash/fnv"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// idnaProfile turns a name with non-Latin letters into its xn-- form the way the gate does: the rules of a browser's
// address bar, so no rule is stricter than what the gate accepts.
var idnaProfile = idna.New(
	idna.MapForLookup(),
	idna.StrictDomainName(false),
	idna.CheckHyphens(false),
	idna.CheckJoiners(true),
	idna.BidiRule(),
)

// plainHost says whether name is a host name that can be asked about: lower case ASCII, at least two labels of up to 63
// letters, digits, hyphens and underscores, no label that starts or ends with a hyphen, and a last label that is not
// a number, so an IP address is not one. name has no trailing dot.
func plainHost(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return true
		}
	}
	return false
}

// validHost says whether a line of a domain list is a host name. A trailing dot is part of the notation, and case does
// not matter. A name in letters other than Latin is not counted: a list of them is no reason to stop, but a list that
// has nothing else is no list either.
func validHost(line string) bool {
	return plainHost(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(line)), "."))
}

// validAddress says whether a line is an http or https address with a host.
func validAddress(line string) bool {
	line = strings.TrimSpace(line)
	var rest string
	switch {
	case len(line) >= 8 && strings.EqualFold(line[:8], "https://"):
		rest = line[8:]
	case len(line) >= 7 && strings.EqualFold(line[:7], "http://"):
		rest = line[7:]
	default:
		return false
	}
	for i := 0; i < len(line); i++ {
		if c := line[i]; c <= ' ' || c == 0x7f {
			return false
		}
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	return rest != ""
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// normalHost gives host the one spelling that the gate compares: lower case, in xn-- form, without a trailing dot and
// without www. in front. It fails for what is not a host name with a dot.
func normalHost(host string) (string, bool) {
	host = strings.TrimSuffix(host, ".")
	if !isASCII(host) {
		// A byte that is not text becomes U+FFFD, which the rules of an address bar let through.
		if !utf8.ValidString(host) || strings.ContainsRune(host, utf8.RuneError) {
			return "", false
		}
		ascii, err := idnaProfile.ToASCII(host)
		if err != nil {
			return "", false
		}
		host = ascii
	}
	host = strings.ToLower(host)
	if rest, found := strings.CutPrefix(host, "www."); found && strings.Contains(rest, ".") {
		host = rest
	}
	if !plainHost(host) {
		return "", false
	}
	return host, true
}

// validScheme says whether s can be the part of an address before ://.
func validScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return false
		}
	}
	return true
}

func validPort(s string) bool {
	if len(s) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n <= 65535
}

// HostOf reads the host out of an address, or out of a bare host name, in the spelling that the gate compares
// (lower case, xn-- form, without www. and a trailing dot). It says false for everything that is not a host name with a
// dot: an IP address, localhost, a name that is not valid, an address that is not one. The gate holds those apps itself.
func HostOf(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	explicit := false // the address has a scheme or starts with //
	if i := strings.Index(s, "://"); i >= 0 && validScheme(s[:i]) {
		s, explicit = s[i+3:], true
	} else if strings.HasPrefix(s, "//") {
		s, explicit = s[2:], true
	}
	auth := s
	if end := strings.IndexAny(s, "/?#\\"); end >= 0 {
		if s[end] == '\\' {
			return "", false // some readers take it for a slash and some do not
		}
		auth = s[:end]
	}
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		if !explicit {
			return "", false // user@host is an e-mail address, not an address of a page
		}
		auth = auth[at+1:]
	}
	if c := strings.LastIndexByte(auth, ':'); c >= 0 {
		if !validPort(auth[c+1:]) {
			return "", false
		}
		auth = auth[:c]
	}
	if auth == "" || strings.ContainsAny(auth, "[]%") {
		return "", false
	}
	return normalHost(auth)
}

// HostsOf is HostOf for many, sorted and without repeats.
func HostsOf(raws []string) []string {
	set := make(map[string]struct{}, len(raws))
	for _, r := range raws {
		if h, ok := HostOf(r); ok {
			set[h] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// DayNumber counts the days since 1970-01-01 in UTC, and goes below zero before that.
func DayNumber(t time.Time) int64 {
	const day = 24 * 60 * 60
	s := t.Unix()
	d := s / day
	if s%day < 0 {
		d--
	}
	return d
}

// weekday is the day of the week of a day number, 0 to 6, also for a number below zero.
func weekday(day int64) uint64 { return uint64(((day % 7) + 7) % 7) }

// slot is the day of the week on which a known host is asked: the FNV-1a hash (64 bits) of its name, divided by 7.
func slot(host string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(host))
	return h.Sum64() % 7
}

// Select says which hosts to ask on the day with that number. candidates are the hosts (or addresses) that today's
// listings name, last are those of the last catalog. A host that the last catalog does not have is asked every day, and
// one that it has once a week, on the day of the week that its name hashes to. Over any 7 days in a row, each known host
// is asked exactly once. The hosts of the last catalog that no candidate names are asked too: silent sources still speak
// for them.
func Select(day int64, candidates, last []string) []string {
	cand, known := HostsOf(candidates), HostsOf(last)
	isKnown := make(map[string]struct{}, len(known))
	for _, h := range known {
		isKnown[h] = struct{}{}
	}
	today := weekday(day)
	set := make(map[string]struct{})
	for _, h := range cand {
		if _, ok := isKnown[h]; !ok || slot(h) == today {
			set[h] = struct{}{}
		}
	}
	for _, h := range known {
		if slot(h) == today {
			set[h] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}
