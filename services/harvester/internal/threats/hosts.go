package threats

import (
	"hash/fnv"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// maxRawHost is the longest host, in bytes as written, that CleanLink reads. A name can be 253 characters long when it is
// converted, and a letter written in another script is a few bytes, and some are removed by the conversion.
const maxRawHost = 1000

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
func plainHost(name string) bool { return plainName(name, true) }

// plainName is plainHost, and with underscore false it is the label rule of the gate's parse_link: letters, digits and
// hyphens, and a last label that is not a number in any of the ways that an address bar reads a number.
func plainName(name string, underscore bool) bool {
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
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || underscore && c == '_') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	if !underscore && (strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "") {
		return false // 0x7f.0x1 is an IP address for an address bar
	}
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

// asciiHost gives host in lower case and in xn-- form, or false. Every host goes through the rules of an address bar,
// also one that is ASCII, because they refuse a label like xn--zzz that is not valid.
func asciiHost(host string) (string, bool) {
	// A byte that is not text becomes U+FFFD, which the rules of an address bar let through.
	if !utf8.ValidString(host) || strings.ContainsRune(host, utf8.RuneError) {
		return "", false
	}
	ascii, err := idnaProfile.ToASCII(host)
	if err != nil {
		return "", false
	}
	return strings.ToLower(ascii), true
}

// CleanLink reads a link once, strictly, and gives the link that we write: the one that goes into the files for the gate.
// Everything that is not clearly one https link to a host name with a dot is not ok. What it lets through, the gate reads
// the same way, with the same host (fixtures/links.json is the proof, in both languages). Where two readers differ on an
// odd address, the address is not read at all, so a host that the gate can read is never one that nobody asked about.
//
// It takes surrounding white space off, then refuses a control character, white space or a backslash anywhere. The scheme
// must be https, in any capitals, followed by //; the gate refuses http. There is no login, no [ ] and no % in the
// authority, and no port but an explicit 443. The host goes through IDNA (lower case, xn-- form, one trailing dot off),
// and with www. off it needs at least two labels of letters, digits and hyphens and no number as the last one.
//
// link has the scheme and the host in lower case and in xn-- form (the www. stays), the path and the query as they were, no
// fragment, and a / if there is no path. host is the host as the gate compares it, without www.
func CleanLink(raw string) (link, host string, ok bool) {
	s := strings.TrimSpace(raw)
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return "", "", false
		}
	}
	if len(s) < len("https://") || !strings.EqualFold(s[:len("https://")], "https://") {
		return "", "", false
	}
	rest := s[len("https://"):]
	auth, tail := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		auth, tail = rest[:end], rest[end:]
	}
	// A host of a link has at most 253 characters once it is converted. Longer ones are refused before any Unicode work is
	// done on them: the rules of an address bar are slow on a host of a megabyte made of combining marks.
	if auth == "" || len(auth) > maxRawHost || strings.ContainsAny(auth, "@%[]") {
		return "", "", false
	}
	if c := strings.LastIndexByte(auth, ':'); c >= 0 {
		if auth[c+1:] != "443" {
			return "", "", false
		}
		auth = auth[:c]
	}
	full, good := asciiHost(auth)
	if !good {
		return "", "", false
	}
	full = strings.TrimSuffix(full, ".")
	host = strings.TrimPrefix(full, "www.")
	if !plainName(host, false) {
		return "", "", false
	}
	if frag := strings.IndexByte(tail, '#'); frag >= 0 {
		tail = tail[:frag]
	}
	if tail == "" || tail[0] == '?' {
		tail = "/" + tail
	}
	link = "https://" + full + tail
	if len(link) > 2048 {
		return "", "", false
	}
	return link, host, true
}

// HostOf gives the host of a link in the spelling that the gate compares (lower case, xn-- form, without www.), as
// CleanLink reads it. A bare host name, such as the hosts of the last catalog are written, is read as a link to it. It says
// false for everything else: an IP address, localhost, a link that is not read. The gate holds an app whose host is not a
// host name with a dot, and CleanLink does not let through what the gate reads differently.
func HostOf(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.ContainsAny(s, ":/\\?#@%[]") {
		s = "https://" + s
	}
	_, host, ok := CleanLink(s)
	return host, ok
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
