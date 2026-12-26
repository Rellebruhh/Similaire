package source

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"time"
)

// robotsName is the name this program has in the User-agent lines of a robots.txt.
const robotsName = "similaire-harvester"

// maxCrawlDelay is the longest pause between two requests that a site may ask for. Above it the site is not read at
// all: a pause of an hour would hold up the run, and reading faster than the site asks is not an option.
const maxCrawlDelay = 5 * time.Minute

// robotsRule is one Allow or Disallow line, with the path in the form in which paths are compared.
type robotsRule struct {
	pattern string
	allow   bool
}

// robotsGroup is the lines that follow one or more User-agent lines.
type robotsGroup struct {
	names    []string // lower case
	rules    []robotsRule
	delay    time.Duration
	signalNo bool
}

// robots is what a robots.txt says to this program.
type robots struct {
	rules []robotsRule
	// delay is the Crawl-delay of the group that applies, which is no part of RFC 9309 but is used by the sites we read.
	delay time.Duration
	// refused is true when a Content-Signal says no to search or to AI input.
	refused bool
}

// parseRobots reads a robots.txt by the rules of RFC 9309 for the group of similaire-harvester, or else the groups of *.
// A group that names us replaces the groups of *, several groups of the same name are one, names are compared without
// capitals, and the longest matching rule wins (see allows). It never fails: lines that are not understood are skipped.
func parseRobots(b []byte) robots {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	text := strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n", "\n"), "\r", "\n")
	var (
		groups     []*robotsGroup
		cur        *robotsGroup
		inRules    bool // a line other than User-agent came since the last User-agent
		globalSign bool // a Content-Signal before the first group counts for everyone
	)
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		field, value = strings.ToLower(strings.TrimSpace(field)), strings.TrimSpace(value)
		switch field {
		case "user-agent":
			if cur == nil || inRules {
				cur = &robotsGroup{}
				groups = append(groups, cur)
				inRules = false
			}
			cur.names = append(cur.names, strings.ToLower(value))
		case "allow", "disallow":
			if cur == nil {
				continue
			}
			inRules = true
			if value == "" {
				continue // an empty Disallow allows everything, an empty Allow says nothing
			}
			cur.rules = append(cur.rules, robotsRule{pattern: normalizeRobotsPath(value), allow: field == "allow"})
		case "crawl-delay":
			if cur == nil {
				continue
			}
			inRules = true
			if d, ok := parseCrawlDelay(value); ok && d > cur.delay {
				cur.delay = d
			}
		case "content-signal":
			no := signalSaysNo(value)
			if cur == nil {
				globalSign = globalSign || no
				continue
			}
			inRules = true
			cur.signalNo = cur.signalNo || no
		}
	}
	var applies []*robotsGroup
	for _, g := range groups {
		for _, n := range g.names {
			if n == robotsName {
				applies = append(applies, g)
				break
			}
		}
	}
	if len(applies) == 0 {
		for _, g := range groups {
			for _, n := range g.names {
				if n == "*" {
					applies = append(applies, g)
					break
				}
			}
		}
	}
	r := robots{refused: globalSign}
	for _, g := range applies {
		r.rules = append(r.rules, g.rules...)
		r.delay = max(r.delay, g.delay)
		r.refused = r.refused || g.signalNo
	}
	return r
}

// parseCrawlDelay reads the seconds of a Crawl-delay. Huge numbers are kept as a day, so that they are still above any
// limit, and what is not a number or is below zero is no delay.
func parseCrawlDelay(v string) (time.Duration, bool) {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || f < 0 {
		return 0, false
	}
	return time.Duration(min(f, 86400) * float64(time.Second)), true
}

// signalSaysNo says whether a Content-Signal line refuses search or AI input. Training is not reading, so ai-train does
// not count.
func signalSaysNo(v string) bool {
	for _, part := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k, val = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(val))
		if (k == "search" || k == "ai-input") && val == "no" {
			return true
		}
	}
	return false
}

// allows says whether the path, with its query, may be read: the rule with the longest pattern that matches wins, and
// Allow wins a tie. Without a matching rule everything is allowed.
func (r robots) allows(path string) bool {
	if r.refused {
		return false
	}
	path = normalizeRobotsPath(path)
	best, allow := -1, true
	for _, rule := range r.rules {
		if !robotsMatch(rule.pattern, path) {
			continue
		}
		switch n := len(rule.pattern); {
		case n > best:
			best, allow = n, rule.allow
		case n == best && rule.allow:
			allow = true
		}
	}
	return allow
}

// allowed says whether the robots.txt allows this program to read the path (with its query, if it has one).
func allowed(robots []byte, path string) bool { return parseRobots(robots).allows(path) }

// robotsMatch says whether a path starts with the pattern. * stands for any text and a $ at the end for the end of the
// path.
func robotsMatch(pattern, path string) bool {
	anchored := strings.HasSuffix(pattern, "$")
	if anchored {
		pattern = pattern[:len(pattern)-1]
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(path, parts[0]) {
		return false
	}
	path = path[len(parts[0]):]
	if len(parts) == 1 {
		return !anchored || path == ""
	}
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(path, part)
		if i < 0 {
			return false
		}
		path = path[i+len(part):]
	}
	last := parts[len(parts)-1]
	if anchored {
		return strings.HasSuffix(path, last)
	}
	return strings.Contains(path, last)
}

// normalizeRobotsPath writes a path or a pattern so that two ways of writing the same octets are equal: percent-encoded
// letters and digits are decoded, every other octet that is not plain ASCII is written as %XX in capitals. * and $ stay.
func normalizeRobotsPath(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s)+0 && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			v := unhex(s[i+1])<<4 | unhex(s[i+2])
			i += 2
			if isUnreserved(v) {
				b.WriteByte(v)
			} else {
				b.WriteByte('%')
				b.WriteByte(hex[v>>4])
				b.WriteByte(hex[v&15])
			}
			continue
		}
		if c <= ' ' || c >= 0x7f {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

func isUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}
