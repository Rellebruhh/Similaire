package source

import (
	"bytes"
	"encoding/json"
	"html"
	"net/url"
	"strings"

	"golang.org/x/net/html/atom"
	"golang.org/x/net/publicsuffix"

	xhtml "golang.org/x/net/html"
)

const (
	maxNameRunes        = 200
	maxDescriptionRunes = 2000
	maxTopics           = 50
	// maxGraphDepth is how deep appData looks into lists and @graph. Real pages have two levels.
	maxGraphDepth = 6
)

// appTypes are the types of structured data that name an app.
var appTypes = map[string]bool{"SoftwareApplication": true, "WebApplication": true, "MobileApplication": true}

// notAppLink are the sites that a maker links to from a launch page without them being the app. A host is on the list
// when it is one of these or a subdomain of one.
var notAppLink = []string{
	"bsky.app", "discord.com", "discord.gg", "facebook.com", "github.com", "instagram.com", "linkedin.com", "medium.com",
	"producthunt.com", "reddit.com", "t.me", "threads.net", "tiktok.com", "twitter.com", "x.com", "youtube.com",
}

// appData takes the app out of the structured data of a product page: the first application/ld+json object, also inside
// a list or an @graph, whose @type is SoftwareApplication, WebApplication or MobileApplication. It returns nil when the
// page has none, or when that object has no name. Source is left empty for the caller. The page is read with the HTML
// tokenizer and never with a pattern. Text is unescaped from HTML once and cut to the limits; nothing else is cleaned.
func appData(page []byte, pageURL string) *Candidate {
	z := xhtml.NewTokenizer(bytes.NewReader(page))
	for {
		switch z.Next() {
		case xhtml.ErrorToken:
			return nil
		case xhtml.StartTagToken:
			name, hasAttr := z.TagName()
			if atom.Lookup(name) != atom.Script || !hasAttr || !isLDScript(z) {
				continue
			}
			var text []byte
			for {
				tt := z.Next()
				if tt == xhtml.TextToken {
					text = append(text, z.Text()...)
					continue
				}
				break
			}
			var v any
			if json.Unmarshal(text, &v) != nil {
				continue
			}
			if obj := findApp(v, 0); obj != nil {
				return candidateOf(obj, pageURL)
			}
		}
	}
}

// isLDScript says whether the start tag that the tokenizer is at has type="application/ld+json".
func isLDScript(z *xhtml.Tokenizer) bool {
	for {
		key, val, more := z.TagAttr()
		if string(key) == "type" && strings.EqualFold(strings.TrimSpace(string(val)), "application/ld+json") {
			return true
		}
		if !more {
			return false
		}
	}
}

// findApp returns the first object that is an app, looking into lists and @graph.
func findApp(v any, depth int) map[string]any {
	if depth > maxGraphDepth {
		return nil
	}
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if m := findApp(e, depth+1); m != nil {
				return m
			}
		}
	case map[string]any:
		if isAppType(t["@type"]) {
			return t
		}
		if g, ok := t["@graph"]; ok {
			return findApp(g, depth+1)
		}
	}
	return nil
}

func isAppType(v any) bool {
	var types []any
	switch t := v.(type) {
	case string:
		types = []any{t}
	case []any:
		types = t
	}
	for _, x := range types {
		s, ok := x.(string)
		if !ok {
			continue
		}
		if i := strings.LastIndexAny(s, "/:#"); i >= 0 {
			s = s[i+1:]
		}
		if appTypes[s] {
			return true
		}
	}
	return false
}

func candidateOf(m map[string]any, pageURL string) *Candidate {
	name, _ := m["name"].(string)
	name = strings.TrimSpace(html.UnescapeString(name))
	if name == "" {
		return nil
	}
	c := &Candidate{SourceURL: pageURL, Name: cutRunes(name, maxNameRunes), Topics: []string{}}
	if d, ok := m["description"].(string); ok {
		c.Tagline = text(cutRunes(html.UnescapeString(d), maxDescriptionRunes))
	}
	c.URL, c.RepoURL = appLinks(m, pageURL)
	c.Topics = launchTopics(m)
	if d, ok := m["datePublished"].(string); ok {
		c.CreatedAt = parseDate(d)
	}
	return c
}

// cutRunes cuts s to at most n characters, never inside one.
func cutRunes(s string, n int) string {
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos]
		}
		i++
	}
	return s
}

// stringsOf is a value that is one string or a list of strings. Other items are left out.
func stringsOf(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// launchTopics are the keywords (split at commas) and then the categories, in lower case, without repeats, at most 50.
func launchTopics(m map[string]any) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(html.UnescapeString(s)))
		if s == "" || seen[s] || len(out) >= maxTopics {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, kw := range stringsOf(m["keywords"]) {
		for _, part := range strings.Split(kw, ",") {
			add(part)
		}
	}
	for _, cat := range stringsOf(m["applicationCategory"]) {
		add(cat)
	}
	return out
}

// appLinks finds the app's own link: url if it is on another site, else the first sameAs on another site that is not one
// of notAppLink. When only github.com links are left, the first one that names a repo is the repo_url. A link on
// github.com that names a repo is the repo_url also when it is in url. A link is passed on as written.
func appLinks(m map[string]any, pageURL string) (link, repo *string) {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil, nil
	}
	type cand struct {
		raw   string
		isURL bool
	}
	var candidates []cand
	if s, ok := m["url"].(string); ok {
		candidates = append(candidates, cand{s, true})
	}
	for _, s := range stringsOf(m["sameAs"]) {
		candidates = append(candidates, cand{s, false})
	}
	for _, cd := range candidates {
		raw, first := strings.TrimSpace(html.UnescapeString(cd.raw)), cd.isURL
		u, ok := webAddress(raw)
		if !ok || sameSite(u.Hostname(), base.Hostname()) {
			continue
		}
		if isGitHub(u.Hostname()) {
			if repo == nil {
				if r := repoOf(u); r != "" {
					repo = &r
				}
			}
			continue
		}
		if !first && onList(u.Hostname()) {
			continue
		}
		return &raw, nil
	}
	return nil, repo
}

// webAddress parses an absolute http or https address with a host.
func webAddress(s string) (*url.URL, bool) {
	l := strings.ToLower(s)
	if !strings.HasPrefix(l, "https://") && !strings.HasPrefix(l, "http://") {
		return nil, false
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	return u, true
}

func isGitHub(host string) bool {
	host = strings.ToLower(host)
	return host == "github.com" || host == "www.github.com"
}

// repoOf is https://github.com/OWNER/NAME for an address on github.com whose path starts with two names, else "".
func repoOf(u *url.URL) string {
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return ""
	}
	owner, name := parts[0], strings.TrimSuffix(parts[1], ".git")
	if owner == "" || name == "" {
		return ""
	}
	return "https://github.com/" + owner + "/" + name
}

func onList(host string) bool {
	host = strings.ToLower(host)
	for _, d := range notAppLink {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// sameSite says whether two hosts belong to the same site, so that www.example.com and example.com are one.
func sameSite(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == b {
		return true
	}
	ea, errA := publicsuffix.EffectiveTLDPlusOne(a)
	eb, errB := publicsuffix.EffectiveTLDPlusOne(b)
	if errA != nil || errB != nil {
		return strings.TrimPrefix(a, "www.") == strings.TrimPrefix(b, "www.")
	}
	return ea == eb
}
