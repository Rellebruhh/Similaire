package source

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func robotsFile(t testing.TB, host string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "launch", "robots-"+host+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRobotsRules(t *testing.T) {
	// The real file of TinyLaunch: product pages may be read, the redirect page of every product may not.
	tiny := robotsFile(t, "www.tinylaunch.com")
	for path, want := range map[string]bool{
		"/launch/1-app":         true,
		"/launch/33889-songhug": true,
		"/go/app":               false,
		"/go/":                  false,
		"/dashboard":            false,
		"/dashboard/x":          false,
		"/api/og":               true, // Allow: /api/og is longer than Disallow: /api
		"/api/og/tool":          true,
		"/api/other":            false,
		"/auth":                 false,
		"/sitemap.xml":          true,
		"/":                     true,
	} {
		if got := allowed(tiny, path); got != want {
			t.Errorf("tinylaunch %s: allowed = %v, want %v", path, got, want)
		}
	}
	// The real file of Uneed: only sorted listings are refused, and a pattern with * and a query works.
	uneed := robotsFile(t, "www.uneed.best")
	for path, want := range map[string]bool{
		"/tool/oravo":              true,
		"/tool/oravo?sortBy=new":   false,
		"/tools?page=2&sortBy=new": false,
		"/tools?orderBy=votes":     false,
		"/tools?page=2":            true,
		"/__sitemap__/tools.xml":   true,
	} {
		if got := allowed(uneed, path); got != want {
			t.Errorf("uneed %s: allowed = %v, want %v", path, got, want)
		}
	}
	// DevHunt: a longer Allow beats a shorter Disallow, and a Disallow without an Allow stays.
	dev := robotsFile(t, "devhunt.org")
	for path, want := range map[string]bool{
		"/tool/wufoo":        true,
		"/api/og/tool/wufoo": true,
		"/api/tool":          false,
		"/private/x":         false,
		"/account/":          false,
	} {
		if got := allowed(dev, path); got != want {
			t.Errorf("devhunt %s: allowed = %v, want %v", path, got, want)
		}
	}
	// PeerPush: the group for * has a Content-Signal that allows search and AI input.
	peer := robotsFile(t, "peerpush.com")
	for path, want := range map[string]bool{"/p/modeinspect": true, "/r/x": false, "/auth/login": true, "/sitemap/0.xml": true} {
		if got := allowed(peer, path); got != want {
			t.Errorf("peerpush %s: allowed = %v, want %v", path, got, want)
		}
	}

	// Rules of RFC 9309.
	for _, tc := range []struct {
		name, robots string
		path         string
		want         bool
	}{
		{"nothing says no", "User-agent: *\n", "/x", true},
		{"empty Disallow allows", "User-agent: *\nDisallow:\n", "/x", true},
		{"Disallow all", "User-agent: *\nDisallow: /\n", "/x", false},
		{"longer Allow wins", "User-agent: *\nDisallow: /p/\nAllow: /p/ok\n", "/p/ok", true},
		{"longer Allow wins, order of lines does not matter", "User-agent: *\nAllow: /p/ok\nDisallow: /p/\n", "/p/ok", true},
		{"longer Disallow wins", "User-agent: *\nAllow: /p/\nDisallow: /p/no\n", "/p/no", false},
		{"Allow wins a tie", "User-agent: *\nDisallow: /p/\nAllow: /p/\n", "/p/x", true},
		{"Allow wins a tie, other order", "User-agent: *\nAllow: /p/\nDisallow: /p/\n", "/p/x", true},
		{"* matches anything", "User-agent: *\nDisallow: /a*c\n", "/abbbc", false},
		{"* matches nothing", "User-agent: *\nDisallow: /a*c\n", "/ac", false},
		{"* does not make a pattern match something else", "User-agent: *\nDisallow: /a*c\n", "/abd", true},
		{"$ ends the path", "User-agent: *\nDisallow: /*.json$\n", "/data.json", false},
		{"$ does not match a longer path", "User-agent: *\nDisallow: /*.json$\n", "/data.json.html", true},
		{"$ does not match a query", "User-agent: *\nDisallow: /data$\n", "/data?x=1", true},
		{"a rule is a prefix", "User-agent: *\nDisallow: /p\n", "/pages", false},
		{"paths are case sensitive", "User-agent: *\nDisallow: /Private\n", "/private", true},
		{"field names are not", "USER-AGENT: *\ndisallow: /x\n", "/x", false},
		{"comments are cut", "User-agent: * # all\nDisallow: /x # no\n", "/x", false},
		{"spaces around the value", "User-agent:   *  \nDisallow:   /x  \n", "/x", false},
		{"CRLF", "User-agent: *\r\nDisallow: /x\r\n", "/x", false},
		{"CR only", "User-agent: *\rDisallow: /x\r", "/x", false},
		{"byte order mark", "\xef\xbb\xbfUser-agent: *\nDisallow: /x\n", "/x", false},
		{"no final newline", "User-agent: *\nDisallow: /x", "/x", false},
		{"a rule before any group is ignored", "Disallow: /x\nUser-agent: *\nAllow: /\n", "/x", true},
		{"percent-encoding is compared decoded", "User-agent: *\nDisallow: /a b\n", "/a%20b", false},
		{"percent-encoding of a letter", "User-agent: *\nDisallow: /%61bc\n", "/abc", false},
		{"percent-encoding in lower case", "User-agent: *\nDisallow: /a%2fb\n", "/a%2Fb", false},
		{"a rule that names no path starts a group only", "User-agent: *\nAllow\nDisallow: /x\n", "/x", false},
		{"empty file", "", "/x", true},
		{"a rule with a query", "User-agent: *\nDisallow: /*?preview=\n", "/p/a?preview=1", false},
		{"the same rule without the query", "User-agent: *\nDisallow: /*?preview=\n", "/p/a", true},
	} {
		if got := allowed([]byte(tc.robots), tc.path); got != tc.want {
			t.Errorf("%s: allowed(%q) = %v, want %v", tc.name, tc.path, got, tc.want)
		}
	}
}

func TestRobotsContentSignal(t *testing.T) {
	// A signal that says no to search or AI input refuses everything, however open the rules are.
	for _, tc := range []struct {
		name, robots string
		want         bool
	}{
		{"ai-input no", "User-agent: *\nContent-Signal: ai-input=no\nAllow: /\n", false},
		{"search no", "User-agent: *\nContent-Signal: search=no\nAllow: /\n", false},
		{"both no", "User-agent: *\nContent-Signal: search=no, ai-input=no\nAllow: /\n", false},
		{"yes to both", "User-agent: *\nContent-Signal: ai-train=yes, search=yes, ai-input=yes\nAllow: /\n", true},
		{"training is not reading", "User-agent: *\nContent-Signal: ai-train=no, search=yes, ai-input=yes\nAllow: /\n", true},
		{"unknown signal", "User-agent: *\nContent-Signal: whatever=no\nAllow: /\n", true},
		{"capitals and spaces", "User-agent: *\ncontent-signal:  Search = NO\nAllow: /\n", false},
		{"no value", "User-agent: *\nContent-Signal: search\nAllow: /\n", true},
		{"signal of a group that is not ours", "User-agent: GPTBot\nContent-Signal: ai-input=no\n\nUser-agent: *\nAllow: /\n", true},
		{"signal of our own group", "User-agent: similaire-harvester\nContent-Signal: ai-input=no\n\nUser-agent: *\nAllow: /\n", false},
		{"signal before any group counts for everyone", "Content-Signal: search=no\nUser-agent: *\nAllow: /\n", false},
	} {
		if got := allowed([]byte(tc.robots), "/p/x"); got != tc.want {
			t.Errorf("%s: allowed = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRobotsNamesUs(t *testing.T) {
	const star = "User-agent: *\nAllow: /\n\n"
	for _, tc := range []struct {
		name, robots string
		path         string
		want         bool
	}{
		{"our group replaces *", star + "User-agent: similaire-harvester\nDisallow: /p/\n", "/p/x", false},
		{"our group may allow what * refuses", "User-agent: *\nDisallow: /\n\nUser-agent: similaire-harvester\nAllow: /\n", "/p/x", true},
		{"capitals in the name", star + "User-agent: Similaire-Harvester\nDisallow: /p/\n", "/p/x", false},
		{"upper case group name", star + "User-agent: SIMILAIRE-HARVESTER\nDisallow: /p/\n", "/p/x", false},
		{"several groups of ours are one", "User-agent: similaire-harvester\nDisallow: /a/\n\nUser-agent: *\nAllow: /\n\nUser-agent: SIMILAIRE-harvester\nDisallow: /b/\n", "/b/x", false},
		{"several groups of ours are one, the first", "User-agent: similaire-harvester\nDisallow: /a/\n\nUser-agent: *\nAllow: /\n\nUser-agent: SIMILAIRE-harvester\nDisallow: /b/\n", "/a/x", false},
		{"several groups of ours are one, an allowed path", "User-agent: similaire-harvester\nDisallow: /a/\n\nUser-agent: *\nDisallow: /c/\n\nUser-agent: similaire-harvester\nDisallow: /b/\n", "/c/x", true},
		{"several groups of * are one", "User-agent: *\nDisallow: /a/\n\nUser-agent: other\nDisallow: /\n\nUser-agent: *\nDisallow: /b/\n", "/b/x", false},
		{"a group of several names", "User-agent: GPTBot\nUser-agent: similaire-harvester\nUser-agent: CCBot\nDisallow: /p/\n\nUser-agent: *\nAllow: /\n", "/p/x", false},
		{"another crawler's group is not ours", "User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n", "/p/x", true},
		{"a longer name is another name", "User-agent: similaire-harvester-extra\nDisallow: /\n\nUser-agent: *\nAllow: /\n", "/p/x", true},
		{"a shorter name is another name", "User-agent: similaire\nDisallow: /\n\nUser-agent: *\nAllow: /\n", "/p/x", true},
		{"no group for us and none for *", "User-agent: GPTBot\nDisallow: /\n", "/p/x", true},
		{"blank lines do not end a group", "User-agent: *\n\nDisallow: /x\n", "/x", false},
		{"a group of several names, rules after blank lines", "User-agent: a\n\nUser-agent: similaire-harvester\n\nDisallow: /x\n", "/x", false},
	} {
		if got := allowed([]byte(tc.robots), tc.path); got != tc.want {
			t.Errorf("%s: allowed(%q) = %v, want %v", tc.name, tc.path, got, tc.want)
		}
	}
}

func TestCrawlDelay(t *testing.T) {
	for _, tc := range []struct {
		name, robots string
		want         time.Duration
	}{
		{"none", "User-agent: *\nAllow: /\n", 0},
		{"of *", "User-agent: *\nCrawl-delay: 10\n", 10 * time.Second},
		{"fractions", "User-agent: *\nCrawl-delay: 0.5\n", 500 * time.Millisecond},
		{"of our group, not of *", "User-agent: *\nCrawl-delay: 10\n\nUser-agent: similaire-harvester\nCrawl-delay: 3\n", 3 * time.Second},
		{"our group without a delay has none", "User-agent: *\nCrawl-delay: 10\n\nUser-agent: similaire-harvester\nDisallow: /x\n", 0},
		{"not of another crawler", "User-agent: SemrushBot\nCrawl-delay: 10\n\nUser-agent: *\nAllow: /\n", 0},
		{"the longest of several groups of ours", "User-agent: similaire-harvester\nCrawl-delay: 2\n\nUser-agent: similaire-harvester\nCrawl-delay: 7\n", 7 * time.Second},
		{"not a number", "User-agent: *\nCrawl-delay: soon\n", 0},
		{"negative", "User-agent: *\nCrawl-delay: -4\n", 0},
		{"capitals", "User-agent: *\nCRAWL-DELAY: 4\n", 4 * time.Second},
		{"the real file of PeerPush has none for us", string(robotsFile(t, "peerpush.com")), 0},
		{"huge numbers stay numbers", "User-agent: *\nCrawl-delay: 99999999999999999999\n", maxCrawlDelay + time.Second},
	} {
		got := parseRobots([]byte(tc.robots)).delay
		if tc.want > maxCrawlDelay {
			if got <= maxCrawlDelay {
				t.Errorf("%s: delay = %v, want more than %v", tc.name, got, maxCrawlDelay)
			}
			continue
		}
		if got != tc.want {
			t.Errorf("%s: delay = %v, want %v", tc.name, got, tc.want)
		}
	}
}
