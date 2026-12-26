package source

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func savedPage(t testing.TB, site string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "launch", site+"_page.html"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ldPage is a page whose scripts are the given texts.
func ldPage(scripts ...string) []byte {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><title>t</title>")
	for _, s := range scripts {
		b.WriteString(`<script type="application/ld+json">` + s + `</script>`)
	}
	b.WriteString("</head><body><p>text</p></body></html>")
	return []byte(b.String())
}

const ldPageURL = "https://launch.example/p/thing"

func lsDeref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

func TestReadsRealPages(t *testing.T) {
	for _, tc := range []struct {
		site, pageURL, link, name string
		date                      string
	}{
		{"uneed", "https://www.uneed.best/tool/oravo", "https://oravo.ai/", "Oravo", ""},
		{"tinylaunch", "https://www.tinylaunch.com/launch/33889-songhug", "https://songhug.me", "SongHug", "2026-12-21T00:00:00Z"},
		{"peerpush", "https://peerpush.com/p/modeinspect", "https://modeinspect.com/?utm_source=peerpush&ref=peerpush", "Modeinspect", "2026-10-29T00:00:30Z"},
		{"devhunt", "https://devhunt.org/tool/wufoo", "https://wufoo.com", "Wufoo", ""},
	} {
		t.Run(tc.site, func(t *testing.T) {
			c := appData(savedPage(t, tc.site), tc.pageURL)
			if c == nil {
				t.Fatal("no app data")
			}
			if c.Name != tc.name || c.SourceURL != tc.pageURL {
				t.Errorf("name %q, source_url %q", c.Name, c.SourceURL)
			}
			if got := lsDeref(c.URL); got != tc.link {
				t.Errorf("url = %q, want %q", got, tc.link)
			}
			if c.RepoURL != nil {
				t.Errorf("repo_url = %q, want none", *c.RepoURL)
			}
			if c.Tagline == nil || len(*c.Tagline) < 10 {
				t.Errorf("no description: %v", c.Tagline)
			}
			if tc.date == "" && c.CreatedAt != nil {
				t.Errorf("date = %v, want none: the page has no datePublished", c.CreatedAt)
			}
			if tc.date != "" && (c.CreatedAt == nil || c.CreatedAt.UTC().Format("2006-01-02T15:04:05Z") != tc.date) {
				t.Errorf("date = %v, want %s", c.CreatedAt, tc.date)
			}
			if c.Topics == nil {
				t.Error("topics are nil, they must be a list")
			}
		})
	}
	// What the keywords and the category give.
	c := appData(savedPage(t, "uneed"), "https://www.uneed.best/tool/oravo")
	if want := []string{"desktop apps", "writing", "dictation", "business"}; !reflect.DeepEqual(c.Topics, want) {
		t.Errorf("uneed topics = %v, want %v", c.Topics, want)
	}
	c = appData(savedPage(t, "peerpush"), "https://peerpush.com/p/modeinspect")
	if len(c.Topics) < 5 || c.Topics[0] != "ai" || c.Topics[1] != "developer tools" || c.Topics[len(c.Topics)-1] != "developerapplication" {
		t.Errorf("peerpush topics = %v", c.Topics)
	}
}

func TestAppDataForms(t *testing.T) {
	ok := func(extra string) string {
		return `{"@type":"SoftwareApplication","name":"Thing","description":"Does things",` + extra + `"url":"https://thing.example/"}`
	}
	cases := []struct {
		name  string
		page  []byte
		check func(t *testing.T, c *Candidate)
	}{
		{"a list of types", ldPage(`{"@type":["Thing","WebApplication"],"name":"A","url":"https://a.example"}`), func(t *testing.T, c *Candidate) {
			if c.Name != "A" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"MobileApplication", ldPage(`{"@type":"MobileApplication","name":"M","url":"https://m.example"}`), func(t *testing.T, c *Candidate) {
			if c.Name != "M" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"a type with its address", ldPage(`{"@type":"https://schema.org/SoftwareApplication","name":"S","url":"https://s.example"}`), func(t *testing.T, c *Candidate) {
			if c.Name != "S" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"a list of objects", ldPage(`[{"@type":"WebSite","name":"Site"},{"@type":"WebApplication","name":"L","url":"https://l.example"}]`), func(t *testing.T, c *Candidate) {
			if c.Name != "L" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"a graph", ldPage(`{"@context":"https://schema.org","@graph":[{"@type":"BreadcrumbList"},{"@type":"SoftwareApplication","name":"G","url":"https://g.example"}]}`), func(t *testing.T, c *Candidate) {
			if c.Name != "G" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"a graph in a list", ldPage(`[{"@graph":[{"@type":"SoftwareApplication","name":"GL","url":"https://gl.example"}]}]`), func(t *testing.T, c *Candidate) {
			if c.Name != "GL" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"the first one wins, in the first script", ldPage(
			`{"@type":"SoftwareApplication","name":"First","url":"https://one.example"}`,
			`{"@type":"SoftwareApplication","name":"Second","url":"https://two.example"}`), func(t *testing.T, c *Candidate) {
			if c.Name != "First" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"the first one wins, in one graph", ldPage(`{"@graph":[{"@type":"SoftwareApplication","name":"One","url":"https://one.example"},{"@type":"WebApplication","name":"Two","url":"https://two.example"}]}`), func(t *testing.T, c *Candidate) {
			if c.Name != "One" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"broken JSON next to good JSON", ldPage(`{"@type":"SoftwareApplication","name":"Broken",`, `not json at all`, ``, `{"@type":"SoftwareApplication","name":"Good","url":"https://good.example"}`), func(t *testing.T, c *Candidate) {
			if c.Name != "Good" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"other scripts are not read", []byte(`<html><head><script>var x={"@type":"SoftwareApplication","name":"No"}</script>` +
			`<script type="application/json">{"@type":"SoftwareApplication","name":"NoEither","url":"https://no.example"}</script>` +
			`<script type="application/ld+json">{"@type":"SoftwareApplication","name":"Yes","url":"https://yes.example"}</script></head></html>`), func(t *testing.T, c *Candidate) {
			if c.Name != "Yes" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"the type of the script in capitals", []byte(`<script type="Application/LD+JSON ">{"@type":"SoftwareApplication","name":"Caps","url":"https://caps.example"}</script>`), func(t *testing.T, c *Candidate) {
			if c.Name != "Caps" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"text that looks like a script is not one", []byte(`<p>&lt;script type="application/ld+json"&gt;{"@type":"SoftwareApplication","name":"Fake"}&lt;/script&gt;</p>` +
			`<!-- <script type="application/ld+json">{"@type":"SoftwareApplication","name":"Comment","url":"https://c.example"}</script> -->` +
			`<script type="application/ld+json">{"@type":"SoftwareApplication","name":"Real","url":"https://real.example"}</script>`), func(t *testing.T, c *Candidate) {
			if c.Name != "Real" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"HTML entities are unescaped once", ldPage(`{"@type":"SoftwareApplication","name":"Tom &amp; Jerry &lt;3","description":"a &amp;amp; b &quot;q&quot; &#39;s&#39; &eacute;","url":"https://tj.example/?a=1&amp;b=2"}`), func(t *testing.T, c *Candidate) {
			if c.Name != "Tom & Jerry <3" {
				t.Errorf("name %q", c.Name)
			}
			if got := lsDeref(c.Tagline); got != `a &amp; b "q" 's' é` {
				t.Errorf("description %q", got)
			}
			if got := lsDeref(c.URL); got != "https://tj.example/?a=1&b=2" {
				t.Errorf("url %q", got)
			}
		}},
		{"the name is unescaped once too", ldPage(`{"@type":"SoftwareApplication","name":"a &amp;amp; b","url":"https://n.example"}`), func(t *testing.T, c *Candidate) {
			if c.Name != "a &amp; b" {
				t.Errorf("name %q", c.Name)
			}
		}},
		{"a string for sameAs", ldPage(`{"@type":"SoftwareApplication","name":"S","sameAs":"https://own.example/"}`), func(t *testing.T, c *Candidate) {
			if got := lsDeref(c.URL); got != "https://own.example/" {
				t.Errorf("url %q", got)
			}
		}},
		{"a list for sameAs", ldPage(`{"@type":"SoftwareApplication","name":"S","sameAs":["https://twitter.com/x","https://own.example/"]}`), func(t *testing.T, c *Candidate) {
			if got := lsDeref(c.URL); got != "https://own.example/" {
				t.Errorf("url %q", got)
			}
		}},
		{"the url of another host wins over sameAs", ldPage(`{"@type":"SoftwareApplication","name":"S","url":"https://app.example/","sameAs":["https://other.example/"]}`), func(t *testing.T, c *Candidate) {
			if got := lsDeref(c.URL); got != "https://app.example/" {
				t.Errorf("url %q", got)
			}
		}},
		{"a url on the site itself, also with www, gives way to sameAs", ldPage(`{"@type":"SoftwareApplication","name":"S","url":"https://www.launch.example/p/thing","sameAs":["https://other.example/"]}`), func(t *testing.T, c *Candidate) {
			if got := lsDeref(c.URL); got != "https://other.example/" {
				t.Errorf("url %q", got)
			}
		}},
		{"a relative url is the site itself", ldPage(`{"@type":"SoftwareApplication","name":"S","url":"/p/thing","sameAs":["https://other.example/"]}`), func(t *testing.T, c *Candidate) {
			if got := lsDeref(c.URL); got != "https://other.example/" {
				t.Errorf("url %q", got)
			}
		}},
		{"addresses that are not web addresses are no link", ldPage(`{"@type":"SoftwareApplication","name":"S","url":"javascript:alert(1)","sameAs":["mailto:a@b.example","ftp://f.example/x","//cdn.example/x","https://ok.example/"]}`), func(t *testing.T, c *Candidate) {
			if got := lsDeref(c.URL); got != "https://ok.example/" {
				t.Errorf("url %q", got)
			}
		}},
		{"social sites are no link", ldPage(`{"@type":"SoftwareApplication","name":"S","sameAs":["https://bsky.app/profile/x","https://discord.com/x","https://discord.gg/x","https://facebook.com/x","https://www.instagram.com/x","https://linkedin.com/x","https://medium.com/@x","https://producthunt.com/p/x","https://reddit.com/r/x","https://t.me/x","https://threads.net/@x","https://tiktok.com/@x","https://twitter.com/x","https://x.com/x","https://youtube.com/x","https://m.youtube.com/x","https://own.example/"]}`), func(t *testing.T, c *Candidate) {
			if got := lsDeref(c.URL); got != "https://own.example/" {
				t.Errorf("url %q", got)
			}
		}},
		{"only social sites: no link at all", ldPage(`{"@type":"SoftwareApplication","name":"S","sameAs":["https://twitter.com/x","https://x.com/x"]}`), func(t *testing.T, c *Candidate) {
			if c.URL != nil || c.RepoURL != nil {
				t.Errorf("url %v, repo %v", lsDeref(c.URL), lsDeref(c.RepoURL))
			}
		}},
		{"only GitHub is left: the repo", ldPage(`{"@type":"SoftwareApplication","name":"S","sameAs":["https://twitter.com/x","https://github.com/own/thing"]}`), func(t *testing.T, c *Candidate) {
			if c.URL != nil || lsDeref(c.RepoURL) != "https://github.com/own/thing" {
				t.Errorf("url %v, repo %v", lsDeref(c.URL), lsDeref(c.RepoURL))
			}
		}},
		{"GitHub with more in the path is the repo", ldPage(`{"@type":"SoftwareApplication","name":"S","sameAs":["https://www.github.com/own/thing/tree/main/docs?x=1"]}`), func(t *testing.T, c *Candidate) {
			if lsDeref(c.RepoURL) != "https://github.com/own/thing" {
				t.Errorf("repo %v", lsDeref(c.RepoURL))
			}
		}},
		{"a GitHub profile is not a repo", ldPage(`{"@type":"SoftwareApplication","name":"S","sameAs":["https://github.com/own","https://github.com/"]}`), func(t *testing.T, c *Candidate) {
			if c.URL != nil || c.RepoURL != nil {
				t.Errorf("url %v, repo %v", lsDeref(c.URL), lsDeref(c.RepoURL))
			}
		}},
		{"a real link wins over GitHub", ldPage(`{"@type":"SoftwareApplication","name":"S","sameAs":["https://github.com/own/thing","https://own.example/"]}`), func(t *testing.T, c *Candidate) {
			if lsDeref(c.URL) != "https://own.example/" || c.RepoURL != nil {
				t.Errorf("url %v, repo %v", lsDeref(c.URL), lsDeref(c.RepoURL))
			}
		}},
		{"a url that is a repo is the repo", ldPage(`{"@type":"SoftwareApplication","name":"S","url":"https://github.com/own/thing"}`), func(t *testing.T, c *Candidate) {
			if c.URL != nil || lsDeref(c.RepoURL) != "https://github.com/own/thing" {
				t.Errorf("url %v, repo %v", lsDeref(c.URL), lsDeref(c.RepoURL))
			}
		}},
		{"keywords as a list, split at commas, lower case, no repeats", ldPage(ok(`"keywords":["Alpha, Beta","beta"," GAMMA ",""],"applicationCategory":["Tools","Alpha"],`)), func(t *testing.T, c *Candidate) {
			if want := []string{"alpha", "beta", "gamma", "tools"}; !reflect.DeepEqual(c.Topics, want) {
				t.Errorf("topics = %v, want %v", c.Topics, want)
			}
		}},
		{"keywords as a string", ldPage(ok(`"keywords":"One, Two,Three,, ","applicationCategory":"Games",`)), func(t *testing.T, c *Candidate) {
			if want := []string{"one", "two", "three", "games"}; !reflect.DeepEqual(c.Topics, want) {
				t.Errorf("topics = %v, want %v", c.Topics, want)
			}
		}},
		{"keywords of another type are no keywords", ldPage(ok(`"keywords":{"a":1},"applicationCategory":7,`)), func(t *testing.T, c *Candidate) {
			if len(c.Topics) != 0 || c.Topics == nil {
				t.Errorf("topics = %#v", c.Topics)
			}
		}},
		{"no name, no app", ldPage(`{"@type":"SoftwareApplication","url":"https://x.example"}`), nil},
		{"a name of blanks, no app", ldPage(`{"@type":"SoftwareApplication","name":"  ","url":"https://x.example"}`), nil},
		{"a name that is not text, no app", ldPage(`{"@type":"SoftwareApplication","name":["a"],"url":"https://x.example"}`), nil},
		{"other types, no app", ldPage(`{"@type":"Organization","name":"Org"}`, `{"@type":["Product","SoftwareSourceCode"],"name":"X"}`), nil},
		{"no scripts", []byte("<html><body>nothing</body></html>"), nil},
		{"no HTML", []byte{0, 1, 2, 3}, nil},
		{"nothing", nil, nil},
		{"null and numbers", ldPage(`null`, `12`, `"text"`, `[null, 3]`), nil},
		{"a description that is not text is none", ldPage(`{"@type":"SoftwareApplication","name":"N","description":5,"url":"https://n.example"}`), func(t *testing.T, c *Candidate) {
			if c.Tagline != nil {
				t.Errorf("tagline %q", *c.Tagline)
			}
		}},
		{"a blank description is none", ldPage(`{"@type":"SoftwareApplication","name":"N","description":"   ","url":"https://n.example"}`), func(t *testing.T, c *Candidate) {
			if c.Tagline != nil {
				t.Errorf("tagline %q", *c.Tagline)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := appData(tc.page, ldPageURL)
			if tc.check == nil {
				if c != nil {
					t.Fatalf("got an app: %+v", *c)
				}
				return
			}
			if c == nil {
				t.Fatal("no app data")
			}
			if c.SourceURL != ldPageURL {
				t.Errorf("source_url %q", c.SourceURL)
			}
			tc.check(t, c)
		})
	}
}

func TestAppDataDates(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"2026-12-21", "2026-12-21T00:00:00Z"},
		{"2026-10-29T00:00:30.375Z", "2026-10-29T00:00:30Z"},
		{"2026-10-29T10:00:00+02:00", "2026-10-29T08:00:00Z"},
		{"2026-10-29T10:00:00", "2026-10-29T10:00:00Z"},
		{"2026-10-29 10:00:00", "2026-10-29T10:00:00Z"},
		{" 2026-10-29 ", "2026-10-29T00:00:00Z"},
		{"soon", ""},
		{"", ""},
		{"2026-13-45", ""},
		{"1700000000", ""},
	} {
		c := appData(ldPage(`{"@type":"SoftwareApplication","name":"N","url":"https://n.example","datePublished":"`+tc.in+`"}`), ldPageURL)
		got := ""
		if c.CreatedAt != nil {
			got = c.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		if got != tc.want {
			t.Errorf("datePublished %q: got %q, want %q", tc.in, got, tc.want)
		}
	}
	c := appData(ldPage(`{"@type":"SoftwareApplication","name":"N","url":"https://n.example","datePublished":1700000000}`), ldPageURL)
	if c.CreatedAt != nil {
		t.Errorf("a number is no date: %v", c.CreatedAt)
	}
}

func TestAppDataCutsTextToTheLimits(t *testing.T) {
	long := strings.Repeat("é", 5000) // two bytes each: a cut by bytes would break one
	var kw []string
	for i := 0; i < 80; i++ {
		kw = append(kw, "k"+strings.Repeat("x", i%3)+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	c := appData(ldPage(`{"@type":"SoftwareApplication","name":"`+long+`","description":"`+long+`","url":"https://n.example","keywords":"`+strings.Join(kw, ",")+`"}`), ldPageURL)
	if c == nil {
		t.Fatal("no app")
	}
	if n := len([]rune(c.Name)); n != 200 {
		t.Errorf("name has %d characters, want 200", n)
	}
	if n := len([]rune(*c.Tagline)); n != 2000 {
		t.Errorf("description has %d characters, want 2000", n)
	}
	if len(c.Topics) != 50 {
		t.Errorf("%d topics, want 50", len(c.Topics))
	}
	// The cut comes after the unescaping, and never inside a character.
	c = appData(ldPage(`{"@type":"SoftwareApplication","name":"`+strings.Repeat("&amp;", 300)+`","url":"https://n.example"}`), ldPageURL)
	if c.Name != strings.Repeat("&", 200) {
		t.Errorf("name %q", c.Name)
	}
	// Names and descriptions that are shorter are not touched, not even trimmed inside.
	c = appData(ldPage(`{"@type":"SoftwareApplication","name":" A  b ","description":"x\ty","url":"https://n.example"}`), ldPageURL)
	if c.Name != "A  b" || lsDeref(c.Tagline) != "x\ty" {
		t.Errorf("name %q, description %q", c.Name, lsDeref(c.Tagline))
	}
}

func TestAppDataIsBoundedAndSafe(t *testing.T) {
	// Deep nesting, an enormous list and a page that is not UTF-8 neither crash nor take long.
	deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	graph := strings.Repeat(`{"@graph":`, 400) + `[{"@type":"SoftwareApplication","name":"Deep","url":"https://deep.example"}]` + strings.Repeat("}", 400)
	for _, page := range [][]byte{
		ldPage(deep),
		ldPage(graph),
		[]byte("<script type=\"application/ld+json\">\xff\xfe{\"@type\":\"SoftwareApplication\",\"name\":\"\xff\"}</script>"),
		[]byte(`<script type="application/ld+json">{"@type":"SoftwareApplication","name":"Unclosed"`),
		[]byte(strings.Repeat("<div>", 100000)),
	} {
		_ = appData(page, ldPageURL) // must return
	}
	if c := appData(ldPage(graph), ldPageURL); c != nil {
		t.Errorf("an app 400 graphs deep was taken: %+v", *c)
	}
}
