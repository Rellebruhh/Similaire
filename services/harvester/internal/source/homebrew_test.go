package source

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

const brewHost = "formulae.brew.sh"

type cask struct {
	Token      string `json:"token"`
	Name       any    `json:"name"`
	Desc       any    `json:"desc"`
	Homepage   any    `json:"homepage"`
	Deprecated bool   `json:"deprecated"`
	Disabled   bool   `json:"disabled"`
}

func plain(token, home string) cask {
	return cask{Token: token, Name: []string{strings.ToUpper(token[:1]) + token[1:]}, Desc: "d " + token, Homepage: home}
}

func brew(t *testing.T, body []byte) (*safehttp.Client, func() ([]Candidate, error)) {
	t.Helper()
	c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != brewHost || r.URL.Path != "/api/cask.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}), brewHost)
	_, l := realPolicy(t)
	s := sourceNamed(t, "homebrew")
	return c, func() ([]Candidate, error) { return Homebrew(t.Context(), c, s, l, clock.Now()) }
}

func brewOf(t *testing.T, casks ...any) func() ([]Candidate, error) {
	t.Helper()
	b, err := json.Marshal(casks)
	if err != nil {
		t.Fatal(err)
	}
	_, run := brew(t, b)
	return run
}

func byName(list []Candidate) map[string]Candidate {
	m := map[string]Candidate{}
	for _, c := range list {
		m[c.Name] = c
	}
	return m
}

func TestHomebrewSharedHomepage(t *testing.T) {
	got, err := brewOf(t,
		plain("easyfind", "https://www.devontechnologies.com/apps/freeware"),
		plain("wordservice", "https://www.devontechnologies.com/apps/freeware/"),
		plain("firefox", "https://www.mozilla.org/firefox/"),
		plain("firefox@beta", "https://www.mozilla.org/firefox/channel/desktop/#beta"),
	)()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d candidates, want 3 (firefox@beta is firefox)", len(got))
	}
	m := byName(got)
	if m["Easyfind"].Part != "" || m["Wordservice"].Part != "wordservice" || m["Firefox"].Part != "" {
		t.Errorf("parts: %q %q %q", m["Easyfind"].Part, m["Wordservice"].Part, m["Firefox"].Part)
	}
	if m["Firefox"].SourceURL != "https://formulae.brew.sh/cask/firefox" || *m["Firefox"].URL != "https://www.mozilla.org/firefox/" {
		t.Errorf("firefox: %+v", m["Firefox"])
	}
}

func TestHomebrewVariantsAtTheSignAreOneProduct(t *testing.T) {
	for name, tc := range map[string]struct {
		casks []any
		want  []string
	}{
		"the one without a sign wins":     {[]any{plain("x@beta", "https://x.example/b"), plain("x", "https://x.example/"), plain("x@nightly", "https://x.example/n")}, []string{"x"}},
		"the first by name when none has": {[]any{plain("x@2", "https://x.example/2"), plain("x@10", "https://x.example/10"), plain("x@1", "https://x.example/1")}, []string{"x@1"}},
		"only the part after the sign":    {[]any{plain("xa", "https://x.example/a"), plain("xb@1", "https://x.example/b")}, []string{"xa", "xb@1"}},
		"a disabled one is not a variant": {[]any{cask{Token: "y", Name: []string{"Y"}, Homepage: "https://y.example/", Disabled: true}, plain("y@beta", "https://y.example/b")}, []string{"y@beta"}},
	} {
		got, err := brewOf(t, tc.casks...)()
		if err != nil {
			t.Fatal(name, err)
		}
		var tokens []string
		for _, c := range got {
			tokens = append(tokens, strings.TrimPrefix(c.SourceURL, "https://formulae.brew.sh/cask/"))
		}
		if !reflect.DeepEqual(tokens, tc.want) {
			t.Errorf("%s: got %v, want %v", name, tokens, tc.want)
		}
	}
}

func TestHomebrewSkipsFontsDisabledAndTakesDeprecatedAsArchived(t *testing.T) {
	dep := plain("old", "https://old.example/")
	dep.Deprecated = true
	dis := plain("dead", "https://dead.example/")
	dis.Disabled = true
	got, err := brewOf(t, plain("font-fira", "https://fira.example/"), plain("fontastic", "https://fontastic.example/"), dis, dep, plain("live", "https://live.example/"))()
	if err != nil {
		t.Fatal(err)
	}
	m := byName(got)
	if len(got) != 3 || m["Old"].Name == "" || !m["Old"].Archived || m["Live"].Archived || m["Fontastic"].Name == "" {
		t.Errorf("got %+v", got)
	}
}

func TestHomebrewFields(t *testing.T) {
	got, err := brewOf(t,
		cask{Token: "a", Name: []string{"Alpha", "Other"}, Desc: "A tool", Homepage: "http://a.example/"},
		cask{Token: "b", Name: []string{}, Desc: "", Homepage: "https://b.example/"},
		cask{Token: "c", Name: nil, Desc: nil, Homepage: "https://c.example/"},
	)()
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := got[0], got[1], got[2]
	if a.Name != "Alpha" || *a.Tagline != "A tool" || *a.URL != "https://a.example/" || a.RepoURL != nil || a.License != nil ||
		a.Stars != nil || a.Users != nil || a.CreatedAt != nil || a.LastActivityAt != nil || a.Lookup || a.Source != "homebrew" ||
		len(a.Topics) != 0 || a.Topics == nil {
		t.Errorf("a: %+v", a)
	}
	if b.Name != "b" || b.Tagline != nil || c.Name != "c" || c.Tagline != nil {
		t.Errorf("a cask without a name or description: %+v %+v", b, c)
	}
	wellFormed(t, got, testNow)
}

func TestHomebrewLeavesOutCasksWithoutAUsableLink(t *testing.T) {
	got, err := brewOf(t, plain("ok", "https://ok.example/"),
		cask{Token: "nolink", Name: []string{"N"}, Homepage: nil}, cask{Token: "blank", Name: []string{"B"}, Homepage: " "},
		cask{Token: "", Name: []string{"E"}, Homepage: "https://e.example/"})()
	if err != nil || len(got) != 1 || got[0].Name != "Ok" {
		t.Errorf("%v %+v", err, got)
	}
}

func TestHomebrewTokenListedTwiceKeepsTheFirst(t *testing.T) {
	first, second := plain("same", "https://one.example/"), plain("same", "https://two.example/")
	first.Desc, second.Desc = "first", "second"
	got, err := brewOf(t, first, second, plain("other", "https://o.example/"))()
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	if m := byName(got); *m["Same"].Tagline != "first" {
		t.Errorf("%+v", m["Same"])
	}
}

func TestHomebrewOldLinksBecomeHTTPS(t *testing.T) {
	got, err := brewOf(t, plain("old", "http://old.example/x"), plain("new", "https://new.example/"))()
	if err != nil || *got[0].URL != "https://new.example/" && *got[0].URL != "https://old.example/x" {
		t.Fatal(err, got)
	}
	if m := byName(got); *m["Old"].URL != "https://old.example/x" {
		t.Errorf("got %q", *m["Old"].URL)
	}
}

// An old http:// link and the https:// link of the same homepage are one link, so two products on them are told apart.
func TestHomebrewHTTPAndHTTPSOfOneHomepageAreShared(t *testing.T) {
	got, err := brewOf(t, plain("aa", "http://shared.example/app"), plain("bbb", "https://shared.example/app"))()
	if err != nil || len(got) != 2 || got[0].Part != "" || got[1].Part != "bbb" {
		t.Errorf("%v %+v", err, got)
	}
}

func TestHomebrewOddItemIsLeftOut(t *testing.T) {
	var casks []any
	for i := 0; i < 30; i++ {
		casks = append(casks, plain(fmt.Sprintf("app%02d", i), fmt.Sprintf("https://app%02d.example/", i)))
	}
	casks = append(casks, map[string]any{"token": "odd", "name": 7, "homepage": []int{1}}, nil)
	got, err := brewOf(t, casks...)()
	if err != nil || len(got) != 30 {
		t.Errorf("got %d, %v", len(got), err)
	}
	// 3 of 10 odd is a changed format
	var many []any
	for i := 0; i < 7; i++ {
		many = append(many, plain(fmt.Sprintf("app%d", i), fmt.Sprintf("https://app%d.example/", i)))
	}
	many = append(many, map[string]any{"token": 1}, map[string]any{"token": 2}, map[string]any{"token": 3})
	if _, err := brewOf(t, many...)(); err == nil {
		t.Error("30 percent odd items is no error")
	}
}

func TestHomebrewFindingNothingIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"empty list":   `[]`,
		"only fonts":   `[{"token":"font-a","name":["A"],"homepage":"https://a.example/"}]`,
		"an object":    `{"casks":[]}`,
		"html":         `<html></html>`,
		"cut off":      `[{"token":"a"`,
		"a string":     `"x"`,
		"all disabled": `[{"token":"a","name":["A"],"homepage":"https://a.example/","disabled":true}]`,
	} {
		_, run := brew(t, []byte(body))
		if _, err := run(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestHomebrewSizeLimit(t *testing.T) {
	if homebrewMaxBytes != 64<<20 {
		t.Errorf("the limit is %d", homebrewMaxBytes)
	}
	old := homebrewMaxBytes
	homebrewMaxBytes = 100
	defer func() { homebrewMaxBytes = old }()
	_, run := brew(t, []byte(`[{"token":"a","name":["A"],"homepage":"https://a.example/"}]`+strings.Repeat(" ", 200)))
	if _, err := run(); !errors.Is(err, safehttp.ErrTooLarge) {
		t.Errorf("got %v", err)
	}
}

func TestHomebrewRealAnswer(t *testing.T) {
	b, err := os.ReadFile("testdata/homebrew_casks.json")
	if err != nil {
		t.Fatal(err)
	}
	_, run := brew(t, b)
	got, err := run()
	if err != nil {
		t.Fatal(err)
	}
	var tokens []string
	for _, c := range got {
		tokens = append(tokens, strings.TrimPrefix(c.SourceURL, "https://formulae.brew.sh/cask/"))
	}
	// 12 casks: a font, a disabled one and the two firefox variants go; the three share links
	want := []string{"0-ad", "1password-cli", "after-dark-classic", "easyfind", "firefox", "packages", "wordservice"}
	if !reflect.DeepEqual(tokens, want) {
		t.Errorf("got %v\nwant %v", tokens, want)
	}
	m := byName(got)
	if !m["After Dark Classic"].Archived && !byTokenArchived(got, "after-dark-classic") {
		t.Error("the deprecated cask is not archived")
	}
	if m["0 A.D."].Name == "" || *m["0 A.D."].Tagline != "Real-time strategy game" {
		t.Errorf("0-ad: %+v", m["0 A.D."])
	}
	if p := byTokenURL(got, "packages"); p == nil || *p.URL != "https://s.sudre.free.fr/Software/Packages/about.html" {
		t.Errorf("the http link of packages: %+v", p)
	}
	wellFormed(t, got, testNow)
}

func byTokenArchived(list []Candidate, token string) bool {
	for _, c := range list {
		if strings.HasSuffix(c.SourceURL, "/"+token) {
			return c.Archived
		}
	}
	return false
}

func byTokenURL(list []Candidate, token string) *Candidate {
	for i, c := range list {
		if strings.HasSuffix(c.SourceURL, "/"+token) {
			return &list[i]
		}
	}
	return nil
}

func TestHomebrewIsDeterministic(t *testing.T) {
	var casks []cask
	for i := 0; i < 60; i++ {
		home := fmt.Sprintf("https://h%d.example/", i%7) // many share a homepage
		casks = append(casks, plain(fmt.Sprintf("app%02d", i), home))
		if i%5 == 0 {
			casks = append(casks, plain(fmt.Sprintf("app%02d@beta", i), home+"b"))
		}
	}
	var first []Candidate
	for run := 0; run < 20; run++ {
		shuffled := append([]cask(nil), casks...)
		rand.New(rand.NewSource(int64(run))).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		b, _ := json.Marshal(shuffled)
		_, do := brew(t, b)
		got, err := do()
		if err != nil {
			t.Fatal(err)
		}
		if run == 0 {
			first = got
			continue
		}
		if !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d gave another list", run)
		}
	}
	// the list is in the order of the tokens
	for i := 1; i < len(first); i++ {
		if first[i-1].SourceURL >= first[i].SourceURL {
			t.Fatalf("not in order: %s %s", first[i-1].SourceURL, first[i].SourceURL)
		}
	}
}

func brewExample(t *testing.T) Candidate {
	t.Helper()
	got, err := brewOf(t, plain("example", "https://example.org/"))()
	if err != nil {
		t.Fatal(err)
	}
	return got[0]
}
