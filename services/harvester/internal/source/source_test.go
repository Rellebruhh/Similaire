package source

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// policy returns the real policy folder of the repository.
func policy(t testing.TB) string {
	t.Helper()
	return filepath.Join("..", "..", "..", "..", "policy")
}

func realPolicy(t testing.TB) ([]Source, Limits) {
	t.Helper()
	s, l, err := Load(policy(t))
	if err != nil {
		t.Fatal(err)
	}
	return s, l
}

func sourceNamed(t testing.TB, name string) Source {
	t.Helper()
	s, _ := realPolicy(t)
	for _, x := range s {
		if x.Name == name {
			return x
		}
	}
	t.Fatalf("policy/sources.json has no source %q", name)
	return Source{}
}

var testNow = time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

func str(s string) *string { return &s }
func num(n int64) *int64   { return &n }
func at(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

// copyPolicy copies the policy folder to a new one, so a test can change a file.
func copyPolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"sources.json", "limits.json", "categories.json"} {
		b, err := os.ReadFile(filepath.Join(policy(t), f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadReadsTheRealPolicy(t *testing.T) {
	sources, l := realPolicy(t)
	if len(sources) != 19 || sources[0].Name != "homebrew" || sources[len(sources)-1].Name != "hackernews" {
		t.Fatalf("got %d sources, first %q", len(sources), sources[0].Name)
	}
	seen := map[string]bool{}
	for _, s := range sources {
		if s.Name == "" || len(s.URLs) == 0 || seen[s.Name] {
			t.Errorf("source %+v is empty or repeated", s)
		}
		seen[s.Name] = true
	}
	for _, s := range sources {
		switch s.Name {
		case "wikidata":
			if !s.EditedByMany || s.EveryDays != 7 || s.Reviewed {
				t.Errorf("wikidata: %+v", s)
			}
		case "github":
			if s.OwnPages != "github.com/" || s.URLs[0] != "https://api.github.com/graphql" {
				t.Errorf("github: %+v", s)
			}
		case "wordpress-plugins":
			if s.MinUsers != 1000 {
				t.Errorf("wordpress: %+v", s)
			}
		case "huggingface-spaces":
			if s.MinLikes == 0 {
				t.Errorf("huggingface: %+v", s)
			}
		case "peerpush":
			if s.Page == "" {
				t.Errorf("peerpush: %+v", s)
			}
		}
	}
	want := Limits{
		CoolingOffDays: 30, MinOwnerAgeDays: 90, HNMinPoints: 10, HNWindowDays: 365, GitHubMinStars: 50,
		GitHubPushedWithinDays: 365, GitHubMaxPagesPerTopic: 5, MaxNewPerSource: 3000, MaxRemovedRatio: 0.2,
		MaxSourceLossRatio: 0.1, ForgetWaitingAfterDays: 21, PagesPerSitePerRun: 3000, PageIntervalSeconds: 1, MinutesPerSource: 75,
		PageRefreshDays: 90, MaxNameChars: 80, MaxTaglineChars: 200, MaxTags: 20,
		BoughtStars: BoughtStars{Hours: 3, Owners: 4, StarRatio: 0.015, Stars: 2, MaxAgeDays: 365},
		SkipTopics:  []string{"awesome", "awesome-list", "tutorial", "course", "boilerplate", "template", "starter-kit", "dataset", "interview", "roadmap", "dotfiles", "jichang", "jichangtuijian"},
	}
	if !reflect.DeepEqual(l, want) {
		t.Errorf("limits:\n got %+v\nwant %+v", l, want)
	}
}

// Every field the real files hold must be a field of the Go types, or Load would refuse them: this reads the files
// again without Load and compares the names.
func TestEveryFieldOfThePolicyIsKnown(t *testing.T) {
	names := func(typ reflect.Type) map[string]bool {
		m := map[string]bool{}
		for i := 0; i < typ.NumField(); i++ {
			m[strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]] = true
		}
		return m
	}
	var sources []map[string]json.RawMessage
	var limits map[string]json.RawMessage
	for file, into := range map[string]any{"sources.json": &sources, "limits.json": &limits} {
		b, err := os.ReadFile(filepath.Join(policy(t), file))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, into); err != nil {
			t.Fatal(err)
		}
	}
	known := names(reflect.TypeOf(Source{}))
	for _, s := range sources {
		for k := range s {
			if !known[k] {
				t.Errorf("sources.json has a field %q that Source does not know", k)
			}
		}
	}
	known = names(reflect.TypeOf(Limits{}))
	for k := range limits {
		if !known[k] {
			t.Errorf("limits.json has a field %q that Limits does not know", k)
		}
	}
	for k := range known {
		if _, ok := limits[k]; !ok && k != "" {
			t.Errorf("Limits has a field %q that limits.json does not have", k)
		}
	}
}

func TestLoadRefusesUnknownFields(t *testing.T) {
	for _, tc := range []struct{ file, old, new string }{
		{"sources.json", `"name": "homebrew",`, `"name": "homebrew", "surprise": 1,`},
		{"limits.json", `"cooling_off_days": 30,`, `"cooling_off_days": 30, "surprise": 1,`},
	} {
		dir := copyPolicy(t)
		b, _ := os.ReadFile(filepath.Join(dir, tc.file))
		changed := strings.Replace(string(b), tc.old, tc.new, 1)
		if changed == string(b) {
			t.Fatalf("%s: the test text is not in the file", tc.file)
		}
		_ = os.WriteFile(filepath.Join(dir, tc.file), []byte(changed), 0o600)
		_, _, err := Load(dir)
		if err == nil || !strings.Contains(err.Error(), tc.file) {
			t.Errorf("%s: got %v, want an error that names the file", tc.file, err)
		}
	}
}

// The four numbers of the bought-stars rule are the gate's. The harvester only has to read them, and must not take a
// file in which the rule can never or always fire.
func TestLoadRefusesABoughtStarsRuleWithAZero(t *testing.T) {
	for _, field := range []string{"hours", "owners", "star_ratio", "stars", "max_age_days"} {
		dir := copyPolicy(t)
		b, _ := os.ReadFile(filepath.Join(dir, "limits.json"))
		re := regexp.MustCompile(`("` + field + `": )[0-9.]+`)
		changed := re.ReplaceAllString(string(b), "${1}0")
		if changed == string(b) {
			t.Fatalf("%s: the test text is not in the file", field)
		}
		_ = os.WriteFile(filepath.Join(dir, "limits.json"), []byte(changed), 0o600)
		_, _, err := Load(dir)
		if err == nil || !strings.Contains(err.Error(), "bought_stars") || !strings.Contains(err.Error(), field) {
			t.Errorf("%s: got %v, want an error that names bought_stars and the field", field, err)
		}
	}
	dir := copyPolicy(t)
	b, _ := os.ReadFile(filepath.Join(dir, "limits.json"))
	changed := strings.Replace(string(b), `"hours": 3,`, `"hours": 3, "minutes": 5,`, 1)
	if changed == string(b) {
		t.Fatal("the test text is not in the file")
	}
	_ = os.WriteFile(filepath.Join(dir, "limits.json"), []byte(changed), 0o600)
	if _, _, err := Load(dir); err == nil {
		t.Error("an unknown field inside bought_stars is no error")
	}
}

func TestLoadRefusesBrokenFiles(t *testing.T) {
	for name, content := range map[string]string{
		"sources.json": `[{"name":"a","urls":["https://a.example/"]}] []`,
		"limits.json":  `{"hn_min_points": "ten"}`,
	} {
		dir := copyPolicy(t)
		_ = os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600)
		if _, _, err := Load(dir); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	dir := copyPolicy(t)
	_ = os.Remove(filepath.Join(dir, "limits.json"))
	if _, _, err := Load(dir); err == nil {
		t.Error("a missing limits.json is no error")
	}
	dir = copyPolicy(t)
	_ = os.WriteFile(filepath.Join(dir, "sources.json"), []byte(`[{"name":"a","urls":["https://a.example/"]},{"name":"a","urls":["https://b.example/"]}]`), 0o600)
	if _, _, err := Load(dir); err == nil {
		t.Error("two sources with one name are no error")
	}
}

func TestTopics(t *testing.T) {
	topics, err := Topics(policy(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(topics) != 91 || topics[0] != "ai-agent" {
		t.Errorf("got %d topics, first %q", len(topics), topics[0])
	}
	seen := map[string]bool{}
	for _, x := range topics {
		if seen[x] {
			t.Errorf("%q twice", x)
		}
		seen[x] = true
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "categories.json"), []byte(`[
	 {"slug":"a","topics":["x","y"],"labels":[],"keywords":[]},
	 {"slug":"b","topics":["y","z","x"],"labels":[],"keywords":[]}]`), 0o600)
	got, err := Topics(dir)
	if err != nil || !reflect.DeepEqual(got, []string{"x", "y", "z"}) {
		t.Errorf("got %v, %v", got, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "categories.json"), []byte(`[{"slug":"a","topics":["x"],"labels":[],"keywords":[],"extra":1}]`), 0o600)
	if _, err := Topics(dir); err == nil {
		t.Error("an unknown field is no error")
	}
}

func TestDecodeEachLeavesOutWhatDoesNotFit(t *testing.T) {
	type item struct {
		N string `json:"n"`
		V int    `json:"v"`
	}
	raw := func(ss ...string) []json.RawMessage {
		var out []json.RawMessage
		for _, s := range ss {
			out = append(out, json.RawMessage(s))
		}
		return out
	}
	l := Limits{MaxSourceLossRatio: 0.1}
	good := `{"n":"a","v":1}`
	goods := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = good
		}
		return out
	}
	got, odd := decodeEach[item](raw(append(goods(19), `{"n":5,"v":"x"}`)...))
	if odd != 1 || len(got) != 19 {
		t.Fatalf("one odd item in 20: got %d items and %d odd", len(got), odd)
	}
	// null is not an item, whatever the type is
	got, odd = decodeEach[item](raw(append(goods(19), `null`)...))
	if odd != 1 || len(got) != 19 {
		t.Fatalf("null: got %d items and %d odd", len(got), odd)
	}
	got, odd = decodeEach[item](raw(append(goods(17), `{"n":1}`, `[]`, `"x"`)...))
	if odd != 3 || len(got) != 17 {
		t.Errorf("3 of 20: got %d items and %d odd", len(got), odd)
	}
	if got, odd = decodeEach[item](nil); odd != 0 || len(got) != 0 {
		t.Errorf("no items: %v, %d", got, odd)
	}
	// the items that fit keep their order
	got, odd = decodeEach[item](raw(`{"n":"1"}`, `[]`, `{"n":"2"}`, `{"n":"3"}`))
	if odd != 1 || len(got) != 3 || got[0].N != "1" || got[1].N != "2" || got[2].N != "3" {
		t.Errorf("order: %+v", got)
	}
	_ = l
}

func TestTooOdd(t *testing.T) {
	l := Limits{MaxSourceLossRatio: 0.1}
	err := tooOdd(3, 20, l)
	if err == nil || !strings.Contains(err.Error(), "3") || !strings.Contains(err.Error(), "20") {
		t.Errorf("3 of 20: got %v, want an error with both numbers", err)
	}
	if err := tooOdd(2, 20, l); err != nil {
		t.Errorf("2 of 20 is the ratio itself: %v", err)
	}
	if err := tooOdd(0, 0, l); err != nil {
		t.Errorf("no items: %v", err)
	}
	if err := tooOdd(1, 1, l); err == nil {
		t.Error("the only item does not fit and that is no error")
	}
	if err := tooOdd(0, 1000, l); err != nil {
		t.Errorf("%v", err)
	}
	// counted over the whole source: 100 good items, then a page of 3 with one odd, is 1 of 103
	if err := tooOdd(1, 103, l); err != nil {
		t.Errorf("%v", err)
	}
}

func TestSplitShared(t *testing.T) {
	c := func(name, link string) Candidate {
		return Candidate{Source: "s", Name: name, URL: str(link), Topics: []string{}}
	}
	parts := func(list []Candidate) string {
		var out []string
		for _, x := range list {
			out = append(out, x.Name+"="+x.Part)
		}
		return strings.Join(out, " ")
	}
	t.Run("the shortest id keeps the link", func(t *testing.T) {
		got := splitShared([]Candidate{c("Long", "https://x.example/a"), c("Short", "https://X.example/a/"), c("Mid", "https://x.example/a")}, []string{"longer-id", "id", "mid-id"})
		if parts(got) != "Long=longer-id Short= Mid=mid-id" {
			t.Errorf("got %s", parts(got))
		}
	})
	t.Run("a tie goes to the first by name", func(t *testing.T) {
		got := splitShared([]Candidate{c("Zed", "https://x.example/"), c("Alpha", "https://x.example/")}, []string{"zed", "alp"})
		if parts(got) != "Zed=zed Alpha=" {
			t.Errorf("got %s", parts(got))
		}
	})
	t.Run("different links stay alone", func(t *testing.T) {
		got := splitShared([]Candidate{c("A", "https://x.example/a"), c("B", "https://x.example/b"), c("C", "https://y.example/a")}, []string{"a", "b", "c"})
		if parts(got) != "A= B= C=" {
			t.Errorf("got %s", parts(got))
		}
	})
	t.Run("the repo link counts before the homepage", func(t *testing.T) {
		a, b := c("A", "https://one.example/"), c("B", "https://two.example/")
		a.RepoURL, b.RepoURL = str("https://github.com/o/r"), str("https://github.com/o/r/")
		got := splitShared([]Candidate{a, b}, []string{"aa", "b"})
		if parts(got) != "A=aa B=" {
			t.Errorf("got %s", parts(got))
		}
	})
	t.Run("an id names one product", func(t *testing.T) {
		got := splitShared([]Candidate{c("First", "https://x.example/1"), c("Second", "https://x.example/2"), c("Third", "https://x.example/3")}, []string{"App", "app", "other"})
		if parts(got) != "First= Third=" {
			t.Errorf("got %s", parts(got))
		}
	})
	t.Run("ids are made safe for a part", func(t *testing.T) {
		got := splitShared([]Candidate{c("A", "https://x.example/"), c("B", "https://x.example/")}, []string{"a", "B C/Ä@1+x_y.z"})
		if got[1].Part != "b-c--@1+x_y.z" {
			t.Errorf("got %q", got[1].Part)
		}
	})
	t.Run("an empty id names nothing", func(t *testing.T) {
		got := splitShared([]Candidate{c("A", "https://x.example/"), c("B", "https://y.example/")}, []string{"", "b"})
		if parts(got) != "B=" {
			t.Errorf("got %s", parts(got))
		}
	})
	t.Run("a listing without a link is left alone", func(t *testing.T) {
		n := Candidate{Source: "s", Name: "N", Topics: []string{}}
		got := splitShared([]Candidate{n, n}, []string{"n1", "n2"})
		if parts(got) != "N= N=" {
			t.Errorf("got %s", parts(got))
		}
	})
	t.Run("the input is not changed", func(t *testing.T) {
		in := []Candidate{c("A", "https://x.example/"), c("B", "https://x.example/")}
		_ = splitShared(in, []string{"a", "bb"})
		if in[1].Part != "" {
			t.Error("the caller's list was changed")
		}
	})
	t.Run("a list and ids that don't match are a mistake of the code", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		splitShared([]Candidate{c("A", "https://x.example/")}, nil)
	})
}

func TestFit(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		date string
		keep bool
	}{
		{"year 9999", "9999-12-31T23:59:59Z", false},
		{"year 1", "0001-01-01T00:00:00Z", false},
		{"just before 1970", "1969-12-31T23:59:59Z", false},
		{"the first second of 1970", "1970-01-01T00:00:00Z", true},
		{"a day and a second ahead", "2026-12-26T12:00:01Z", false},
		{"a day ahead", "2026-12-26T12:00:00Z", true},
		{"yesterday", "2026-12-24T12:00:00Z", true},
	} {
		in := Candidate{Topics: []string{}, CreatedAt: at(tc.date), OwnerCreatedAt: at(tc.date), LastActivityAt: at(tc.date)}
		out := fit(in, now)
		for _, got := range []*time.Time{out.CreatedAt, out.OwnerCreatedAt, out.LastActivityAt} {
			if (got != nil) != tc.keep {
				t.Errorf("%s: kept=%v, want %v", tc.name, got != nil, tc.keep)
			}
		}
	}
	for _, tc := range []struct {
		n    int64
		keep bool
	}{{-1, false}, {0, true}, {1, true}, {1 << 53, true}, {1<<53 + 1, false}, {-1 << 62, false}, {1<<63 - 1, false}} {
		out := fit(Candidate{Stars: num(tc.n), HNPoints: num(tc.n), Users: num(tc.n)}, now)
		for _, got := range []*int64{out.Stars, out.HNPoints, out.Users} {
			if (got != nil) != tc.keep || got != nil && *got != tc.n {
				t.Errorf("%d: got %v, keep %v", tc.n, got, tc.keep)
			}
		}
	}
	// what is kept has whole seconds and is in UTC
	odd := time.Date(2026, 1, 2, 3, 4, 5, 678901234, time.FixedZone("x", 2*3600))
	out := fit(Candidate{CreatedAt: &odd}, now)
	if got := out.CreatedAt.Format(time.RFC3339Nano); got != "2026-01-02T01:04:05Z" {
		t.Errorf("got %s", got)
	}
	if fit(Candidate{}, now).Topics == nil {
		t.Error("topics are null")
	}
	// the input does not change
	in := Candidate{Stars: num(-5)}
	_ = fit(in, now)
	if *in.Stars != -5 {
		t.Error("fit changed its input")
	}
}

func TestHTTPSForTheMainLink(t *testing.T) {
	for _, tc := range []struct {
		name        string
		url, repo   *string
		wantURL     string
		wantChanged bool
	}{
		{"old link", str("http://example.org/app"), nil, "https://example.org/app", true},
		{"capitals", str("HTTP://Example.org/App"), nil, "https://Example.org/App", true},
		{"blank repo", str("http://example.org/"), str(" "), "https://example.org/", true},
		{"already https", str("https://example.org/"), nil, "https://example.org/", false},
		{"beside a repo", str("http://example.org/"), str("https://github.com/o/r"), "http://example.org/", false},
		{"no scheme at all", str("example.org"), nil, "example.org", false},
		{"http inside the path", str("https://example.org/?u=http://x"), nil, "https://example.org/?u=http://x", false},
	} {
		got, changed := upgradeHTTP(Candidate{URL: tc.url, RepoURL: tc.repo})
		if *got.URL != tc.wantURL || changed != tc.wantChanged {
			t.Errorf("%s: got %q %v, want %q %v", tc.name, *got.URL, changed, tc.wantURL, tc.wantChanged)
		}
	}
	got, changed := upgradeHTTP(Candidate{})
	if got.URL != nil || changed {
		t.Error("a candidate without a link changed")
	}
}

func TestFinishLeavesOutItemsWithoutALink(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	in := []Candidate{
		{Name: "none"},
		{Name: "blank", URL: str("  "), RepoURL: str("")},
		{Name: "url", URL: str("http://a.example/")},
		{Name: "repo", RepoURL: str("https://github.com/o/r")},
	}
	got := finish(in, now)
	if len(got) != 2 || got[0].Name != "url" || *got[0].URL != "https://a.example/" || got[1].Name != "repo" {
		t.Errorf("got %+v", got)
	}
	for _, c := range got {
		if c.Topics == nil {
			t.Error("topics are null")
		}
	}
}

func TestCandidateIsWrittenWithExactFieldNames(t *testing.T) {
	var buf bytes.Buffer
	c := Candidate{Source: "s", SourceURL: "https://s.example/", Name: "n", CreatedAt: at("2026-01-02T03:04:05Z")}
	if err := json.NewEncoder(&buf).Encode(c); err != nil {
		t.Fatal(err)
	}
	want := `{"source":"s","source_url":"https://s.example/","name":"n","tagline":null,"url":null,"repo_url":null,"license":null,` +
		`"topics":[],"created_at":"2026-01-02T03:04:05Z","owner_created_at":null,"last_activity_at":null,"stars":null,` +
		`"hn_points":null,"users":null,"archived":false,"lookup":false}` + "\n"
	if buf.String() != want {
		t.Errorf("got  %s\nwant %s", buf.String(), want)
	}
	c.Part = "x"
	b, _ := json.Marshal(c)
	if !strings.Contains(string(b), `"part":"x"`) {
		t.Errorf("part is not written: %s", b)
	}
	// a pointer to a candidate and a candidate inside a list are written the same way
	b, _ = json.Marshal([]*Candidate{{Name: "n"}})
	if !strings.Contains(string(b), `"topics":[]`) {
		t.Errorf("topics of a listed candidate: %s", b)
	}
}

// fixtureKeys are the field names of the candidates that the gate tests of the Rust side use.
func fixtureKeys(t *testing.T) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "fixtures", "gate-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Candidates []map[string]json.RawMessage `json:"candidates"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, c := range f.Cases {
		for _, cand := range c.Candidates {
			for k := range cand {
				keys[k] = true
			}
		}
	}
	if len(keys) < 15 {
		t.Fatalf("only %d keys in the fixtures: %v", len(keys), keys)
	}
	return keys
}

func keysOf(t *testing.T, c Candidate) map[string]bool {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

// TestCandidateMatchesRust is the other half of the ones in the readers' files: the candidate of each source has the
// names of the fixtures, and nothing else but the one the Rust side added later (lookup).
func TestCandidateMatchesRust(t *testing.T) {
	want := fixtureKeys(t)
	want["lookup"] = true
	delete(want, "part")
	for name, c := range map[string]Candidate{"empty": {}, "github": githubExample(t), "hackernews": hnExample(t), "homebrew": brewExample(t)} {
		got := keysOf(t, c)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: names differ:\n got %v\nwant %v", name, sortedKeys(got), sortedKeys(want))
		}
	}
	withPart := keysOf(t, Candidate{Part: "x"})
	if !withPart["part"] {
		t.Error("part is not written when it is set")
	}
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// strictRecord reads a line the way record.rs does: no unknown field, numbers that are whole and not negative, dates
// of whole seconds that end in Z.
type strictRecord struct {
	Source         string   `json:"source"`
	SourceURL      string   `json:"source_url"`
	Name           string   `json:"name"`
	Tagline        *string  `json:"tagline"`
	URL            *string  `json:"url"`
	RepoURL        *string  `json:"repo_url"`
	License        *string  `json:"license"`
	Part           *string  `json:"part"`
	Topics         []string `json:"topics"`
	CreatedAt      *string  `json:"created_at"`
	OwnerCreatedAt *string  `json:"owner_created_at"`
	LastActivityAt *string  `json:"last_activity_at"`
	Stars          *uint64  `json:"stars"`
	HNPoints       *uint64  `json:"hn_points"`
	Users          *uint64  `json:"users"`
	Archived       bool     `json:"archived"`
	Lookup         bool     `json:"lookup"`
}

var wholeSeconds = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

func readLikeRust(t *testing.T, line []byte, now time.Time) strictRecord {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var r strictRecord
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("the gate would refuse the line: %v\n%s", err, line)
	}
	if r.Topics == nil {
		t.Fatalf("topics is null: the gate would refuse the file\n%s", line)
	}
	for _, d := range []*string{r.CreatedAt, r.OwnerCreatedAt, r.LastActivityAt} {
		if d == nil {
			continue
		}
		if !wholeSeconds.MatchString(*d) {
			t.Fatalf("date %q is not whole seconds ending in Z", *d)
		}
		p, err := time.Parse(time.RFC3339, *d)
		if err != nil || p.Year() < 1970 || p.After(now.Add(24*time.Hour)) {
			t.Fatalf("date %q is out of range", *d)
		}
	}
	for _, n := range []*uint64{r.Stars, r.HNPoints, r.Users} {
		if n != nil && *n > 1<<53 {
			t.Fatalf("number %d is above 2^53", *n)
		}
	}
	return r
}

func TestOddCandidatesAreReadByTheStrictRules(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	far := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	old := time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)
	frac := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.FixedZone("x", -5*3600))
	odd := []Candidate{
		{Source: "s", SourceURL: "https://s.example/", Name: "a", URL: str("https://a.example/"), CreatedAt: &far, OwnerCreatedAt: &old, LastActivityAt: &frac, Stars: num(-4), Users: num(1 << 62), HNPoints: num(-1)},
		{Source: "s", SourceURL: "https://s.example/", Name: "b", RepoURL: str("https://github.com/o/r"), Topics: nil},
		{Source: "s", SourceURL: "https://s.example/", Name: "c\u2028\n\"\\\x00", URL: str("http://c.example/")},
	}
	var buf bytes.Buffer
	for _, c := range finish(odd, now) {
		if err := json.NewEncoder(&buf).Encode(c); err != nil {
			t.Fatalf("a candidate that cannot be written: %v", err)
		}
	}
	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("got %d lines: one candidate must be one line", len(lines))
	}
	for _, l := range lines {
		readLikeRust(t, l, now)
	}
	if r := readLikeRust(t, lines[0], now); r.CreatedAt != nil || r.OwnerCreatedAt != nil || r.Stars != nil || r.Users != nil || r.HNPoints != nil ||
		r.LastActivityAt == nil || *r.LastActivityAt != "2026-01-02T08:04:05Z" {
		t.Errorf("odd values were not dropped: %+v", r)
	}
}

// Every reader's candidate in the tests below goes through here too.
func wellFormed(t *testing.T, list []Candidate, now time.Time) {
	t.Helper()
	for _, c := range list {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		readLikeRust(t, b, now)
		if c.URL == nil && c.RepoURL == nil {
			t.Errorf("%s has no link", c.Name)
		}
		if c.RepoURL == nil && c.URL != nil && strings.HasPrefix(strings.ToLower(*c.URL), "http://") {
			t.Errorf("%s: a main link is http", c.Name)
		}
	}
}

func TestExampleHelpersAreFilled(t *testing.T) {
	for _, c := range []Candidate{githubExample(t), hnExample(t), brewExample(t)} {
		if c.Source == "" || c.Name == "" {
			t.Errorf("empty example: %+v", c)
		}
	}
}
