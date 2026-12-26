package contract

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const root = "../../../../"

func checker(t *testing.T) *Checker {
	t.Helper()
	c, err := New(root + "schema/app.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sampleLines(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(root + "fixtures/catalog.sample.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func TestSampleCatalogPasses(t *testing.T) {
	lines := sampleLines(t)
	n, err := checker(t).Catalog(strings.NewReader(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	if n != len(lines) || n < 20 {
		t.Fatalf("checked %d entries, file has %d", n, len(lines))
	}
}

func TestSampleUsesKnownCategories(t *testing.T) {
	raw, err := os.ReadFile(root + "policy/categories.json")
	if err != nil {
		t.Fatal(err)
	}
	var cats []struct{ Slug string }
	if err := json.Unmarshal(raw, &cats); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{"uncategorized": true}
	for _, c := range cats {
		known[c.Slug] = true
	}
	for _, line := range sampleLines(t) {
		var e struct {
			Key        string
			Categories []string
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		for _, c := range e.Categories {
			if !known[c] {
				t.Errorf("%s: unknown category %q", e.Key, c)
			}
		}
	}
}

func TestSampleUsesKnownSources(t *testing.T) {
	raw, err := os.ReadFile(root + "policy/sources.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []struct {
		Name string
		URLs []string
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, s := range list {
		if known[s.Name] {
			t.Errorf("%s is listed twice", s.Name)
		}
		known[s.Name] = true
		if len(s.URLs) == 0 {
			t.Errorf("%s has no address", s.Name)
		}
		for _, u := range s.URLs {
			if !strings.HasPrefix(u, "https://") {
				t.Errorf("%s: %s is not https", s.Name, u)
			}
		}
	}
	used := map[string]bool{}
	for _, line := range sampleLines(t) {
		var e struct {
			Key     string
			Sources []struct{ Kind string }
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		for _, s := range e.Sources {
			used[s.Kind] = true
			if !known[s.Kind] {
				t.Errorf("%s: unknown source %q", e.Key, s.Kind)
			}
		}
	}
	if len(used) < 8 {
		t.Errorf("the sample shows only %d sources, so readers would not be tried against the real variety", len(used))
	}
}

// When a store's own page is the app's link, one bad file reported on that store must not condemn everything else on it.
func TestStoreHostsAreShared(t *testing.T) {
	raw, err := os.ReadFile(root + "policy/shared_hosts.txt")
	if err != nil {
		t.Fatal(err)
	}
	shared := map[string]bool{}
	for _, h := range strings.Fields(string(raw)) {
		shared[h] = true
	}
	stores := 0
	for _, line := range sampleLines(t) {
		var e struct {
			Key, URL string
			Sources  []struct{ URL string }
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.URL != e.Sources[0].URL {
			continue
		}
		stores++
		if host, _, _ := strings.Cut(e.Key, "/"); !shared[host] {
			t.Errorf("%s hosts apps for others but is missing from policy/shared_hosts.txt", host)
		}
	}
	if stores < 4 {
		t.Errorf("only %d sample entries link to a store page", stores)
	}
}

func TestCatalogRejects(t *testing.T) {
	c, line := checker(t), sampleLines(t)[0]
	edit := func(field string, value any) string {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		e[field] = value
		out, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	cases := map[string]string{
		"markup in name":         edit("name", "<img src=x onerror=alert(1)>"),
		"reversed text":          edit("tagline", "notes\u202eexe.app"),
		"hidden instructions":    edit("tagline", "notes\U000E0072\U000E0075\U000E006E"),
		"blank name":             edit("name", " "),
		"line break in tagline":  edit("tagline", "one\ntwo"),
		"script link":            edit("url", "javascript:alert(1)"),
		"unencrypted link":       edit("url", "http://example.com"),
		"lookalike link":         edit("url", "https://n\u043etion.example"),
		"name too long":          edit("name", strings.Repeat("a", 81)),
		"too many sources":       edit("sources", sources(21, "https://example.com")),
		"unknown field":          edit("safe", true),
		"impossible date":        edit("checked_at", "2026-13-45T00:00:00Z"),
		"id from another key":    edit("id", "00000000000000000000000000000000"),
		"id of 16 characters":    edit("id", "0000000000000000"),
		"same entry twice":       line + "\n" + line,
		"line that is not JSON":  "not json",
		"line far over the size": `{"name":"` + strings.Repeat("a", MaxLine) + `"}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := c.Catalog(strings.NewReader(in)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// 64 bits can be collided on purpose in seconds, and one repeated id fails the whole catalog, so ids are 128 bits.
func TestIDIsTheFirst32HexCharactersOfTheHash(t *testing.T) {
	// printf KEY | sha256sum
	for key, want := range map[string]string{
		"github.com/n8n-io/n8n":         "29e936f82dfe368433839e4c18283738",
		"evil.example/b89201da56ab030f": "c8716f27af9ce82ddf5e25bc9df4ad4f",
		"evil.example/e2942f7f07f3af29": "c8716f27af9ce82d6d1abbd456d4eccf",
	} {
		if got := ID(key); got != want {
			t.Errorf("ID(%q) = %s, want %s", key, got, want)
		}
	}
}

// Text nobody can see could still reach an AI agent, so the schema has to refuse every such character and nothing else.
func TestSchemaRefusesExactlyTheInvisibleCharacters(t *testing.T) {
	raw, err := os.ReadFile(root + "schema/app.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Defs map[string]struct{ Not struct{ Pattern string } } `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	refused := regexp.MustCompile(schema.Defs["line"].Not.Pattern)
	visible := []*unicode.RangeTable{unicode.L, unicode.M, unicode.N, unicode.P, unicode.S}
	ignorable := []*unicode.RangeTable{unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector}
	wrong := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		assigned := unicode.In(r, visible...) || unicode.In(r, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co)
		if unicode.Is(unicode.Cs, r) || !assigned && !unicode.In(r, ignorable...) {
			continue // Not text, or not in this Go version's tables yet. New emoji must not break old readers.
		}
		want := r == ' ' || r == '\ufe0f' || // emoji need U+FE0F
			unicode.In(r, visible...) && !unicode.In(r, ignorable...) && !strings.ContainsRune("<>\u2800", r)
		if refused.MatchString(string(r)) == want {
			if wrong++; wrong <= 10 {
				t.Errorf("%U: accepted is %v, want %v", r, !want, want)
			}
		}
	}
	if wrong > 10 {
		t.Errorf("%d characters are wrong in total", wrong)
	}
}

func TestLargestEntryFits(t *testing.T) {
	link := "https://" + strings.Repeat("&", 2040) // Go writes & as six bytes
	text := func(n int) string { return strings.Repeat("\U0001F600", n) }
	tags := make([]string, 20)
	for i := range tags {
		tags[i] = strings.Repeat("a", 38) + string(rune('a'+i/10)) + string(rune('a'+i%10))
	}
	key := "example.com/" + strings.Repeat("&", 500)
	line, err := json.Marshal(map[string]any{
		"id": ID(key), "key": key, "name": text(80), "tagline": text(200), "problem": text(300), "url": link, "repo_url": link,
		"categories": []string{strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)}, "tags": tags,
		"open_source": true, "license": strings.Repeat("A", 64), "pricing": "freemium",
		"signals": map[string]any{"stars": 1, "hn_points": 1, "users": 1, "last_activity_at": "2026-12-25T00:00:00Z", "archived": false},
		"sources": sources(20, link), "first_seen_at": "2026-12-25T00:00:00Z", "checked_at": "2026-12-25T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checker(t).Catalog(strings.NewReader(string(line))); err != nil {
		t.Fatalf("%d bytes: %v", len(line), err)
	}
}

func TestManifestNeedsEveryFile(t *testing.T) {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	schema, err := c.Compile(root + "schema/manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	check := func(edit func(files map[string]any)) error {
		file := func() any { return map[string]any{"bytes": 1, "sha256": strings.Repeat("a", 64)} }
		files := map[string]any{"catalog.ndjson": file(), "catalog.sqlite": file(), "delisted.ndjson": file()}
		edit(files)
		raw, err := json.Marshal(map[string]any{
			"schema_version": 1, "generated_at": "2026-12-25T00:00:00Z", "commit": strings.Repeat("a", 40), "entries": 1,
			"feeds": []any{map[string]any{"name": "cert-pl", "entries": 1, "fetched_at": "2026-12-25T00:00:00Z"}}, "files": files,
		})
		if err != nil {
			t.Fatal(err)
		}
		v, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		return schema.Validate(v)
	}
	if err := check(func(map[string]any) {}); err != nil {
		t.Errorf("complete manifest refused: %v", err)
	}
	if check(func(f map[string]any) { delete(f, "delisted.ndjson") }) == nil {
		t.Error("accepted a manifest without the takedown list")
	}
	if check(func(f map[string]any) { f["report.json"] = f["catalog.ndjson"] }) == nil {
		t.Error("accepted a file that must stay private")
	}
}

func sources(n int, link string) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = map[string]any{"kind": "hackernews", "url": link}
	}
	return out
}

// The logs of the daily job are public and every entry comes from strangers, so no error may quote one.
func TestErrorsDontQuoteEntries(t *testing.T) {
	const secret = "SECRETWORDS"
	c := checker(t)
	line := sampleLines(t)[0]
	edit := func(field string, value any) string {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		m[field] = value
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	cases := map[string]string{
		"markup in name":       edit("name", "<b>"+secret),
		"pattern of url":       edit("url", "http://"+secret),
		"too long a tagline":   edit("tagline", strings.Repeat(secret, 100)),
		"wrong type":           edit("tags", secret),
		"unknown field":        edit(secret, true),
		"bad enum":             edit("pricing", secret),
		"broken id":            edit("id", secret),
		"broken key":           edit("key", secret+"!"),
		"id of another key":    edit("id", strings.Repeat("0", 32)),
		"not JSON":             "{" + secret,
		"a line of a stranger": secret + strings.Repeat("x", MaxLine),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := c.Catalog(strings.NewReader(in))
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(secret)) {
				t.Errorf("the error quotes the entry: %v", err)
			}
			if !strings.HasPrefix(err.Error(), "line 1") {
				t.Errorf("the error doesn't name the line: %v", err)
			}
		})
	}
	// A line that is not JSON gets no more than its number, whatever the parser would say about it.
	for _, in := range []string{"{" + secret, `{"name":"` + secret + `\q"}`, `{"stars": 1` + secret + `}`} {
		if _, err := c.Catalog(strings.NewReader(in)); err == nil || err.Error() != "line 1: not valid JSON" {
			t.Errorf("got %v", err)
		}
	}
	// What it does say: the line, the id, the field and the rule.
	_, err := c.Catalog(strings.NewReader(edit("name", "<b>")))
	if want := "line 1 (id 0154820e0d55e5db62f8547001495613): /name breaks"; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("got %v, want it to start with %q", err, want)
	}
}
