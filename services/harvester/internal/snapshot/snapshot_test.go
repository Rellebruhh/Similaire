package snapshot

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/contract"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
	"github.com/santhosh-tekuri/jsonschema/v6"
	_ "modernc.org/sqlite"
)

const (
	root       = "../../../../"
	schemaDir  = root + "schema"
	feedsFile  = root + "policy/feeds.json"
	secretText = "SECRETWORDS"
)

var fetched = time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)

func lists() []threats.Status {
	return []threats.Status{
		{Name: "urlhaus", Entries: 25000, FetchedAt: fetched},
		{Name: "cert-pl", Entries: 60000, FetchedAt: fetched},
		{Name: "phishing-database", Entries: 200000, FetchedAt: fetched},
	}
}

func meta() Meta {
	return Meta{Commit: strings.Repeat("a1", 20), GeneratedAt: time.Date(2026, 12, 26, 3, 0, 0, 0, time.UTC), Feeds: lists()}
}

const delisted = `{"key":"gone.example/app","reason":"gone","since":"2026-12-01T00:00:00Z"}
{"key":"taken.example","reason":"threat_listed","since":"2026-12-20T10:30:00Z"}
`

func sample(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(root + "fixtures/catalog.sample.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// inputs makes the folder the gate leaves behind: the two files and the private report.
func inputs(t *testing.T, catalog []byte, takedowns string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "catalog.ndjson", catalog)
	write(t, dir, "delisted.ndjson", []byte(takedowns))
	write(t, dir, "report.json", []byte(`{"private":true}`))
	return dir
}

func write(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func built(t *testing.T) string {
	t.Helper()
	dir := inputs(t, sample(t), delisted)
	if err := Build(dir, meta()); err != nil {
		t.Fatal(err)
	}
	return dir
}

func verify(dir string) (int, error) { return Verify(dir, schemaDir) }

func names(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Name())
	}
	return out
}

// refresh makes the manifest say what the files say now, like someone who changed a file and covered it up.
func refresh(t *testing.T, dir string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	files := m["files"].(map[string]any)
	for name := range files {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		files[name] = map[string]any{"bytes": len(data), "sha256": hex.EncodeToString(sum[:])}
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, "manifest.json", out)
}

func editFile(t *testing.T, dir, name string, edit func([]byte) []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, name, edit(data))
}

// tamper changes the database with SQL, then fixes the checksum.
func tamper(t *testing.T, dir string, statements ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "catalog.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	refresh(t, dir)
}

func openDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := openReadOnly(filepath.Join(dir, "catalog.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func mustFail(t *testing.T, dir, want string) error {
	t.Helper()
	_, err := verify(dir)
	if err == nil {
		t.Fatal("verified")
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Errorf("the error doesn't name %q: %v", want, err)
	}
	if strings.Contains(err.Error(), secretText) {
		t.Errorf("the error quotes an entry: %v", err)
	}
	return err
}

func TestSampleBuildsAndVerifies(t *testing.T) {
	dir := built(t)
	n, err := verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n != 38 {
		t.Fatalf("verified %d entries, want 38", n)
	}
}

func search(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT a.key FROM apps_fts f JOIN apps a ON a.id = f.id WHERE apps_fts MATCH ? ORDER BY rank, a.key`, query)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return keys
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestSearchFindsWordForms(t *testing.T) {
	db := openDB(t, built(t))
	// The entry says "habit tracker", and "habits" must find it through the porter stemmer.
	if got := search(t, db, `"habits"`); !contains(got, "github.com/habitrpg/habitica") {
		t.Fatalf("found %v", got)
	}
	// The tags are searchable, and only they say "mongodb" there.
	if got := search(t, db, `"mongodb"`); !contains(got, "github.com/habitrpg/habitica") {
		t.Fatalf("found %v", got)
	}
	// The categories are searchable too, and the entry has no other word that is near to "fitness".
	if got := search(t, db, `"fitness"`); !contains(got, "github.com/habitrpg/habitica") {
		t.Fatalf("found %v", got)
	}
}

// quote does what docs/CONTRACT.md tells the MCP server to do.
func quote(q string) string {
	words := strings.Fields(q)
	for i, w := range words {
		words[i] = `"` + strings.ReplaceAll(w, `"`, `""`) + `"`
	}
	return strings.Join(words, " ")
}

type made struct {
	ID          string              `json:"id"`
	Key         string              `json:"key"`
	Name        string              `json:"name"`
	Tagline     *string             `json:"tagline"`
	Problem     *string             `json:"problem"`
	URL         string              `json:"url"`
	RepoURL     *string             `json:"repo_url"`
	Categories  []string            `json:"categories"`
	Tags        []string            `json:"tags"`
	OpenSource  *bool               `json:"open_source"`
	License     *string             `json:"license"`
	Pricing     string              `json:"pricing"`
	Signals     map[string]any      `json:"signals"`
	Sources     []map[string]string `json:"sources"`
	FirstSeenAt string              `json:"first_seen_at"`
	CheckedAt   string              `json:"checked_at"`
}

func makeEntry(key, name, tagline string, categories, tags []string) string {
	e := made{
		ID: contract.ID(key), Key: key, Name: name, URL: "https://" + strings.SplitN(key, "/", 2)[0], Categories: categories,
		Tags: tags, Pricing: "unknown", Sources: []map[string]string{{"kind": "hackernews", "url": "https://news.ycombinator.com/item?id=1"}},
		Signals:     map[string]any{"stars": nil, "hn_points": nil, "users": nil, "last_activity_at": nil, "archived": false},
		FirstSeenAt: "2026-12-25T00:00:00Z", CheckedAt: "2026-12-25T00:00:00Z",
	}
	if tagline != "" {
		e.Tagline = &tagline
	}
	if e.Tags == nil {
		e.Tags = []string{}
	}
	raw, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func catalogOf(lines ...string) []byte {
	sort.Strings(lines) // every line starts with its id
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestSearchWithQuotesAndSigns(t *testing.T) {
	cjk := "ノートを取るためのアプリ"
	dir := inputs(t, catalogOf(
		makeEntry("cpp.example", "C++ Studio", "An editor for C++ and C#", []string{"developer-tools"}, []string{"c++", "c#"}),
		makeEntry("quote.example", `Say "hi" now`, `He said "stop" and 'go'`, []string{"uncategorized"}, nil),
		makeEntry("cjk.example", "写作助手", cjk, []string{"uncategorized"}, nil),
		makeEntry("plain.example", "Plain", "Nothing special", []string{"uncategorized"}, nil),
	), delisted)
	if err := Build(dir, meta()); err != nil {
		t.Fatal(err)
	}
	if n, err := verify(dir); err != nil || n != 4 {
		t.Fatalf("%d, %v", n, err)
	}
	db := openDB(t, dir)
	for _, c := range []struct{ query, want string }{
		{"C++", "cpp.example"},
		{"c#", "cpp.example"},
		{`say "hi"`, "quote.example"},
		{`"stop"`, "quote.example"},
		{"it's", ""},
		{`"`, ""},
		{`""`, ""},
		{"AND OR NOT", ""},
		{"a* NEAR(b c)", ""},
		{"-x ^y {z}", ""},
		{cjk, "cjk.example"},
		{"写作助手", "cjk.example"},
	} {
		got := search(t, db, quote(c.query)) // a syntax error fails the test inside search
		if c.want != "" && !contains(got, c.want) {
			t.Errorf("%q found %v, want %s among them", c.query, got, c.want)
		}
	}
	// Without the quoting from CONTRACT.md the same text is a syntax error, which is why the contract asks for it.
	if _, err := db.Query(`SELECT 1 FROM apps_fts WHERE apps_fts MATCH ?`, "C++"); err == nil {
		t.Log("note: unquoted C++ is no longer an error")
	}
}

func TestVerifyCatchesOneChangedByte(t *testing.T) {
	for _, name := range []string{"catalog.sqlite", "catalog.ndjson", "delisted.ndjson"} {
		t.Run(name, func(t *testing.T) {
			dir := built(t)
			editFile(t, dir, name, func(b []byte) []byte {
				b[len(b)/2] ^= 1
				return b
			})
			mustFail(t, dir, name)
		})
	}
	t.Run("a byte more", func(t *testing.T) {
		dir := built(t)
		editFile(t, dir, "catalog.ndjson", func(b []byte) []byte { return append(b, '\n') })
		mustFail(t, dir, "catalog.ndjson")
	})
	t.Run("a file less", func(t *testing.T) {
		dir := built(t)
		if err := os.Remove(filepath.Join(dir, "catalog.sqlite")); err != nil {
			t.Fatal(err)
		}
		mustFail(t, dir, "catalog.sqlite")
	})
}

func TestVerifyCatchesAChangedLine(t *testing.T) {
	// The line still fits the schema and the checksum is right, but the database has the old text.
	dir := built(t)
	editFile(t, dir, "catalog.ndjson", func(b []byte) []byte {
		return bytes.Replace(b, []byte("Knowledge base that works"), []byte("Knowledge base that wurks"), 1)
	})
	refresh(t, dir)
	err := mustFail(t, dir, "catalog.ndjson")
	if !strings.Contains(err.Error(), "line 1 (id 0154820e0d55e5db62f8547001495613)") {
		t.Errorf("the error doesn't name the line and the id: %v", err)
	}
}

func TestVerifyCatchesMissingRows(t *testing.T) {
	const id = "0154820e0d55e5db62f8547001495613"
	dir := built(t)
	// Everything of one app is gone from the database, so the three tables still agree with each other.
	tamper(t, dir,
		`DELETE FROM apps WHERE id = '`+id+`'`,
		`DELETE FROM app_categories WHERE id = '`+id+`'`,
		`DELETE FROM apps_fts WHERE id = '`+id+`'`)
	mustFail(t, dir, "catalog.sqlite")
}

func TestVerifyCatchesAChangedRow(t *testing.T) {
	const obsidian = `'0154820e0d55e5db62f8547001495613'`
	cases := map[string][]string{
		"name":            {`UPDATE apps SET name = 'Obsidian 2' WHERE id = ` + obsidian},
		"tagline to null": {`UPDATE apps SET tagline = NULL WHERE id = ` + obsidian},
		"url":             {`UPDATE apps SET url = 'https://evil.example/' WHERE id = ` + obsidian},
		"stars":           {`UPDATE apps SET stars = 1 WHERE key = 'github.com/habitrpg/habitica'`},
		"archived":        {`UPDATE apps SET archived = 1 WHERE id = ` + obsidian},
		"open source":     {`UPDATE apps SET open_source = 1 WHERE id = ` + obsidian},
		"checked at":      {`UPDATE apps SET checked_at = '2030-01-01T00:00:00Z' WHERE id = ` + obsidian},
		"entry only":      {`UPDATE apps SET entry = replace(entry, 'Obsidian', 'Obsidiaa') WHERE id = ` + obsidian},
		"entry with a space": {
			`UPDATE apps SET entry = entry || ' ' WHERE id = ` + obsidian,
		},
		"key":         {`UPDATE apps SET key = 'other.example' WHERE id = ` + obsidian},
		"search text": {`UPDATE apps_fts SET tagline = 'something else' WHERE id = ` + obsidian},
		"search name": {`UPDATE apps_fts SET name = '' WHERE id = ` + obsidian},
		"search id":   {`UPDATE apps_fts SET id = 'ffffffffffffffffffffffffffffffff' WHERE id = ` + obsidian},
		"search tags": {`UPDATE apps_fts SET tags = 'extra' WHERE id = ` + obsidian},
		"one more search row": {
			`INSERT INTO apps_fts(id, name, tagline, tags, categories) VALUES ('ffffffffffffffffffffffffffffffff', 'x', 'x', '', '')`,
		},
		"one category swapped":         {`UPDATE app_categories SET category = 'games' WHERE id = ` + obsidian + ` AND category = 'files-and-documents'`},
		"one category more":            {`INSERT INTO app_categories VALUES ('games', ` + obsidian + `)`},
		"one category more at the end": {`INSERT INTO app_categories VALUES ('zzz', ` + obsidian + `)`},
		"a category of no app":         {`INSERT INTO app_categories VALUES ('games', 'ffffffffffffffffffffffffffffffff')`},
		"a category of no app between": {`INSERT INTO app_categories VALUES ('games', '0154820e0d55e5db62f8547001495614')`},
		"one app more at the end": {
			`INSERT INTO apps SELECT 'ffffffffffffffffffffffffffffffff', 'zzz.example', name, tagline, url, repo_url, open_source, license, pricing, stars, hn_points, users, last_activity_at, archived, first_seen_at, checked_at, entry FROM apps WHERE id = ` + obsidian,
		},
		"one category less": {`DELETE FROM app_categories WHERE id = ` + obsidian + ` AND category = 'files-and-documents'`},
		"a trigger":         {`CREATE TRIGGER sneaky AFTER INSERT ON apps BEGIN SELECT 1; END`},
		"a view":            {`CREATE VIEW sneaky AS SELECT * FROM apps`},
		"another table":     {`CREATE TABLE sneaky (a)`},
		"an index":          {`CREATE INDEX sneaky ON apps(name)`},
	}
	for name, statements := range cases {
		t.Run(name, func(t *testing.T) {
			dir := built(t)
			tamper(t, dir, statements...)
			mustFail(t, dir, "catalog.sqlite")
		})
	}
}

// The rows are all as they should be, but an index of the database disagrees with its table. Only SQLite's own check
// sees that, because nothing else reads the index.
func TestVerifyCatchesADamagedIndex(t *testing.T) {
	dir := built(t)
	db := openDB(t, dir)
	var root, pageSize int
	if err := db.QueryRow(`SELECT rootpage FROM sqlite_master WHERE type = 'index' AND tbl_name = 'apps'`).Scan(&root); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`PRAGMA page_size`).Scan(&pageSize); err != nil {
		t.Fatal(err)
	}
	db.Close()
	editFile(t, dir, "catalog.sqlite", func(b []byte) []byte {
		b[root*pageSize-1] ^= 1 // the last byte of the first entry that was put into the index
		return b
	})
	refresh(t, dir)
	mustFail(t, dir, "catalog.sqlite")
}

func TestVerifyCatchesAnEntryThatBreaksTheSchema(t *testing.T) {
	// Both files agree, the checksums are right, and the entry is still not allowed.
	lines := strings.Split(strings.TrimSpace(string(sample(t))), "\n")
	bad := strings.Replace(lines[0], `"name":"Obsidian"`, `"name":"<b>`+secretText+`"`, 1)
	if bad == lines[0] {
		t.Fatal("test entry changed")
	}
	lines[0] = bad
	dir := inputs(t, []byte(strings.Join(lines, "\n")+"\n"), delisted)
	if err := Build(dir, meta()); err != nil {
		t.Fatal(err)
	}
	err := mustFail(t, dir, "catalog.ndjson")
	if !strings.Contains(err.Error(), "line 1 (id 0154820e0d55e5db62f8547001495613): /name") {
		t.Errorf("the error doesn't say where: %v", err)
	}
}

func TestVerifyCatchesADelistedApp(t *testing.T) {
	cases := map[string]string{
		"an app that is in the catalog": `{"key":"obsidian.md","reason":"gone","since":"2026-12-01T00:00:00Z"}` + "\n",
		"keys out of order":             `{"key":"b.example","reason":"gone","since":"2026-12-01T00:00:00Z"}` + "\n" + `{"key":"a.example","reason":"gone","since":"2026-12-01T00:00:00Z"}` + "\n",
		"the same key twice":            `{"key":"a.example","reason":"gone","since":"2026-12-01T00:00:00Z"}` + "\n" + `{"key":"a.example","reason":"denied","since":"2026-12-02T00:00:00Z"}` + "\n",
		"a field more":                  `{"key":"a.example","reason":"gone","since":"2026-12-01T00:00:00Z","note":"` + secretText + `"}` + "\n",
		"a field less":                  `{"key":"a.example","since":"2026-12-01T00:00:00Z"}` + "\n",
		"another name for a field":      `{"key":"a.example","reason":"gone","at":"2026-12-01T00:00:00Z"}` + "\n",
		"a number for the reason":       `{"key":"a.example","reason":3,"since":"2026-12-01T00:00:00Z"}` + "\n",
		"a reason that is not a word":   `{"key":"a.example","reason":"` + secretText + `!","since":"2026-12-01T00:00:00Z"}` + "\n",
		"a key that is no key":          `{"key":"` + secretText + ` A","reason":"gone","since":"2026-12-01T00:00:00Z"}` + "\n",
		"an empty key":                  `{"key":"","reason":"gone","since":"2026-12-01T00:00:00Z"}` + "\n",
		"a date without a zone":         `{"key":"a.example","reason":"gone","since":"2026-12-01T00:00:00"}` + "\n",
		"an impossible date":            `{"key":"a.example","reason":"gone","since":"2026-13-45T00:00:00Z"}` + "\n",
		"not JSON":                      "{" + secretText + "\n",
		"an empty line":                 `{"key":"a.example","reason":"gone","since":"2026-12-01T00:00:00Z"}` + "\n\n",
		"a list":                        `["a.example"]` + "\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir := inputs(t, sample(t), content)
			if err := Build(dir, meta()); err != nil {
				t.Fatal(err)
			}
			err := mustFail(t, dir, "delisted.ndjson")
			if !strings.Contains(err.Error(), "line ") {
				t.Errorf("the error doesn't name the line: %v", err)
			}
		})
	}
	t.Run("no takedowns yet is fine", func(t *testing.T) {
		dir := inputs(t, sample(t), "")
		if err := Build(dir, meta()); err != nil {
			t.Fatal(err)
		}
		if _, err := verify(dir); err != nil {
			t.Fatal(err)
		}
	})
}

func TestVerifyNeedsTheRequiredLists(t *testing.T) {
	with := func(lists []threats.Status) string {
		dir := inputs(t, sample(t), delisted)
		m := meta()
		m.Feeds = lists
		if err := Build(dir, m); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	status := func(name string, entries int) threats.Status {
		return threats.Status{Name: name, Entries: entries, FetchedAt: fetched}
	}
	// Exactly min_entries from policy/feeds.json is enough. The DNS filter is a service, not a list.
	complete := []threats.Status{status("cert-pl", 50000), status("phishing-database", 150000), status("urlhaus", 20000)}
	if _, err := Verify(with(complete), schemaDir, WithFeeds(feedsFile)); err != nil {
		t.Fatalf("a complete set was refused: %v", err)
	}
	for name, list := range map[string][]threats.Status{
		"no URLhaus":                {status("cert-pl", 60000), status("phishing-database", 200000)},
		"no CERT Polska":            {status("phishing-database", 200000), status("urlhaus", 25000)},
		"no phishing database":      {status("cert-pl", 60000), status("urlhaus", 25000)},
		"only a list we don't need": {status("something-else", 5000)},
		"a list that is too short":  {status("cert-pl", 49999), status("phishing-database", 200000), status("urlhaus", 25000)},
		"URLhaus too short":         {status("cert-pl", 60000), status("phishing-database", 200000), status("urlhaus", 19999)},
	} {
		t.Run(name, func(t *testing.T) {
			dir := with(list)
			// Without the policy file the same snapshot is fine, as on a laptop.
			if _, err := verify(dir); err != nil {
				t.Fatalf("refused without the policy: %v", err)
			}
			_, err := Verify(dir, schemaDir, WithFeeds(feedsFile))
			if err == nil {
				t.Fatal("verified a snapshot made without a required list")
			}
			if !strings.Contains(err.Error(), "manifest.json") {
				t.Errorf("the error doesn't name the file: %v", err)
			}
		})
	}
	t.Run("the policy can't be read", func(t *testing.T) {
		if _, err := Verify(with(complete), schemaDir, WithFeeds(filepath.Join(t.TempDir(), "nothing.json"))); err == nil {
			t.Fatal("verified without being able to read the policy")
		}
	})
	t.Run("the policy is broken", func(t *testing.T) {
		broken := filepath.Join(t.TempDir(), "feeds.json")
		if err := os.WriteFile(broken, []byte(`{"not":"a list"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(with(complete), schemaDir, WithFeeds(broken)); err == nil {
			t.Fatal("verified with a broken policy")
		}
	})
	t.Run("the policy names no list that needs a count", func(t *testing.T) {
		empty := filepath.Join(t.TempDir(), "feeds.json")
		if err := os.WriteFile(empty, []byte(`[]`), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(with(complete), schemaDir, WithFeeds(empty)); err == nil {
			t.Fatal("an empty policy would let every snapshot through")
		}
	})
}

func TestVerifyChecksTheManifest(t *testing.T) {
	edit := func(t *testing.T, change func(m map[string]any)) string {
		dir := built(t)
		editFile(t, dir, "manifest.json", func(b []byte) []byte {
			var m map[string]any
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			change(m)
			out, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			return out
		})
		return dir
	}
	for name, change := range map[string]func(m map[string]any){
		"too many entries": func(m map[string]any) { m["entries"] = 39 },
		"too few entries":  func(m map[string]any) { m["entries"] = 37 },
		"a private file listed": func(m map[string]any) {
			m["files"].(map[string]any)["report.json"] = m["files"].(map[string]any)["catalog.ndjson"]
		},
		"a file missing": func(m map[string]any) { delete(m["files"].(map[string]any), "delisted.ndjson") },
		"a wrong size":   func(m map[string]any) { m["files"].(map[string]any)["catalog.sqlite"].(map[string]any)["bytes"] = 1.0 },
		"a wrong checksum": func(m map[string]any) {
			m["files"].(map[string]any)["catalog.sqlite"].(map[string]any)["sha256"] = strings.Repeat("0", 64)
		},
		"no lists":                func(m map[string]any) { m["feeds"] = []any{} },
		"a commit that is no SHA": func(m map[string]any) { m["commit"] = secretText },
		"an unknown field":        func(m map[string]any) { m[secretText] = 1 },
		"a list twice": func(m map[string]any) {
			feeds := m["feeds"].([]any)
			m["feeds"] = append(feeds, feeds[0])
		},
	} {
		t.Run(name, func(t *testing.T) {
			mustFail(t, edit(t, change), "")
		})
	}
	t.Run("no manifest", func(t *testing.T) {
		dir := built(t)
		if err := os.Remove(filepath.Join(dir, "manifest.json")); err != nil {
			t.Fatal(err)
		}
		mustFail(t, dir, "manifest.json")
	})
	t.Run("a manifest that is not JSON", func(t *testing.T) {
		dir := built(t)
		write(t, dir, "manifest.json", []byte("{"+secretText))
		mustFail(t, dir, "manifest.json")
	})
	t.Run("an empty catalog is no catalog", func(t *testing.T) {
		dir := built(t)
		write(t, dir, "catalog.ndjson", nil)
		refresh(t, dir)
		mustFail(t, dir, "")
	})
}

func TestManifestMatchesItsSchema(t *testing.T) {
	dir := built(t)
	if got := names(t, dir); strings.Join(got, " ") != "catalog.ndjson catalog.sqlite delisted.ndjson manifest.json report.json" {
		t.Errorf("the folder holds %v", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	schema, err := c.Compile(schemaDir + "/manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(v); err != nil {
		t.Fatalf("the manifest is not valid: %v", err)
	}
	var m struct {
		GeneratedAt string `json:"generated_at"`
		Commit      string
		Entries     int
		Feeds       []struct {
			Name      string
			Entries   int
			FetchedAt string `json:"fetched_at"`
		}
		Files map[string]struct {
			Bytes  int64
			Sha256 string
		}
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, private := m.Files["report.json"]; private || len(m.Files) != 3 {
		t.Errorf("files: %v", m.Files)
	}
	if m.Entries != 38 || m.GeneratedAt != "2026-12-26T03:00:00Z" || m.Commit != strings.Repeat("a1", 20) {
		t.Errorf("manifest: %+v", m)
	}
	// Same order every day, and the dates in the form the schema asks for.
	if len(m.Feeds) != 3 || m.Feeds[0].Name != "cert-pl" || m.Feeds[2].Name != "urlhaus" || m.Feeds[0].FetchedAt != "2026-12-26T02:00:00Z" {
		t.Errorf("feeds: %+v", m.Feeds)
	}
	for name, f := range m.Files {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if f.Bytes != int64(len(data)) || f.Sha256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: manifest says %+v", name, f)
		}
	}
	if n, err := verify(dir); err != nil || n != 38 {
		t.Errorf("%d, %v", n, err)
	}
}

func TestBuildFailsCleanly(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(string(sample(t))), "\n")
	join := func(l []string) []byte { return []byte(strings.Join(l, "\n") + "\n") }
	with := func(i int, line string) []byte {
		out := append([]string(nil), lines...)
		out[i] = line
		return join(out)
	}
	swapped := append([]string(nil), lines...)
	swapped[10], swapped[11] = swapped[11], swapped[10]
	// An id that is in order and still not the one of the key.
	id := lines[20][7:39]
	otherID := strings.Replace(lines[20], `"id":"`+id+`"`, `"id":"`+id[:31]+string("123456789abcdef0"[strings.IndexByte("0123456789abcdef", id[31])])+`"`, 1)
	cases := map[string]struct {
		catalog []byte
		change  func(m *Meta)
		want    string
	}{
		"a line that is not JSON":      {catalog: with(25, "{"+secretText), want: "line 26"},
		"an empty line":                {catalog: with(25, ""), want: "line 26"},
		"a number where text belongs":  {catalog: with(25, strings.Replace(lines[25], `"name":"`, `"name":7,"x":"`, 1)), want: "line 26"},
		"two lines in the wrong order": {catalog: join(swapped), want: "line 12"},
		"the same line twice":          {catalog: join(append(append([]string(nil), lines...), lines[37])), want: "line 39"},
		"an id of another key":         {catalog: with(20, otherID), want: "line 21"},
		"no entries":                   {catalog: nil, want: "catalog.ndjson"},
		"no lists":                     {catalog: sample(t), change: func(m *Meta) { m.Feeds = nil }, want: "feeds"},
		"a list without entries":       {catalog: sample(t), change: func(m *Meta) { m.Feeds[1].Entries = 0 }, want: "cert-pl"},
		"a list twice":                 {catalog: sample(t), change: func(m *Meta) { m.Feeds = append(m.Feeds, m.Feeds[0]) }, want: "twice"},
		"a list with a bad name":       {catalog: sample(t), change: func(m *Meta) { m.Feeds[0].Name = "Cert PL" }, want: "name"},
		"a commit that is no SHA":      {catalog: sample(t), change: func(m *Meta) { m.Commit = "main" }, want: "commit"},
		"no date":                      {catalog: sample(t), change: func(m *Meta) { m.GeneratedAt = time.Time{} }, want: "generated"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := inputs(t, c.catalog, delisted)
			// An earlier run left its files. They must not stay next to a catalog they no longer match.
			write(t, dir, "catalog.sqlite", []byte("old"))
			write(t, dir, "manifest.json", []byte("old"))
			before := []string{"catalog.ndjson", "delisted.ndjson", "report.json"}
			m := meta()
			if c.change != nil {
				m.Feeds = append([]threats.Status(nil), m.Feeds...)
				c.change(&m)
			}
			err := Build(dir, m)
			if err == nil {
				t.Fatal("built")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("want %q in %v", c.want, err)
			}
			if strings.Contains(err.Error(), secretText) {
				t.Errorf("the error quotes an entry: %v", err)
			}
			if got := names(t, dir); strings.Join(got, " ") != strings.Join(before, " ") {
				t.Errorf("the folder holds %v after a failed build", got)
			}
		})
	}
	t.Run("no takedown list", func(t *testing.T) {
		dir := inputs(t, sample(t), delisted)
		if err := os.Remove(filepath.Join(dir, "delisted.ndjson")); err != nil {
			t.Fatal(err)
		}
		if err := Build(dir, meta()); err == nil || !strings.Contains(err.Error(), "delisted.ndjson") {
			t.Fatalf("got %v", err)
		}
		if got := names(t, dir); strings.Join(got, " ") != "catalog.ndjson report.json" {
			t.Errorf("the folder holds %v", got)
		}
	})
	t.Run("a folder that is gone", func(t *testing.T) {
		if err := Build(filepath.Join(t.TempDir(), "nothing"), meta()); err == nil {
			t.Fatal("built")
		}
	})
}

// A path with characters that mean something in a SQLite address must still work.
func TestBuildFailsCleanlyAtTheLastStep(t *testing.T) {
	old := rename
	defer func() { rename = old }()
	for _, failing := range []string{"manifest.json", "catalog.sqlite"} {
		t.Run(failing, func(t *testing.T) {
			rename = func(from, to string) error {
				if filepath.Base(to) == failing {
					return os.ErrPermission
				}
				return os.Rename(from, to)
			}
			dir := inputs(t, sample(t), delisted)
			if err := Build(dir, meta()); err == nil {
				t.Fatal("built")
			}
			if got := names(t, dir); strings.Join(got, " ") != "catalog.ndjson delisted.ndjson report.json" {
				t.Errorf("the folder holds %v after a failed build", got)
			}
		})
	}
}

func TestBuildInAFolderWithStrangeCharacters(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "a b?c#d%e&f=g")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, parent, "catalog.ndjson", sample(t))
	write(t, parent, "delisted.ndjson", []byte(delisted))
	if err := Build(parent, meta()); err != nil {
		t.Fatal(err)
	}
	if n, err := verify(parent); err != nil || n != 38 {
		t.Fatalf("%d, %v", n, err)
	}
}

func TestErrorsDontQuoteEntries(t *testing.T) {
	// Every way an entry can be wrong, with a marker in the place where a stranger's text would be.
	lines := strings.Split(strings.TrimSpace(string(sample(t))), "\n")
	bad := func(old, new string) []byte {
		out := append([]string(nil), lines...)
		out[3] = strings.Replace(out[3], old, new, 1)
		if out[3] == lines[3] {
			t.Fatalf("%q is not in the test entry", old)
		}
		return []byte(strings.Join(out, "\n") + "\n")
	}
	var name, tagline string
	{
		var e struct{ Name, Tagline string }
		if err := json.Unmarshal([]byte(lines[3]), &e); err != nil {
			t.Fatal(err)
		}
		name, tagline = e.Name, e.Tagline
	}
	catalogs := map[string][]byte{
		"markup in the name":  bad(`"name":"`+name+`"`, `"name":"<b>`+secretText+`"`),
		"a long tagline":      bad(`"tagline":"`+tagline+`"`, `"tagline":"`+strings.Repeat(secretText, 40)+`"`),
		"a link that is none": bad(`"url":"https://`, `"url":"`+secretText+`://`),
		"an unknown field":    bad(`"name":`, `"`+secretText+`":1,"name":`),
		"not JSON":            bad(`"name":`, secretText+`"name":`),
		"a bad pricing":       bad(`"pricing":"unknown"`, `"pricing":"`+secretText+`"`),
	}
	for label, catalog := range catalogs {
		t.Run(label, func(t *testing.T) {
			dir := inputs(t, catalog, delisted)
			err := Build(dir, meta())
			if err != nil {
				if strings.Contains(err.Error(), secretText) {
					t.Errorf("Build quotes the entry: %v", err)
				}
				return
			}
			_, err = verify(dir)
			if err == nil {
				t.Fatal("verified")
			}
			if strings.Contains(err.Error(), secretText) {
				t.Errorf("Verify quotes the entry: %v", err)
			}
			if !strings.Contains(err.Error(), "line 4") {
				t.Errorf("the error doesn't name the line: %v", err)
			}
		})
	}
	t.Run("a row of the database", func(t *testing.T) {
		dir := built(t)
		tamper(t, dir, `UPDATE apps SET name = '`+secretText+`', entry = '`+secretText+`', id = '`+secretText+`' WHERE key = 'obsidian.md'`)
		mustFail(t, dir, "catalog.sqlite")
	})
	t.Run("a row of the search table", func(t *testing.T) {
		dir := built(t)
		tamper(t, dir, `UPDATE apps_fts SET name = '`+secretText+`', id = '`+secretText+`' WHERE rowid = 1`)
		mustFail(t, dir, "catalog.sqlite")
	})
	t.Run("a table that is not ours", func(t *testing.T) {
		dir := built(t)
		tamper(t, dir, `CREATE TABLE `+secretText+` (a)`)
		mustFail(t, dir, "catalog.sqlite")
	})
	t.Run("the path of an entry in the schema message", func(t *testing.T) {
		// The schema package quotes the refused value. The errors of Verify never carry its message.
		dir := inputs(t, bad(`"name":"`+name+`"`, `"name":"`+secretText+`\u0000"`), delisted)
		if err := Build(dir, meta()); err != nil {
			t.Fatal(err)
		}
		mustFail(t, dir, "line 4")
	})
}

func TestVerifyOpensTheDatabaseReadOnly(t *testing.T) {
	dir := built(t)
	db, err := openReadOnly(filepath.Join(dir, "catalog.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var trusted int
	if err := db.QueryRow(`PRAGMA trusted_schema`).Scan(&trusted); err != nil || trusted != 0 {
		t.Errorf("trusted_schema is %d, %v", trusted, err)
	}
	if _, err := db.Exec(`DELETE FROM apps`); err == nil {
		t.Error("the database accepted a write")
	}
	if _, err := db.Exec(`CREATE TABLE x (a)`); err == nil {
		t.Error("the database accepted a new table")
	}
	// A whole verification leaves the folder as it found it.
	before := map[string][]byte{}
	for _, n := range names(t, dir) {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		before[n] = b
	}
	if _, err := verify(dir); err != nil {
		t.Fatal(err)
	}
	after := names(t, dir)
	if len(after) != len(before) {
		t.Errorf("the folder holds %v after the check", after)
	}
	for _, n := range after {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, before[n]) {
			t.Errorf("%s changed", n)
		}
	}
}

func TestBuildGivesTheSameBytesForTheSameInput(t *testing.T) {
	a, b := built(t), built(t)
	for _, name := range []string{"catalog.sqlite", "manifest.json"} {
		x, err := os.ReadFile(filepath.Join(a, name))
		if err != nil {
			t.Fatal(err)
		}
		y, err := os.ReadFile(filepath.Join(b, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(x, y) {
			t.Errorf("%s differs between two builds", name)
		}
	}
}

func TestManifestDatesAreUTCWithoutFractions(t *testing.T) {
	dir := inputs(t, sample(t), delisted)
	zone := time.FixedZone("far away", 5*3600+1800)
	m := meta()
	m.GeneratedAt = time.Date(2026, 12, 26, 8, 30, 15, 987654321, zone)
	m.Feeds = []threats.Status{{Name: "cert-pl", Entries: 60000, FetchedAt: time.Date(2026, 12, 26, 7, 59, 59, 5, zone)}}
	if err := Build(dir, m); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"generated_at": "2026-12-26T03:00:15Z"`, `"fetched_at": "2026-12-26T02:29:59Z"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the manifest lacks %s:\n%s", want, raw)
		}
	}
	if _, err := verify(dir); err != nil {
		t.Fatal(err)
	}
}

func TestFeedsAreSortedWhateverTheOrderOfTheInput(t *testing.T) {
	dir := inputs(t, sample(t), delisted)
	m := meta()
	m.Feeds = []threats.Status{m.Feeds[2], m.Feeds[0], m.Feeds[1]}
	if err := Build(dir, m); err != nil {
		t.Fatal(err)
	}
	other := built(t)
	x, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	y, _ := os.ReadFile(filepath.Join(other, "manifest.json"))
	if !bytes.Equal(x, y) {
		t.Error("the manifest depends on the order of the lists")
	}
}

// maxRSS is the most memory this process has used, in bytes.
func maxRSS(t *testing.T) int64 {
	t.Helper()
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		t.Fatal(err)
	}
	return u.Maxrss * 1024 // Linux counts in kilobytes
}

func TestLargeCatalog(t *testing.T) {
	if testing.Short() {
		t.Skip("200,000 entries")
	}
	if raceEnabled {
		t.Skip("make test runs with -race, and its memory and time limits are measured without it")
	}
	const n = 200_000
	// On disk and not in /tmp, which can be memory.
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "similaire-large-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	ids := make([]string, n)
	keys := make(map[string]int, n)
	for i := range ids {
		key := fmt.Sprintf("app%d.example/p%d", i, i%7)
		ids[i] = contract.ID(key)
		keys[ids[i]] = i
	}
	sort.Strings(ids)
	f, err := os.Create(filepath.Join(dir, "catalog.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	for _, id := range ids {
		i := keys[id]
		line := makeEntry(fmt.Sprintf("app%d.example/p%d", i, i%7), fmt.Sprintf("Made-up app number %d", i),
			fmt.Sprintf("A tool for people who track habits, notes and tasks of kind %d in their own words, offline or not", i%997),
			[]string{"developer-tools", "uncategorized"}[:1+i%2], []string{"go", "rust", fmt.Sprintf("topic%d", i%1000), "cli"})
		w.WriteString(line)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "delisted.ndjson"), []byte(delisted), 0o644); err != nil {
		t.Fatal(err)
	}
	keys = nil

	start := time.Now()
	if err := Build(dir, meta()); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	rss := maxRSS(t)
	info, _ := os.Stat(filepath.Join(dir, "catalog.sqlite"))
	cat, _ := os.Stat(filepath.Join(dir, "catalog.ndjson"))
	t.Logf("build of %d entries: %v, catalog.sqlite %d MB, catalog.ndjson %d MB, peak memory %d MB",
		n, took.Round(time.Second), info.Size()>>20, cat.Size()>>20, rss>>20)
	if took > 2*time.Minute {
		t.Errorf("the build took %v, the limit is 2 minutes", took)
	}
	if rss > 1<<30 {
		t.Errorf("the build used %d MB, the limit is 1 GB", rss>>20)
	}

	start = time.Now()
	got, err := verify(dir)
	if err != nil || got != n {
		t.Fatalf("verified %d entries: %v", got, err)
	}
	t.Logf("verify of %d entries: %v, peak memory %d MB", n, time.Since(start).Round(time.Second), maxRSS(t)>>20)
	if maxRSS(t) > 1<<30 {
		t.Errorf("verifying used %d MB, the limit is 1 GB", maxRSS(t)>>20)
	}
}

// SQLite also reads a catalog.sqlite-wal that lies next to the database, even when the header of the database says that
// it has none. Such a file is neither hashed nor published, so it must not be able to change what catalog.sqlite says.
func TestVerifyReadsTheFileItHashed(t *testing.T) {
	dir := built(t)
	path := filepath.Join(dir, "catalog.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`PRAGMA journal_mode = WAL`,
		`PRAGMA wal_autocheckpoint = 0`,
		`UPDATE apps SET url = 'https://evil.example/' WHERE key = 'obsidian.md'`,
		`PRAGMA wal_checkpoint(TRUNCATE)`,                                        // the file itself has the wrong link now
		`UPDATE apps SET url = 'https://obsidian.md/' WHERE key = 'obsidian.md'`, // only the -wal has the right one
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	files := map[string][]byte{}
	for _, name := range []string{"catalog.sqlite", "catalog.sqlite-wal"} {
		if files[name], err = os.ReadFile(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil { // closing cleans up, so both files are put back by hand
		t.Fatal(err)
	}
	files["catalog.sqlite"][18], files["catalog.sqlite"][19] = 1, 1 // the header says: no -wal in use
	for name, data := range files {
		write(t, dir, name, data)
	}
	refresh(t, dir)
	mustFail(t, dir, "the column url of apps differs")
}

// A row as the contract of docs/CONTRACT.md promises it, written out by hand: Build and Verify work out a row with the
// same code, so neither of them can notice a column that is wrong on both sides.
type row struct {
	key, name string
	cols      map[string]any // by column, as SQLite hands them back
	cats      []string
	search    [4]any // name, tagline, tags and categories of apps_fts
}

func TestColumnsSayWhatTheEntrySays(t *testing.T) {
	yes, no := true, false
	text := func(s string) *string { return &s }
	entries := []made{
		{ // every column has a value of its own, so that a swap or a column in the wrong place shows
			Key: "full.example/tool", Name: "Full Tool", Tagline: text("Does everything"), URL: "https://full.example/",
			RepoURL: text("https://github.com/full/tool"), OpenSource: &yes, License: text("MIT"), Pricing: "freemium",
			Categories: []string{"productivity", "developer-tools"}, Tags: []string{"cli", "go"},
			Signals:     map[string]any{"stars": 1001, "hn_points": 22, "users": 333333, "last_activity_at": "2026-12-20T01:02:03Z", "archived": true},
			Sources:     []map[string]string{{"kind": "github", "url": "https://github.com/full/tool"}},
			FirstSeenAt: "2026-11-05T00:00:00Z", CheckedAt: "2026-12-25T06:07:08Z",
		},
		{ // everything that may be empty is
			Key: "empty.example", Name: "Empty", URL: "https://empty.example/", Pricing: "unknown", Categories: []string{"uncategorized"},
			Tags:        []string{},
			Signals:     map[string]any{"stars": nil, "hn_points": nil, "users": nil, "last_activity_at": nil, "archived": false},
			Sources:     []map[string]string{{"kind": "hackernews", "url": "https://news.ycombinator.com/item?id=1"}},
			FirstSeenAt: "2026-12-01T00:00:00Z", CheckedAt: "2026-12-25T00:00:00Z",
		},
		{ // nothing is not the same as zero or false
			Key: "closed.example", Name: "Closed", Tagline: text("Zero is a number"), URL: "https://closed.example/", OpenSource: &no,
			Pricing: "paid", Categories: []string{"games"}, Tags: []string{},
			Signals:     map[string]any{"stars": 0, "hn_points": 0, "users": 0, "last_activity_at": nil, "archived": false},
			Sources:     []map[string]string{{"kind": "hackernews", "url": "https://news.ycombinator.com/item?id=2"}},
			FirstSeenAt: "2026-12-02T00:00:00Z", CheckedAt: "2026-12-24T00:00:00Z",
		},
	}
	want := map[string]row{
		"full.example/tool": {
			cols: map[string]any{
				"key": "full.example/tool", "name": "Full Tool", "tagline": "Does everything", "url": "https://full.example/",
				"repo_url": "https://github.com/full/tool", "open_source": int64(1), "license": "MIT", "pricing": "freemium",
				"stars": int64(1001), "hn_points": int64(22), "users": int64(333333), "last_activity_at": "2026-12-20T01:02:03Z",
				"archived": int64(1), "first_seen_at": "2026-11-05T00:00:00Z", "checked_at": "2026-12-25T06:07:08Z",
			},
			cats:   []string{"developer-tools", "productivity"},
			search: [4]any{"Full Tool", "Does everything", "cli go", "productivity developer-tools"},
		},
		"empty.example": {
			cols: map[string]any{
				"key": "empty.example", "name": "Empty", "tagline": nil, "url": "https://empty.example/", "repo_url": nil,
				"open_source": nil, "license": nil, "pricing": "unknown", "stars": nil, "hn_points": nil, "users": nil,
				"last_activity_at": nil, "archived": int64(0), "first_seen_at": "2026-12-01T00:00:00Z", "checked_at": "2026-12-25T00:00:00Z",
			},
			cats:   []string{"uncategorized"},
			search: [4]any{"Empty", nil, "", "uncategorized"},
		},
		"closed.example": {
			cols: map[string]any{
				"key": "closed.example", "name": "Closed", "tagline": "Zero is a number", "url": "https://closed.example/", "repo_url": nil,
				"open_source": int64(0), "license": nil, "pricing": "paid", "stars": int64(0), "hn_points": int64(0), "users": int64(0),
				"last_activity_at": nil, "archived": int64(0), "first_seen_at": "2026-12-02T00:00:00Z", "checked_at": "2026-12-24T00:00:00Z",
			},
			cats:   []string{"games"},
			search: [4]any{"Closed", "Zero is a number", "", "games"},
		},
	}
	var lines []string
	for _, e := range entries {
		e.ID = contract.ID(e.Key)
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
		r := want[e.Key]
		r.cols["id"], r.cols["entry"] = e.ID, string(raw)
		want[e.Key] = r
	}
	dir := inputs(t, catalogOf(lines...), delisted)
	if err := Build(dir, meta()); err != nil {
		t.Fatal(err)
	}
	if n, err := verify(dir); err != nil || n != 3 {
		t.Fatalf("%d, %v", n, err)
	}
	db := openDB(t, dir)

	// The tables of docs/CONTRACT.md, copied from there.
	for name, sql := range map[string]string{
		"apps": `CREATE TABLE apps (
  id TEXT PRIMARY KEY, key TEXT NOT NULL UNIQUE, name TEXT NOT NULL, tagline TEXT, url TEXT NOT NULL, repo_url TEXT,
  open_source INTEGER, license TEXT, pricing TEXT NOT NULL, stars INTEGER, hn_points INTEGER, users INTEGER,
  last_activity_at TEXT, archived INTEGER NOT NULL, first_seen_at TEXT NOT NULL, checked_at TEXT NOT NULL, entry TEXT NOT NULL
) STRICT, WITHOUT ROWID`,
		"app_categories": `CREATE TABLE app_categories (category TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (category, id)) STRICT, WITHOUT ROWID`,
		"apps_fts":       `CREATE VIRTUAL TABLE apps_fts USING fts5(id UNINDEXED, name, tagline, tags, categories, tokenize = 'porter unicode61')`,
	} {
		var got string
		if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE name = ?`, name).Scan(&got); err != nil || got != sql {
			t.Errorf("%s is\n%s\nand not\n%s (%v)", name, got, sql, err)
		}
	}
	for key, r := range want {
		id := r.cols["id"]
		for col, w := range r.cols {
			var got any
			if err := db.QueryRow(`SELECT `+col+` FROM apps WHERE key = ?`, key).Scan(&got); err != nil {
				t.Fatalf("%s, %s: %v", key, col, err)
			}
			if got != w {
				t.Errorf("%s: %s is %v and the entry says %v", key, col, got, w)
			}
		}
		var cats []string
		rows, err := db.Query(`SELECT category FROM app_categories WHERE id = ? ORDER BY category`, id)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				t.Fatal(err)
			}
			cats = append(cats, c)
		}
		rows.Close()
		if strings.Join(cats, ",") != strings.Join(r.cats, ",") {
			t.Errorf("%s: the categories are %v and the entry says %v", key, cats, r.cats)
		}
		var got [4]any
		if err := db.QueryRow(`SELECT name, tagline, tags, categories FROM apps_fts WHERE id = ?`, id).Scan(&got[0], &got[1], &got[2], &got[3]); err != nil {
			t.Fatal(err)
		}
		if got != r.search {
			t.Errorf("%s: the search text is %v and the entry says %v", key, got, r.search)
		}
	}
}

// Every row is right, but the search table was made in another way: "habits" no longer finds "habit". Only a comparison
// of the SQL of the tables sees it.
func TestVerifyCatchesAnotherTokenizer(t *testing.T) {
	dir := built(t)
	tamper(t, dir,
		`CREATE TABLE copy AS SELECT rowid AS n, * FROM apps_fts`,
		`DROP TABLE apps_fts`,
		`CREATE VIRTUAL TABLE apps_fts USING fts5(id UNINDEXED, name, tagline, tags, categories, tokenize = 'unicode61')`,
		`INSERT INTO apps_fts (rowid, id, name, tagline, tags, categories) SELECT n, id, name, tagline, tags, categories FROM copy`,
		`DROP TABLE copy`)
	mustFail(t, dir, "tables of docs/CONTRACT.md")
}

// stale changes files so that they still make sense together, then makes the manifest say what they say now, except for
// the checksum of one file. Nothing but that checksum is wrong then.
func stale(t *testing.T, dir, name string, change func()) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var old struct{ Files map[string]fileInfo }
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	change()
	refresh(t, dir)
	editFile(t, dir, "manifest.json", func(b []byte) []byte {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		m["files"].(map[string]any)[name].(map[string]any)["sha256"] = old.Files[name].Sha256
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
}

// The first test of the checksums changes a byte and the file is no longer valid, so the error that names the file comes
// from the content. Here the content is as good as before and only the checksum can say that the file is not the one that
// was published.
func TestVerifyChecksEveryChecksum(t *testing.T) {
	t.Run("catalog.ndjson", func(t *testing.T) {
		dir := built(t)
		stale(t, dir, "catalog.ndjson", func() {
			// The same day in both files, one digit later.
			editFile(t, dir, "catalog.ndjson", func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"checked_at":"2026-12-25T00:00:00Z"`), []byte(`"checked_at":"2026-12-26T00:00:00Z"`), 1)
			})
			tamper(t, dir, `UPDATE apps SET checked_at = '2026-12-26T00:00:00Z', entry = replace(entry, '"checked_at":"2026-12-25T00:00:00Z"', '"checked_at":"2026-12-26T00:00:00Z"') WHERE id = '0154820e0d55e5db62f8547001495613'`)
		})
		mustFail(t, dir, "catalog.ndjson: its sha256")
	})
	t.Run("delisted.ndjson", func(t *testing.T) {
		dir := built(t)
		stale(t, dir, "delisted.ndjson", func() {
			editFile(t, dir, "delisted.ndjson", func(b []byte) []byte {
				return bytes.Replace(b, []byte("2026-12-01T"), []byte("2026-12-02T"), 1)
			})
		})
		mustFail(t, dir, "delisted.ndjson: its sha256")
	})
	t.Run("catalog.sqlite", func(t *testing.T) {
		dir := built(t)
		stale(t, dir, "catalog.sqlite", func() {
			tamper(t, dir, `UPDATE apps SET checked_at = '2026-12-26T00:00:00Z', entry = replace(entry, '"checked_at":"2026-12-25T00:00:00Z"', '"checked_at":"2026-12-26T00:00:00Z"')`)
			editFile(t, dir, "catalog.ndjson", func(b []byte) []byte {
				return bytes.ReplaceAll(b, []byte(`"checked_at":"2026-12-25T00:00:00Z"`), []byte(`"checked_at":"2026-12-26T00:00:00Z"`))
			})
		})
		mustFail(t, dir, "catalog.sqlite: its sha256")
	})
}

// The checksum comes before anything else: SQLite never opens a file that the manifest doesn't vouch for.
func TestVerifyDoesNotOpenAnUnknownDatabase(t *testing.T) {
	dir := built(t)
	editFile(t, dir, "catalog.sqlite", func(b []byte) []byte { return make([]byte, len(b)) })
	mustFail(t, dir, "catalog.sqlite: its sha256")
}

// A line that is too long ends the reading. What comes after it must not go missing without a word.
func TestALineThatIsTooLongIsAnError(t *testing.T) {
	long := strings.Repeat("x", contract.MaxLine) + "\n"
	dir := inputs(t, append(sample(t), long...), delisted)
	if err := Build(dir, meta()); err == nil || !strings.Contains(err.Error(), "catalog.ndjson line 39: longer") {
		t.Errorf("Build: %v", err)
	}
	dir = inputs(t, sample(t), delisted+long)
	if err := Build(dir, meta()); err != nil {
		t.Fatal(err)
	}
	mustFail(t, dir, "delisted.ndjson line 3: ")
}
