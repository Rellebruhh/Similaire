package snapshot

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/contract"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Option changes what Verify demands.
type Option func(*options)

type options struct{ feedsPolicy string }

// WithFeeds makes Verify demand that the manifest lists every required threat list of the policy file (policy/feeds.json)
// with at least its min_entries. The DNS filter is a service and has no list, so it is not asked for. Without this
// option the lists are not checked, because a run on a laptop leaves URLhaus out on purpose.
func WithFeeds(policyFile string) Option {
	return func(o *options) { o.feedsPolicy = policyFile }
}

const maxManifest = 1 << 20

// Verify checks the snapshot in dir the way a stranger who downloaded it would have to trust it: the manifest against
// its schema, every file against its checksum, then every line of catalog.ndjson against the schema and against its row
// in catalog.sqlite, and the takedown list. schemaDir holds app.schema.json and manifest.schema.json. It returns the
// number of entries.
//
// No error quotes an entry. See the package comment.
func Verify(dir, schemaDir string, opts ...Option) (int, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	man, err := readManifest(dir, filepath.Join(schemaDir, "manifest.schema.json"))
	if err != nil {
		return 0, err
	}
	// The checksums come first: a file that is not the one the manifest vouches for is not opened at all.
	for _, name := range []string{catalogFile, sqliteFile, delistedFile} {
		got, err := hashFile(filepath.Join(dir, name))
		if err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		want := man.Files[name]
		if got.Bytes != want.Bytes {
			return 0, fmt.Errorf("%s: it has %d bytes and %s says %d", name, got.Bytes, manifestFile, want.Bytes)
		}
		if got.Sha256 != want.Sha256 {
			return 0, fmt.Errorf("%s: its sha256 is not the one in %s", name, manifestFile)
		}
	}
	if o.feedsPolicy != "" {
		if err := checkFeeds(man, o.feedsPolicy); err != nil {
			return 0, err
		}
	}
	taken, err := readDelisted(filepath.Join(dir, delistedFile))
	if err != nil {
		return 0, err
	}
	checker, err := contract.New(filepath.Join(schemaDir, "app.schema.json"))
	if err != nil {
		return 0, err
	}
	db, err := openReadOnly(filepath.Join(dir, sqliteFile))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", sqliteFile, err)
	}
	defer db.Close()
	if err := checkDatabase(db); err != nil {
		return 0, fmt.Errorf("%s: %w", sqliteFile, err)
	}
	n, err := compare(dir, db, checker, taken)
	if err != nil {
		return n, err
	}
	if n != man.Entries { // the schema of the manifest asks for at least one entry
		return n, fmt.Errorf("%s says %d entries and %s has %d", manifestFile, man.Entries, catalogFile, n)
	}
	return n, nil
}

// readManifest reads manifest.json and checks it against its schema.
func readManifest(dir, schemaPath string) (*manifest, error) {
	f, err := os.Open(filepath.Join(dir, manifestFile))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", manifestFile, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", manifestFile, err)
	}
	if len(raw) > maxManifest {
		return nil, fmt.Errorf("%s: it is longer than %d bytes", manifestFile, maxManifest)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	schema, err := c.Compile(schemaPath)
	if err != nil {
		return nil, fmt.Errorf("load schema: %w", err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: it is not valid JSON", manifestFile)
	}
	if err := schema.Validate(v); err != nil {
		return nil, fmt.Errorf("%s: %s", manifestFile, contract.Describe(err))
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s: it is not valid JSON", manifestFile)
	}
	seen := map[string]bool{}
	for _, f := range m.Feeds {
		if seen[f.Name] {
			return nil, fmt.Errorf("%s: the threat list %s is named twice", manifestFile, f.Name)
		}
		seen[f.Name] = true
	}
	return &m, nil
}

// checkFeeds demands the threat lists the policy marks as required.
func checkFeeds(m *manifest, policyFile string) error {
	raw, err := os.ReadFile(policyFile)
	if err != nil {
		return fmt.Errorf("the feeds policy: %w", err)
	}
	var policy []struct {
		Name       string `json:"name"`
		Kind       string `json:"kind"`
		MinEntries int    `json:"min_entries"`
		Required   bool   `json:"required"`
	}
	if err := json.Unmarshal(raw, &policy); err != nil {
		return fmt.Errorf("%s is not a list of threat lists", policyFile)
	}
	have := map[string]int{}
	for _, f := range m.Feeds {
		have[f.Name] = f.Entries
	}
	asked := 0
	for _, p := range policy {
		if !p.Required || p.Kind == "dns" {
			continue
		}
		asked++
		entries, ok := have[p.Name]
		if !ok {
			return fmt.Errorf("%s: the required threat list %s is missing, so this snapshot must not be published", manifestFile, p.Name)
		}
		if min := max(p.MinEntries, 1); entries < min {
			return fmt.Errorf("%s: the required threat list %s has %d entries and the policy asks for at least %d", manifestFile, p.Name, entries, min)
		}
	}
	if asked == 0 {
		return fmt.Errorf("%s names no required threat list, so it can't vouch for a snapshot", policyFile)
	}
	return nil
}

var (
	keyPattern    = regexp.MustCompile(`^[a-z0-9.-]+(/[!#-;=?-\[\]-~]*)?$`)
	reasonPattern = regexp.MustCompile(`^[a-z]+(_[a-z]+)*$`)
	utcPattern    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
)

// readDelisted checks delisted.ndjson and returns its keys with their line numbers. Every line has exactly key, reason
// and since, and the keys are sorted without repeats.
func readDelisted(path string) (map[string]int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", delistedFile, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, contract.MaxLine)
	keys := map[string]int{}
	n, last := 0, ""
	for sc.Scan() {
		n++
		where := fmt.Sprintf("%s line %d", delistedFile, n)
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(sc.Bytes(), &fields); err != nil || fields == nil {
			return nil, fmt.Errorf("%s: it is not a JSON object", where)
		}
		var key, reason, since string
		for _, field := range []struct {
			name string
			into *string
		}{{"key", &key}, {"reason", &reason}, {"since", &since}} {
			raw, ok := fields[field.name]
			if !ok {
				return nil, fmt.Errorf("%s: it has no %s", where, field.name)
			}
			if err := json.Unmarshal(raw, field.into); err != nil {
				return nil, fmt.Errorf("%s: %s is not text", where, field.name)
			}
		}
		if len(fields) != 3 {
			return nil, fmt.Errorf("%s: it has a field besides key, reason and since", where)
		}
		if len(key) > 512 || !keyPattern.MatchString(key) {
			return nil, fmt.Errorf("%s: key is not the key of an app", where)
		}
		where += " (id " + contract.ID(key) + ")"
		if len(reason) > 40 || !reasonPattern.MatchString(reason) {
			return nil, fmt.Errorf("%s: reason is not a word", where)
		}
		if _, err := time.Parse(time.RFC3339, since); err != nil || !utcPattern.MatchString(since) {
			return nil, fmt.Errorf("%s: since is not a UTC date", where)
		}
		if key <= last {
			return nil, fmt.Errorf("%s: the key is a duplicate or out of order", where)
		}
		last = key
		keys[key] = n
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s line %d: %v", delistedFile, n+1, shortReason(err))
	}
	return keys, nil
}

// shortReason says why a file could not be read without any text from it.
func shortReason(err error) string {
	if errors.Is(err, bufio.ErrTooLong) {
		return "it is longer than a line may be"
	}
	return "it can't be read"
}

// openReadOnly opens the database the way docs/CONTRACT.md tells the MCP server to: read-only and without trusting
// anything the file says about itself.
func openReadOnly(path string) (*sql.DB, error) {
	q := url.Values{}
	q.Set("mode", "ro")
	// Without this SQLite also reads a catalog.sqlite-wal next to the file, which is neither hashed nor published.
	q.Set("immutable", "1")
	q.Add("_pragma", "trusted_schema(0)")
	q.Add("_pragma", "query_only(1)")
	q.Add("_pragma", "temp_store(MEMORY)")
	addr, err := address(path, q)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", addr)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, errors.New("it can't be opened as a database")
	}
	return db, nil
}

type object struct{ kind, name, table, sql string }

// objects lists what a database holds, in a fixed order.
func objects(db *sql.DB) ([]object, error) {
	rows, err := db.Query(`SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_master ORDER BY type, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []object
	for rows.Next() {
		var o object
		if err := rows.Scan(&o.kind, &o.name, &o.table, &o.sql); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// checkDatabase refuses a file that holds more or less than the three tables of docs/CONTRACT.md (a trigger or a view
// in it would be the file's own code), or that SQLite finds damaged.
func checkDatabase(db *sql.DB) error {
	want, err := expectedObjects()
	if err != nil {
		return err
	}
	got, err := objects(db)
	if err != nil {
		return errors.New("it can't be read as a database")
	}
	if !reflect.DeepEqual(got, want) {
		return errors.New("it does not hold exactly the tables of docs/CONTRACT.md")
	}
	// integrity_check and not the quicker quick_check, which doesn't look at whether an index agrees with its table.
	var result string
	if err := db.QueryRow(`PRAGMA integrity_check(1)`).Scan(&result); err != nil || result != "ok" {
		return errors.New("SQLite finds the database damaged (integrity_check)")
	}
	return nil
}

// expectedObjects is what a fresh database with our tables holds.
func expectedObjects() ([]object, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // every connection to :memory: is a database of its own
	for _, stmt := range ddl {
		if _, err := db.Exec(stmt); err != nil {
			return nil, err
		}
	}
	return objects(db)
}

// cursor reads rows in the order of the catalog.
type cursor struct {
	rows *sql.Rows
	cols int
}

func query(db *sql.DB, q string, cols int) (*cursor, error) {
	rows, err := db.Query(q)
	if err != nil {
		return nil, errors.New("it can't be read as a database")
	}
	return &cursor{rows: rows, cols: cols}, nil
}

// next returns the next row, or nil at the end.
func (c *cursor) next() ([]any, error) {
	if !c.rows.Next() {
		if err := c.rows.Err(); err != nil {
			return nil, errors.New("it can't be read as a database")
		}
		return nil, nil
	}
	got := make([]any, c.cols)
	ptr := make([]any, c.cols)
	for i := range got {
		ptr[i] = &got[i]
	}
	if err := c.rows.Scan(ptr...); err != nil {
		return nil, errors.New("it can't be read as a database")
	}
	return got, nil
}

// firstDifference names the first column where a row differs from what the catalog says, and "" if there is none.
func firstDifference(want, got []any, cols []string) string {
	for i := range want {
		if !reflect.DeepEqual(want[i], got[i]) {
			return cols[i]
		}
	}
	return ""
}

// compare walks catalog.ndjson once, checks every line against the schema and against its rows in the database, and
// returns the number of lines. Both files are sorted by id, so one pass over each is enough.
func compare(dir string, db *sql.DB, checker *contract.Checker, taken map[string]int) (int, error) {
	f, err := os.Open(filepath.Join(dir, catalogFile))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", catalogFile, err)
	}
	defer f.Close()
	apps, err := query(db, `SELECT `+strings.Join(appColumns, ", ")+` FROM apps ORDER BY id`, len(appColumns))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", sqliteFile, err)
	}
	defer apps.rows.Close()
	search, err := query(db, `SELECT rowid, `+strings.Join(ftsColumns, ", ")+` FROM apps_fts ORDER BY rowid`, len(ftsColumns)+1)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", sqliteFile, err)
	}
	defer search.rows.Close()
	cats, err := query(db, `SELECT id, category FROM app_categories ORDER BY id, category`, 2)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", sqliteFile, err)
	}
	defer cats.rows.Close()
	pending, err := cats.next() // the next category row that no entry has claimed yet
	if err != nil {
		return 0, fmt.Errorf("%s: %w", sqliteFile, err)
	}

	n, err := checker.Each(f, func(n int, id string, line []byte) error {
		where := fmt.Sprintf("%s does not match %s at line %d (id %s)", sqliteFile, catalogFile, n, id)
		e, err := parse(line)
		if err != nil {
			return fmt.Errorf("%s line %d (id %s): %w", catalogFile, n, id, err)
		}
		if at, ok := taken[e.Key]; ok {
			return fmt.Errorf("%s line %d (id %s): the app is in %s at line %d", delistedFile, at, id, catalogFile, n)
		}

		row, err := apps.next()
		if err != nil {
			return fmt.Errorf("%s: %w", sqliteFile, err)
		}
		if row == nil {
			return fmt.Errorf("%s: it has fewer rows in apps than %s has entries", sqliteFile, catalogFile)
		}
		if col := firstDifference(e.app(line), row, appColumns); col != "" {
			return fmt.Errorf("%s: the column %s of apps differs", where, col)
		}

		row, err = search.next()
		if err != nil {
			return fmt.Errorf("%s: %w", sqliteFile, err)
		}
		if row == nil {
			return fmt.Errorf("%s: it has fewer rows in apps_fts than %s has entries", sqliteFile, catalogFile)
		}
		if col := firstDifference(append([]any{int64(n)}, e.search()...), row, append([]string{"rowid"}, ftsColumns...)); col != "" {
			return fmt.Errorf("%s: the column %s of apps_fts differs", where, col)
		}

		for _, c := range e.sortedCategories() {
			if pending == nil || pending[0] != id || pending[1] != c {
				return fmt.Errorf("%s: the rows of app_categories differ", where)
			}
			if pending, err = cats.next(); err != nil {
				return fmt.Errorf("%s: %w", sqliteFile, err)
			}
		}
		if pending != nil && pending[0] == id {
			return fmt.Errorf("%s: app_categories has a category the entry does not", where)
		}
		return nil
	})
	if err != nil {
		return n, wrapCatalogError(err)
	}
	if row, err := apps.next(); err != nil || row != nil {
		return n, fmt.Errorf("%s: it has more rows in apps than %s has entries", sqliteFile, catalogFile)
	}
	if row, err := search.next(); err != nil || row != nil {
		return n, fmt.Errorf("%s: it has more rows in apps_fts than %s has entries", sqliteFile, catalogFile)
	}
	if pending != nil {
		return n, fmt.Errorf("%s: app_categories has rows for apps that %s does not have", sqliteFile, catalogFile)
	}
	return n, nil
}

// wrapCatalogError puts the file name before the errors of the contract package, which start with "line". The errors
// of this package already name a file.
func wrapCatalogError(err error) error {
	if strings.HasPrefix(err.Error(), "line ") {
		return fmt.Errorf("%s %w", catalogFile, err)
	}
	return err
}
