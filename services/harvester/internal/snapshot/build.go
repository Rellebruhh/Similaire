// Package snapshot turns the catalog the gate wrote into the files people download, and checks them again before they
// are published.
//
// The logs of the daily job are public and every entry is text from strangers. So no error here quotes an entry: they
// name a file, a line and an id, and for a field only its name.
package snapshot

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/contract"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
	_ "modernc.org/sqlite" // the database driver
)

// The files of a snapshot. report.json stays private to maintainers and is never named here.
const (
	catalogFile  = "catalog.ndjson"
	sqliteFile   = "catalog.sqlite"
	delistedFile = "delisted.ndjson"
	manifestFile = "manifest.json"
)

// ddl is what docs/CONTRACT.md promises to the MCP server. Verify builds the same tables in memory and refuses a
// database that holds anything else.
var ddl = []string{
	`CREATE TABLE apps (
  id TEXT PRIMARY KEY, key TEXT NOT NULL UNIQUE, name TEXT NOT NULL, tagline TEXT, url TEXT NOT NULL, repo_url TEXT,
  open_source INTEGER, license TEXT, pricing TEXT NOT NULL, stars INTEGER, hn_points INTEGER, users INTEGER,
  last_activity_at TEXT, archived INTEGER NOT NULL, first_seen_at TEXT NOT NULL, checked_at TEXT NOT NULL, entry TEXT NOT NULL
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE app_categories (category TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (category, id)) STRICT, WITHOUT ROWID`,
	`CREATE VIRTUAL TABLE apps_fts USING fts5(id UNINDEXED, name, tagline, tags, categories, tokenize = 'porter unicode61')`,
}

// appColumns are the columns of apps in the order of an app row.
var appColumns = []string{
	"id", "key", "name", "tagline", "url", "repo_url", "open_source", "license", "pricing", "stars", "hn_points", "users",
	"last_activity_at", "archived", "first_seen_at", "checked_at", "entry",
}

// ftsColumns are the columns of apps_fts, after its rowid.
var ftsColumns = []string{"id", "name", "tagline", "tags", "categories"}

// Meta is what the manifest says besides the files.
type Meta struct {
	Commit      string
	GeneratedAt time.Time
	Feeds       []threats.Status
}

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	feedPattern   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

// manifest is manifest.json, in the order people read it.
type manifest struct {
	SchemaVersion int                 `json:"schema_version"`
	GeneratedAt   string              `json:"generated_at"`
	Commit        string              `json:"commit"`
	Entries       int                 `json:"entries"`
	Feeds         []manifestFeed      `json:"feeds"`
	Files         map[string]fileInfo `json:"files"`
}

type manifestFeed struct {
	Name      string `json:"name"`
	Entries   int    `json:"entries"`
	FetchedAt string `json:"fetched_at"`
}

type fileInfo struct {
	Bytes  int64  `json:"bytes"`
	Sha256 string `json:"sha256"`
}

const utc = "2006-01-02T15:04:05Z"

// rename is os.Rename. A test replaces it to see what a build leaves behind when the last step fails.
var rename = os.Rename

// Build reads catalog.ndjson in dir and writes catalog.sqlite and manifest.json next to it. delisted.ndjson has to be
// there too, because the manifest vouches for it.
//
// Nothing is left behind when it fails: not a half-written database, not a temporary file, and not the files of an
// earlier run, which would no longer match the catalog.
func Build(dir string, m Meta) (err error) {
	for _, name := range []string{sqliteFile, manifestFile} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove the old %s: %w", name, err)
		}
	}
	feeds, err := checkMeta(m)
	if err != nil {
		return err
	}
	var temps []string
	defer func() {
		if err != nil {
			for _, p := range temps {
				os.Remove(p)
			}
			os.Remove(filepath.Join(dir, sqliteFile))
			os.Remove(filepath.Join(dir, manifestFile))
		}
	}()

	tmp, err := os.CreateTemp(dir, ".catalog.sqlite-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	temps = append(temps, tmpPath)
	if err := tmp.Close(); err != nil {
		return err
	}
	entries, catalogInfo, err := fill(filepath.Join(dir, catalogFile), tmpPath)
	if err != nil {
		return err
	}
	if err := syncFile(tmpPath); err != nil {
		return err
	}
	sqliteInfo, err := hashFile(tmpPath)
	if err != nil {
		return err
	}
	delistedInfo, err := hashFile(filepath.Join(dir, delistedFile))
	if err != nil {
		return fmt.Errorf("%s: %w", delistedFile, err)
	}

	raw, err := json.MarshalIndent(manifest{
		SchemaVersion: 1,
		GeneratedAt:   m.GeneratedAt.UTC().Format(utc),
		Commit:        m.Commit,
		Entries:       entries,
		Feeds:         feeds,
		Files:         map[string]fileInfo{catalogFile: catalogInfo, sqliteFile: sqliteInfo, delistedFile: delistedInfo},
	}, "", "  ")
	if err != nil {
		return err
	}
	mtmp, err := os.CreateTemp(dir, ".manifest.json-*.tmp")
	if err != nil {
		return err
	}
	temps = append(temps, mtmp.Name())
	if _, err := mtmp.Write(append(raw, '\n')); err != nil {
		mtmp.Close()
		return err
	}
	if err := mtmp.Sync(); err != nil {
		mtmp.Close()
		return err
	}
	if err := mtmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(mtmp.Name(), 0o644); err != nil {
		return err
	}
	if err := rename(tmpPath, filepath.Join(dir, sqliteFile)); err != nil {
		return err
	}
	// The manifest comes last: a snapshot without one is not a snapshot.
	return rename(mtmp.Name(), filepath.Join(dir, manifestFile))
}

// checkMeta refuses what the manifest schema would refuse, and sorts the lists by name so that the same input gives
// the same bytes.
func checkMeta(m Meta) ([]manifestFeed, error) {
	if !commitPattern.MatchString(m.Commit) {
		return nil, errors.New("commit is not 40 hex characters")
	}
	if m.GeneratedAt.IsZero() {
		return nil, errors.New("generated_at is not set")
	}
	if len(m.Feeds) == 0 {
		return nil, errors.New("feeds: a snapshot says which threat lists it used, and there are none")
	}
	feeds := make([]manifestFeed, 0, len(m.Feeds))
	seen := map[string]bool{}
	for _, f := range m.Feeds {
		switch {
		case !feedPattern.MatchString(f.Name):
			return nil, errors.New("feeds: a list has a name that is not a slug")
		case seen[f.Name]:
			return nil, fmt.Errorf("feeds: %s is named twice", f.Name)
		case f.Entries < 1:
			return nil, fmt.Errorf("feeds: %s had no entries, so the snapshot was made without it", f.Name)
		case f.FetchedAt.IsZero():
			return nil, fmt.Errorf("feeds: %s has no date", f.Name)
		}
		seen[f.Name] = true
		feeds = append(feeds, manifestFeed{Name: f.Name, Entries: f.Entries, FetchedAt: f.FetchedAt.UTC().Format(utc)})
	}
	sort.Slice(feeds, func(i, j int) bool { return feeds[i].Name < feeds[j].Name })
	return feeds, nil
}

// entry is the part of a catalog line that goes into columns. The schema check is Verify's job.
type entry struct {
	ID         string   `json:"id"`
	Key        string   `json:"key"`
	Name       string   `json:"name"`
	Tagline    *string  `json:"tagline"`
	URL        string   `json:"url"`
	RepoURL    *string  `json:"repo_url"`
	Categories []string `json:"categories"`
	Tags       []string `json:"tags"`
	OpenSource *bool    `json:"open_source"`
	License    *string  `json:"license"`
	Pricing    string   `json:"pricing"`
	Signals    struct {
		Stars          *int64  `json:"stars"`
		HNPoints       *int64  `json:"hn_points"`
		Users          *int64  `json:"users"`
		LastActivityAt *string `json:"last_activity_at"`
		Archived       bool    `json:"archived"`
	} `json:"signals"`
	FirstSeenAt string `json:"first_seen_at"`
	CheckedAt   string `json:"checked_at"`
}

// parse reads a line. The error never says what was in it.
func parse(line []byte) (entry, error) {
	var e entry
	if err := json.Unmarshal(line, &e); err != nil {
		return entry{}, errors.New("is not an entry")
	}
	return e, nil
}

// app is the row of apps for an entry, with the line itself as the last column. Values are nil, string or int64, as
// SQLite hands them back.
func (e entry) app(line []byte) []any {
	return []any{
		e.ID, e.Key, e.Name, text(e.Tagline), e.URL, text(e.RepoURL), flag(e.OpenSource), text(e.License), e.Pricing,
		number(e.Signals.Stars), number(e.Signals.HNPoints), number(e.Signals.Users), text(e.Signals.LastActivityAt),
		boolInt(e.Signals.Archived), e.FirstSeenAt, e.CheckedAt, string(line),
	}
}

// search is the row of apps_fts for an entry, without its rowid.
func (e entry) search() []any {
	return []any{e.ID, e.Name, text(e.Tagline), strings.Join(e.Tags, " "), strings.Join(e.Categories, " ")}
}

// categories are the categories of an entry in the order of the table.
func (e entry) sortedCategories() []string {
	c := append([]string(nil), e.Categories...)
	sort.Strings(c)
	return c
}

func text(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func number(n *int64) any {
	if n == nil {
		return nil
	}
	return *n
}

func flag(b *bool) any {
	if b == nil {
		return nil
	}
	return boolInt(*b)
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// fill writes the database at path from the catalog at src, in one transaction, and returns how many entries it read
// and the size and checksum of the catalog as it read it.
func fill(src, path string) (int, fileInfo, error) {
	f, err := os.Open(src)
	if err != nil {
		return 0, fileInfo{}, fmt.Errorf("%s: %w", catalogFile, err)
	}
	defer f.Close()
	hash := sha256.New()
	in := io.TeeReader(f, hash)

	db, err := openWritable(path)
	if err != nil {
		return 0, fileInfo{}, err
	}
	closed := false
	defer func() {
		if !closed {
			db.Close()
		}
	}()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fileInfo{}, err
	}
	defer tx.Rollback()
	for _, stmt := range ddl {
		if _, err := tx.Exec(stmt); err != nil {
			return 0, fileInfo{}, fmt.Errorf("create the tables: %w", err)
		}
	}
	insertApp, err := tx.Prepare(`INSERT INTO apps (` + strings.Join(appColumns, ", ") + `) VALUES (` + placeholders(len(appColumns)) + `)`)
	if err != nil {
		return 0, fileInfo{}, err
	}
	insertCategory, err := tx.Prepare(`INSERT INTO app_categories (category, id) VALUES (?, ?)`)
	if err != nil {
		return 0, fileInfo{}, err
	}
	insertSearch, err := tx.Prepare(`INSERT INTO apps_fts (rowid, ` + strings.Join(ftsColumns, ", ") + `) VALUES (` + placeholders(len(ftsColumns)+1) + `)`)
	if err != nil {
		return 0, fileInfo{}, err
	}

	sc := bufio.NewScanner(in)
	sc.Buffer(nil, contract.MaxLine)
	n, last := 0, ""
	for sc.Scan() {
		n++
		line := sc.Bytes()
		e, err := parse(line)
		if err != nil {
			return n, fileInfo{}, fmt.Errorf("%s line %d: %w", catalogFile, n, err)
		}
		where := fmt.Sprintf("%s line %d (id %s)", catalogFile, n, safeID(e.ID))
		if e.ID != contract.ID(e.Key) {
			return n, fileInfo{}, fmt.Errorf("%s: the id does not match the key", where)
		}
		if e.ID <= last {
			return n, fileInfo{}, fmt.Errorf("%s: the id is a duplicate or out of order", where)
		}
		last = e.ID
		if _, err := insertApp.Exec(e.app(line)...); err != nil {
			return n, fileInfo{}, fmt.Errorf("%s: write the app: %w", where, err)
		}
		for _, c := range e.sortedCategories() {
			if _, err := insertCategory.Exec(c, e.ID); err != nil {
				return n, fileInfo{}, fmt.Errorf("%s: write the category: %w", where, err)
			}
		}
		if _, err := insertSearch.Exec(append([]any{int64(n)}, e.search()...)...); err != nil {
			return n, fileInfo{}, fmt.Errorf("%s: write the search text: %w", where, err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return n, fileInfo{}, fmt.Errorf("%s line %d: longer than %d bytes", catalogFile, n+1, contract.MaxLine)
		}
		return n, fileInfo{}, fmt.Errorf("%s line %d: %w", catalogFile, n+1, err)
	}
	if n == 0 {
		return 0, fileInfo{}, fmt.Errorf("%s has no entries", catalogFile)
	}
	if _, err := tx.Exec(`INSERT INTO apps_fts (apps_fts) VALUES ('optimize')`); err != nil {
		return n, fileInfo{}, fmt.Errorf("optimise the search index: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return n, fileInfo{}, err
	}
	closed = true
	if err := db.Close(); err != nil {
		return n, fileInfo{}, err
	}
	st, err := f.Stat()
	if err != nil {
		return n, fileInfo{}, err
	}
	return n, fileInfo{Bytes: st.Size(), Sha256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

var wellFormedID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// safeID returns an id that has the shape of one, and a placeholder for anything a stranger could have written.
func safeID(s string) string {
	if wellFormedID.MatchString(s) {
		return s
	}
	return "?"
}

// address is the SQLite address of a file: file names can hold ? or #, which mean something in an address.
func address(path string, query url.Values) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: query.Encode()}
	return u.String(), nil
}

// openWritable opens the file the build fills. It is thrown away if the build fails, so nothing waits for the disk,
// and there is no journal to leave behind.
func openWritable(path string) (*sql.DB, error) {
	q := url.Values{}
	q.Add("_pragma", "journal_mode(OFF)")
	q.Add("_pragma", "synchronous(OFF)")
	q.Add("_pragma", "temp_store(MEMORY)")
	q.Add("_pragma", "cache_size(-65536)")
	q.Add("_pragma", "trusted_schema(0)")
	addr, err := address(path, q)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", addr)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // the settings above belong to one connection
	return db, nil
}

// hashFile returns the size and checksum of a file.
func hashFile(path string) (fileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return fileInfo{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return fileInfo{}, err
	}
	return fileInfo{Bytes: n, Sha256: hex.EncodeToString(h.Sum(nil))}, nil
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
