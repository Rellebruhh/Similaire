package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/source"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

// The files that collect writes into the work folder. state/ and previous/ are never among them: the first is what the
// launch sites remember between runs and the second is the last catalog, and neither may be lost to a failed run.
var outputFiles = []string{
	"candidates.ndjson", "answered.json", "skipped.json", "gone_pages.txt", "gone_keys.txt", "gone_hosts.txt",
	unreadKeysFile, "feeds.json", filepath.Join("threats", "domains.txt"), filepath.Join("threats", "urls.txt"),
}

// removeOutputs deletes what an earlier run wrote, and what a run that stopped halfway left under a temporary name. A
// file that is not there is fine.
func removeOutputs(work string) error {
	for _, name := range outputFiles {
		for _, path := range []string{filepath.Join(work, name), filepath.Join(work, name) + ".tmp"} {
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("remove the old %s: %w", name, err)
			}
		}
	}
	// threats/ holds nothing else, and an empty folder is not a result.
	if err := os.Remove(filepath.Join(work, "threats")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove the old threats folder: %w", err)
	}
	return nil
}

// lastCatalog is what collect takes from yesterday's catalog: the links of its apps, for the DNS questions, and the
// GitHub repos that it names, for the lookup. Silent sources still speak for these apps.
type lastCatalog struct {
	hosts    []string // links, as written
	repoKeys []string // askable keys, sorted
	keys     map[string]bool
	exists   bool // there is a last catalog: the first run has none
}

func (l lastCatalog) has(key string) bool { return l.keys[key] }

// readLastCatalog reads work/previous/catalog.ndjson as a stream. A folder without it is the first run, and the gate
// is the one that decides whether that is allowed. A line that can not be read is an error: a key that is skipped here
// would be an app that is never looked up.
func readLastCatalog(path string) (lastCatalog, error) {
	last := lastCatalog{keys: map[string]bool{}}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return last, nil
	}
	if err != nil {
		return last, fmt.Errorf("previous/catalog.ndjson: %w", err)
	}
	defer f.Close()
	last.exists = true
	dec := json.NewDecoder(bufio.NewReaderSize(f, 1<<20))
	seen := map[string]bool{}
	for n := 1; ; n++ {
		var e struct {
			Key     string  `json:"key"`
			URL     *string `json:"url"`
			RepoURL *string `json:"repo_url"`
		}
		if err := dec.Decode(&e); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return lastCatalog{}, fmt.Errorf("previous/catalog.ndjson: entry %d can not be read", n)
		}
		for _, link := range []*string{e.URL, e.RepoURL} {
			if link != nil {
				last.hosts = append(last.hosts, *link)
			}
		}
		key, _, _ := strings.Cut(strings.ToLower(e.Key), "#") // a #part is not part of the repo's name
		if !strings.HasPrefix(key, "github.com/") {
			continue
		}
		last.keys[key] = true
		if threats.AskableKey(key) && !seen[key] {
			seen[key] = true
			last.repoKeys = append(last.repoKeys, key)
		}
	}
	slices.Sort(last.repoKeys)
	return last, nil
}

// readPageState reads the state of one launch site, one page on every line, as a stream. A file that is not there is a
// site that was never read (or a state that was lost, and then the pages start over). A line that can not be read is an
// error that names the line and never says what it held.
func readPageState(path string) ([]source.Page, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(bufio.NewReaderSize(f, 1<<20))
	dec.DisallowUnknownFields()
	var pages []source.Page
	for n := 1; ; n++ {
		var p source.Page
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return pages, nil
		} else if err != nil {
			return nil, fmt.Errorf("line %d is not a page", n)
		}
		pages = append(pages, p)
	}
}

// writePageState writes the state of one launch site as it comes, one JSON line for every page, under a temporary name
// and then renamed, so that a stop halfway leaves the old state as it was.
func writePageState(path string, pages []source.Page) error {
	return writeAtomic(path, func(w *bufio.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for i := range pages {
			if err := enc.Encode(&pages[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

// writeAtomic writes a file under a temporary name next to it and moves it into place when it is whole.
func writeAtomic(path string, write func(w *bufio.Writer) error) error {
	temp, err := writeTemp(path, write)
	if err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

func writeTemp(path string, write func(w *bufio.Writer) error) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	temp := path + ".tmp"
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	err = write(w)
	if err == nil {
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(temp)
		return "", err
	}
	return temp, nil
}

// lastReadFile is where collect keeps, for every source, the time of its last full reading. It is state: what a run needs
// from the days before, so it is in work/state and not among the outputs.
var lastReadFile = filepath.Join("state", "last_read.json")

// readLastRead reads work/state/last_read.json. A file that can not be read counts as empty, and so does any entry that
// is not a time of the past: the file only ever makes a message more precise, and it must never stop a run. What the
// file held is never repeated.
func readLastRead(path string, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var raw map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return out
	}
	for name, text := range raw {
		t, err := time.Parse(time.RFC3339, text)
		if err != nil || t.After(now) || t.Before(time.Unix(0, 0)) {
			continue
		}
		out[name] = t.UTC().Truncate(time.Second)
	}
	return out
}

// updatedLastRead is the file after today: a source that was read in full today is read today, every other source of the
// policy keeps its last day, and a source that is no longer in the policy is dropped.
func updatedLastRead(before map[string]time.Time, results []*result, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, r := range results {
		if r.status == "answered" {
			out[r.src.Name] = now
		} else if t, ok := before[r.src.Name]; ok {
			out[r.src.Name] = t
		}
	}
	return out
}

func timeText(t time.Time) string { return t.UTC().Truncate(time.Second).Format(time.RFC3339) }

// outputs is everything the work folder gets.
type outputs struct {
	candidates []source.Candidate
	results    []*result
	lists      threats.Result
	blocked    []string
	goneHosts  []string
	goneKeys   []string
	unread     []string
	// lastRead is what state/last_read.json held before this run, and readNow what it holds after it.
	lastRead map[string]time.Time
	readNow  map[string]time.Time
}

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func writeLines(w *bufio.Writer, lines []string) error {
	for _, l := range lines {
		if _, err := w.WriteString(l + "\n"); err != nil {
			return err
		}
	}
	return nil
}

func writeJSON(w *bufio.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// writeOutputs writes the work folder. Every file is written under a temporary name first, and only when all of them are
// whole are they moved into place, candidates.ndjson last: a stop in the middle leaves a folder that the gate refuses,
// never one that is half old and half new. When anything fails, nothing of it stays.
func writeOutputs(work string, o outputs) (err error) {
	type skippedLine struct {
		Source string `json:"source"`
		Reason string `json:"reason"`
		// Since is the last full reading of the source, or null when there is none.
		Since *string `json:"since"`
	}
	answered, skipped := []string{}, []skippedLine{}
	var gonePages []string
	for _, r := range o.results {
		switch r.status {
		case "answered":
			answered = append(answered, r.src.Name)
		case "skipped":
			line := skippedLine{Source: r.src.Name, Reason: r.reason}
			if t, ok := o.lastRead[r.src.Name]; ok {
				text := timeText(t)
				line.Since = &text
			}
			skipped = append(skipped, line)
		}
		gonePages = append(gonePages, r.gone...)
	}
	feeds := o.lists.Status
	if feeds == nil {
		feeds = []threats.Status{}
	}
	domains := append(slices.Clone(o.lists.Domains), sortedUnique(o.blocked)...)

	type file struct {
		name  string
		write func(w *bufio.Writer) error
	}
	files := []file{
		{"answered.json", func(w *bufio.Writer) error { return writeJSON(w, answered) }},
		{"skipped.json", func(w *bufio.Writer) error { return writeJSON(w, skipped) }},
		{"gone_pages.txt", func(w *bufio.Writer) error { return writeLines(w, sortedUnique(gonePages)) }},
		{"gone_keys.txt", func(w *bufio.Writer) error { return writeLines(w, sortedUnique(o.goneKeys)) }},
		{"gone_hosts.txt", func(w *bufio.Writer) error { return writeLines(w, sortedUnique(o.goneHosts)) }},
		{unreadKeysFile, func(w *bufio.Writer) error { return writeLines(w, sortedUnique(o.unread)) }},
		{"feeds.json", func(w *bufio.Writer) error { return writeJSON(w, feeds) }},
		{filepath.Join("threats", "domains.txt"), func(w *bufio.Writer) error { return writeLines(w, domains) }},
		{filepath.Join("threats", "urls.txt"), func(w *bufio.Writer) error { return writeLines(w, o.lists.URLs) }},
		{"candidates.ndjson", func(w *bufio.Writer) error {
			for i := range o.candidates {
				if err := writeJSON(w, o.candidates[i]); err != nil {
					return err
				}
			}
			return nil
		}},
		// Last, so that a stop in the middle never moves a day forward that no folder was made for.
		{lastReadFile, func(w *bufio.Writer) error {
			text := make(map[string]string, len(o.readNow))
			for name, t := range o.readNow {
				text[name] = timeText(t)
			}
			return writeJSON(w, text) // a map is written with its keys sorted
		}},
	}
	var temps []string
	defer func() {
		if err != nil {
			for _, t := range temps {
				_ = os.Remove(t)
			}
			_ = removeOutputs(work)
		}
	}()
	for _, f := range files {
		temp, err := writeTemp(filepath.Join(work, f.name), f.write)
		if err != nil {
			return fmt.Errorf("write %s: %w", f.name, err)
		}
		temps = append(temps, temp)
	}
	for i, f := range files {
		if err := os.Rename(temps[i], filepath.Join(work, f.name)); err != nil {
			return fmt.Errorf("move %s into place: %w", f.name, err)
		}
	}
	return nil
}
