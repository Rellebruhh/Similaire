package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

func TestCollectWritesTheWorkFolder(t *testing.T) {
	w := goodWorld(t)
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	for _, name := range []string{"candidates.ndjson", "answered.json", "skipped.json", "gone_pages.txt", "gone_keys.txt", "gone_hosts.txt",
		"unread_keys.txt", "feeds.json", "threats/domains.txt", "threats/urls.txt"} {
		if !o.has(name) {
			t.Errorf("%s is missing", name)
		}
	}
	cands := o.candidates(t)
	if len(cands) < 2 {
		t.Fatalf("candidates: %v\n%s", cands, o.out)
	}
	if got := o.names(t, "answered.json"); !slices.Equal(got, []string{"homebrew", "hackernews"}) {
		t.Errorf("answered: %v (skipped: %s)", got, o.file(t, "skipped.json"))
	}
	// The repo of the Hacker News post is looked up, and its record is in the candidates as a lookup.
	if got := strings.Join(w.asked, ","); got != "github.com/someone/beta" {
		t.Errorf("looked up: %q", got)
	}
	var lookups int
	for _, c := range cands {
		if c["lookup"] == true {
			lookups++
		}
	}
	if lookups != 1 {
		t.Errorf("%d lookup records", lookups)
	}
	if !strings.Contains(o.file(t, "threats/domains.txt"), "bad-one.example") || !strings.Contains(o.file(t, "threats/urls.txt"), "https://bad.example/a.exe") {
		t.Error("the threat lists are not in the folder")
	}
	for _, want := range []string{"homebrew", "hackernews", "answered", "threat list cert-pl: 3 entries", "threat list urlhaus: 2 entries", "hosts:", "repos: 1 looked up"} {
		if !strings.Contains(o.out, want) {
			t.Errorf("standard output has no %q:\n%s", want, o.out)
		}
	}
}

func TestFailedSourceIsSkipped(t *testing.T) {
	w := goodWorld(t)
	w.brew = nil // Homebrew answers 500
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err)
	}
	if got := o.names(t, "answered.json"); !slices.Equal(got, []string{"hackernews"}) {
		t.Errorf("answered: %v", got)
	}
	var skipped []struct{ Source, Reason string }
	readJSON(t, filepath.Join(o.work, "skipped.json"), &skipped)
	var names []string
	for _, s := range skipped {
		names = append(names, s.Source)
		if !strings.HasPrefix(s.Reason, brewHost+": ") && s.Source == "homebrew" {
			t.Errorf("the reason does not name the host: %q", s.Reason)
		}
		if strings.Contains(s.Reason, "://") || strings.Contains(s.Reason, "/api/") {
			t.Errorf("the reason holds an address: %q", s.Reason)
		}
	}
	if !slices.Contains(names, "homebrew") {
		t.Errorf("skipped: %v", names)
	}
	for _, c := range o.candidates(t) {
		if c["source"] == "homebrew" {
			t.Error("a candidate of the failed source")
		}
	}
	if len(o.candidates(t)) == 0 {
		t.Error("the candidates of the other sources were not written")
	}
	if !strings.Contains(o.out, "homebrew: skipped: "+brewHost+": ") {
		t.Errorf("standard output does not say why:\n%s", o.out)
	}
}

// The whole command has a time of its own, and a run that does not finish in it is an error, not a half result.
func TestTheCommandHasATimeOfItsOwn(t *testing.T) {
	w := goodWorld(t)
	w.extra = map[string]http.HandlerFunc{certHost: func(rw http.ResponseWriter, r *http.Request) { <-r.Context().Done() }}
	o := w.run(basic(t), t.TempDir(), nil, "-timeout", "300ms")
	if o.err == nil || !errors.Is(o.err, context.DeadlineExceeded) {
		t.Fatalf("error: %v", o.err)
	}
	if o.has("candidates.ndjson") {
		t.Error("files were written")
	}
}

func TestFailedLookupStopsTheRun(t *testing.T) {
	w := goodWorld(t)
	w.lookupOK = false
	work := t.TempDir()
	o := w.run(basic(t), work, nil)
	if o.err == nil || !strings.Contains(o.err.Error(), "lookup") {
		t.Fatalf("error: %v", o.err)
	}
	for _, name := range outputFiles {
		if o.has(name) {
			t.Errorf("%s was written although the run stopped", name)
		}
	}
}

func TestEveryRepoIsLookedUp(t *testing.T) {
	w := newWorld(t)
	w.brew = []map[string]any{cask("alpha", "Alpha", "https://github.com/Brew/Alpha/")}
	w.hn = []map[string]any{
		hnPost("1", "Beta", "https://github.com/hn/beta.git"),
		hnPost("2", "Gamma", "https://github.com/hn/gamma/tree/main/docs"),
		hnPost("3", "Other", "https://example.com/not-github"),
	}
	// The GitHub search finds two repos and asks for their details itself. One is listed, so the command doesn't ask for it
	// again although the last catalog has it. The other has a topic that is skipped.
	skipped := repoRecord("search/skipped")
	skipped["repositoryTopics"] = map[string]any{"nodes": []any{map[string]any{"topic": map[string]any{"name": "awesome-list"}}}}
	w.repos["search/own"], w.repos["search/skipped"] = repoRecord("search/own"), skipped
	w.search = []any{map[string]any{"nameWithOwner": "search/own"}, map[string]any{"nameWithOwner": "search/skipped"}}
	work := t.TempDir()
	writeFile(t, filepath.Join(work, "previous", "catalog.ndjson"),
		`{"key":"github.com/old/app#part","url":"https://old.example/","repo_url":"https://github.com/old/app"}`+"\n"+
			`{"key":"github.com/search/own","url":"https://github.com/search/own","repo_url":null}`+"\n"+
			`{"key":"example.com/x","url":"https://example.com/x","repo_url":null}`+"\n")
	o := w.run(basic(t), work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	got := slices.Clone(w.asked)
	slices.Sort(got)
	want := []string{"github.com/brew/alpha", "github.com/hn/beta", "github.com/hn/gamma", "github.com/old/app", "github.com/search/own", "github.com/search/skipped"}
	if !slices.Equal(got, want) {
		t.Errorf("looked up %v, want each of %v once", got, want)
	}
	if line := "github: items 2, left out: topic of skip_topics 1, listings 1\n"; !strings.Contains(o.out, line) {
		t.Errorf("standard output has no line %q:\n%s", line, o.out)
	}
}

func TestHostsComeFromThePolicy(t *testing.T) {
	w := goodWorld(t)
	policy := policyDir(t, []string{"github", "hackernews"}, nil, nil) // no Homebrew
	o := w.run(policy, t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	want := []string{certHost, dnsHost, ghHost, hnHost, urlhausHost}
	slices.Sort(want)
	got := slices.Clone(w.hosts)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the client may reach %v, want %v", got, want)
	}
	if w.hits[brewHost] != 0 {
		t.Error("formulae.brew.sh was asked")
	}
}

func TestEmptyListStopsTheRun(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "an error page": "<html><body>502 Bad Gateway</body></html>\n"} {
		t.Run(name, func(t *testing.T) {
			w := goodWorld(t)
			w.cert = body
			o := w.run(basic(t), t.TempDir(), nil)
			if !errors.Is(o.err, threats.ErrTooFew) {
				t.Fatalf("error: %v", o.err)
			}
			if o.has("candidates.ndjson") || o.has("threats/domains.txt") {
				t.Error("files were written")
			}
			// It stops before any source is read.
			if w.hits[brewHost]+w.hits[hnHost] != 0 {
				t.Error("a source was read before the lists")
			}
		})
	}
}

func TestMissingKeyIsNamed(t *testing.T) {
	w := goodWorld(t)
	o := w.run(basic(t), t.TempDir(), map[string]string{"GITHUB_TOKEN": testToken})
	if o.err == nil || !strings.Contains(o.err.Error(), "URLHAUS_AUTH_KEY is not set") || !errors.Is(o.err, threats.ErrKeyNotSet) {
		t.Fatalf("error: %v", o.err)
	}
	if len(w.hits) != 0 {
		t.Errorf("something was asked: %v", w.hits)
	}
	o = w.run(basic(t), t.TempDir(), map[string]string{"URLHAUS_AUTH_KEY": testURLhausK})
	if o.err == nil || !strings.Contains(o.err.Error(), "GITHUB_TOKEN is not set") {
		t.Fatalf("error without the token: %v", o.err)
	}
}

func TestDryRunSkipsKeyedLists(t *testing.T) {
	w := goodWorld(t)
	o := w.run(basic(t), t.TempDir(), map[string]string{"GITHUB_TOKEN": testToken}, "-dry-run")
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if !strings.Contains(o.out, "left out: urlhaus") {
		t.Errorf("the list that was left out is not named:\n%s", o.out)
	}
	if got := strings.TrimSpace(o.file(t, "threats/urls.txt")); got != "https://dry-run.invalid/" {
		t.Errorf("urls.txt: %q", got)
	}
	if strings.Contains(o.file(t, "feeds.json"), "urlhaus") {
		t.Error("the manifest says that URLhaus was read")
	}
	if w.hits[urlhausHost] != 0 {
		t.Error("URLhaus was asked without a key")
	}
}

// Every output that an earlier run wrote is gone after a run that fails, and state/ and previous/ stay.
func TestFailedRunLeavesNoOldFiles(t *testing.T) {
	w := goodWorld(t)
	work := t.TempDir()
	writeFile(t, filepath.Join(work, "previous", "catalog.ndjson"), "")
	if o := w.run(basic(t), work, nil); o.err != nil {
		t.Fatal(o.err, o.out)
	}
	writeFile(t, filepath.Join(work, "state", "waiting.ndjson"), "{}\n")
	w.cert = ""
	o := w.run(basic(t), work, nil)
	if o.err == nil {
		t.Fatal("the second run should fail")
	}
	for _, name := range outputFiles {
		if o.has(name) || o.has(name+".tmp") {
			t.Errorf("%s of the first run is still there", name)
		}
	}
	if !o.has("previous/catalog.ndjson") || !o.has("state/waiting.ndjson") {
		t.Error("previous/ or state/ was removed")
	}
	if _, err := os.Stat(filepath.Join(work, "threats")); err == nil {
		t.Error("the folder threats is still there")
	}
}

func TestSourceRunsOutOfTime(t *testing.T) {
	w := goodWorld(t)
	w.brewFail = func(rw http.ResponseWriter, r *http.Request) bool {
		<-r.Context().Done() // a source that drips: it never finishes
		return true
	}
	old := minute
	minute = 30 * time.Millisecond
	t.Cleanup(func() { minute = old })
	start := time.Now()
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if time.Since(start) > 20*time.Second {
		t.Error("the slow source held up the run")
	}
	if got := o.names(t, "answered.json"); !slices.Equal(got, []string{"hackernews"}) {
		t.Errorf("answered: %v", got)
	}
	if reason := o.file(t, "skipped.json"); !strings.Contains(reason, "did not finish in its 75 minutes") || !strings.Contains(reason, brewHost) {
		t.Errorf("skipped: %s", reason)
	}
}

func TestNotDueIsInNeitherFile(t *testing.T) {
	w := goodWorld(t)
	policy := policyDir(t, []string{"homebrew", "wikidata", "github", "hackernews", "mcp-registry"}, nil, nil)
	o := w.run(policy, t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	// The fake clock starts on 2026-12-25, day 359 of the year, which 7 does not divide.
	for _, name := range []string{"wikidata", "mcp-registry"} {
		if strings.Contains(o.file(t, "answered.json"), name) || strings.Contains(o.file(t, "skipped.json"), name) {
			t.Errorf("%s is in a file", name)
		}
	}
	if !strings.Contains(o.out, "not due") || strings.Count(o.out, "paused") != 1 {
		t.Errorf("standard output:\n%s", o.out)
	}
	// With -all a source that is not due is read, and this one fails.
	w = goodWorld(t)
	o = w.run(policy, t.TempDir(), nil, "-all")
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if !strings.Contains(o.file(t, "skipped.json"), "wikidata") {
		t.Errorf("-all did not read wikidata: %s", o.file(t, "skipped.json"))
	}
	if strings.Contains(o.file(t, "skipped.json"), "mcp-registry") {
		t.Error("a paused source was read with -all")
	}
}

func TestRenamedRepoMovesItsListings(t *testing.T) {
	w := newWorld(t)
	w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/")}
	w.hn = []map[string]any{hnPost("1", "Beta", "https://github.com/old/app"), hnPost("2", "Gamma", "https://github.com/Old/App/tree/main")}
	w.repos["old/app"] = repoRecord("new/app") // the repo has another name now
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if got := strings.TrimSpace(o.file(t, "gone_keys.txt")); got != "github.com/old/app" {
		t.Errorf("gone_keys: %q", got)
	}
	var moved, lookups int
	for _, c := range o.candidates(t) {
		if c["source"] == "hackernews" {
			if c["url"] != "https://github.com/new/app" {
				t.Errorf("a listing still names the old address: %v", c["url"])
			}
			moved++
		}
		if c["lookup"] == true {
			lookups++
			if c["repo_url"] != "https://github.com/new/app" {
				t.Errorf("the lookup is for %v", c["repo_url"])
			}
		}
	}
	if moved != 2 || lookups != 1 {
		t.Errorf("%d listings moved, %d lookups", moved, lookups)
	}
	if !strings.Contains(o.out, "1 renamed (2 listings moved)") {
		t.Errorf("standard output:\n%s", o.out)
	}
}

// An app that only a silent source lists would be lost with the move: nobody lists the new address.
func TestRenamedRepoStaysListed(t *testing.T) {
	for name, inCatalog := range map[string]bool{"in the last catalog": true, "not in it": false} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/")}
			w.hn = []map[string]any{hnPost("1", "Beta", "https://example.org/beta")}
			w.repos["old/app"] = repoRecord("new/app")
			work := t.TempDir()
			if inCatalog {
				writeFile(t, filepath.Join(work, "previous", "catalog.ndjson"),
					`{"key":"github.com/old/app","url":"https://github.com/old/app","repo_url":"https://github.com/old/app"}`+"\n")
			} else {
				writeFile(t, filepath.Join(work, "previous", "catalog.ndjson"), `{"key":"example.com/other","url":"https://example.com/other","repo_url":null}`+"\n")
				w.hn = []map[string]any{hnPost("1", "Beta", "https://github.com/old/app")}
			}
			o := w.run(basic(t), work, nil)
			if o.err != nil {
				t.Fatal(o.err, o.out)
			}
			for _, c := range o.candidates(t) {
				if c["repo_url"] == "https://github.com/new/app" && (c["lookup"] == false) != inCatalog {
					t.Errorf("lookup is %v, in the last catalog: %v", c["lookup"], inCatalog)
				}
			}
			if !strings.Contains(o.file(t, "gone_keys.txt"), "github.com/old/app") {
				t.Error("the old key is not gone")
			}
		})
	}
}

func TestListLinesArePassedOn(t *testing.T) {
	w := goodWorld(t)
	w.cert = "# comment\n3e.szbjt.example.ir.\nplain.example\n\nUPPER.example\nodd line with spaces\n"
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	got := lines(o.file(t, "threats/domains.txt"))
	want := []string{"3e.szbjt.example.ir.", "plain.example", "UPPER.example", "odd line with spaces"}
	if !slices.Equal(got, want) {
		t.Errorf("domains.txt: %q", got)
	}
}

func TestOutputOrderIsFixed(t *testing.T) {
	read := func(shuffled bool) map[string]string {
		w := newWorld(t)
		w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/"), cask("zeta", "Zeta", "https://zeta.example/"), cask("mid", "Mid", "https://mid.example/")}
		w.hn = []map[string]any{hnPost("1", "One", "https://one.example/"), hnPost("2", "Two", "https://two.example/"), hnPost("3", "Three", "https://github.com/a/b")}
		w.repos["a/b"] = repoRecord("a/b")
		if shuffled {
			slices.Reverse(w.brew)
			slices.Reverse(w.hn)
		}
		o := w.run(basic(t), t.TempDir(), nil)
		if o.err != nil {
			t.Fatal(o.err, o.out)
		}
		files := map[string]string{}
		for _, name := range outputFiles {
			if name == "feeds.json" {
				continue // the time of the reading
			}
			files[name] = o.file(t, name)
		}
		return files
	}
	a, b := read(false), read(true)
	for name := range a {
		if a[name] != b[name] {
			t.Errorf("%s differs between two runs on the same answers", name)
		}
	}
	// By source as in the policy, then address, then name.
	var sources []string
	for _, line := range lines(a["candidates.ndjson"]) {
		s := line[len(`{"source":"`):]
		sources = append(sources, s[:strings.Index(s, `"`)])
	}
	want := slices.Clone(sources)
	slices.SortStableFunc(want, func(x, y string) int {
		return slices.Index([]string{"homebrew", "github", "hackernews"}, x) - slices.Index([]string{"homebrew", "github", "hackernews"}, y)
	})
	if !slices.Equal(sources, want) {
		t.Errorf("the sources are in the order %v", sources)
	}
}

func TestNoSecretInAnyOutput(t *testing.T) {
	secrets := []string{testToken, testURLhausK}
	t.Run("a source that fails and echoes the keys", func(t *testing.T) {
		w := goodWorld(t)
		w.brewFail = func(rw http.ResponseWriter, r *http.Request) bool {
			http.Error(rw, "your key is "+testToken+" and "+testURLhausK, http.StatusInternalServerError)
			return true
		}
		o := w.run(basic(t), t.TempDir(), nil)
		if o.err != nil {
			t.Fatal(o.err)
		}
		o.noSecret(t, secrets...)
	})
	t.Run("a list that fails", func(t *testing.T) {
		w := goodWorld(t)
		w.extra = map[string]http.HandlerFunc{urlhausHost: func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "https://"+urlhausHost+r.URL.Path+"?again="+testURLhausK, http.StatusFound)
		}}
		o := w.run(basic(t), t.TempDir(), nil)
		if o.err == nil {
			t.Fatal("the run should stop")
		}
		o.noSecret(t, secrets...)
	})
	t.Run("a lookup that fails", func(t *testing.T) {
		w := goodWorld(t)
		w.lookupOK = false
		o := w.run(basic(t), t.TempDir(), nil)
		if o.err == nil {
			t.Fatal("the run should stop")
		}
		o.noSecret(t, secrets...)
	})
	t.Run("a run that works", func(t *testing.T) {
		o := goodWorld(t).run(basic(t), t.TempDir(), nil)
		if o.err != nil {
			t.Fatal(o.err)
		}
		o.noSecret(t, secrets...)
	})
	t.Run("the error says the variable and not the value", func(t *testing.T) {
		w := goodWorld(t)
		o := w.run(basic(t), t.TempDir(), map[string]string{"GITHUB_TOKEN": testToken, "URLHAUS_AUTH_KEY": " "})
		if o.err == nil || !strings.Contains(o.err.Error(), "URLHAUS_AUTH_KEY") {
			t.Fatalf("error: %v", o.err)
		}
		o.noSecret(t, secrets...)
	})
}

// Go's HTTP code writes up to 4 KB of an answer that it did not ask for to the standard log, and one server gets our key
// in the address. collect makes the log silent as its first act.
func TestNothingGoesToTheStandardLog(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	w := goodWorld(t)
	w.extra = map[string]http.HandlerFunc{brewHost: func(rw http.ResponseWriter, r *http.Request) {
		conn, buf, err := rw.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		body := `[{"token":"alpha","name":["Alpha"],"desc":"x","homepage":"https://alpha.example/","deprecated":false,"disabled":false}]`
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)
		// A second answer that nobody asked for, with the address and the key in it.
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Echo: https://" + urlhausHost + "/v2/files/exports/" + testURLhausK + "/full.csv.zip\r\n\r\n")
		_ = buf.Flush()
		time.Sleep(200 * time.Millisecond)
	}}
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if logged.Len() != 0 {
		t.Errorf("the standard log got %d bytes", logged.Len())
	}
}
