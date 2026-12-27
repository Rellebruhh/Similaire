package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/source"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

func str(s string) *string { return &s }

func TestOnlyLinksFromCleanLinkGoOn(t *testing.T) {
	w := newWorld(t)
	w.brew = []map[string]any{cask("oldlink", "Old Link", "http://old.example/x")}
	w.hn = []map[string]any{
		hnPost("1", "Good", "https://Good.Example/Path?q=1#frag"),
		hnPost("2", "SecretEvil", "https://ev%69l.example/"),
		hnPost("3", "Back", "https://evil.example\\"),
		hnPost("4", "Login", "https://user:pw@evil.example/"),
		hnPost("5", "Plain", "http://plain.example/"),
	}
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	got := map[string]string{}
	for _, c := range o.candidates(t) {
		if u, ok := c["url"].(string); ok {
			got[c["name"].(string)] = u
		}
	}
	want := map[string]string{"Old Link": "https://old.example/x", "Good": "https://good.example/Path?q=1", "Plain": "https://plain.example/"}
	for name, link := range want {
		if got[name] != link {
			t.Errorf("%s: %q, want %q", name, got[name], link)
		}
	}
	for _, name := range []string{"SecretEvil", "Back", "Login"} {
		if _, ok := got[name]; ok {
			t.Errorf("%s was written", name)
		}
	}
	// What was left out is counted, and never named.
	if !strings.Contains(o.out, "main link can not be read 3") || strings.Contains(o.out, "SecretEvil") || strings.Contains(o.out, "evil") {
		t.Errorf("standard output:\n%s", o.out)
	}
}

func TestTidy(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	base := func() source.Candidate {
		return source.Candidate{Source: "x", SourceURL: "https://x.example/item?id=1", Name: "N", URL: str("https://home.example/"), Topics: []string{}}
	}
	t.Run("source_url is checked and never changed", func(t *testing.T) {
		k := base()
		k.SourceURL = "HTTPS://X.example/Item?id=1#a" // CleanLink would write it differently
		got, why := tidy(k, "x", now)
		if why != "" || got.SourceURL != k.SourceURL {
			t.Errorf("%q %q", why, got.SourceURL)
		}
		for _, bad := range []string{"", "http://x.example/", "https://x.example\\", "https://ev%69l.example/", "https://x.example/ a"} {
			k.SourceURL = bad
			if _, why := tidy(k, "x", now); why != leftSourceURL {
				t.Errorf("source_url %q: %q", bad, why)
			}
		}
	})
	t.Run("a homepage beside a repo that is read is nulled when it is not", func(t *testing.T) {
		k := base()
		k.RepoURL, k.URL = str("https://github.com/o/r"), str("http://home.example/")
		got, why := tidy(k, "x", now)
		if why != "" || got.URL != nil || *got.RepoURL != "https://github.com/o/r" {
			t.Errorf("%q %v %v", why, got.URL, got.RepoURL)
		}
	})
	t.Run("a repo that is not read leaves the listing out", func(t *testing.T) {
		k := base()
		k.RepoURL = str("https://github.com\\o/r")
		if _, why := tidy(k, "x", now); why != leftMainLink {
			t.Errorf("%q", why)
		}
	})
	t.Run("no link", func(t *testing.T) {
		k := base()
		k.URL = str("  ")
		if _, why := tidy(k, "x", now); why != leftNoLink {
			t.Errorf("%q", why)
		}
	})
	t.Run("another source's name", func(t *testing.T) {
		if _, why := tidy(base(), "homebrew", now); why != leftWrongName {
			t.Errorf("%q", why)
		}
	})
	t.Run("odd numbers and dates are made to fit once more", func(t *testing.T) {
		k := base()
		neg, future := int64(-5), now.AddDate(10, 0, 0)
		k.Stars, k.CreatedAt = &neg, &future
		got, why := tidy(k, "x", now)
		if why != "" || got.Stars != nil || got.CreatedAt != nil {
			t.Errorf("%q %v %v", why, got.Stars, got.CreatedAt)
		}
	})
	t.Run("the input is not changed", func(t *testing.T) {
		k := base()
		k.URL = str("http://home.example/")
		tidy(k, "x", now)
		if *k.URL != "http://home.example/" {
			t.Error("the input changed")
		}
	})
}

func hnManyRepos(n int) []map[string]any {
	var posts []map[string]any
	for i := 0; i < n; i++ {
		posts = append(posts, hnPost(fmt.Sprint(i), fmt.Sprintf("Post %d", i), fmt.Sprintf("https://github.com/owner%02d/repo", i)))
	}
	return posts
}

// A repo that GitHub refuses to show us must not stop the run, up to the ratio of the policy.
func TestUnreadReposAreWrittenAndFewDoNotStopTheRun(t *testing.T) {
	w := newWorld(t)
	w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/")}
	w.hn = hnManyRepos(20)
	for i := 0; i < 20; i++ {
		w.repos[fmt.Sprintf("owner%02d/repo", i)] = repoRecord(fmt.Sprintf("owner%02d/repo", i))
	}
	w.repoErr["owner03/repo"] = "FORBIDDEN"
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if got := strings.TrimSpace(o.file(t, "unread_keys.txt")); got != "github.com/owner03/repo" {
		t.Errorf("unread_keys: %q", got)
	}
	if !strings.Contains(o.out, "1 unread") {
		t.Errorf("standard output:\n%s", o.out)
	}
	// The file is there, also when it is empty.
	w2 := goodWorld(t)
	o = w2.run(basic(t), t.TempDir(), nil)
	if o.err != nil || strings.TrimSpace(o.file(t, "unread_keys.txt")) != "" {
		t.Fatalf("%v %q", o.err, o.file(t, "unread_keys.txt"))
	}
}

func TestTooManyUnreadReposStopTheRun(t *testing.T) {
	w := newWorld(t)
	w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/")}
	w.hn = hnManyRepos(20)
	for i := 0; i < 20; i++ {
		w.repos[fmt.Sprintf("owner%02d/repo", i)] = repoRecord(fmt.Sprintf("owner%02d/repo", i))
	}
	for _, i := range []string{"01", "02", "03"} { // 3 of 20 are more than a tenth
		w.repoErr["owner"+i+"/repo"] = "FORBIDDEN"
	}
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err == nil || !strings.Contains(o.err.Error(), "unread") {
		t.Fatalf("error: %v", o.err)
	}
	if o.has("candidates.ndjson") {
		t.Error("files were written")
	}
}

// lastCatalogOf writes work/previous/catalog.ndjson with n apps whose repos are last00/repo, last01/repo and so on.
func lastCatalogOf(t *testing.T, work string, n int) {
	t.Helper()
	var b strings.Builder
	for i := 0; i < n; i++ {
		repo := fmt.Sprintf("github.com/last%02d/repo", i)
		fmt.Fprintf(&b, `{"key":%q,"url":"https://%s","repo_url":"https://%s"}`+"\n", repo, repo, repo)
	}
	writeFile(t, filepath.Join(work, "previous", "catalog.ndjson"), b.String())
}

// strangersWorld is a world whose listings name nStrangers repos that the last catalog does not have, and the nLast repos
// that it has.
func strangersWorld(t *testing.T, nStrangers, nLast int) *world {
	t.Helper()
	w := newWorld(t)
	w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/")}
	for i := 0; i < nStrangers; i++ {
		repo := fmt.Sprintf("stranger%04d/repo", i)
		w.brew = append(w.brew, cask(fmt.Sprintf("stranger%04d", i), fmt.Sprintf("Stranger %d", i), "https://github.com/"+repo))
		w.repos[repo] = repoRecord(repo)
	}
	for i := 0; i < nLast; i++ {
		repo := fmt.Sprintf("last%02d/repo", i)
		w.repos[repo] = repoRecord(repo)
	}
	return w
}

// Listings are text from strangers: whoever makes listings that name thousands of repos that GitHub hides from us must not
// be able to stop the run (final review, Important 2). Only the repos of the last catalog count for the ratio, and the
// others are held as unread, as before.
func TestUnreadReposThatOnlyListingsNameDoNotStopTheRun(t *testing.T) {
	w := strangersWorld(t, 2000, 20)
	for i := 0; i < 2000; i++ {
		w.repoErr[fmt.Sprintf("stranger%04d/repo", i)] = "FORBIDDEN"
	}
	work := t.TempDir()
	lastCatalogOf(t, work, 20)
	o := w.run(basic(t), work, nil)
	if o.err != nil {
		t.Fatalf("2,000 repos that only listings name stopped the run: %v\n%.500s", o.err, o.out)
	}
	if n := len(lines(o.file(t, "unread_keys.txt"))); n != 2000 {
		t.Errorf("%d unread keys, want 2000: the gate holds them", n)
	}
	if !strings.Contains(o.out, "2000 unread") {
		t.Errorf("standard output:\n%.800s", o.out)
	}
}

// ... and the repos of the last catalog still do: a token that is broken hides those too.
func TestUnreadReposOfTheLastCatalogStopTheRunWhateverTheListingsName(t *testing.T) {
	w := strangersWorld(t, 2000, 20)
	for _, i := range []string{"01", "02", "03"} { // 3 of 20 are more than a tenth
		w.repoErr["last"+i+"/repo"] = "FORBIDDEN"
	}
	work := t.TempDir()
	lastCatalogOf(t, work, 20)
	o := w.run(basic(t), work, nil)
	if o.err == nil || !strings.Contains(o.err.Error(), "unread") || !strings.Contains(o.err.Error(), "3 of 20") {
		t.Fatalf("error: %v", o.err)
	}
	if o.has("candidates.ndjson") {
		t.Error("files were written")
	}
	// Two of 20 are not more than a tenth.
	delete(w.repoErr, "last03/repo")
	if o := w.run(basic(t), work, nil); o.err != nil {
		t.Errorf("2 of 20: %v", o.err)
	}
}

func dnsWorld(t *testing.T, n int) *world {
	w := newWorld(t)
	w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/")}
	for i := 0; i < n; i++ {
		w.hn = append(w.hn, hnPost(fmt.Sprint(i), fmt.Sprintf("Host %d", i), fmt.Sprintf("https://h%03d.example/", i)))
	}
	return w
}

func TestBlockedAndGoneHosts(t *testing.T) {
	w := dnsWorld(t, 3)
	w.dns = func(name string, n int) (int, []string) {
		switch name {
		case badCanaryHost:
			return 0, []string{"0.0.0.0"}
		case "h000.example":
			return 0, []string{"0.0.0.0"}
		case "h001.example":
			return 3, nil // gone, twice
		case "h002.example":
			if n == 1 {
				return 3, nil // gone once only
			}
		}
		return 0, []string{"93.184.216.34"}
	}
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if !slices.Contains(lines(o.file(t, "threats/domains.txt")), "h000.example") {
		t.Errorf("a blocked host is not in domains.txt: %q", o.file(t, "threats/domains.txt"))
	}
	if got := lines(o.file(t, "gone_hosts.txt")); !slices.Equal(got, []string{"h001.example"}) {
		t.Errorf("gone_hosts: %q", got)
	}
	if !strings.Contains(o.out, "hosts: 4 asked, 1 blocked, 1 gone") {
		t.Errorf("standard output:\n%s", o.out)
	}
}

func TestOneBadHostDoesNotStopTheRun(t *testing.T) {
	w := dnsWorld(t, 150)
	w.dns = func(name string, n int) (int, []string) {
		if name == badCanaryHost {
			return 0, []string{"0.0.0.0"}
		}
		if name == "h007.example" {
			return -500, nil
		}
		return 0, []string{"93.184.216.34"}
	}
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err)
	}
	if strings.Contains(o.file(t, "gone_hosts.txt"), "h007") || strings.Contains(o.file(t, "threats/domains.txt"), "h007") {
		t.Error("a host that could not be asked was blocked or gone")
	}
}

func TestManyFailedQuestionsStopTheRun(t *testing.T) {
	w := dnsWorld(t, 150)
	w.dns = func(name string, n int) (int, []string) {
		if name == badCanaryHost {
			return 0, []string{"0.0.0.0"}
		}
		if strings.HasPrefix(name, "h") && strings.HasSuffix(name, ".example") && len(name) == 12 && name[1] < '2' {
			return -500, nil // a third of them
		}
		return 0, []string{"93.184.216.34"}
	}
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err == nil || !strings.Contains(o.err.Error(), threats.ErrFilterDown.Error()) {
		t.Fatalf("error: %v", o.err)
	}
	if o.has("candidates.ndjson") {
		t.Error("files were written")
	}
}

func TestAFilterThatIsOffStopsTheRunBeforeAnySourceIsRead(t *testing.T) {
	w := goodWorld(t)
	w.dns = func(name string, n int) (int, []string) { return 0, []string{"93.184.216.34"} } // blocks nothing
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err == nil || !strings.Contains(o.err.Error(), threats.ErrFilterOff.Error()) {
		t.Fatalf("error: %v", o.err)
	}
	if w.hits[brewHost]+w.hits[hnHost] != 0 {
		t.Error("a source was read")
	}
}

// Hosts of the last catalog that no listing names today are asked too, on their day of the week.
func TestHostsOfTheLastCatalogAreAskedOnTheirDay(t *testing.T) {
	w := goodWorld(t)
	work := t.TempDir()
	var catalog strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&catalog, `{"key":"silent%d.example","url":"https://silent%d.example/","repo_url":null}`+"\n", i, i)
	}
	writeFile(t, filepath.Join(work, "previous", "catalog.ndjson"), catalog.String())
	o := w.run(basic(t), work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	n := 0
	for _, h := range w.dnsAsked {
		if strings.HasPrefix(h, "silent") {
			n++
		}
	}
	// 200 hosts over 7 days: about 29 a day, and never none, never all.
	if n < 10 || n > 60 {
		t.Errorf("%d of 200 silent hosts were asked today", n)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Launch sites

func TestLaunchSiteStateIsWrittenAtOnceAndRead(t *testing.T) {
	w := goodWorld(t)
	w.peerSite(t, map[string]string{"/p/modeinspect": "2026-12-20T10:00:00Z"}, "/p/modeinspect")
	policy := policyDir(t, []string{"homebrew", "github", "peerpush", "hackernews"}, nil, nil)
	work := t.TempDir()
	o := w.run(policy, work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	state := filepath.Join(work, "state", "pages", "peerpush.ndjson")
	first := o.file(t, "state/pages/peerpush.ndjson")
	if !strings.Contains(first, "/p/modeinspect") || !strings.Contains(first, "/sitemap.xml") {
		t.Errorf("the state: %.300s", first)
	}
	var fromSite int
	for _, c := range o.candidates(t) {
		if c["source"] == "peerpush" {
			fromSite++
		}
	}
	if fromSite != 1 || !slices.Contains(o.names(t, "answered.json"), "peerpush") {
		t.Errorf("%d candidates of the site; answered %v; skipped %s", fromSite, o.names(t, "answered.json"), o.file(t, "skipped.json"))
	}
	// The next day the page is not due, so it is not asked for again, and it is still listed, from the state.
	w.hits = map[string]int{}
	o = w.run(policy, work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	fromSite = 0
	for _, c := range o.candidates(t) {
		if c["source"] == "peerpush" {
			fromSite++
		}
	}
	if fromSite != 1 {
		t.Errorf("%d candidates of the site on the second day", fromSite)
	}
	if _, err := os.Stat(state + ".tmp"); err == nil {
		t.Error("a temporary file is left")
	}
	// The page is taken down: it leaves the sitemap, and the page is in gone_pages.txt.
	w.peerSite(t, map[string]string{"/p/other": "2026-12-21T10:00:00Z"}, "/p/other")
	o = w.run(policy, work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if got := strings.TrimSpace(o.file(t, "gone_pages.txt")); got != "https://peerpush.com/p/modeinspect" {
		t.Errorf("gone_pages: %q", got)
	}
}

// What the pages said stays true when a later step fails: the state is written as soon as the reading ends.
func TestLaunchSiteStateSurvivesALaterFailure(t *testing.T) {
	w := goodWorld(t)
	w.lookupOK = false
	w.peerSite(t, map[string]string{"/p/modeinspect": "2026-12-20T10:00:00Z"}, "/p/modeinspect")
	policy := policyDir(t, []string{"homebrew", "github", "peerpush", "hackernews"}, nil, nil)
	work := t.TempDir()
	o := w.run(policy, work, nil)
	if o.err == nil {
		t.Fatal("the run should stop")
	}
	if !o.has("state/pages/peerpush.ndjson") {
		t.Error("the pages that were read are lost")
	}
	if o.has("candidates.ndjson") {
		t.Error("files were written")
	}
}

// A site with thousands of pages ends most of its readings with an error: its time is up, or a few pages failed. What it
// read until then is kept, or it would be asked for the same newest pages every day and never get to the others.
func TestLaunchSiteStateSurvivesAReadingThatEndsWithAnError(t *testing.T) {
	w := goodWorld(t)
	paths := map[string]string{"/p/modeinspect": "2026-12-25T10:00:00Z"}
	for i := 0; i < 7; i++ {
		paths[fmt.Sprintf("/p/broken%d", i)] = fmt.Sprintf("2026-12-1%dT10:00:00Z", i)
	}
	w.peerSite(t, paths, "/p/modeinspect")
	var mu sync.Mutex
	asked := map[string]int{}
	w.extra = map[string]http.HandlerFunc{peerHost: func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path]++
		mu.Unlock()
		w.serveSite(rw, r)
	}}
	policy := policyDir(t, []string{"homebrew", "github", "peerpush", "hackernews"}, nil, nil)
	work := t.TempDir()
	// The first day reads the good page, the second takes it from the state.
	for day, want := range []int{1, 0} {
		clear(asked)
		o := w.run(policy, work, nil)
		if o.err != nil {
			t.Fatal(o.err, o.out)
		}
		if !strings.Contains(o.file(t, "skipped.json"), "peerpush") {
			t.Fatalf("day %d: the reading should end with an error", day+1)
		}
		if got := asked["/p/modeinspect"]; got != want {
			t.Errorf("day %d: the good page was asked for %d times, want %d", day+1, got, want)
		}
		if !strings.Contains(o.file(t, "candidates.ndjson"), "https://"+peerHost+"/p/modeinspect") {
			t.Errorf("day %d: the good page is not listed", day+1)
		}
	}
}

// Results and an error are both valid: the listings count, and the site is skipped, not answered.
func TestLaunchSiteWithResultsAndAnErrorIsSkipped(t *testing.T) {
	w := goodWorld(t)
	paths := map[string]string{"/p/modeinspect": "2026-12-25T10:00:00Z"}
	for i := 0; i < 7; i++ {
		paths[fmt.Sprintf("/p/broken%d", i)] = fmt.Sprintf("2026-12-1%dT10:00:00Z", i)
	}
	w.peerSite(t, paths, "/p/modeinspect")
	policy := policyDir(t, []string{"homebrew", "github", "peerpush", "hackernews"}, nil, nil)
	o := w.run(policy, t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if slices.Contains(o.names(t, "answered.json"), "peerpush") || !strings.Contains(o.file(t, "skipped.json"), "peerpush") {
		t.Errorf("answered %v, skipped %s", o.names(t, "answered.json"), o.file(t, "skipped.json"))
	}
	var fromSite int
	for _, c := range o.candidates(t) {
		if c["source"] == "peerpush" {
			fromSite++
		}
	}
	if fromSite != 1 {
		t.Errorf("%d candidates of the site", fromSite)
	}
}

func TestCorruptLaunchSiteStateIsAnErrorForThatSiteOnly(t *testing.T) {
	w := goodWorld(t)
	w.peerSite(t, map[string]string{"/p/modeinspect": "2026-12-20T10:00:00Z"}, "/p/modeinspect")
	policy := policyDir(t, []string{"homebrew", "github", "peerpush", "hackernews"}, nil, nil)
	work := t.TempDir()
	writeFile(t, filepath.Join(work, "state", "pages", "peerpush.ndjson"), "SECRETWORDS this is not json\n")
	o := w.run(policy, work, nil)
	if o.err != nil {
		t.Fatal(o.err)
	}
	if !strings.Contains(o.file(t, "skipped.json"), "peerpush") || strings.Contains(o.file(t, "skipped.json"), "SECRETWORDS") {
		t.Errorf("skipped: %s", o.file(t, "skipped.json"))
	}
	if b, _ := os.ReadFile(filepath.Join(work, "state", "pages", "peerpush.ndjson")); !strings.HasPrefix(string(b), "SECRETWORDS") {
		t.Error("the state that can not be read was overwritten")
	}
	if !slices.Contains(o.names(t, "answered.json"), "hackernews") {
		t.Error("the other sources were not read")
	}
}

func TestPageStateIsAStream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s", "x.ndjson")
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	var pages []source.Page
	for i := 0; i < 5000; i++ {
		pages = append(pages, source.Page{URL: fmt.Sprintf("https://x.example/p/%05d", i), ReadAt: now, NotBefore: &now,
			Candidate: &source.Candidate{Source: "x", SourceURL: fmt.Sprintf("https://x.example/p/%05d", i), Name: "N", URL: str("https://a.example/"), Topics: []string{}}})
	}
	if err := writePageState(path, pages); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if n := strings.Count(string(b), "\n"); n != 5000 {
		t.Errorf("%d lines", n)
	}
	back, err := readPageState(path)
	if err != nil || len(back) != 5000 || back[4999].URL != "https://x.example/p/04999" || back[0].Candidate.Name != "N" {
		t.Fatalf("%v %d", err, len(back))
	}
	if got, err := readPageState(filepath.Join(t.TempDir(), "none")); got != nil || err != nil {
		t.Errorf("a missing state: %v %v", got, err)
	}
}

func TestReasonsHaveNoAddressAndNoSecret(t *testing.T) {
	c := &collection{secrets: []string{testToken, testURLhausK}, limits: source.Limits{MinutesPerSource: 75}}
	s := source.Source{Name: "x", URLs: []string{"https://store.example/api/v1/list?k=1"}}
	for _, err := range []error{
		fmt.Errorf("Get \"https://store.example/api/v1/list?key=%s\": boom", testURLhausK),
		fmt.Errorf("x: %s was refused, see http://other.example/a/b and ftp://z.example/q", testToken),
		fmt.Errorf("line one\nline two\x00\x1b[31m %s", strings.Repeat("long ", 200)),
	} {
		got := c.reasonOf(s, err, t.Context(), t.Context())
		if !strings.HasPrefix(got, "store.example: ") || strings.Contains(got, "://") || strings.Contains(got, testToken) || strings.Contains(got, testURLhausK) ||
			strings.ContainsAny(got, "\n\x00\x1b") || len([]rune(got)) > 330 {
			t.Errorf("reason: %q", got)
		}
	}
	// A source without a usable address still has a reason.
	if got := c.reasonOf(source.Source{Name: "y"}, errors.New("boom"), t.Context(), t.Context()); got != "no host: boom" {
		t.Errorf("reason: %q", got)
	}
}

// A page speaks for its own site, whatever its state file says: the state of a launch site is a file on disk.
func TestAPageSpeaksOnlyForItsOwnSite(t *testing.T) {
	w := goodWorld(t)
	w.peerSite(t, map[string]string{"/p/modeinspect": "2026-12-20T10:00:00Z"}, "/p/modeinspect")
	policy := policyDir(t, []string{"homebrew", "github", "peerpush", "hackernews"}, nil, nil)
	work := t.TempDir()
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	forged := source.Page{URL: "https://peerpush.com/p/forged", ReadAt: now, NotBefore: &now, Candidate: &source.Candidate{
		Source: "homebrew", SourceURL: "https://peerpush.com/p/forged", Name: "Forged", URL: str("https://forged.example/"), Topics: []string{}}}
	if err := writePageState(filepath.Join(work, "state", "pages", "peerpush.ndjson"), []source.Page{forged}); err != nil {
		t.Fatal(err)
	}
	w.peerSite(t, map[string]string{"/p/modeinspect": "2026-12-20T10:00:00Z", "/p/forged": "2026-12-20T10:00:00Z"}, "/p/modeinspect")
	o := w.run(policy, work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	for _, c := range o.candidates(t) {
		if c["name"] == "Forged" && c["source"] != "peerpush" {
			t.Errorf("the page of a launch site spoke for %v", c["source"])
		}
	}
}

// An error is scrubbed once more at the end, whatever put a secret into it: here a path that the shell expanded.
func TestTheErrorOfTheRunIsScrubbed(t *testing.T) {
	w := goodWorld(t)
	parent := filepath.Join(t.TempDir(), testToken)
	writeFile(t, parent, "a file where a folder should be")
	o := w.run(basic(t), filepath.Join(parent, "work"), nil)
	if o.err == nil {
		t.Fatal("the run should fail")
	}
	if strings.Contains(o.err.Error(), testToken) || !strings.Contains(o.err.Error(), "[secret]") {
		t.Errorf("error: %v", o.err)
	}
}

func TestStateWithAnUnknownFieldIsNotRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.ndjson")
	writeFile(t, path, `{"url":"https://x.example/p/1","read_at":"2026-12-25T00:00:00Z","candidate":null,"surprise":1}`+"\n")
	if _, err := readPageState(path); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("error: %v", err)
	}
}

// A host that a stranger's name server calls gone is gone only when nothing below it lives. A name below it that is in
// the last catalog and is not asked today counts as living: collect has to tell the filter about the last catalog.
func TestAGoneHostWithAKnownNameBelowIsNotGone(t *testing.T) {
	// The day of the fake clock is 2026-12-25. Choose a name below that is not asked today.
	day := threats.DayNumber(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	below := ""
	for i := 0; below == ""; i++ {
		name := fmt.Sprintf("sub%d.parent.example", i)
		if len(threats.Select(day, nil, []string{name})) == 0 {
			below = name
		}
	}
	w := newWorld(t)
	w.brew = []map[string]any{cask("alpha", "Alpha", "https://parent.example/")}
	w.hn = []map[string]any{hnPost("1", "Beta", "https://other.example/")}
	w.dns = func(name string, n int) (int, []string) {
		switch name {
		case badCanaryHost:
			return 0, []string{"0.0.0.0"}
		case "parent.example":
			return 3, nil
		}
		return 0, []string{"93.184.216.34"}
	}
	work := t.TempDir()
	writeFile(t, filepath.Join(work, "previous", "catalog.ndjson"), `{"key":"`+below+`","url":"https://`+below+`/","repo_url":null}`+"\n")
	o := w.run(basic(t), work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if got := strings.TrimSpace(o.file(t, "gone_hosts.txt")); got != "" {
		t.Errorf("gone_hosts: %q (below it: %s)", got, below)
	}
	// Without the name below, it is gone.
	o = w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err)
	}
	if got := strings.TrimSpace(o.file(t, "gone_hosts.txt")); got != "parent.example" {
		t.Errorf("gone_hosts without the name below: %q", got)
	}
}
