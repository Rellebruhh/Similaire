package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

// A made-up world for the collect command: the sources, GitHub, the threat lists and the DNS filter, as handlers that
// answer by the host of the request. Nothing here touches the network.

const (
	testToken     = "ghp_TESTTOKEN0123456789abcdef"
	testURLhausK  = "URLHAUSKEY0123456789"
	brewHost      = "formulae.brew.sh"
	hnHost        = "hn.algolia.com"
	ghHost        = "api.github.com"
	certHost      = "hole.cert.pl"
	urlhausHost   = "urlhaus-api.abuse.ch"
	dnsHost       = "security.cloudflare-dns.com"
	peerHost      = "peerpush.com"
	rootDir       = "../../../../"
	badCanaryHost = "malware.testcategory.com"
)

// world is everything the handlers know. A test changes the fields before the run.
type world struct {
	t  *testing.T
	mu sync.Mutex

	hits      map[string]int // requests by host
	hosts     []string       // the hosts that the client was made for
	asked     []string       // the repos that were looked up, as keys
	dnsAsked  []string
	searchErr bool

	brew     []map[string]any
	brewFail func(w http.ResponseWriter, r *http.Request) bool // answers instead of the list when it returns true
	hn       []map[string]any
	search   []any          // nodes of the GitHub search; nil makes the search fail
	repos    map[string]any // "owner/name" in lower case to a record
	repoErr  map[string]string
	lookupOK bool // false makes every lookup fail with a 500

	cert    string
	urlhaus string
	dns     func(name string, n int) (status int, ips []string)
	dnsN    map[string]int
	site    map[string]string // path of the launch site to body
	extra   map[string]http.HandlerFunc
}

func newWorld(t *testing.T) *world {
	w := &world{
		t: t, hits: map[string]int{}, repos: map[string]any{}, repoErr: map[string]string{}, dnsN: map[string]int{},
		lookupOK: true,
		cert:     "bad-one.example\nbad-two.example\nbad-three.example\n",
		urlhaus:  urlhausCSV("https://bad.example/a.exe", "https://bad.example/b"),
	}
	w.dns = func(name string, n int) (int, []string) {
		if name == badCanaryHost {
			return 0, []string{"0.0.0.0"}
		}
		return 0, []string{"93.184.216.34"}
	}
	return w
}

func urlhausCSV(addresses ...string) string {
	var b strings.Builder
	b.WriteString("################\n# abuse.ch URLhaus\n################\n")
	b.WriteString("# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n")
	for i, a := range addresses {
		fmt.Fprintf(&b, "\"%d\",\"2026-01-01 00:00:00\",\"%s\",\"online\",\"\",\"malware_download\",\"\",\"https://urlhaus.abuse.ch/url/%d/\",\"x\"\n", i+1, a, i+1)
	}
	return b.String()
}

func (w *world) handler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		w.hits[r.Host]++
		w.mu.Unlock()
		if h, ok := w.extra[r.Host]; ok {
			h(rw, r)
			return
		}
		switch r.Host {
		case brewHost:
			if w.brewFail != nil && w.brewFail(rw, r) {
				return
			}
			if w.brew == nil {
				http.Error(rw, "down", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(rw).Encode(w.brew)
		case hnHost:
			if w.hn == nil {
				http.Error(rw, "down", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"hits": w.hn})
		case ghHost:
			w.serveGitHub(rw, r)
		case certHost:
			_, _ = io.WriteString(rw, w.cert)
		case urlhausHost:
			if !strings.Contains(r.URL.Path, testURLhausK) {
				http.Error(rw, "no key", http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(rw, w.urlhaus)
		case dnsHost:
			w.serveDNS(rw, r)
		case peerHost:
			w.serveSite(rw, r)
		default:
			http.Error(rw, "down", http.StatusInternalServerError)
		}
	})
}

func (w *world) serveSite(rw http.ResponseWriter, r *http.Request) {
	body, ok := w.site[r.URL.Path]
	if !ok {
		http.NotFound(rw, r)
		return
	}
	if strings.HasPrefix(body, "STATUS ") {
		var code int
		_, _ = fmt.Sscanf(body, "STATUS %d", &code)
		http.Error(rw, "no", code)
		return
	}
	_, _ = io.WriteString(rw, body)
}

func (w *world) serveDNS(rw http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	w.mu.Lock()
	w.dnsN[name]++
	n := w.dnsN[name]
	w.dnsAsked = append(w.dnsAsked, name)
	w.mu.Unlock()
	status, ips := w.dns(name, n)
	if status < 0 {
		http.Error(rw, "down", -status)
		return
	}
	body := map[string]any{"Status": status, "Question": []map[string]any{{"name": name, "type": 1}}}
	if len(ips) > 0 {
		var recs []map[string]any
		for _, ip := range ips {
			recs = append(recs, map[string]any{"name": name, "type": 1, "TTL": 60, "data": ip})
		}
		body["Answer"] = recs
	}
	_ = json.NewEncoder(rw).Encode(body)
}

func (w *world) serveGitHub(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if strings.Contains(r.Header.Get("Authorization"), "Bearer "+testToken) == false {
		w.t.Errorf("the token is not sent")
	}
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(rw, "bad", http.StatusBadRequest)
		return
	}
	limit := map[string]any{"cost": 1, "remaining": 900, "resetAt": "2026-12-26T00:00:00Z"}
	if strings.Contains(req.Query, "search(") {
		if w.search == nil {
			http.Error(rw, "down", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"data": map[string]any{"rateLimit": limit, "search": map[string]any{
			"pageInfo": map[string]any{"hasNextPage": false, "endCursor": nil}, "nodes": w.search}}})
		return
	}
	if !w.lookupOK {
		http.Error(rw, "down", http.StatusInternalServerError)
		return
	}
	data := map[string]any{"rateLimit": limit}
	var errs []any
	w.mu.Lock()
	for k, v := range req.Variables {
		if !strings.HasPrefix(k, "o") {
			continue
		}
		n := k[1:]
		alias := "r" + n
		key := strings.ToLower(fmt.Sprint(v) + "/" + fmt.Sprint(req.Variables["n"+n]))
		w.asked = append(w.asked, "github.com/"+key)
		switch {
		case w.repoErr[key] != "":
			data[alias] = nil
			errs = append(errs, map[string]any{"type": w.repoErr[key], "path": []string{alias}, "message": "x"})
		case w.repos[key] == nil:
			data[alias] = nil
			errs = append(errs, map[string]any{"type": "NOT_FOUND", "path": []string{alias}, "message": "x"})
		default:
			data[alias] = w.repos[key]
		}
	}
	w.mu.Unlock()
	answer := map[string]any{"data": data}
	if errs != nil {
		answer["errors"] = errs
	}
	_ = json.NewEncoder(rw).Encode(answer)
}

func repoRecord(nameWithOwner string) map[string]any {
	return map[string]any{
		"nameWithOwner": nameWithOwner, "description": "About " + nameWithOwner, "homepageUrl": "",
		"isArchived": false, "isDisabled": false, "isPrivate": false,
		"pushedAt": "2026-12-20T10:00:00Z", "createdAt": "2020-01-02T03:04:05Z", "stargazerCount": 120,
		"licenseInfo":      map[string]any{"spdxId": "MIT"},
		"repositoryTopics": map[string]any{"nodes": []any{map[string]any{"topic": map[string]any{"name": "cli"}}}},
		"owner":            map[string]any{"__typename": "User", "createdAt": "2015-06-07T08:09:10Z"},
	}
}

func cask(token, name, homepage string) map[string]any {
	return map[string]any{"token": token, "name": []string{name}, "desc": "About " + name, "homepage": homepage, "deprecated": false, "disabled": false}
}

func hnPost(id, title, link string) map[string]any {
	return map[string]any{"objectID": id, "title": "Show HN: " + title, "url": link, "points": 40, "created_at": "2026-12-20T10:00:00Z", "created_at_i": 1797760800}
}

// policyDir makes a copy of the real policy with the named sources only (in the order of the real file), the feeds of
// the world, and the given changes to the limits.
func policyDir(t *testing.T, names []string, limits map[string]any, mutate func(sources []map[string]any)) string {
	t.Helper()
	dir := t.TempDir()
	entries, err := os.ReadDir(rootDir + "policy")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(rootDir, "policy", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var all []map[string]any
	readJSON(t, rootDir+"policy/sources.json", &all)
	var keep []map[string]any
	for _, s := range all {
		if slices.Contains(names, s["name"].(string)) {
			keep = append(keep, s)
		}
	}
	if len(keep) != len(names) {
		t.Fatalf("not all of %v are in the policy", names)
	}
	if mutate != nil {
		mutate(keep)
	}
	putJSON(t, filepath.Join(dir, "sources.json"), keep)
	if limits != nil {
		var l map[string]any
		readJSON(t, rootDir+"policy/limits.json", &l)
		for k, v := range limits {
			l[k] = v
		}
		putJSON(t, filepath.Join(dir, "limits.json"), l)
	}
	putJSON(t, filepath.Join(dir, "feeds.json"), []map[string]any{
		{"name": "cert-pl", "kind": "domains", "url": "https://" + certHost + "/domains/v2/domains.txt", "min_entries": 3, "required": true, "terms": "x"},
		{"name": "urlhaus", "kind": "urls", "url": "https://" + urlhausHost + "/v2/files/exports/{key}/full.csv.zip", "key_env": "URLHAUS_AUTH_KEY", "min_entries": 2, "required": true, "terms": "x"},
		{"name": "cloudflare-dns", "kind": "dns", "url": "https://" + dnsHost + "/dns-query", "required": true, "terms": "x"},
	})
	return dir
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

func putJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// basic is the policy of most tests: Homebrew, GitHub and Hacker News.
func basic(t *testing.T) string {
	return policyDir(t, []string{"homebrew", "github", "hackernews"}, nil, nil)
}

type outcome struct {
	out  string
	err  error
	work string
}

// run starts collect against the world. env holds the keys; a test removes one by setting it to "".
func (w *world) run(policy, work string, env map[string]string, args ...string) outcome {
	w.t.Helper()
	if env == nil {
		env = map[string]string{"GITHUB_TOKEN": testToken, "URLHAUS_AUTH_KEY": testURLhausK}
	}
	var out bytes.Buffer
	ce := collectEnv{
		getenv: func(k string) string { return env[k] },
		newClient: func(hosts []string) *safehttp.Client {
			w.hosts = slices.Clone(hosts)
			c, _ := safehttptest.New(w.t, w.handler(), hosts...)
			return c
		},
	}
	full := append([]string{"-policy", policy, "-work", work}, args...)
	err := runCollect(full, &out, ce)
	return outcome{out: out.String(), err: err, work: work}
}

func (o outcome) file(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(o.work, name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(b)
}

func (o outcome) has(name string) bool {
	_, err := os.Stat(filepath.Join(o.work, name))
	return err == nil
}

// candidates are the lines of candidates.ndjson, each as a map.
func (o outcome) candidates(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(o.file(t, "candidates.ndjson")), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func (o outcome) names(t *testing.T, file string) []string {
	t.Helper()
	var out []string
	readJSON(t, filepath.Join(o.work, file), &out)
	return out
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// goodWorld has one listing from Homebrew and one from Hacker News, and a GitHub that knows the repo of the second.
func goodWorld(t *testing.T) *world {
	w := newWorld(t)
	w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/")}
	w.hn = []map[string]any{hnPost("1", "Beta - a tool", "https://github.com/someone/beta")}
	w.repos["someone/beta"] = repoRecord("someone/beta")
	return w
}

const testdata = "../../internal/source/testdata/"

// peerSite makes the launch site peerpush.com answer: robots.txt that allows, a sitemap with these paths and their dates,
// and the saved page of a real product for every path that starts with /p/ (the first one in the list).
func (w *world) peerSite(t *testing.T, paths map[string]string, good ...string) {
	t.Helper()
	robots, err := os.ReadFile(testdata + "launch/robots-peerpush.com.txt")
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(testdata + "launch/peerpush_page.html")
	if err != nil {
		t.Fatal(err)
	}
	w.site = map[string]string{"/robots.txt": string(robots)}
	var sm strings.Builder
	sm.WriteString(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
	keys := make([]string, 0, len(paths))
	for p := range paths {
		keys = append(keys, p)
	}
	slices.Sort(keys)
	for _, p := range keys {
		sm.WriteString("<url><loc>https://" + peerHost + p + "</loc><lastmod>" + paths[p] + "</lastmod></url>")
		if slices.Contains(good, p) {
			w.site[p] = string(page)
		} else {
			w.site[p] = "STATUS 500"
		}
	}
	sm.WriteString("</urlset>")
	w.site["/sitemap.xml"] = sm.String()
}

// noSecret fails when any of the secrets is in the error, standard output or any file of the work folder.
func (o outcome) noSecret(t *testing.T, secrets ...string) {
	t.Helper()
	check := func(where, text string) {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s holds a secret", where)
			}
		}
	}
	if o.err != nil {
		check("the error", o.err.Error())
	}
	check("standard output", o.out)
	_ = filepath.Walk(o.work, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(path)
			check(path, string(b))
		}
		return nil
	})
}
