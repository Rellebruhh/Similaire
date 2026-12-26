package threats_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

const secretKey = "k3y-SECRET-0123456789abcdef"

// site serves files by path, and counts what was asked for. Anything else is a 404.
type site struct {
	mu    sync.Mutex
	files map[string]string
	hits  map[string]int
	heads []http.Header
	uris  []string
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.hits[r.URL.Path]++
	s.heads = append(s.heads, r.Header.Clone())
	s.uris = append(s.uris, r.RequestURI)
	body, ok := s.files[r.URL.Path]
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write([]byte(body))
}

func (s *site) hit(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

func serve(t *testing.T, files map[string]string, hosts ...string) (*safehttp.Client, *site, *safehttptest.Clock) {
	t.Helper()
	s := &site{files: files, hits: map[string]int{}}
	c, clock := safehttptest.New(t, s, hosts...)
	return c, s, clock
}

func testdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func domainList(name, url string, min int) threats.List {
	return threats.List{Name: name, Kind: "domains", URL: url, MinEntries: min, Required: true}
}

func urlList(name, url string, min int) threats.List {
	return threats.List{Name: name, Kind: "urls", URL: url, KeyEnv: "URLHAUS_AUTH_KEY", MinEntries: min, Required: true}
}

const urlhausHeader = `################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
# Last updated: 2026-12-26 08:00:00 (UTC)                      #
#                                                              #
# Terms Of Use: https://urlhaus.abuse.ch/api/                  #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
`

func urlhausRow(id int, address string) string {
	return fmt.Sprintf("\"%d\",\"2026-12-26 07:55:03\",\"%s\",\"online\",\"2026-12-26 07:55:03\",\"malware_download\",\"elf,Mozi\",\"https://urlhaus.abuse.ch/url/%d/\",\"someone\"\n", id, address, id)
}

func urlhausFile(n int) string {
	var b strings.Builder
	b.WriteString(urlhausHeader)
	for i := 1; i <= n; i++ {
		b.WriteString(urlhausRow(i, fmt.Sprintf("https://host%d.example/bad%d.sh", i, i)))
	}
	return b.String()
}

// ---- the policy ----

func policyLists(t *testing.T) []threats.List {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "policy", "feeds.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // a field that List does not know is a field nobody reads
	var lists []threats.List
	if err := dec.Decode(&lists); err != nil {
		t.Fatal(err)
	}
	return lists
}

func TestPolicyRequiresURLhaus(t *testing.T) {
	lists := policyLists(t)
	byName := map[string]threats.List{}
	for _, l := range lists {
		byName[l.Name] = l
	}
	for _, name := range []string{"cert-pl", "phishing-database", "urlhaus", "cloudflare-dns"} {
		l, ok := byName[name]
		if !ok {
			t.Fatalf("policy/feeds.json has no %q", name)
		}
		if !l.Required {
			t.Errorf("%s is not required: a failing list would then be skipped, and every app read as clean", name)
		}
	}
	u := byName["urlhaus"]
	if u.KeyEnv != "URLHAUS_AUTH_KEY" || !strings.Contains(u.URL, "{key}") || u.Kind != "urls" {
		t.Errorf("urlhaus is %+v", u)
	}
	for _, l := range lists {
		if l.Kind != "dns" && l.MinEntries <= 0 {
			t.Errorf("%s has no min_entries", l.Name)
		}
	}
}

func TestAllowedHostsComeFromTheLists(t *testing.T) {
	got := threats.AllowedHosts(policyLists(t))
	want := []string{"hole.cert.pl", "raw.githubusercontent.com", "security.cloudflare-dns.com", "urlhaus-api.abuse.ch"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// ---- real pieces of the real lists ----

func realLists(t *testing.T) []threats.List {
	t.Helper()
	var out []threats.List
	for _, l := range policyLists(t) {
		switch l.Kind {
		case "domains":
			l.MinEntries = 10
		case "urls":
			l.MinEntries = 5
		}
		out = append(out, l)
	}
	return out
}

func realSite(t *testing.T) (*safehttp.Client, *site, *safehttptest.Clock) {
	t.Helper()
	const dir = "/Phishing-Database/Phishing.Database/refs/heads/master/phishing-domains-ACTIVE/"
	return serve(t, map[string]string{
		"/domains/v2/domains.txt":                          testdata(t, "cert-pl.txt"),
		dir + "phishing-domains-ACTIVE.manifest.txt":       testdata(t, "phishing/phishing-domains-ACTIVE.manifest.txt"),
		dir + "phishing-domains-ACTIVE1.txt":               testdata(t, "phishing/phishing-domains-ACTIVE1.txt"),
		dir + "phishing-domains-ACTIVE2.txt":               testdata(t, "phishing/phishing-domains-ACTIVE2.txt"),
		"/v2/files/exports/" + secretKey + "/full.csv.zip": urlhausFile(8),
	}, threats.AllowedHosts(policyLists(t))...)
}

func TestFetchReadsEveryListOfThePolicy(t *testing.T) {
	c, _, clock := realSite(t)
	res, err := threats.FetchLists(context.Background(), c, realLists(t), env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.LeftOut) != 0 {
		t.Fatalf("left out %v", res.LeftOut)
	}
	if len(res.Domains) != 23+21+10 || len(res.URLs) != 8 {
		t.Fatalf("%d domains, %d urls", len(res.Domains), len(res.URLs))
	}
	names := []string{}
	for _, s := range res.Status {
		names = append(names, s.Name)
		if !s.FetchedAt.Equal(clock.Now()) {
			t.Errorf("%s: fetched at %v, the clock says %v", s.Name, s.FetchedAt, clock.Now())
		}
	}
	if !slices.Equal(names, []string{"cert-pl", "phishing-database", "urlhaus"}) {
		t.Fatalf("status names %v: the dns item must not be in it", names)
	}
	if res.Status[0].Entries != 23 || res.Status[2].Entries != 8 {
		t.Fatalf("status %+v", res.Status)
	}
}

func TestOutputOrderIsFixed(t *testing.T) {
	var first threats.Result
	for i := 0; i < 3; i++ {
		c, _, _ := realSite(t)
		res, err := threats.FetchLists(context.Background(), c, realLists(t), env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = res
		} else if !reflect.DeepEqual(first, res) {
			t.Fatal("the same answers gave another result")
		}
	}
}

func TestListLinesArePassedOn(t *testing.T) {
	c, _, _ := realSite(t)
	res, err := threats.FetchLists(context.Background(), c, realLists(t), env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, d := range res.Domains {
		have[d] = true
	}
	for _, want := range []string{
		"3e.szbjt.binazirdownloads.ir.", // a trailing dot is a host name the gate reads
		"alf.eh.yumbe.go.ug.",
		"bit.ly.",
		"thedomapinrobot.com.",
		"akarllc.com",          // the tab at its end is not part of it
		"battle-case.at",       // nor are spaces
		"http://app.oksrv.com", // lines that are not host names go on: the gate decides
		"http://botox-for-hair.ru/documents/document/dc/account-notification.htm",
		"%20mandrillapp.com",
	} {
		if !have[want] {
			t.Errorf("%q was lost", want)
		}
	}
	// 23 + 21 + 10 lines in the files. No line is a comment or empty.
	if len(res.Domains) != 54 {
		t.Errorf("%d lines", len(res.Domains))
	}
	// Valid host names only are counted, so the lines that are not names are not in the status.
	for _, s := range res.Status {
		if s.Name == "phishing-database" && s.Entries != 31-3 {
			t.Errorf("phishing-database counts %d entries, want %d", s.Entries, 31-3)
		}
	}
}

func TestCommentsAndEmptyLinesAreNotPassedOn(t *testing.T) {
	body := "# a comment\n\n   \n\t\none.example.com\r\n# another\ntwo.example.com\n"
	c, _, _ := serve(t, map[string]string{"/l.txt": body}, "lists.example.org")
	res, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("l", "https://lists.example.org/l.txt", 2)}, env(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"one.example.com", "two.example.com"}; !slices.Equal(res.Domains, want) {
		t.Fatalf("got %q", res.Domains)
	}
}

func TestInvalidTextIsRepairedNotPassedOn(t *testing.T) {
	// A byte that is not UTF-8 would make the gate refuse the whole file, every day, until the list changes.
	body := "\ufeffone.example.com\nbad\xff\xfename.example.com\ntwo.example.com\n"
	c, _, _ := serve(t, map[string]string{"/l.txt": body}, "lists.example.org")
	res, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("l", "https://lists.example.org/l.txt", 2)}, env(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Domains {
		if strings.ToValidUTF8(d, "?") != d {
			t.Errorf("%q is not valid text", d)
		}
	}
	if res.Domains[0] != "one.example.com" {
		t.Errorf("the byte order mark stayed: %q", res.Domains[0])
	}
	if len(res.Domains) != 3 {
		t.Errorf("got %q", res.Domains)
	}
}

func TestNamesAreCountedOnlyWhenTheyAreHostNames(t *testing.T) {
	lines := []struct {
		line  string
		valid bool
	}{
		{"example.com", true},
		{"EXAMPLE.com", true},
		{"example.com.", true},
		{"a-b.c_d.example.co.uk", true},
		{"xn--mnchen-3ya.de", true},
		{"localhost", false}, // no dot
		{"40.70.42.104", false},
		{"example.com/path", false},
		{"http://example.com", false},
		{"exa mple.com", false},
		{"example..com", false},
		{".example.com", false},
		{"-example.com", false},
		{"example-.com", false},
		{"%20example.com", false},
		{"<html>", false},
		{"<!DOCTYPE html>", false},
		{"Not Found", false},
		{strings.Repeat("a", 64) + ".com", false},
		{strings.Repeat("a.", 130) + "com", false},
		{"münchen.de", false}, // not counted, but passed on
	}
	for _, tc := range lines {
		if got := threats.ValidHost(tc.line); got != tc.valid {
			t.Errorf("ValidHost(%q) = %v, want %v", tc.line, got, tc.valid)
		}
	}
}

func TestAddressesAreCountedOnlyWhenTheyAreAddresses(t *testing.T) {
	lines := []struct {
		line  string
		valid bool
	}{
		{"http://203.0.113.5/bad.sh", true},
		{"https://example.com", true},
		{"HTTPS://EXAMPLE.COM/x?y=z#f", true},
		{"ftp://example.com/x", false},
		{"example.com/x", false},
		{"https://", false},
		{"https:///path", false},
		{"https://exa mple.com/", false},
		{"https://example.com/a\tb", false},
		{"", false},
		{"<html>", false},
	}
	for _, tc := range lines {
		if got := threats.ValidAddress(tc.line); got != tc.valid {
			t.Errorf("ValidAddress(%q) = %v, want %v", tc.line, got, tc.valid)
		}
	}
}

// ---- lists that look fine and are not ----

func TestEmptyListStopsTheRun(t *testing.T) {
	for name, body := range map[string]string{
		"empty":         "",
		"only comments": "# nothing today\n# really\n",
		"only blanks":   "\n\n  \n",
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := serve(t, map[string]string{"/l.txt": body}, "lists.example.org")
			res, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("cert-pl", "https://lists.example.org/l.txt", 50000)}, env(nil), false)
			if !errors.Is(err, threats.ErrTooFew) {
				t.Fatalf("got %v, want ErrTooFew", err)
			}
			for _, want := range []string{"cert-pl", "0", "50000"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q does not name %q", err, want)
				}
			}
			if len(res.Domains) != 0 || len(res.Status) != 0 {
				t.Errorf("a failed list left %v behind", res)
			}
		})
	}
}

func TestErrorPageStopsTheRun(t *testing.T) {
	page := "<!DOCTYPE html>\n<html>\n<head><title>Service Unavailable</title></head>\n<body>\n<h1>503</h1>\n<p>Back soon.</p>\n</body>\n</html>\n"
	c, _, _ := serve(t, map[string]string{"/l.txt": page}, "lists.example.org")
	for _, min := range []int{50000, 1} {
		_, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("cert-pl", "https://lists.example.org/l.txt", min)}, env(nil), false)
		if !errors.Is(err, threats.ErrTooFew) {
			t.Fatalf("min_entries %d: got %v, want ErrTooFew", min, err)
		}
	}
}

func TestTooFewEntriesNamesBothNumbers(t *testing.T) {
	c, _, _ := serve(t, map[string]string{"/l.txt": "a.example.com\nb.example.com\nc.example.com\n"}, "lists.example.org")
	_, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("phishing-database", "https://lists.example.org/l.txt", 150000)}, env(nil), false)
	if !errors.Is(err, threats.ErrTooFew) {
		t.Fatalf("got %v", err)
	}
	var le *threats.ListError
	if !errors.As(err, &le) || le.List != "phishing-database" {
		t.Fatalf("the error does not name the list: %v", err)
	}
	if !strings.Contains(err.Error(), "3") || !strings.Contains(err.Error(), "150000") {
		t.Fatalf("both numbers are expected in %q", err)
	}
}

func TestRepeatedLinesCountOnce(t *testing.T) {
	c, _, _ := serve(t, map[string]string{"/l.txt": strings.Repeat("same.example.com\n", 1000)}, "lists.example.org")
	_, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("l", "https://lists.example.org/l.txt", 10)}, env(nil), false)
	if !errors.Is(err, threats.ErrTooFew) {
		t.Fatalf("a list of one name repeated passed: %v", err)
	}
}

func TestMinEntriesMustBeSet(t *testing.T) {
	c, _, _ := serve(t, map[string]string{"/l.txt": ""}, "lists.example.org")
	_, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("l", "https://lists.example.org/l.txt", 0)}, env(nil), false)
	if !errors.Is(err, threats.ErrBadPolicy) {
		t.Fatalf("an empty list with min_entries 0 must not pass: %v", err)
	}
}

func TestBadPolicyIsAnError(t *testing.T) {
	c, _, _ := serve(t, map[string]string{"/l.txt": "a.example.com\n"}, "lists.example.org")
	good := domainList("l", "https://lists.example.org/l.txt", 1)
	for name, lists := range map[string][]threats.List{
		"no lists":          nil,
		"only dns":          {{Name: "d", Kind: "dns", URL: "https://lists.example.org/dns"}},
		"unknown kind":      {{Name: "l", Kind: "ips", URL: good.URL, MinEntries: 1, Required: true}},
		"no name":           {{Kind: "domains", URL: good.URL, MinEntries: 1, Required: true}},
		"no address":        {{Name: "l", Kind: "domains", MinEntries: 1, Required: true}},
		"both addresses":    {{Name: "l", Kind: "domains", URL: good.URL, ManifestURL: good.URL, MinEntries: 1, Required: true}},
		"same name twice":   {good, good},
		"key without place": {{Name: "l", Kind: "urls", URL: good.URL, KeyEnv: "K", MinEntries: 1, Required: true}},
		"place without key": {{Name: "l", Kind: "urls", URL: "https://lists.example.org/{key}/l.txt", MinEntries: 1, Required: true}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := threats.FetchLists(context.Background(), c, lists, env(map[string]string{"K": "x"}), false)
			if !errors.Is(err, threats.ErrBadPolicy) {
				t.Fatalf("got %v, want ErrBadPolicy", err)
			}
		})
	}
}

func TestFailedListStopsTheRun(t *testing.T) {
	c, _, _ := serve(t, map[string]string{"/ok.txt": "a.example.com\nb.example.com\n"}, "lists.example.org")
	lists := []threats.List{
		domainList("first", "https://lists.example.org/ok.txt", 2),
		domainList("second", "https://lists.example.org/missing.txt", 2),
	}
	res, err := threats.FetchLists(context.Background(), c, lists, env(nil), false)
	var le *threats.ListError
	if !errors.As(err, &le) || le.List != "second" {
		t.Fatalf("got %v, want an error that names the second list", err)
	}
	var se *safehttp.StatusError
	if !errors.As(err, &se) || se.Code != 404 {
		t.Fatalf("the status of the server is lost: %v", err)
	}
	if len(res.Domains) != 0 {
		t.Errorf("half a result came back: %v", res.Domains)
	}
}

func TestOptionalListThatFailsIsLeftOutAndSaid(t *testing.T) {
	c, _, _ := serve(t, map[string]string{"/ok.txt": "a.example.com\nb.example.com\n"}, "lists.example.org")
	opt := domainList("optional", "https://lists.example.org/missing.txt", 2)
	opt.Required = false
	res, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("first", "https://lists.example.org/ok.txt", 2), opt}, env(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.LeftOut) != 1 || res.LeftOut[0].Name != "optional" || res.LeftOut[0].Reason == "" {
		t.Fatalf("left out: %+v", res.LeftOut)
	}
	if len(res.Status) != 1 || res.Status[0].Name != "first" {
		t.Fatalf("status: %+v", res.Status)
	}
	// Fetch has no way to say what it left out, so it refuses to leave anything out.
	_, _, _, err = threats.Fetch(context.Background(), c, []threats.List{domainList("first", "https://lists.example.org/ok.txt", 2), opt}, env(nil))
	if err == nil {
		t.Fatal("Fetch left a list out without saying so")
	}
}

func TestDNSItemIsIgnored(t *testing.T) {
	c, s, _ := serve(t, map[string]string{"/l.txt": "a.example.com\n"}, "lists.example.org")
	lists := []threats.List{
		{Name: "dns", Kind: "dns", URL: "https://lists.example.org/dns", Required: true},
		domainList("l", "https://lists.example.org/l.txt", 1),
	}
	d, u, st, err := threats.Fetch(context.Background(), c, lists, env(nil))
	if err != nil || len(d) != 1 || len(u) != 0 || len(st) != 1 {
		t.Fatalf("%v %v %v %v", d, u, st, err)
	}
	if s.hit("/dns") != 0 {
		t.Fatal("the dns item was fetched as a list")
	}
}

// ---- split lists ----

func TestSplitListFetchesEachPartOnce(t *testing.T) {
	c, s, _ := realSite(t)
	var lists []threats.List
	for _, l := range realLists(t) {
		if l.Name == "phishing-database" {
			lists = append(lists, l)
		}
	}
	res, err := threats.FetchLists(context.Background(), c, lists, env(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	const dir = "/Phishing-Database/Phishing.Database/refs/heads/master/phishing-domains-ACTIVE/"
	for _, name := range []string{"phishing-domains-ACTIVE.manifest.txt", "phishing-domains-ACTIVE1.txt", "phishing-domains-ACTIVE2.txt"} {
		if n := s.hit(dir + name); n != 1 {
			t.Errorf("%s was fetched %d times", name, n)
		}
	}
	if len(res.Domains) != 21+10 {
		t.Fatalf("%d lines: the first part must not be there twice", len(res.Domains))
	}
}

func TestSplitListPartsAreFoundNextToTheManifest(t *testing.T) {
	c, s, _ := serve(t, map[string]string{
		"/a/b/list.manifest": "# parts\npart-1.txt\n\npart-1.txt\npart-2.txt\n",
		"/a/b/part-1.txt":    "one.example.com\n",
		"/a/b/part-2.txt":    "two.example.com\n",
	}, "lists.example.org")
	res, err := threats.FetchLists(context.Background(), c, []threats.List{{Name: "split", Kind: "domains", ManifestURL: "https://lists.example.org/a/b/list.manifest", MinEntries: 2, Required: true}}, env(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Domains, []string{"one.example.com", "two.example.com"}) || s.hit("/a/b/part-1.txt") != 1 {
		t.Fatalf("%v, part 1 fetched %d times", res.Domains, s.hit("/a/b/part-1.txt"))
	}
}

func TestSplitListRefusesStrangePartNames(t *testing.T) {
	for _, name := range []string{"../secret.txt", "/etc/passwd", "https://other.example.net/x.txt", "//other.example.net/x", "a/b.txt", "p.txt?x=1", "p.txt#f", ".hidden", "a b.txt", "p%2e%2e.txt", `a\b.txt`} {
		t.Run(name, func(t *testing.T) {
			c, s, _ := serve(t, map[string]string{"/a/m.txt": name + "\n", "/a/p.txt": "one.example.com\n"}, "lists.example.org")
			_, err := threats.FetchLists(context.Background(), c, []threats.List{{Name: "split", Kind: "domains", ManifestURL: "https://lists.example.org/a/m.txt", MinEntries: 1, Required: true}}, env(nil), false)
			if !errors.Is(err, threats.ErrBadManifest) {
				t.Fatalf("got %v, want ErrBadManifest", err)
			}
			if len(s.hits) != 1 {
				t.Errorf("something besides the manifest was fetched: %v", s.hits)
			}
		})
	}
}

func TestSplitListWithAnEmptyPartIsAnError(t *testing.T) {
	// The sum of the parts may well reach min_entries without one of them, and then half a list would pass.
	c, _, _ := serve(t, map[string]string{
		"/m.txt":  "p1.txt\np2.txt\n",
		"/p1.txt": strings.Repeat("a.example.com\n", 1) + "b.example.com\nc.example.com\nd.example.com\n",
		"/p2.txt": "",
	}, "lists.example.org")
	_, err := threats.FetchLists(context.Background(), c, []threats.List{{Name: "split", Kind: "domains", ManifestURL: "https://lists.example.org/m.txt", MinEntries: 3, Required: true}}, env(nil), false)
	if !errors.Is(err, threats.ErrTooFew) {
		t.Fatalf("got %v", err)
	}
}

func TestSplitListWithoutPartsIsAnError(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "comments": "# none\n", "html": "<html>\n"} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := serve(t, map[string]string{"/m.txt": body}, "lists.example.org")
			_, err := threats.FetchLists(context.Background(), c, []threats.List{{Name: "split", Kind: "domains", ManifestURL: "https://lists.example.org/m.txt", MinEntries: 1, Required: true}}, env(nil), false)
			if !errors.Is(err, threats.ErrBadManifest) {
				t.Fatalf("got %v, want ErrBadManifest", err)
			}
		})
	}
}

func TestSplitListWithTooManyPartsIsAnError(t *testing.T) {
	var m strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&m, "p%d.txt\n", i)
	}
	c, _, _ := serve(t, map[string]string{"/m.txt": m.String()}, "lists.example.org")
	_, err := threats.FetchLists(context.Background(), c, []threats.List{{Name: "split", Kind: "domains", ManifestURL: "https://lists.example.org/m.txt", MinEntries: 1, Required: true}}, env(nil), false)
	if !errors.Is(err, threats.ErrBadManifest) {
		t.Fatalf("got %v", err)
	}
}

func TestListWithManifestAndURLCountsAcrossParts(t *testing.T) {
	c, _, _ := serve(t, map[string]string{
		"/m.txt":  "p1.txt\np2.txt\n",
		"/p1.txt": "a.example.com\nb.example.com\n",
		"/p2.txt": "b.example.com\nc.example.com\n",
	}, "lists.example.org")
	l := threats.List{Name: "split", Kind: "domains", ManifestURL: "https://lists.example.org/m.txt", MinEntries: 4, Required: true}
	_, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(nil), false)
	if !errors.Is(err, threats.ErrTooFew) {
		t.Fatalf("a name that is in both parts counts twice: %v", err)
	}
	l.MinEntries = 3
	res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(nil), false)
	if err != nil || res.Status[0].Entries != 3 || len(res.Domains) != 4 {
		t.Fatalf("%+v %v", res, err)
	}
}

// ---- URLhaus ----

func TestURLhausColumnByName(t *testing.T) {
	const addr = "/v2/files/exports/" + secretKey + "/full.csv.zip"
	for name, body := range map[string]string{
		"commented header":    urlhausHeader + urlhausRow(1, "http://a.example.com/x") + urlhausRow(2, "https://b.example.com/y"),
		"header without hash": "id,dateadded,url,url_status\n\"1\",\"d\",\"http://a.example.com/x\",\"online\"\n\"2\",\"d\",\"https://b.example.com/y\",\"online\"\n",
		"url first":           "# url,id\nhttp://a.example.com/x,1\nhttps://b.example.com/y,2\n",
		"url last, quoted":    "# comment\n#\n# id,tags,\"url\"\n\"1\",\"a,b\",\"http://a.example.com/x\"\n\"2\",\"\",\"https://b.example.com/y\"\n",
		"capitals and spaces": "#  ID, URL ,Status\n1,http://a.example.com/x,on\n2,https://b.example.com/y,on\n",
		"crlf":                "# id,url\r\n1,http://a.example.com/x\r\n2,https://b.example.com/y\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := serve(t, map[string]string{addr: body}, "urlhaus-api.abuse.ch")
			l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 2)
			res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"http://a.example.com/x", "https://b.example.com/y"}; !slices.Equal(res.URLs, want) {
				t.Fatalf("got %q", res.URLs)
			}
			if res.Status[0].Entries != 2 {
				t.Fatalf("%+v", res.Status)
			}
		})
	}
}

func TestURLhausWithoutAUrlColumnIsAnError(t *testing.T) {
	const addr = "/v2/files/exports/" + secretKey + "/full.csv.zip"
	for name, body := range map[string]string{
		"no header":              "http://a.example.com/x\nhttp://b.example.com/y\n",
		"other columns":          "# id,link,status\n1,http://a.example.com/x,on\n",
		"error page":             "<html><body>Unauthorized</body></html>\n",
		"json error":             `{"query_status":"unknown_auth_key"}` + "\n",
		"header only":            urlhausHeader,
		"data before the header": "# id,x\n1,2\nid,url\n1,http://a.example.com\n",
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := serve(t, map[string]string{addr: body}, "urlhaus-api.abuse.ch")
			l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 1)
			_, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
			if !errors.Is(err, threats.ErrNotAList) && !errors.Is(err, threats.ErrTooFew) {
				t.Fatalf("got %v", err)
			}
			if err != nil && strings.Contains(fmt.Sprintf("%+v", err), secretKey) {
				t.Fatal("the key is in the error")
			}
		})
	}
}

func TestURLhausRowsThatAreNotAddressesGoOnButAreNotCounted(t *testing.T) {
	const addr = "/v2/files/exports/" + secretKey + "/full.csv.zip"
	body := "# id,url\n1,http://a.example.com/x\n2,\n3,not an address\n4,https://b.example.com/y\n5\n"
	c, _, _ := serve(t, map[string]string{addr: body}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 2)
	res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"http://a.example.com/x", "not an address", "https://b.example.com/y"}; !slices.Equal(res.URLs, want) {
		t.Fatalf("got %q", res.URLs)
	}
	if res.Status[0].Entries != 2 {
		t.Fatalf("%+v", res.Status)
	}
}

func TestURLhausAddressWithACarriageReturnInsideIsNotPassedOn(t *testing.T) {
	const addr = "/v2/files/exports/" + secretKey + "/full.csv.zip"
	body := "# id,url\n1,\"http://a.example/x\rhttp://injected.example/\"\n2,http://b.example/y\n3,http://c.example/z\n"
	c, _, _ := serve(t, map[string]string{addr: body}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 2)
	res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"http://b.example/y", "http://c.example/z"}; !slices.Equal(res.URLs, want) {
		t.Fatalf("got %q", res.URLs)
	}
}

func TestURLhausAddressWithALineBreakIsNotPassedOn(t *testing.T) {
	// A line break in an address would add a line of its own to urls.txt.
	const addr = "/v2/files/exports/" + secretKey + "/full.csv.zip"
	body := "# id,url\n1,\"http://a.example.com/x\nhttp://injected.example.com/\"\n2,http://b.example.com/y\n3,http://c.example.com/z\n"
	c, _, _ := serve(t, map[string]string{addr: body}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 2)
	res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range res.URLs {
		if strings.ContainsAny(u, "\r\n") {
			t.Fatalf("%q holds a line break", u)
		}
	}
	if !slices.Contains(res.URLs, "http://b.example.com/y") || !slices.Contains(res.URLs, "http://c.example.com/z") {
		t.Fatalf("got %q", res.URLs)
	}
}

func zipOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		f, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestURLhausZipWithOneCSVIsUnpacked(t *testing.T) {
	const addr = "/v2/files/exports/" + secretKey + "/full.zip"
	c, _, _ := serve(t, map[string]string{addr: zipOf(t, map[string]string{"csv.txt": urlhausFile(5)})}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.zip", 5)
	res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.URLs) != 5 || res.Status[0].Entries != 5 {
		t.Fatalf("%d urls, %+v", len(res.URLs), res.Status)
	}
}

func TestURLhausIsChosenByTheBytesNotTheName(t *testing.T) {
	const dir = "/v2/files/exports/" + secretKey + "/"
	c, _, _ := serve(t, map[string]string{
		dir + "full.csv.zip": urlhausFile(4),                                         // a zip by name, plain csv by bytes
		dir + "recent.csv":   zipOf(t, map[string]string{"csv.txt": urlhausFile(4)}), // the other way round
	}, "urlhaus-api.abuse.ch")
	for _, name := range []string{"full.csv.zip", "recent.csv"} {
		l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/"+name, 4)
		res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
		if err != nil || len(res.URLs) != 4 {
			t.Fatalf("%s: %v %v", name, res.URLs, err)
		}
	}
}

func TestURLhausEveryKindOfAddressGoesOn(t *testing.T) {
	// The real dump has ftp addresses and rows that are offline. The gate looks at host and path only.
	body := urlhausHeader + urlhausRow(1, "https://a.example/x") + urlhausRow(2, "http://b.example/y") + urlhausRow(3, "ftp://c.example/z")
	body = strings.Replace(body, `"online"`, `"offline"`, 1)
	c, _, _ := serve(t, map[string]string{"/v2/files/exports/" + secretKey + "/full.csv.zip": zipOf(t, map[string]string{"csv.txt": body})}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 2)
	res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://a.example/x", "http://b.example/y", "ftp://c.example/z"}; !slices.Equal(res.URLs, want) {
		t.Fatalf("got %q", res.URLs)
	}
	if res.Status[0].Entries != 2 {
		t.Fatalf("only http and https count: %+v", res.Status)
	}
}

func TestURLhausZipThatLiesAboutItsSizeIsAnError(t *testing.T) {
	// The header says a quarter of what there is. The reader of the zip stops at what the header claims, and says so.
	big := urlhausHeader + strings.Repeat(urlhausRow(1, "http://host1.example/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 500)
	z := []byte(zipOf(t, map[string]string{"csv.txt": big}))
	i := bytes.LastIndex(z, []byte("PK\x01\x02"))
	z[i+24] = byte((len(big) / 4) & 0xff)
	z[i+25] = byte((len(big) / 4) >> 8)
	z[i+26], z[i+27] = 0, 0
	c, _, _ := serve(t, map[string]string{"/v2/files/exports/" + secretKey + "/full.csv.zip": string(z)}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 1)
	defer threats.SetMaxUnpackedForTest(int64(len(big) / 2))()
	_, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if !errors.Is(err, threats.ErrNotAList) {
		t.Fatalf("got %v", err)
	}
}

func TestURLhausZipThatIsNotOneCSVIsAnError(t *testing.T) {
	const addr = "/v2/files/exports/" + secretKey + "/full.zip"
	for name, body := range map[string]string{
		"two files":  zipOf(t, map[string]string{"a.csv": urlhausFile(5), "b.csv": urlhausFile(5)}),
		"no file":    zipOf(t, nil),
		"cut off":    zipOf(t, map[string]string{"a.csv": urlhausFile(50)})[:300],
		"not a zip":  "PK\x03\x04 and then nothing that is a zip",
		"empty file": zipOf(t, map[string]string{"a.csv": ""}),
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := serve(t, map[string]string{addr: body}, "urlhaus-api.abuse.ch")
			l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.zip", 1)
			_, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
			if !errors.Is(err, threats.ErrNotAList) && !errors.Is(err, threats.ErrTooFew) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestURLhausZipThatUnpacksTooLargeIsAnError(t *testing.T) {
	const addr = "/v2/files/exports/" + secretKey + "/full.zip"
	big := urlhausHeader + strings.Repeat(urlhausRow(1, "http://host1.example/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 2000)
	c, _, _ := serve(t, map[string]string{addr: zipOf(t, map[string]string{"csv.txt": big})}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.zip", 1)
	restore := threats.SetMaxUnpackedForTest(int64(len(big) / 2))
	defer restore()
	_, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if !errors.Is(err, threats.ErrNotAList) {
		t.Fatalf("got %v", err)
	}
	restore()
	if _, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false); err != nil {
		t.Fatalf("the same file within the limit: %v", err)
	}
}

// ---- the key ----

func TestMissingKeyIsNamed(t *testing.T) {
	c, s, _ := serve(t, map[string]string{}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 1)
	for name, getenv := range map[string]func(string) string{
		"unset":      env(nil),
		"nil":        nil,
		"empty":      env(map[string]string{"URLHAUS_AUTH_KEY": ""}),
		"blank":      env(map[string]string{"URLHAUS_AUTH_KEY": " \t\n"}),
		"other name": env(map[string]string{"URLHAUS_KEY": secretKey}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := threats.FetchLists(context.Background(), c, []threats.List{l}, getenv, false)
			if !errors.Is(err, threats.ErrKeyNotSet) {
				t.Fatalf("got %v, want ErrKeyNotSet", err)
			}
			if !strings.Contains(err.Error(), "URLHAUS_AUTH_KEY is not set") {
				t.Fatalf("%q does not say which variable", err)
			}
		})
	}
	if len(s.hits) != 0 {
		t.Fatalf("a list without its key was asked for: %v", s.hits)
	}
}

func TestDryRunSkipsKeyedLists(t *testing.T) {
	c, s, _ := realSite(t)
	res, err := threats.FetchLists(context.Background(), c, realLists(t), env(nil), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.LeftOut) != 1 || res.LeftOut[0].Name != "urlhaus" || !strings.Contains(res.LeftOut[0].Reason, "URLHAUS_AUTH_KEY is not set") {
		t.Fatalf("left out: %+v", res.LeftOut)
	}
	// The gate refuses an empty urls.txt, so the list that was left out is replaced by one line that names no real host.
	if !slices.Equal(res.URLs, []string{"https://dry-run.invalid/"}) {
		t.Fatalf("urls: %q", res.URLs)
	}
	if len(res.Domains) != 54 {
		t.Fatalf("the domain lists changed: %d", len(res.Domains))
	}
	for _, st := range res.Status {
		if st.Name == "urlhaus" {
			t.Fatal("the list that was left out is in the status, and the manifest would claim it was read")
		}
	}
	for path := range s.hits {
		if strings.Contains(path, "exports") {
			t.Fatalf("urlhaus was asked for: %s", path)
		}
	}
}

func TestDryRunPlaceholderOfADomainList(t *testing.T) {
	c, _, _ := serve(t, map[string]string{}, "lists.example.org")
	l := domainList("keyed", "https://lists.example.org/{key}/l.txt", 1)
	l.KeyEnv = "SOME_KEY"
	res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(nil), true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Domains, []string{"dry-run.invalid"}) || len(res.Status) != 0 || len(res.LeftOut) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestDryRunOnlyLeavesOutForTheKey(t *testing.T) {
	// A keyed list that has its key is read, and a list that fails is still an error.
	c, _, _ := serve(t, map[string]string{}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 1)
	_, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), true)
	var se *safehttp.StatusError
	if !errors.As(err, &se) || se.Code != 404 {
		t.Fatalf("a list with its key that fails must stop a dry run too: %v", err)
	}
}

func TestKeyGoesIntoTheAddressAndNowhereElse(t *testing.T) {
	c, s, _ := realSite(t)
	_, err := threats.FetchLists(context.Background(), c, realLists(t), env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
	if err != nil {
		t.Fatal(err)
	}
	if s.hit("/v2/files/exports/"+secretKey+"/full.csv.zip") != 1 {
		t.Fatalf("the key is not in the address: %v", s.hits)
	}
	for _, h := range s.heads {
		for k, v := range h {
			if strings.Contains(strings.Join(v, ","), secretKey) || strings.Contains(k, secretKey) {
				t.Errorf("the key is in the header %s", k)
			}
		}
	}
	for path := range s.hits {
		if strings.Contains(path, secretKey) && !strings.Contains(path, "/v2/files/exports/") {
			t.Errorf("the key is in %q", path)
		}
	}
}

func TestKeyIsEscapedInTheAddress(t *testing.T) {
	// A key with a slash or a dot-dot must not choose another path, and one with a question mark must not add a query.
	c, s, _ := serve(t, map[string]string{}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 1)
	_, _ = threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": "a/../b?x=1#f c"}), false)
	s.mu.Lock()
	defer s.mu.Unlock()
	if want := []string{"/v2/files/exports/a%2F..%2Fb%3Fx=1%23f%20c/full.csv.zip"}; !slices.Equal(s.uris, want) {
		t.Fatalf("got %q, want %q", s.uris, want)
	}
}

func TestKeyIsTrimmed(t *testing.T) {
	c, s, _ := serve(t, map[string]string{"/v2/files/exports/" + secretKey + "/full.csv.zip": urlhausFile(3)}, "urlhaus-api.abuse.ch")
	l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 3)
	_, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey + "\n"}), false)
	if err != nil || s.hit("/v2/files/exports/"+secretKey+"/full.csv.zip") != 1 {
		t.Fatalf("%v %v", err, s.hits)
	}
}

// failing ways of a keyed list. None of them may put the key anywhere a log could show it.
func TestKeyNeverInAnError(t *testing.T) {
	const addr = "/v2/files/exports/" + secretKey + "/full.csv.zip"
	echo := func(w http.ResponseWriter, r *http.Request) { // a server that repeats what it was asked, key included
		_, _ = fmt.Fprintf(w, "<html>no such key: %s%s</html>", r.Host, r.URL.Path)
	}
	cases := map[string]http.HandlerFunc{
		"server error": func(w http.ResponseWriter, r *http.Request) { http.Error(w, r.URL.Path, 500) },
		"forbidden":    func(w http.ResponseWriter, r *http.Request) { http.Error(w, r.URL.Path, 403) },
		"echo page":    echo,
		"redirect elsewhere": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example.net"+r.URL.Path, http.StatusFound)
		},
		"redirect to itself": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, r.URL.Path+"?again", http.StatusFound)
		},
		"no url column": func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "# id,note\n1,%s\n", r.URL.Path)
		},
		"bad zip": func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintf(w, "PK\x03\x04%s", r.URL.Path) },
		"too few": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(urlhausFile(1))) },
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			c, _ := safehttptest.New(t, h, "urlhaus-api.abuse.ch")
			l := urlList("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", 100)
			res, err := threats.FetchLists(context.Background(), c, []threats.List{l}, env(map[string]string{"URLHAUS_AUTH_KEY": secretKey}), false)
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err), fmt.Sprintf("%+v", res)} {
				if strings.Contains(text, secretKey) || strings.Contains(text, "SECRET") {
					t.Fatalf("the key is in %q", text)
				}
			}
			for e := errors.Unwrap(err); e != nil; e = errors.Unwrap(e) {
				if strings.Contains(e.Error(), secretKey) || strings.Contains(fmt.Sprintf("%#v", e), secretKey) {
					t.Fatalf("the key is in a wrapped error: %v", e)
				}
			}
		})
	}
	_ = addr
}

func TestContextEndsTheFetch(t *testing.T) {
	c, _, _ := serve(t, map[string]string{"/l.txt": "a.example.com\n"}, "lists.example.org")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := threats.FetchLists(ctx, c, []threats.List{domainList("l", "https://lists.example.org/l.txt", 1)}, env(nil), false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestStatusTimeIsUTC(t *testing.T) {
	c, _, clock := serve(t, map[string]string{"/l.txt": "a.example.com\n"}, "lists.example.org")
	clock.Set(time.Date(2026, 12, 26, 3, 4, 5, 0, time.FixedZone("x", 8*3600)))
	res, err := threats.FetchLists(context.Background(), c, []threats.List{domainList("l", "https://lists.example.org/l.txt", 1)}, env(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status[0].FetchedAt.Location() != time.UTC || !res.Status[0].FetchedAt.Equal(clock.Now()) {
		t.Fatalf("%v", res.Status[0].FetchedAt)
	}
}
