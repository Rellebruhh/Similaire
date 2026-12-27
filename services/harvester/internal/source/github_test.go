package source

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/contract"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

const (
	ghHost    = "api.github.com"
	testToken = "ghp_TESTTOKEN0123456789abcdef"
)

type ghReq struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables"`
}

type ghAnswer struct {
	status int
	header map[string]string
	body   any
}

type gh struct {
	t      *testing.T
	mu     sync.Mutex
	reqs   []ghReq
	answer func(i int, r ghReq) ghAnswer
	c      *safehttp.Client
	clock  *safehttptest.Clock
}

func newGH(t *testing.T, answer func(i int, r ghReq) ghAnswer) *gh {
	t.Helper()
	g := &gh{t: t, answer: answer}
	g.c, g.clock = safehttptest.New(t, http.HandlerFunc(g.serve), ghHost)
	return g
}

func (g *gh) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.Method != http.MethodPost || r.Host != ghHost || r.URL.Path != "/graphql" || r.URL.RawQuery != "" {
		http.Error(w, "no", http.StatusNotFound)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+testToken || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		g.t.Errorf("headers: %q %q", r.Header.Get("Authorization"), r.Header.Get("Content-Type"))
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req ghReq
	if err := json.Unmarshal(body, &req); err != nil {
		g.t.Errorf("the body is not json: %v", err)
	}
	if strings.Contains(string(body), testToken) {
		g.t.Error("the token is in the body")
	}
	g.reqs = append(g.reqs, req)
	a := g.answer(len(g.reqs)-1, req)
	for k, v := range a.header {
		w.Header().Set(k, v)
	}
	if a.status != 0 {
		w.WriteHeader(a.status)
	}
	if a.body != nil {
		_ = json.NewEncoder(w).Encode(a.body)
	}
}

// names are the requests of the search for names, details those for the repos' fields.
func (g *gh) names() []ghReq {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []ghReq
	for _, r := range g.reqs {
		if _, ok := r.Variables["q"]; ok {
			out = append(out, r)
		}
	}
	return out
}

func (g *gh) details() []ghReq {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []ghReq
	for _, r := range g.reqs {
		if _, ok := r.Variables["q"]; !ok {
			out = append(out, r)
		}
	}
	return out
}

func (g *gh) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.reqs)
}

func limitData(remaining int, reset time.Time) map[string]any {
	return map[string]any{"cost": 1, "remaining": remaining, "resetAt": reset.UTC().Format(time.RFC3339)}
}

func ghRepo(nameWithOwner string, mods ...func(map[string]any)) map[string]any {
	r := map[string]any{
		"nameWithOwner": nameWithOwner, "description": "About " + nameWithOwner, "homepageUrl": "",
		"isArchived": false, "isDisabled": false, "isPrivate": false,
		"pushedAt": "2026-12-20T10:00:00Z", "createdAt": "2020-01-02T03:04:05Z", "stargazerCount": 120,
		"licenseInfo":      map[string]any{"spdxId": "MIT"},
		"repositoryTopics": map[string]any{"nodes": []any{map[string]any{"topic": map[string]any{"name": "cli"}}}},
		"owner":            map[string]any{"__typename": "User", "createdAt": "2015-06-07T08:09:10Z"},
	}
	for _, m := range mods {
		m(r)
	}
	return r
}

func withTopics(names ...string) func(map[string]any) {
	return func(r map[string]any) {
		var nodes []any
		for _, n := range names {
			nodes = append(nodes, map[string]any{"topic": map[string]any{"name": n}})
		}
		r["repositoryTopics"] = map[string]any{"nodes": nodes}
	}
}

func with(k string, v any) func(map[string]any) { return func(r map[string]any) { r[k] = v } }

func searchPage(remaining int, reset time.Time, next string, nodes ...any) ghAnswer {
	info := map[string]any{"hasNextPage": next != "", "endCursor": nil}
	if next != "" {
		info["endCursor"] = next
	}
	if nodes == nil {
		nodes = []any{}
	}
	return ghAnswer{body: map[string]any{"data": map[string]any{
		"rateLimit": limitData(remaining, reset),
		"search":    map[string]any{"pageInfo": info, "nodes": nodes},
	}}}
}

// newSearchGH answers the two steps of the search from the answer that the old one-step search would have given: the
// search for names gets the names of the nodes of `answer`, and the details of a repo are the node that has its name.
// i counts the requests for names, with those that are asked again.
func newSearchGH(t *testing.T, answer func(i int, r ghReq) ghAnswer) *gh {
	t.Helper()
	known := map[string]any{}
	names := 0
	limit := limitData(900, time.Time{}) // what the last page of names said, for the details
	return newGH(t, func(_ int, r ghReq) ghAnswer {
		if _, details := r.Variables["o0"]; details {
			data := map[string]any{"rateLimit": limit}
			var errs []any
			for i := 0; ; i++ {
				owner, ok := r.Variables[fmt.Sprintf("o%d", i)].(string)
				if !ok {
					break
				}
				alias := fmt.Sprintf("r%d", i)
				name, _ := r.Variables[fmt.Sprintf("n%d", i)].(string)
				if node, ok := known[strings.ToLower(owner+"/"+name)]; ok {
					data[alias] = node
				} else {
					data[alias] = nil
					errs = append(errs, map[string]any{"type": "NOT_FOUND", "message": "gone", "path": []any{alias}})
				}
			}
			body := map[string]any{"data": data}
			if errs != nil {
				body["errors"] = errs
			}
			return ghAnswer{body: body}
		}
		a := answer(names, r)
		names++
		body, ok := a.body.(map[string]any)
		if !ok {
			return a
		}
		data, ok := body["data"].(map[string]any)
		if !ok {
			return a
		}
		search, ok := data["search"].(map[string]any)
		if !ok {
			return a
		}
		if l, ok := data["rateLimit"]; ok {
			limit, _ = l.(map[string]any)
		}
		nodes := []any{}
		for _, n := range search["nodes"].([]any) {
			m, isMap := n.(map[string]any)
			if name, has := m["nameWithOwner"].(string); isMap && has {
				if _, seen := known[strings.ToLower(name)]; !seen {
					known[strings.ToLower(name)] = n
				}
				nodes = append(nodes, map[string]any{"nameWithOwner": name})
			} else {
				nodes = append(nodes, n)
			}
		}
		out := map[string]any{}
		for k, v := range body {
			out[k] = v
		}
		out["data"] = map[string]any{"rateLimit": data["rateLimit"], "search": map[string]any{"pageInfo": search["pageInfo"], "nodes": nodes}}
		return ghAnswer{status: a.status, header: a.header, body: out}
	})
}

func runSearch(t *testing.T, g *gh, topics ...string) ([]Candidate, error) {
	t.Helper()
	_, l := realPolicy(t)
	return GitHubSearch(testToken, topics)(t.Context(), g.c, sourceNamed(t, "github"), l, g.clock.Now())
}

func TestSearchOneQueryPerTopicWithVariables(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		return searchPage(900, time.Time{}, "", ghRepo(fmt.Sprintf("o/repo%d", i)))
	})
	got, err := runSearch(t, g, "chatbot", `evil") { x } #`)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %d", err, len(got))
	}
	if len(g.names()) != 2 || len(g.details()) != 1 {
		t.Fatalf("%d requests for names and %d for details, want 2 and 1", len(g.names()), len(g.details()))
	}
	// 365 days before 2026-12-25
	for i, topic := range []string{"chatbot", `evil") { x } #`} {
		r := g.names()[i]
		want := "topic:" + topic + " stars:>=50 fork:false archived:false pushed:>=2025-12-25 sort:stars"
		if r.Variables["q"] != want {
			t.Errorf("q = %q, want %q", r.Variables["q"], want)
		}
		if strings.Contains(r.Query, "chatbot") || strings.Contains(r.Query, "evil") || strings.Contains(r.Query, "stars") {
			t.Errorf("the query text holds data: %s", r.Query)
		}
		if r.Variables["first"] != float64(100) || !strings.Contains(r.Query, "first: $first") {
			t.Errorf("100 per page, as a variable: %v %s", r.Variables["first"], r.Query)
		}
		if strings.Contains(r.Query, "stargazerCount") || strings.Contains(r.Query, "description") || !strings.Contains(r.Query, "nameWithOwner") {
			t.Errorf("the search asks for names only: %s", r.Query)
		}
		if _, ok := r.Variables["after"]; ok && r.Variables["after"] != nil {
			t.Errorf("the first page has a cursor: %v", r.Variables["after"])
		}
	}
	wellFormed(t, got, g.clock.Now())
}

// reposOf are n repos for the page i, none of them found on another page.
func reposOf(i, n int) []any {
	var out []any
	for k := 0; k < n; k++ {
		out = append(out, ghRepo(fmt.Sprintf("o/p%dr%d", i, k)))
	}
	return out
}

func TestSearchFollowsPagesUpToTheLimit(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		return searchPage(900, time.Time{}, "cursor"+strconv.Itoa(i), reposOf(i, 100)...)
	})
	got, err := runSearch(t, g, "a", "b")
	if err != nil {
		t.Fatal(err)
	}
	// github_max_pages_per_topic is 5: 500 names a topic. The details are asked 50 to a query.
	if len(g.names()) != 10 || len(got) != 1000 || len(g.details()) != 20 {
		t.Fatalf("%d requests for names, %d for details, %d candidates", len(g.names()), len(g.details()), len(got))
	}
	for i, r := range g.names() {
		wantAfter := any(nil)
		if i%5 != 0 {
			wantAfter = "cursor" + strconv.Itoa(i-1)
		}
		if r.Variables["after"] != wantAfter || r.Variables["first"] != float64(100) {
			t.Errorf("request %d: after = %v, first = %v, want %v and 100", i, r.Variables["after"], r.Variables["first"], wantAfter)
		}
	}
}

func TestSearchPagesThatComeBackShortAreLimitedToo(t *testing.T) {
	// A server that gives one name to a page and always has a next one: 5 pages of 100 would be 20 pages of 25.
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		return searchPage(900, time.Time{}, "cursor"+strconv.Itoa(i), reposOf(i, 1)...)
	})
	got, err := runSearch(t, g, "a")
	if err != nil || len(g.names()) != 20 || len(got) != 20 {
		t.Errorf("%v: %d requests for names, %d candidates", err, len(g.names()), len(got))
	}
}

func TestSearchStopsWhenThereIsNoNextPage(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return searchPage(900, time.Time{}, "c1", ghRepo("o/one"))
		}
		return searchPage(900, time.Time{}, "", ghRepo("o/two"))
	})
	got, err := runSearch(t, g, "a")
	if err != nil || len(got) != 2 || len(g.names()) != 2 || len(g.details()) != 1 {
		t.Errorf("%v %d %d %d", err, len(got), len(g.names()), len(g.details()))
	}
}

func TestSearchSkipsTopicsAndRepeats(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		return searchPage(900, time.Time{}, "",
			ghRepo("o/keep", withTopics("cli")),
			ghRepo("o/list", withTopics("cli", "awesome-list")),
			ghRepo("o/tut", withTopics("Tutorial")),
			ghRepo("O/Keep", withTopics("cli")),
			ghRepo("o/other"+strconv.Itoa(i)),
		)
	})
	got, err := runSearch(t, g, "a", "b")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range got {
		names = append(names, c.Name)
	}
	if !reflect.DeepEqual(names, []string{"keep", "other0", "other1"}) {
		t.Errorf("got %v", names)
	}
}

func TestSearchRealAnswer(t *testing.T) {
	b, err := os.ReadFile("testdata/github_search.json")
	if err != nil {
		t.Fatal(err)
	}
	var page map[string]any
	_ = json.Unmarshal(b, &page)
	// the recording says there is a next page: it is the only one we have, so the second request ends the topic
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return ghAnswer{body: page}
		}
		return searchPage(900, time.Time{}, "")
	})
	g.clock.Set(time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC)) // the day the answer was recorded
	got, err := runSearch(t, g, "chatbot")
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %d", err, len(got))
	}
	first := got[0]
	if first.Name != "system_prompts_leaks" || first.RepoURL == nil || *first.RepoURL != "https://github.com/asgeirtj/system_prompts_leaks" ||
		first.SourceURL != *first.RepoURL || first.URL != nil || *first.License != "CC0-1.0" || *first.Stars != 75353 ||
		!reflect.DeepEqual(first.Topics, []string{"ai", "anthropic", "chatbot", "chatgpt"}) || first.Archived || first.Lookup ||
		first.Source != "github" || !first.CreatedAt.Equal(*at("2025-05-03T02:43:56Z")) || !first.OwnerCreatedAt.Equal(*at("2017-04-13T19:48:33Z")) ||
		!first.LastActivityAt.Equal(*at("2026-12-26T04:20:17Z")) || first.Tagline == nil || !strings.HasPrefix(*first.Tagline, "Leaked system prompts") {
		t.Errorf("first: %+v", first)
	}
	if got[1].URL == nil || *got[1].URL != "https://t.me/g4f_channel" || *got[1].License != "GPL-3.0" {
		t.Errorf("second: %+v", got[1])
	}
	wellFormed(t, got, g.clock.Now())
}

func TestRepoRecordFields(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		return searchPage(900, time.Time{}, "",
			ghRepo("Owner/Name", with("homepageUrl", "www.example.org/app"), with("licenseInfo", map[string]any{"spdxId": "NOASSERTION"}), with("description", "")),
			ghRepo("o/none", with("licenseInfo", map[string]any{"spdxId": "NONE"}), with("homepageUrl", "http://old.example.org/")),
			ghRepo("o/nolicense", with("licenseInfo", nil), with("isArchived", true), with("description", nil), with("homepageUrl", nil)),
			ghRepo("o/spaced", with("licenseInfo", map[string]any{"spdxId": "GPL 3 or later"}), with("homepageUrl", "  ")),
			ghRepo("o/other", with("licenseInfo", map[string]any{"spdxId": nil}), with("owner", map[string]any{"__typename": "Bot"})),
		)
	})
	got, err := runSearch(t, g, "a")
	if err != nil || len(got) != 5 {
		t.Fatalf("%v %d", err, len(got))
	}
	a, b, c, d, e := got[0], got[1], got[2], got[3], got[4]
	if a.Name != "Name" || *a.RepoURL != "https://github.com/Owner/Name" || *a.URL != "https://www.example.org/app" || a.License != nil || a.Tagline != nil {
		t.Errorf("a: %+v", a)
	}
	if b.License != nil || *b.URL != "http://old.example.org/" {
		t.Errorf("b: a homepage beside a repo stays as it is: %+v", b)
	}
	if c.License != nil || !c.Archived || c.Tagline != nil || c.URL != nil {
		t.Errorf("c: %+v", c)
	}
	if d.License != nil || d.URL != nil {
		t.Errorf("d: %+v", d)
	}
	if e.License != nil || e.OwnerCreatedAt != nil {
		t.Errorf("e: %+v", e)
	}
}

func TestSearchOneOddRepoDoesNotFailTheSource(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		var nodes []any
		for n := 0; n < 30; n++ {
			nodes = append(nodes, ghRepo(fmt.Sprintf("o/r%d", n)))
		}
		nodes = append(nodes, map[string]any{}, nil)
		return searchPage(900, time.Time{}, "", nodes...)
	})
	got, err := runSearch(t, g, "a")
	if err != nil || len(got) != 30 {
		t.Errorf("%v %d", err, len(got))
	}
}

// The details come through the code of the lookup, which never reads half an answer: a repo whose record does not fit
// fails the source, like in a lookup.
func TestSearchARecordThatDoesNotFitFailsTheSource(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		return searchPage(900, time.Time{}, "", ghRepo("o/fine"), ghRepo("o/odd", with("stargazerCount", "many")))
	})
	if got, err := runSearch(t, g, "a"); err == nil {
		t.Errorf("no error, %d candidates", len(got))
	}
}

func TestSearchFindingNothingIsAnError(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer { return searchPage(900, time.Time{}, "") })
	if _, err := runSearch(t, g, "a", "b"); err == nil {
		t.Error("no error")
	}
	g = newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return searchPage(900, time.Time{}, "")
		}
		return searchPage(900, time.Time{}, "", ghRepo("o/r"))
	})
	if got, err := runSearch(t, g, "empty", "full"); err != nil || len(got) != 1 {
		t.Errorf("a topic without repos fails the source: %v %d", err, len(got))
	}
}

func TestSearchNeedsATokenAndTopics(t *testing.T) {
	g := newGH(t, func(i int, r ghReq) ghAnswer { return searchPage(900, time.Time{}, "", ghRepo("o/r")) })
	_, l := realPolicy(t)
	if _, err := GitHubSearch("", []string{"a"})(t.Context(), g.c, sourceNamed(t, "github"), l, g.clock.Now()); err == nil {
		t.Error("no token, no error")
	}
	if _, err := GitHubSearch(testToken, nil)(t.Context(), g.c, sourceNamed(t, "github"), l, g.clock.Now()); err == nil {
		t.Error("no topics, no error")
	}
	if g.count() != 0 {
		t.Error("a request was made")
	}
}

func errAnswer(typ, message string, path ...string) ghAnswer {
	e := map[string]any{"type": typ, "message": message}
	if path != nil {
		e["path"] = path
	}
	return ghAnswer{body: map[string]any{"data": nil, "errors": []any{e}}}
}

func TestSearchOtherErrorsFailTheSource(t *testing.T) {
	for _, typ := range []string{"INTERNAL", "SERVICE_UNAVAILABLE", "FORBIDDEN", "", "weird type with spaces " + testToken} {
		g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
			a := searchPage(900, time.Time{}, "", ghRepo("o/r"))
			a.body.(map[string]any)["errors"] = []any{map[string]any{"type": typ, "message": "boom " + testToken}}
			return a
		})
		_, err := runSearch(t, g, "a")
		if err == nil {
			t.Errorf("%q: no error", typ)
			continue
		}
		if strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "boom") {
			t.Errorf("%q: the error shows what the server wrote: %v", typ, err)
		}
		if g.count() != 1 {
			t.Errorf("%q: %d requests", typ, g.count())
		}
	}
}

func TestSearchWaitsAfterRateLimitedAndAsksAgain(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i < 2 {
			return errAnswer("RATE_LIMITED", "API rate limit exceeded")
		}
		return searchPage(900, time.Time{}, "", ghRepo("o/r"))
	})
	got, err := runSearch(t, g, "a")
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %d", err, len(got))
	}
	if slept := g.clock.Slept(); !reflect.DeepEqual(slept, []time.Duration{time.Minute, time.Minute}) {
		t.Errorf("slept %v", slept)
	}
}

func TestSearchWaitsForRetryAfterOfA403(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return ghAnswer{status: 403, header: map[string]string{"Retry-After": "7"}, body: map[string]any{"message": "secondary rate limit " + testToken}}
		}
		return searchPage(900, time.Time{}, "", ghRepo("o/r"))
	})
	got, err := runSearch(t, g, "a")
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %d", err, len(got))
	}
	if slept := g.clock.Slept(); !reflect.DeepEqual(slept, []time.Duration{7 * time.Second}) {
		t.Errorf("slept %v", slept)
	}
}

func TestRateLimitedFiveTimesAtMost(t *testing.T) {
	for name, answer := range map[string]ghAnswer{
		"error type": errAnswer("RATE_LIMITED", "slow down "+testToken),
		"403":        {status: 403, header: map[string]string{"Retry-After": "3"}},
	} {
		g := newSearchGH(t, func(i int, r ghReq) ghAnswer { return answer })
		_, err := runSearch(t, g, "a")
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if g.count() != 6 {
			t.Errorf("%s: %d requests, want the first and five more", name, g.count())
		}
		if strings.Contains(err.Error(), testToken) {
			t.Errorf("%s: the token is in the error", name)
		}
		if len(g.clock.Slept()) != 5 {
			t.Errorf("%s: slept %v", name, g.clock.Slept())
		}
	}
}

func TestA403WithoutRetryAfterIsAnError(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer { return ghAnswer{status: 403} })
	_, err := runSearch(t, g, "a")
	var se *safehttp.StatusError
	if !errors.As(err, &se) || se.Code != 403 || g.count() != 1 || len(g.clock.Slept()) != 0 {
		t.Errorf("%v %d %v", err, g.count(), g.clock.Slept())
	}
}

func TestRetryAfterIsCapped(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return ghAnswer{status: 403, header: map[string]string{"Retry-After": "999999999"}}
		}
		return searchPage(900, time.Time{}, "", ghRepo("o/r"))
	})
	if _, err := runSearch(t, g, "a"); err != nil {
		t.Fatal(err)
	}
	if slept := g.clock.Slept(); len(slept) != 1 || slept[0] > 2*time.Hour {
		t.Errorf("slept %v", slept)
	}
}

func TestWaitsForTheRateLimit(t *testing.T) {
	var reset time.Time
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		switch i {
		case 0:
			return searchPage(49, reset, "next", ghRepo("o/one"))
		default:
			return searchPage(900, reset, "", ghRepo("o/two"))
		}
	})
	reset = g.clock.Now().Add(17 * time.Minute)
	got, err := runSearch(t, g, "a")
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %d", err, len(got))
	}
	if g.clock.Now().Before(reset) {
		t.Errorf("the second request came at %v, before the reset at %v", g.clock.Now(), reset)
	}
	if slept := g.clock.Slept(); len(slept) != 1 || slept[0] < 17*time.Minute || slept[0] > 18*time.Minute {
		t.Errorf("slept %v", slept)
	}
}

// The details are asked after the names, so the last page of names is not the last request any more: with 3 points
// left the job waits for the reset before them, but not between the pages while there are 50.
func TestDoesNotWaitWith50PointsAndWaitsBeforeTheDetails(t *testing.T) {
	var reset time.Time
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return searchPage(50, reset, "next", ghRepo("o/one"))
		}
		return searchPage(3, reset, "", ghRepo("o/two"))
	})
	reset = g.clock.Now().Add(time.Hour)
	if _, err := runSearch(t, g, "a"); err != nil {
		t.Fatal(err)
	}
	if slept := g.clock.Slept(); len(slept) != 1 || slept[0] < 59*time.Minute {
		t.Errorf("slept %v", slept)
	}
	if len(g.names()) != 2 || len(g.details()) != 1 {
		t.Errorf("%d %d requests", len(g.names()), len(g.details()))
	}
}

func TestDoesNotWaitForAResetThatHasPassed(t *testing.T) {
	var g *gh
	g = newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return searchPage(0, g.clock.Now().Add(-time.Hour), "next", ghRepo("o/one"))
		}
		return searchPage(900, time.Time{}, "", ghRepo("o/two"))
	})
	if _, err := runSearch(t, g, "a"); err != nil || len(g.clock.Slept()) != 0 {
		t.Errorf("%v %v", err, g.clock.Slept())
	}
}

func TestTheWaitForTheResetIsCapped(t *testing.T) {
	var reset time.Time
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return searchPage(0, reset, "next", ghRepo("o/one"))
		}
		return searchPage(900, reset, "", ghRepo("o/two"))
	})
	reset = g.clock.Now().Add(1000 * time.Hour)
	if _, err := runSearch(t, g, "a"); err != nil {
		t.Fatal(err)
	}
	if slept := g.clock.Slept(); len(slept) != 1 || slept[0] > 2*time.Hour {
		t.Errorf("slept %v", slept)
	}
}

// ---------------------------------------------------------------------------------------------------------------

// lookupServer answers repository(owner:, name:) aliases from a table. A repo that is not in the table is NOT_FOUND.
type lookupServer struct {
	repos   map[string]any    // "owner/name" in lower case to a record; nil is a null answer without an error
	errs    map[string]string // "owner/name" to an error type
	absent  map[string]bool   // aliases that are left out of the answer
	message func(key string) string
}

func (s *lookupServer) answer(i int, r ghReq) ghAnswer {
	data := map[string]any{"rateLimit": limitData(900, time.Time{})}
	var errs []any
	for k, v := range r.Variables {
		if !strings.HasPrefix(k, "o") {
			continue
		}
		n := k[1:]
		alias := "r" + n
		key := strings.ToLower(fmt.Sprint(v) + "/" + fmt.Sprint(r.Variables["n"+n]))
		msg := "Could not resolve to a Repository with the name '" + key + "'."
		if s.message != nil {
			msg = s.message(key)
		}
		switch {
		case s.absent[key]:
		case s.errs[key] != "":
			data[alias] = nil
			errs = append(errs, map[string]any{"type": s.errs[key], "path": []string{alias}, "message": msg})
		default:
			rec, ok := s.repos[key]
			if !ok {
				data[alias] = nil
				errs = append(errs, map[string]any{"type": "NOT_FOUND", "path": []string{alias}, "message": msg})
				continue
			}
			data[alias] = rec
		}
	}
	sort.Slice(errs, func(a, b int) bool { return fmt.Sprint(errs[a]) < fmt.Sprint(errs[b]) })
	body := map[string]any{"data": data}
	if errs != nil {
		body["errors"] = errs
	}
	return ghAnswer{body: body}
}

func runLookup(t *testing.T, g *gh, keys ...string) ([]Candidate, []string, map[string]string, error) {
	t.Helper()
	return GitHubLookup(t.Context(), g.c, testToken, keys)
}

func TestLookupFoundGoneRenamed(t *testing.T) {
	s := &lookupServer{repos: map[string]any{
		"o/alive":       ghRepo("o/alive"),
		"facebook/jest": ghRepo("jestjs/jest", with("stargazerCount", 40000)),
	}}
	g := newGH(t, s.answer)
	found, gone, renamed, err := runLookup(t, g, "github.com/o/alive", "github.com/o/deleted", "github.com/facebook/jest")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gone, []string{"github.com/facebook/jest", "github.com/o/deleted"}) {
		t.Errorf("gone %v", gone)
	}
	if !reflect.DeepEqual(renamed, map[string]string{"github.com/facebook/jest": "https://github.com/jestjs/jest"}) {
		t.Errorf("renamed %v", renamed)
	}
	var urls []string
	for _, c := range found {
		urls = append(urls, *c.RepoURL)
		if !c.Lookup || c.Source != "github" {
			t.Errorf("a lookup record is not marked: %+v", c)
		}
	}
	if !reflect.DeepEqual(urls, []string{"https://github.com/jestjs/jest", "https://github.com/o/alive"}) {
		t.Errorf("found %v", urls)
	}
	wellFormed(t, found, g.clock.Now())
}

func TestLookupDeleted(t *testing.T) {
	g := newGH(t, (&lookupServer{}).answer)
	found, gone, renamed, err := runLookup(t, g, "github.com/o/deleted")
	if err != nil || len(found) != 0 || !reflect.DeepEqual(gone, []string{"github.com/o/deleted"}) || len(renamed) != 0 {
		t.Errorf("%v %v %v %v", found, gone, renamed, err)
	}
}

func TestLookupRenamed(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"facebook/jest": ghRepo("jestjs/jest")}}
	g := newGH(t, s.answer)
	found, gone, renamed, err := runLookup(t, g, "github.com/facebook/jest")
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || *found[0].RepoURL != "https://github.com/jestjs/jest" || found[0].Name != "jest" ||
		!reflect.DeepEqual(gone, []string{"github.com/facebook/jest"}) ||
		renamed["github.com/facebook/jest"] != "https://github.com/jestjs/jest" {
		t.Errorf("%v %v %v", found, gone, renamed)
	}
}

func TestLookupChangeOfCapitalsIsNotARename(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"facebook/jest": ghRepo("Facebook/Jest")}}
	g := newGH(t, s.answer)
	found, gone, renamed, err := runLookup(t, g, "github.com/facebook/jest")
	if err != nil || len(found) != 1 || len(gone) != 0 || len(renamed) != 0 {
		t.Errorf("%v %v %v %v", found, gone, renamed, err)
	}
	if found[0].Name != "Jest" || *found[0].RepoURL != "https://github.com/Facebook/Jest" {
		t.Errorf("%+v", found[0])
	}
}

func TestLookupDisabledAndPrivateAreGone(t *testing.T) {
	s := &lookupServer{repos: map[string]any{
		"o/disabled":             ghRepo("o/disabled", with("isDisabled", true)),
		"o/private":              ghRepo("o/private", with("isPrivate", true)),
		"o/renamed-and-disabled": ghRepo("o/new-name", with("isDisabled", true)),
	}}
	g := newGH(t, s.answer)
	found, gone, renamed, err := runLookup(t, g, "github.com/o/disabled", "github.com/o/private", "github.com/o/renamed-and-disabled")
	if err != nil || len(found) != 0 || len(gone) != 3 || len(renamed) != 0 {
		t.Errorf("%v %v %v %v", found, gone, renamed, err)
	}
}

func TestLookupPartialAnswerIsAnError(t *testing.T) {
	for typ, errType := range map[string]string{"service": "SERVICE_UNAVAILABLE", "internal": "INTERNAL", "other": "WHATEVER", "limit": "RESOURCE_LIMITS_EXCEEDED"} {
		s := &lookupServer{repos: map[string]any{"o/a": ghRepo("o/a")}, errs: map[string]string{"o/b": errType}}
		g := newGH(t, s.answer)
		found, gone, renamed, err := runLookup(t, g, "github.com/o/a", "github.com/o/b", "github.com/o/c")
		if err == nil {
			t.Errorf("%s: no error", typ)
		}
		if found != nil || gone != nil || renamed != nil {
			t.Errorf("%s: the answer of a failed call must be empty: %v %v %v", typ, found, gone, renamed)
		}
		if err != nil && !strings.Contains(err.Error(), errType) {
			t.Errorf("%s: the error does not name its type: %v", typ, err)
		}
	}
}

func TestLookupMissingAliasIsAnError(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"o/a": ghRepo("o/a")}, absent: map[string]bool{"o/b": true}}
	g := newGH(t, s.answer)
	found, gone, _, err := runLookup(t, g, "github.com/o/a", "github.com/o/b")
	if err == nil || found != nil || gone != nil {
		t.Errorf("%v %v %v", found, gone, err)
	}
	// a null without an error says nothing either
	s = &lookupServer{repos: map[string]any{"o/a": nil}}
	g = newGH(t, s.answer)
	if _, gone, _, err = runLookup(t, g, "github.com/o/a"); err == nil || gone != nil {
		t.Errorf("a null alias without an error: %v %v", gone, err)
	}
}

func TestLookupErrorsWithoutAnAliasAreErrors(t *testing.T) {
	for name, a := range map[string]ghAnswer{
		"no path":       errAnswer("NOT_FOUND", "x"),
		"other alias":   errAnswer("NOT_FOUND", "x", "r99"),
		"not an alias":  errAnswer("NOT_FOUND", "x", "viewer"),
		"forbidden too": errAnswer("FORBIDDEN", "x"),
		"empty errors":  {body: map[string]any{"data": map[string]any{"r0": nil}, "errors": []any{map[string]any{}}}},
		"no data":       {body: map[string]any{}},
		"data null":     {body: map[string]any{"data": nil}},
	} {
		g := newGH(t, func(i int, r ghReq) ghAnswer { return a })
		found, gone, _, err := runLookup(t, g, "github.com/o/a")
		if err == nil || found != nil || gone != nil {
			t.Errorf("%s: %v %v %v", name, found, gone, err)
		}
	}
}

func TestLookupForbiddenRepoIsLeftOut(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"o/a": ghRepo("o/a")}, errs: map[string]string{"o/b": "FORBIDDEN"}}
	g := newGH(t, s.answer)
	found, gone, renamed, err := runLookup(t, g, "github.com/o/a", "github.com/o/b")
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || *found[0].RepoURL != "https://github.com/o/a" || len(gone) != 0 || len(renamed) != 0 {
		t.Errorf("%v %v %v", found, gone, renamed)
	}
	if g.count() != 3 {
		t.Errorf("%d requests, want 3 tries", g.count())
	}
	if len(g.clock.Slept()) != 2 {
		t.Errorf("slept %v", g.clock.Slept())
	}
}

func TestLookupForbiddenGoesAwayOnAnotherTry(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"o/a": ghRepo("o/a"), "o/b": ghRepo("o/b")}, errs: map[string]string{"o/b": "FORBIDDEN"}}
	g := newGH(t, nil)
	g.answer = func(i int, r ghReq) ghAnswer {
		if i == 1 {
			s.errs = nil
		}
		return s.answer(i, r)
	}
	found, gone, _, err := runLookup(t, g, "github.com/o/a", "github.com/o/b")
	if err != nil || len(found) != 2 || len(gone) != 0 || g.count() != 2 {
		t.Errorf("%v %v %v %d", found, gone, err, g.count())
	}
}

func TestLookupForbiddenNextToAnotherErrorStillFails(t *testing.T) {
	s := &lookupServer{errs: map[string]string{"o/a": "FORBIDDEN", "o/b": "INTERNAL"}}
	g := newGH(t, s.answer)
	if _, gone, _, err := runLookup(t, g, "github.com/o/a", "github.com/o/b"); err == nil || gone != nil {
		t.Errorf("%v %v", gone, err)
	}
}

func TestLookupErrorsNameNoRepo(t *testing.T) {
	secret := "secret-owner/secret-repo"
	msg := func(key string) string { return "Could not resolve " + secret + " for " + key + " " + testToken }
	for name, tc := range map[string]struct {
		keys []string
		errs map[string]string
		want string
	}{
		"many repos": {[]string{"github.com/secret-owner/secret-repo", "github.com/o/b"}, map[string]string{"secret-owner/secret-repo": "SERVICE_UNAVAILABLE"}, "2 repos"},
		"one repo":   {[]string{"github.com/secret-owner/secret-repo"}, map[string]string{"secret-owner/secret-repo": "SERVICE_UNAVAILABLE"}, contract.ID("github.com/secret-owner/secret-repo")},
	} {
		s := &lookupServer{errs: tc.errs, message: msg}
		g := newGH(t, s.answer)
		_, _, _, err := runLookup(t, g, tc.keys...)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		for _, bad := range []string{"secret-owner", "secret-repo", testToken, "Could not"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("%s: the error holds %q: %v", name, bad, err)
			}
		}
		for _, good := range []string{"SERVICE_UNAVAILABLE", tc.want} {
			if !strings.Contains(err.Error(), good) {
				t.Errorf("%s: the error lacks %q: %v", name, good, err)
			}
		}
	}
	// the same for a forbidden repo that is not in the answer, and for a missing alias
	s := &lookupServer{absent: map[string]bool{"secret-owner/secret-repo": true}}
	g := newGH(t, s.answer)
	_, _, _, err := runLookup(t, g, "github.com/secret-owner/secret-repo")
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("%v", err)
	}
}

func TestLookupErrorTypeIsNotTrustedToBeSafe(t *testing.T) {
	s := &lookupServer{errs: map[string]string{"o/a": "bad type " + testToken + " owner/name\nnext line"}}
	g := newGH(t, s.answer)
	_, _, _, err := runLookup(t, g, "github.com/o/a")
	if err == nil || strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "\n") || strings.Contains(err.Error(), "owner/name") {
		t.Errorf("%v", err)
	}
}

func TestLookupSkipsKeysItCannotAsk(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"ok/repo": ghRepo("ok/repo")}}
	g := newGH(t, s.answer)
	found, gone, renamed, err := runLookup(t, g,
		"github.com/ok/repo", "github.com/ok/repo", "github.com/one", "github.com/a/b/c", "github.com/-bad/x", "github.com/o w/x",
		"github.com/o/r#part", "gitlab.com/o/r", "", "github.com//x", "github.com/o/", "github.com/o/..", "https://github.com/o/r",
		"github.com/"+strings.Repeat("a", 40)+"/x", "github.com/o/"+strings.Repeat("a", 101), "github.com/o/r\n", "github.com/ö/r")
	if err != nil || len(found) != 1 || len(gone) != 0 || len(renamed) != 0 {
		t.Errorf("%v %v %v %v", found, gone, renamed, err)
	}
	if g.count() != 1 {
		t.Fatalf("%d requests", g.count())
	}
	asked := 0
	for k := range g.reqs[0].Variables {
		if strings.HasPrefix(k, "o") {
			asked++
		}
	}
	if asked != 1 || g.reqs[0].Variables["o0"] != "ok" || g.reqs[0].Variables["n0"] != "repo" {
		t.Errorf("asked %d: %v", asked, g.reqs[0].Variables)
	}
	// nothing to ask: no request
	g = newGH(t, s.answer)
	found, gone, renamed, err = runLookup(t, g, "github.com/one", "x")
	if err != nil || len(found) != 0 || len(gone) != 0 || len(renamed) != 0 || g.count() != 0 {
		t.Errorf("%v %v %v %v %d", found, gone, renamed, err, g.count())
	}
	if _, _, _, err = runLookup(t, g); err != nil || g.count() != 0 {
		t.Errorf("no keys: %v", err)
	}
}

func TestLookupAsks50ReposPerQuery(t *testing.T) {
	s := &lookupServer{repos: map[string]any{}}
	var keys []string
	for i := 0; i < 120; i++ {
		k := fmt.Sprintf("o/r%03d", i)
		keys = append(keys, "github.com/"+k)
		s.repos[k] = ghRepo(k)
	}
	g := newGH(t, s.answer)
	found, gone, _, err := runLookup(t, g, keys...)
	if err != nil || len(found) != 120 || len(gone) != 0 {
		t.Fatalf("%v %d %d", err, len(found), len(gone))
	}
	if g.count() != 3 {
		t.Fatalf("%d requests", g.count())
	}
	sizes := []int{}
	for _, r := range g.reqs {
		n := 0
		for k := range r.Variables {
			if strings.HasPrefix(k, "o") {
				n++
			}
		}
		sizes = append(sizes, n)
		if strings.Contains(r.Query, "o/r0") || strings.Contains(r.Query, "owner: \"") {
			t.Errorf("the query text holds data")
		}
	}
	if !reflect.DeepEqual(sizes, []int{50, 50, 20}) {
		t.Errorf("sizes %v", sizes)
	}
}

func TestLookupIsDeterministic(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"a/old": ghRepo("z/new"), "b/b": ghRepo("b/b"), "c/c": ghRepo("c/c")}}
	var first string
	for i, keys := range [][]string{
		{"github.com/a/old", "github.com/b/b", "github.com/c/c", "github.com/d/gone", "github.com/e/gone"},
		{"github.com/e/gone", "github.com/c/c", "github.com/d/gone", "github.com/b/b", "github.com/a/old"},
	} {
		g := newGH(t, s.answer)
		found, gone, renamed, err := runLookup(t, g, keys...)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal([]any{found, gone, renamed})
		if i == 0 {
			first = string(b)
		} else if string(b) != first {
			t.Errorf("another order of keys gave another answer:\n%s\n%s", first, b)
		}
	}
}

func TestLookupTwoKeysThatEndAtOneRepo(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"a/old": ghRepo("z/new"), "b/old": ghRepo("z/new"), "z/new": ghRepo("z/new")}}
	g := newGH(t, s.answer)
	found, gone, renamed, err := runLookup(t, g, "github.com/a/old", "github.com/b/old", "github.com/z/new")
	if err != nil || len(found) != 1 || len(gone) != 2 || len(renamed) != 2 {
		t.Errorf("%v %v %v %v", found, gone, renamed, err)
	}
}

func TestLookupRateLimited(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"o/a": ghRepo("o/a")}}
	g := newGH(t, nil)
	g.answer = func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return errAnswer("RATE_LIMITED", "slow down")
		}
		return s.answer(i, r)
	}
	found, _, _, err := runLookup(t, g, "github.com/o/a")
	if err != nil || len(found) != 1 || !reflect.DeepEqual(g.clock.Slept(), []time.Duration{time.Minute}) {
		t.Errorf("%v %v %v", found, err, g.clock.Slept())
	}
}

func TestLookupWaitsForTheRateLimit(t *testing.T) {
	var reset time.Time
	s := &lookupServer{repos: map[string]any{}}
	var keys []string
	for i := 0; i < 100; i++ {
		k := fmt.Sprintf("o/r%03d", i)
		keys = append(keys, "github.com/"+k)
		s.repos[k] = ghRepo(k)
	}
	g := newGH(t, nil)
	g.answer = func(i int, r ghReq) ghAnswer {
		a := s.answer(i, r)
		if i == 0 {
			a.body.(map[string]any)["data"].(map[string]any)["rateLimit"] = limitData(49, reset)
		}
		return a
	}
	reset = g.clock.Now().Add(9 * time.Minute)
	found, _, _, err := runLookup(t, g, keys...)
	if err != nil || len(found) != 100 || g.clock.Now().Before(reset) || g.count() != 2 {
		t.Errorf("%v %d %v", err, len(found), g.clock.Now())
	}
}

func TestLookupServerErrorAndBrokenAnswer(t *testing.T) {
	g := newGH(t, func(i int, r ghReq) ghAnswer { return ghAnswer{status: 502} })
	found, gone, renamed, err := runLookup(t, g, "github.com/o/a")
	var se *safehttp.StatusError
	if !errors.As(err, &se) || found != nil || gone != nil || renamed != nil {
		t.Errorf("%v", err)
	}
	g = newGH(t, func(i int, r ghReq) ghAnswer { return ghAnswer{body: "not an object"} })
	if _, gone, _, err := runLookup(t, g, "github.com/o/a"); err == nil || gone != nil {
		t.Errorf("%v %v", gone, err)
	}
}

func TestLookupNeedsAToken(t *testing.T) {
	g := newGH(t, (&lookupServer{}).answer)
	if _, _, _, err := GitHubLookup(t.Context(), g.c, "", []string{"github.com/o/a"}); err == nil || g.count() != 0 {
		t.Errorf("%v %d", err, g.count())
	}
}

func TestTheTokenIsNeverInAnError(t *testing.T) {
	failures := map[string]func(i int, r ghReq) ghAnswer{
		"status": func(i int, r ghReq) ghAnswer {
			return ghAnswer{status: 401, body: map[string]any{"message": testToken}}
		},
		"rate":       func(i int, r ghReq) ghAnswer { return errAnswer("RATE_LIMITED", testToken) },
		"error type": func(i int, r ghReq) ghAnswer { return errAnswer(testToken, testToken, "r0") },
		"no json":    func(i int, r ghReq) ghAnswer { return ghAnswer{body: testToken} },
		"data":       func(i int, r ghReq) ghAnswer { return ghAnswer{body: map[string]any{"data": testToken}} },
		"bad numbers": func(i int, r ghReq) ghAnswer {
			return ghAnswer{body: map[string]any{"data": map[string]any{"r0": map[string]any{"nameWithOwner": testToken}}}}
		},
	}
	for name, f := range failures {
		g := newGH(t, f)
		_, _, _, err := runLookup(t, g, "github.com/o/a")
		if err == nil || strings.Contains(err.Error(), testToken) {
			t.Errorf("lookup %s: %v", name, err)
		}
		g = newGH(t, f)
		_, err = runSearch(t, g, "a")
		if err == nil || strings.Contains(err.Error(), testToken) {
			t.Errorf("search %s: %v", name, err)
		}
	}
	// a token that is not a header value stops before anything is sent, and the error does not show it
	g := newSearchGH(t, (&lookupServer{}).answer)
	bad := "bad\ntoken-" + testToken
	_, _, _, err := GitHubLookup(t.Context(), g.c, bad, []string{"github.com/o/a"})
	if err == nil || strings.Contains(err.Error(), "token-") {
		t.Errorf("%v", err)
	}
}

func TestLookupFlagIsSetOnlyByLookup(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer { return searchPage(900, time.Time{}, "", ghRepo("o/r")) })
	got, _ := runSearch(t, g, "a")
	if got[0].Lookup {
		t.Error("a search result is marked as a lookup")
	}
}

func githubExample(t *testing.T) Candidate {
	t.Helper()
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer { return searchPage(900, time.Time{}, "", ghRepo("o/example")) })
	got, err := runSearch(t, g, "a")
	if err != nil {
		t.Fatal(err)
	}
	return got[0]
}

func TestGitHubLookupQueryHasNoStrangerText(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"o/a": ghRepo("o/a")}}
	g := newGH(t, s.answer)
	if _, _, _, err := runLookup(t, g, "github.com/o/a"); err != nil {
		t.Fatal(err)
	}
	q := g.reqs[0].Query
	if strings.Contains(q, `"o"`) || strings.Contains(q, `"a"`) || !strings.Contains(q, "$o0") || !strings.Contains(q, "rateLimit") {
		t.Errorf("%s", q)
	}
}

// The recorded answer of GitHub for a rename, a deleted repo and an unchanged one, as it came.
func TestLookupRealAnswer(t *testing.T) {
	b, err := os.ReadFile("testdata/github_lookup.json")
	if err != nil {
		t.Fatal(err)
	}
	var recorded map[string]any
	_ = json.Unmarshal(b, &recorded)
	g := newGH(t, func(i int, r ghReq) ghAnswer { return ghAnswer{body: recorded} })
	found, gone, renamed, err := runLookup(t, g, "github.com/torvalds/linux", "github.com/facebook/jest", "github.com/nobody-xyz-123/nothing-here")
	if err != nil {
		t.Fatal(err)
	}
	var urls []string
	for _, c := range found {
		urls = append(urls, *c.RepoURL)
	}
	if !reflect.DeepEqual(urls, []string{"https://github.com/jestjs/jest", "https://github.com/torvalds/linux"}) ||
		!reflect.DeepEqual(gone, []string{"github.com/facebook/jest", "github.com/nobody-xyz-123/nothing-here"}) ||
		renamed["github.com/facebook/jest"] != "https://github.com/jestjs/jest" {
		t.Errorf("%v %v %v", urls, gone, renamed)
	}
}

// ---- ruling 19: smaller queries when GitHub is slow ----

// slowAbove answers like lookupServer, but only for up to limit repos in a query. A larger one takes too long.
func slowAbove(limit int, how ghAnswer, s *lookupServer) func(i int, r ghReq) ghAnswer {
	return func(i int, r ghReq) ghAnswer {
		if askedRepos(r) > limit {
			return how
		}
		return s.answer(i, r)
	}
}

func askedRepos(r ghReq) int {
	n := 0
	for k := range r.Variables {
		if strings.HasPrefix(k, "o") {
			n++
		}
	}
	return n
}

// mixedRepos has live, deleted and renamed repos, so that a lost or doubled half shows.
func mixedRepos(n int) (*lookupServer, []string) {
	s := &lookupServer{repos: map[string]any{}}
	var keys []string
	for i := 0; i < n; i++ {
		k := fmt.Sprintf("o/r%03d", i)
		keys = append(keys, "github.com/"+k)
		switch i % 7 {
		case 3: // deleted
		case 5: // renamed
			s.repos[k] = ghRepo(fmt.Sprintf("n/moved%03d", i))
		default:
			s.repos[k] = ghRepo(k)
		}
	}
	return s, keys
}

var tooSlow = map[string]ghAnswer{
	"502":     {status: 502},
	"503":     {status: 503},
	"504":     {status: 504},
	"no data": {body: map[string]any{"errors": []any{map[string]any{"message": "Something went wrong while executing your query. This may be the result of a timeout."}}}},
	"null":    {body: map[string]any{"data": nil}},
}

func TestLookupAsksAgainInHalvesWhenGitHubIsTooSlow(t *testing.T) {
	s, keys := mixedRepos(130)
	whole := newGH(t, s.answer)
	wantFound, wantGone, wantRenamed, err := runLookup(t, whole, keys...)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal([]any{wantFound, wantGone, wantRenamed})
	if len(wantFound) != 130-19 || len(wantGone) != 19+18 {
		t.Fatalf("the table is not what the test thinks: %d found, %d gone", len(wantFound), len(wantGone))
	}
	for name, how := range tooSlow {
		for _, limit := range []int{40, 20, 7, 5, 1} {
			if limit < 5 && name != "504" {
				continue
			}
			g := newGH(t, slowAbove(limit, how, s))
			found, gone, renamed, err := runLookup(t, g, keys...)
			if limit < 5 {
				// a query of 5 or fewer that fails is the end: this is the next test's business
				continue
			}
			if err != nil {
				t.Fatalf("%s, up to %d: %v", name, limit, err)
			}
			got, _ := json.Marshal([]any{found, gone, renamed})
			if string(got) != string(want) {
				t.Errorf("%s, up to %d: the result depends on the splitting", name, limit)
			}
			for _, r := range g.reqs {
				if askedRepos(r) > 50 {
					t.Errorf("%s, up to %d: a query for %d repos", name, limit, askedRepos(r))
				}
			}
		}
	}
}

func TestLookupSplittingNeverAsksForARepoTwiceInTheEnd(t *testing.T) {
	s, keys := mixedRepos(100)
	answered := map[string]int{} // how often a repo was in a query that GitHub answered
	g := newGH(t, nil)
	inner := slowAbove(13, tooSlow["504"], s)
	g.answer = func(i int, r ghReq) ghAnswer {
		a := inner(i, r)
		if a.status == 0 {
			for k, v := range r.Variables {
				if strings.HasPrefix(k, "o") {
					answered[fmt.Sprint(v)+"/"+fmt.Sprint(r.Variables["n"+k[1:]])]++
				}
			}
		}
		return a
	}
	found, gone, _, err := runLookup(t, g, keys...)
	if err != nil {
		t.Fatal(err)
	}
	if len(answered) != 100 {
		t.Errorf("%d repos were answered", len(answered))
	}
	for k, n := range answered {
		if n != 1 {
			t.Errorf("%s was in %d answered queries", k, n)
		}
	}
	seen := map[string]bool{}
	for _, c := range found {
		if seen[*c.RepoURL] {
			t.Errorf("%s is in found twice", *c.RepoURL)
		}
		seen[*c.RepoURL] = true
	}
	for i := 1; i < len(gone); i++ {
		if gone[i-1] >= gone[i] {
			t.Errorf("gone is not sorted and unique: %v", gone)
			break
		}
	}
}

func TestLookupSplitsOneAfterTheOther(t *testing.T) {
	s, keys := mixedRepos(50)
	g := newGH(t, slowAbove(10, tooSlow["504"], s))
	if _, _, _, err := runLookup(t, g, keys...); err != nil {
		t.Fatal(err)
	}
	// 50 fails (3 tries), then 25 (3 tries), then 12 and 13 (3 tries each), then 6, 6, 6, 7 ... in order: the first
	// answered query is the first half of the first half of the first half, and the keys of the queries follow on
	// each other without a gap or an overlap.
	var asked []string
	for _, r := range g.reqs {
		if askedRepos(r) <= 10 {
			for i := 0; i < askedRepos(r); i++ {
				asked = append(asked, fmt.Sprint(r.Variables[fmt.Sprintf("o%d", i)])+"/"+fmt.Sprint(r.Variables[fmt.Sprintf("n%d", i)]))
			}
		}
	}
	var want []string
	for _, k := range keys {
		want = append(want, strings.TrimPrefix(k, "github.com/"))
	}
	if !reflect.DeepEqual(asked, want) {
		t.Errorf("the queries that were answered did not follow each other:\n%v", asked)
	}
}

func TestLookupFailsWhenGitHubNeverAnswers(t *testing.T) {
	for name, how := range tooSlow {
		s, keys := mixedRepos(60)
		g := newGH(t, slowAbove(0, how, s))
		found, gone, renamed, err := runLookup(t, g, keys...)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if found != nil || gone != nil || renamed != nil {
			t.Errorf("%s: the answer of a failed call must be empty: %v %v %v", name, found, gone, renamed)
		}
		smallest, largest := 1000, 0
		for _, r := range g.reqs {
			smallest, largest = min(smallest, askedRepos(r)), max(largest, askedRepos(r))
		}
		if largest != 50 || smallest > 5 || smallest < 3 {
			t.Errorf("%s: queries from %d down to %d repos", name, largest, smallest)
		}
		if strings.Contains(err.Error(), "o/r0") || strings.Contains(err.Error(), testToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s, keys := mixedRepos(60)
	g := newGH(t, slowAbove(0, tooSlow["504"], s))
	_, _, _, err := runLookup(t, g, keys...)
	var se *safehttp.StatusError
	if !errors.As(err, &se) || se.Code != 504 {
		t.Errorf("the reason is lost: %v", err)
	}
}

func TestLookupDoesNotSplitFiveRepos(t *testing.T) {
	s, keys := mixedRepos(5)
	g := newGH(t, slowAbove(4, tooSlow["504"], s))
	if _, gone, _, err := runLookup(t, g, keys...); err == nil || gone != nil {
		t.Errorf("%v %v", gone, err)
	}
	for _, r := range g.reqs {
		if askedRepos(r) != 5 {
			t.Errorf("a query for %d repos: five are not split", askedRepos(r))
		}
	}
	// six are split, into two of three
	s, keys = mixedRepos(6)
	g = newGH(t, slowAbove(5, tooSlow["504"], s))
	if _, _, _, err := runLookup(t, g, keys...); err != nil {
		t.Errorf("six repos that answer in halves: %v", err)
	}
}

func TestLookupErrorOfOneAliasIsNotAnExcuseToSplit(t *testing.T) {
	for _, typ := range []string{"SERVICE_UNAVAILABLE", "INTERNAL", "FORBIDDEN-ISH"} {
		s, keys := mixedRepos(40)
		s.errs = map[string]string{"o/r001": typ}
		g := newGH(t, s.answer)
		_, gone, _, err := runLookup(t, g, keys...)
		if err == nil || gone != nil || g.count() != 1 {
			t.Errorf("%s: %v %v %d requests", typ, gone, err, g.count())
		}
	}
	// the same for an error that names no alias, when there is data
	g := newGH(t, func(i int, r ghReq) ghAnswer {
		a := (&lookupServer{}).answer(i, r)
		a.body.(map[string]any)["errors"] = []any{map[string]any{"type": "SERVICE_UNAVAILABLE"}}
		return a
	})
	s, keys := mixedRepos(40)
	_ = s
	if _, gone, _, err := runLookup(t, g, keys...); err == nil || gone != nil || g.count() != 1 {
		t.Errorf("%v %v %d", gone, err, g.count())
	}
}

func TestLookupSplitsInTheMiddleOfALongLookup(t *testing.T) {
	// one slow query among several must not change what the others give
	s, keys := mixedRepos(100)
	g := newGH(t, slowAbove(30, tooSlow["504"], s))
	found, _, _, err := runLookup(t, g, keys...)
	if err != nil || len(found) != 100-14 {
		t.Errorf("%v %d", err, len(found))
	}
}

// ---- fix round 1 ----

// refusedPage is a page of a search in which GitHub refused to show the nodes at `refused`: they are null, and each has
// an error with the path search, nodes, N. `also` are errors that come with them.
func refusedPage(good, refused []int, also ...map[string]any) ghAnswer {
	size := len(good) + len(refused)
	nodes := make([]any, size)
	for _, n := range good {
		nodes[n] = ghRepo(fmt.Sprintf("o/r%d", n))
	}
	errs := []any{}
	for _, n := range refused {
		nodes[n] = nil
		errs = append(errs, map[string]any{"type": "FORBIDDEN", "message": "Could not resolve to a Repository, owner-secret " + testToken, "path": []any{"search", "nodes", n}})
	}
	for _, e := range also {
		errs = append(errs, e)
	}
	a := searchPage(900, time.Time{}, "", nodes...)
	a.body.(map[string]any)["errors"] = errs
	return a
}

func indexes(from, to int) []int {
	var out []int
	for i := from; i < to; i++ {
		out = append(out, i)
	}
	return out
}

func TestSearchOneRefusedNodeIsLeftOutAndNothingElse(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		return refusedPage(append(indexes(0, 7), indexes(8, 30)...), []int{7})
	})
	got, err := runSearch(t, g, "a")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 29 {
		t.Errorf("%d candidates, want the 29 that were shown", len(got))
	}
	for _, c := range got {
		if c.Name == "r7" || c.RepoURL == nil || strings.HasSuffix(*c.RepoURL, "/r7") {
			t.Errorf("the refused repo is in: %+v", c)
		}
	}
	if len(g.names()) != 1 {
		t.Errorf("%d requests for names", len(g.names()))
	}
}

func TestSearchTwoErrorsAboutOneNodeLeaveOutOneNode(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		again := map[string]any{"type": "FORBIDDEN", "path": []any{"search", "nodes", 3}}
		return refusedPage(append(indexes(0, 3), indexes(4, 40)...), []int{3}, again)
	})
	if got, err := runSearch(t, g, "a"); err != nil || len(got) != 39 {
		t.Errorf("%d candidates, %v", len(got), err)
	}
}

func TestSearchRefusedNodesCountAsOddItems(t *testing.T) {
	// 10 of 100 is what the source may lose, 11 is too many.
	for refused, fails := range map[int]bool{10: false, 11: true} {
		g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
			return refusedPage(indexes(refused, 100), indexes(0, refused))
		})
		got, err := runSearch(t, g, "a")
		if fails != (err != nil) {
			t.Errorf("%d refused: %d candidates, %v", refused, len(got), err)
		}
		if err != nil && !strings.Contains(err.Error(), "do not fit") {
			t.Errorf("%d refused: the error is not about the odd items: %v", refused, err)
		}
	}
	// A page where all are refused, as when the answer is one organization's repos.
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer { return refusedPage(nil, indexes(0, 20)) })
	_, err := runSearch(t, g, "a")
	if err == nil || !strings.Contains(err.Error(), "do not fit") {
		t.Errorf("all refused: %v", err)
	}
	// They add up over the pages, like the other odd items.
	g = newSearchGH(t, func(i int, r ghReq) ghAnswer {
		a := refusedPage(indexes(30, 100), indexes(0, 30))
		if i == 0 {
			a.body.(map[string]any)["data"].(map[string]any)["search"].(map[string]any)["pageInfo"] = map[string]any{"hasNextPage": true, "endCursor": "next"}
			return a
		}
		return searchPage(900, time.Time{}, "", ghRepo(fmt.Sprintf("o/second%d", i)))
	})
	if _, err := runSearch(t, g, "a"); err == nil {
		t.Error("the refused nodes of the first page were forgotten")
	}
}

func TestSearchAnErrorThatIsNotAboutANullNodeFailsTheSource(t *testing.T) {
	weird := func(path ...any) map[string]any {
		e := map[string]any{"type": "FORBIDDEN", "message": "boom " + testToken}
		if path != nil {
			e["path"] = path
		}
		return e
	}
	cases := map[string]ghAnswer{
		"no path":                 refusedPage(indexes(0, 30), nil, weird()),
		"no path next to a null":  refusedPage(indexes(1, 30), []int{0}, weird()),
		"a node that is not null": refusedPage(indexes(0, 30), nil, weird("search", "nodes", 4)),
		"a node out of the list":  refusedPage(indexes(0, 30), nil, weird("search", "nodes", 30)),
		"a negative node":         refusedPage(indexes(1, 30), []int{0}, weird("search", "nodes", -1)),
		"a node with a fraction":  refusedPage(indexes(1, 30), []int{0}, weird("search", "nodes", 0.5)),
		"a huge node":             refusedPage(indexes(1, 30), []int{0}, weird("search", "nodes", 1e300)),
		"a node that is a string": refusedPage(indexes(1, 30), []int{0}, weird("search", "nodes", "0")),
		"a field of a null node":  refusedPage(indexes(1, 30), []int{0}, weird("search", "nodes", 0, "owner")),
		"the list itself":         refusedPage(indexes(1, 30), []int{0}, weird("search", "nodes")),
		"the search itself":       refusedPage(indexes(1, 30), []int{0}, weird("search")),
		"edges":                   refusedPage(indexes(1, 30), []int{0}, weird("search", "edges", 0)),
		"another alias":           refusedPage(indexes(1, 30), []int{0}, weird("repository", "nodes", 0)),
		"the rate limit":          refusedPage(indexes(1, 30), []int{0}, weird("rateLimit", "cost")),
		"the path of a number":    refusedPage(indexes(1, 30), []int{0}, weird(0, "nodes", 0)),
	}
	for name, answer := range cases {
		g := newSearchGH(t, func(i int, r ghReq) ghAnswer { return answer })
		got, err := runSearch(t, g, "a")
		if err == nil {
			t.Errorf("%s: no error, %d candidates", name, len(got))
			continue
		}
		if strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "boom") || strings.Contains(err.Error(), "owner-secret") {
			t.Errorf("%s: the error shows what the server wrote: %v", name, err)
		}
		if got != nil {
			t.Errorf("%s: candidates come back with an error", name)
		}
	}
}

func TestSearchRefusedNodesDoNotExcuseAnotherError(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		other := map[string]any{"type": "INTERNAL", "message": "boom"}
		return refusedPage(indexes(1, 40), []int{0}, other)
	})
	if got, err := runSearch(t, g, "a"); err == nil {
		t.Errorf("no error, %d candidates", len(got))
	}
	// An answer without data and an error with the path of a node is not a page.
	g = newSearchGH(t, func(i int, r ghReq) ghAnswer {
		return ghAnswer{body: map[string]any{"data": nil, "errors": []any{map[string]any{"type": "FORBIDDEN", "path": []any{"search", "nodes", 0}}}}}
	})
	if got, err := runSearch(t, g, "a"); err == nil {
		t.Errorf("no error, %d candidates", len(got))
	}
}

func TestSearchOddRepoCountsOverAllPages(t *testing.T) {
	nodes := func(from, n, odd int) []any {
		var out []any
		for i := 0; i < n; i++ {
			r := ghRepo(fmt.Sprintf("o/r%d", from+i))
			if i < odd {
				out = append(out, nil)
				continue
			}
			out = append(out, r)
		}
		return out
	}
	// 100 good repos, then a last page of 3 with one odd: fine for the source
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return searchPage(900, time.Time{}, "next", nodes(0, 100, 0)...)
		}
		return searchPage(900, time.Time{}, "", nodes(1000, 3, 1)...)
	})
	if got, err := runSearch(t, g, "a"); err != nil || len(got) != 102 {
		t.Errorf("%d candidates, %v", len(got), err)
	}
	// 30 odd repos on the first page and none on the second are 15 percent of the source
	g = newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return searchPage(900, time.Time{}, "next", nodes(0, 100, 30)...)
		}
		return searchPage(900, time.Time{}, "", nodes(1000, 100, 0)...)
	})
	if _, err := runSearch(t, g, "a"); err == nil {
		t.Error("the odd repos of the first page were forgotten")
	}
	// the same over topics: the odd repos of the first topic count too
	g = newSearchGH(t, func(i int, r ghReq) ghAnswer {
		if i == 0 {
			return searchPage(900, time.Time{}, "", nodes(0, 100, 30)...)
		}
		return searchPage(900, time.Time{}, "", nodes(1000*i, 100, 0)...)
	})
	if _, err := runSearch(t, g, "a", "b"); err == nil {
		t.Error("the odd repos of the first topic were forgotten")
	}
}

// oddRecord has what the gate would refuse the whole file for.
func oddRecord(name string) map[string]any {
	return ghRepo(name, with("pushedAt", "9999-12-31T00:00:00Z"), with("stargazerCount", -3), with("createdAt", "2020-01-02T03:04:05.678+02:00"))
}

func checkFitted(t *testing.T, c Candidate) {
	t.Helper()
	if c.LastActivityAt != nil || c.Stars != nil {
		t.Errorf("a date in the year 9999 or a negative count got through: %v %v", c.LastActivityAt, c.Stars)
	}
	if c.CreatedAt == nil || c.CreatedAt.Format(time.RFC3339Nano) != "2020-01-02T01:04:05Z" {
		t.Errorf("created_at is not whole seconds in UTC: %v", c.CreatedAt)
	}
	b, _ := json.Marshal(c)
	readLikeRust(t, b, testNow)
}

func TestSearchResultPassesThroughFit(t *testing.T) {
	g := newSearchGH(t, func(i int, r ghReq) ghAnswer { return searchPage(900, time.Time{}, "", oddRecord("o/odd")) })
	got, err := runSearch(t, g, "a")
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %d", err, len(got))
	}
	checkFitted(t, got[0])
}

func TestLookupResultPassesThroughFit(t *testing.T) {
	s := &lookupServer{repos: map[string]any{"o/odd": oddRecord("o/odd"), "o/old": oddRecord("n/new")}}
	g := newGH(t, s.answer)
	found, _, _, err := runLookup(t, g, "github.com/o/odd", "github.com/o/old")
	if err != nil || len(found) != 2 {
		t.Fatalf("%v %d", err, len(found))
	}
	for _, c := range found {
		checkFitted(t, c)
	}
}

// answerWith gives one alias a record and the errors that the test wants, the way GitHub could contradict itself.
func answerWith(record any, errs ...map[string]any) func(i int, r ghReq) ghAnswer {
	return func(i int, r ghReq) ghAnswer {
		body := map[string]any{"data": map[string]any{"rateLimit": limitData(900, time.Time{}), "r0": record}}
		var list []any
		for _, e := range errs {
			list = append(list, e)
		}
		if list != nil {
			body["errors"] = list
		}
		return ghAnswer{body: body}
	}
}

func notFound(path ...string) map[string]any {
	return map[string]any{"type": "NOT_FOUND", "path": path, "message": "Could not resolve"}
}

func TestLookupNotFoundIsGoneOnlyForTheRepoItself(t *testing.T) {
	for name, tc := range map[string]struct {
		record any
		errs   []map[string]any
	}{
		"a field of a repo that has a record": {ghRepo("o/a"), []map[string]any{notFound("r0", "owner")}},
		"the repo next to its record":         {ghRepo("o/a"), []map[string]any{notFound("r0")}},
		"a field of a repo without a record":  {nil, []map[string]any{notFound("r0", "owner")}},
		"a field, twice":                      {nil, []map[string]any{notFound("r0", "licenseInfo"), notFound("r0", "owner")}},
		"a path with a number":                {nil, []map[string]any{{"type": "NOT_FOUND", "path": []any{"r0", 0}}}},
		"an empty path":                       {nil, []map[string]any{{"type": "NOT_FOUND", "path": []any{}}}},
	} {
		g := newGH(t, answerWith(tc.record, tc.errs...))
		found, gone, renamed, err := runLookup(t, g, "github.com/o/a")
		if err == nil || found != nil || gone != nil || renamed != nil {
			t.Errorf("%s: %v %v %v %v", name, found, gone, renamed, err)
		}
		if err != nil && (strings.Contains(err.Error(), "o/a") || strings.Contains(err.Error(), testToken)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the plain case keeps working: the path is exactly the alias and there is no record
	g := newGH(t, answerWith(nil, notFound("r0")))
	if _, gone, _, err := runLookup(t, g, "github.com/o/a"); err != nil || !reflect.DeepEqual(gone, []string{"github.com/o/a"}) {
		t.Errorf("%v %v", gone, err)
	}
}

// --- the search in two steps ------------------------------------------------------------------------------------------

// searchServer is GitHub for the search in two steps. topics has the names that a topic finds, in order, and lookup
// answers for the details. slow, when it is not nil, says for a page (topic, where it starts and how many names it
// asks for) that GitHub does not answer in time.
type searchServer struct {
	topics map[string][]string
	lookup *lookupServer
	slow   func(topic string, from, first int) *ghAnswer
}

// newSearchServer makes every name a repo of its own unless the lookup says otherwise.
func newSearchServer(topics map[string][]string) *searchServer {
	s := &searchServer{topics: topics, lookup: &lookupServer{repos: map[string]any{}}}
	for _, names := range topics {
		for _, n := range names {
			s.lookup.repos[strings.ToLower(n)] = ghRepo(n)
		}
	}
	return s
}

func topicOf(r ghReq) string {
	q, _ := r.Variables["q"].(string)
	f := strings.Fields(strings.TrimPrefix(q, "topic:"))
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

func (s *searchServer) answer(i int, r ghReq) ghAnswer {
	if _, ok := r.Variables["q"]; !ok {
		return s.lookup.answer(i, r)
	}
	topic := topicOf(r)
	first := int(r.Variables["first"].(float64))
	from := 0
	if after, ok := r.Variables["after"].(string); ok {
		from, _ = strconv.Atoi(strings.TrimPrefix(after, "c"))
	}
	if s.slow != nil {
		if a := s.slow(topic, from, first); a != nil {
			return *a
		}
	}
	names := s.topics[topic]
	to := min(from+first, len(names))
	var nodes []any
	for _, n := range names[min(from, to):to] {
		nodes = append(nodes, map[string]any{"nameWithOwner": n})
	}
	next := ""
	if to < len(names) {
		next = "c" + strconv.Itoa(to)
	}
	return searchPage(900, time.Time{}, next, nodes...)
}

func readSearch(t *testing.T, g *gh, topics ...string) ([]Candidate, storeStats, error) {
	t.Helper()
	_, l := realPolicy(t)
	return readGitHubSearch(t.Context(), g.c, testToken, topics, sourceNamed(t, "github"), l, g.clock.Now())
}

func numbered(prefix string, n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("o/%s%03d", prefix, i))
	}
	return out
}

func repoNames(list []Candidate) []string {
	var out []string
	for _, c := range list {
		out = append(out, strings.TrimPrefix(*c.RepoURL, "https://github.com/"))
	}
	return out
}

func above(n int, how ghAnswer) func(topic string, from, first int) *ghAnswer {
	return func(topic string, from, first int) *ghAnswer {
		if first > n {
			return &how
		}
		return nil
	}
}

func TestSearchAPageThatIsTooSlowWorksInHalves(t *testing.T) {
	names := numbered("n", 230)
	for name, how := range tooSlow {
		for _, limit := range []int{50, 25} {
			s := newSearchServer(map[string][]string{"a": names})
			s.slow = above(limit, how)
			g := newGH(t, s.answer)
			got, st, err := readSearch(t, g, "a")
			if err != nil {
				t.Fatalf("%s, up to %d: %v", name, limit, err)
			}
			if !reflect.DeepEqual(repoNames(got), names) {
				t.Errorf("%s, up to %d: every name once and in order: got %d names", name, limit, len(got))
			}
			if st.Items != 230 || st.Out != 230 || len(st.Left) != 0 {
				t.Errorf("%s, up to %d: %+v", name, limit, st)
			}
			for _, r := range g.names() {
				if f := r.Variables["first"].(float64); f != 100 && f != 50 && f != 25 {
					t.Errorf("%s, up to %d: a page of %v", name, limit, f)
				}
			}
		}
	}
}

func TestSearchAskingAgainStartsFromTheSameCursor(t *testing.T) {
	s := newSearchServer(map[string][]string{"a": numbered("n", 130)})
	s.slow = above(25, tooSlow["no data"])
	g := newGH(t, s.answer)
	if _, _, err := readSearch(t, g, "a"); err != nil {
		t.Fatal(err)
	}
	var asked []string
	for _, r := range g.names() {
		asked = append(asked, fmt.Sprintf("%v/%v", r.Variables["after"], r.Variables["first"]))
	}
	// Every page tries 100, then 50, then 25; a page of 25 gives the cursor for the next one.
	want := []string{"<nil>/100", "<nil>/50", "<nil>/25", "c25/100", "c25/50", "c25/25", "c50/100", "c50/50", "c50/25",
		"c75/100", "c75/50", "c75/25", "c100/100", "c100/50", "c100/25", "c125/100", "c125/50", "c125/25"}
	if !reflect.DeepEqual(asked, want) {
		t.Errorf("asked %v", asked)
	}
}

func TestSearchATopicThatStaysTooSlowIsCutShort(t *testing.T) {
	var topics []string
	lists := map[string][]string{}
	for i := 0; i < 20; i++ {
		topic := fmt.Sprintf("t%02d", i)
		topics = append(topics, topic)
		lists[topic] = numbered(topic, 120)
	}
	s := newSearchServer(lists)
	// Two of twenty topics are the 10 percent that the source may lose: one is slow from the start, one after 100 names.
	s.slow = func(topic string, from, first int) *ghAnswer {
		if topic == "t03" || (topic == "t11" && from >= 100) {
			a := tooSlow["502"]
			return &a
		}
		return nil
	}
	g := newGH(t, s.answer)
	got, st, err := readSearch(t, g, topics...)
	if err != nil {
		t.Fatal(err)
	}
	if st.Left[leftCutShort] != 2 || len(got) != 18*120+100 || st.Items != len(got) {
		t.Errorf("%d candidates, %+v", len(got), st)
	}
	have := map[string]bool{}
	for _, n := range repoNames(got) {
		have[n] = true
	}
	if have["o/t03000"] || !have["o/t11099"] || have["o/t11100"] || !have["o/t19119"] {
		t.Error("the cut topics keep the names they had and the others are complete")
	}
}

func TestSearchTooManyCutTopicsFailTheSourceAtOnce(t *testing.T) {
	lists := map[string][]string{}
	var topics []string
	for i := 0; i < 20; i++ {
		topic := fmt.Sprintf("t%02d", i)
		topics = append(topics, topic)
		lists[topic] = numbered(topic, 10)
	}
	s := newSearchServer(lists)
	s.slow = func(topic string, from, first int) *ghAnswer {
		if topic == "t02" || topic == "t04" || topic == "t06" {
			a := tooSlow["504"]
			return &a
		}
		return nil
	}
	g := newGH(t, s.answer)
	got, _, err := readSearch(t, g, topics...)
	if err == nil || got != nil || !strings.Contains(err.Error(), "3 of 20 topics") {
		t.Fatalf("%v %d", err, len(got))
	}
	for _, r := range g.reqs {
		if topicOf(r) > "t06" {
			t.Errorf("a topic after the third cut one was asked: %v", topicOf(r))
		}
	}
	if len(g.details()) != 0 {
		t.Error("the details are asked after the failure")
	}
	// Two cut topics of twenty are fine, and one of four is not.
	g = newGH(t, s.answer)
	if _, _, err := readSearch(t, g, "t02", "t00", "t01", "t03"); err == nil {
		t.Error("1 of 4 topics is 25 percent")
	}
}

func TestSearchARepoWithSeveralTopicsIsAskedForOnce(t *testing.T) {
	s := newSearchServer(map[string][]string{
		"a": {"o/shared", "o/onlya"},
		"b": {"o/onlyb", "o/shared"},
		"c": {"O/Shared", "o/onlyc"},
	})
	s.lookup.repos["o/shared"] = ghRepo("o/shared") // GitHub answers with the name of the repo, not with the one asked
	g := newGH(t, s.answer)
	got, st, err := readSearch(t, g, "a", "b", "c")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(repoNames(got), []string{"o/shared", "o/onlya", "o/onlyb", "o/onlyc"}) {
		t.Errorf("got %v", repoNames(got))
	}
	asked := 0
	for _, r := range g.details() {
		asked += askedRepos(r)
	}
	if asked != 4 || len(g.details()) != 1 || st.Items != 4 {
		t.Errorf("%d repos asked for in %d queries, %d items", asked, len(g.details()), st.Items)
	}
}

func TestSearchARepoThatChangesBetweenTheTwoSteps(t *testing.T) {
	s := newSearchServer(map[string][]string{"a": {
		"o/fine", "o/moved", "o/deleted", "o/private", "o/disabled", "o/refused", "o/skipped", "o/moved-to-fine", "n/target",
	}})
	s.lookup.repos["o/moved"] = ghRepo("n/new")
	delete(s.lookup.repos, "o/deleted")
	s.lookup.repos["o/private"] = ghRepo("o/private", with("isPrivate", true))
	s.lookup.repos["o/disabled"] = ghRepo("o/disabled", with("isDisabled", true))
	s.lookup.errs = map[string]string{"o/refused": "FORBIDDEN"}
	s.lookup.repos["o/skipped"] = ghRepo("o/skipped", withTopics("cli", "awesome-list"))
	s.lookup.repos["o/moved-to-fine"] = ghRepo("o/fine") // a second name of a repo that is listed already
	g := newGH(t, s.answer)
	got, st, err := readSearch(t, g, "a")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(repoNames(got), []string{"o/fine", "n/new", "n/target"}) {
		t.Errorf("got %v", repoNames(got))
	}
	want := map[string]int{leftGone: 1, leftHidden: 2, leftRefused: 1, leftSkipTopic: 1, leftSameRepo: 1}
	if st.Items != 9 || st.Out != 3 || !reflect.DeepEqual(st.Left, want) {
		t.Errorf("%+v, want items 9, out 3 and %v", st, want)
	}
}

func TestSearchNumbersAndRequestsOfAKnownInput(t *testing.T) {
	// 230 names, listed twice by two topics, and a refused node on a page of names.
	s := newSearchServer(map[string][]string{"a": numbered("n", 230), "b": numbered("n", 30)})
	g := newGH(t, s.answer)
	got, st, err := readSearch(t, g, "a", "b")
	if err != nil {
		t.Fatal(err)
	}
	// topic a: 100 + 100 + 30 names, topic b: 30 names; 230 repos, 50 to a query
	if len(g.names()) != 4 || len(g.details()) != 5 || g.count() != 9 {
		t.Errorf("%d requests for names, %d for details", len(g.names()), len(g.details()))
	}
	if len(got) != 230 || st.Items != 230 || st.Out != 230 || len(st.Left) != 0 {
		t.Errorf("%d candidates, %+v", len(got), st)
	}
	// The same with a slow page of 100: every page of 100 is asked for twice, and nothing else changes.
	s.slow = above(50, tooSlow["no data"])
	g = newGH(t, s.answer)
	got2, st2, err := readSearch(t, g, "a", "b")
	if err != nil || !reflect.DeepEqual(got, got2) || !reflect.DeepEqual(st, st2) {
		t.Fatalf("%v: the result depends on the slowness", err)
	}
	// a: pages of 50 at 0, 50, 100, 150, 200 (the last one has 30), each after a failed 100; b: one page after a failed 100
	if len(g.names()) != 12 || len(g.details()) != 5 {
		t.Errorf("%d requests for names, %d for details", len(g.names()), len(g.details()))
	}
}

func TestSearchOneCountOfPointsServesBothSteps(t *testing.T) {
	s := newSearchServer(map[string][]string{"a": numbered("n", 10)})
	var reset time.Time
	var g *gh
	g = newGH(t, func(i int, r ghReq) ghAnswer {
		a := s.answer(i, r)
		if _, names := r.Variables["q"]; names {
			a.body.(map[string]any)["data"].(map[string]any)["rateLimit"] = limitData(10, reset)
		}
		return a
	})
	reset = g.clock.Now().Add(10 * time.Minute)
	if _, _, err := readSearch(t, g, "a"); err != nil {
		t.Fatal(err)
	}
	if slept := g.clock.Slept(); len(slept) != 1 || slept[0] < 10*time.Minute || len(g.details()) != 1 {
		t.Errorf("slept %v: the details have to wait for the reset that the search learnt", slept)
	}
}

func TestSearchOtherErrorsOfTheDetailsFailTheSource(t *testing.T) {
	s := newSearchServer(map[string][]string{"a": numbered("n", 10)})
	s.lookup.errs = map[string]string{"o/n003": "INTERNAL"}
	g := newGH(t, s.answer)
	got, _, err := readSearch(t, g, "a")
	if err == nil || got != nil {
		t.Errorf("%v %d", err, len(got))
	}
	if err != nil && (strings.Contains(err.Error(), "n003") || strings.Contains(err.Error(), testToken)) {
		t.Errorf("the error names a repo: %v", err)
	}
}

func TestGitHubSearchAndReadGitHubSearchAgree(t *testing.T) {
	s := newSearchServer(map[string][]string{"a": numbered("n", 70)})
	g := newGH(t, s.answer)
	want, _, err := readSearch(t, g, "a")
	if err != nil {
		t.Fatal(err)
	}
	g = newGH(t, s.answer)
	got, err := runSearch(t, g, "a")
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v", err)
	}
}
