package threats_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

const (
	resolverURL  = "https://dns.example.net/dns-query"
	resolverHost = "dns.example.net"
	badCanary    = "malware.testcategory.com"
	goodCanary   = "example.com"
)

// answer is what the fake resolver says for one question. code is an HTTP status other than 200.
type answer struct {
	status int
	ips    []string
	code   int
	raw    string // a body that is not the usual JSON
	asked  string // the name the answer says it is for, when it is not the name that was asked
}

func ok() answer       { return answer{ips: []string{"93.184.216.34"}} }
func blocked() answer  { return answer{ips: []string{"0.0.0.0"}} }
func nx() answer       { return answer{status: 3} }
func servfail() answer { return answer{status: 2} }
func down() answer     { return answer{code: 500} }

// fakeDNS is a DNS-over-HTTPS resolver. reply gets the name and how often it was asked, counting this question.
type fakeDNS struct {
	mu       sync.Mutex
	asked    []string
	count    map[string]int
	problems []string
	reply    func(name string, n int) answer
	inflight int
	peak     int
	barrier  func(name string)
}

func (f *fakeDNS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := q.Get("name")
	f.mu.Lock()
	if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/dns-json" || q.Get("type") != "A" || len(q) != 2 || name == "" {
		f.problems = append(f.problems, fmt.Sprintf("%s %s accept=%q", r.Method, r.URL.RawQuery, r.Header.Get("Accept")))
	}
	f.asked = append(f.asked, name)
	if f.count == nil {
		f.count = map[string]int{}
	}
	f.count[name]++
	n := f.count[name]
	f.inflight++
	f.peak = max(f.peak, f.inflight)
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.inflight--; f.mu.Unlock() }()

	if f.barrier != nil {
		f.barrier(name)
	}
	a := f.reply(name, n)
	switch {
	case a.code != 0:
		http.Error(w, "no", a.code)
		return
	case a.raw != "":
		_, _ = w.Write([]byte(a.raw))
		return
	}
	said := name
	if a.asked != "" {
		said = a.asked
	}
	body := map[string]any{"Status": a.status, "Question": []map[string]any{{"name": said, "type": 1}}}
	if len(a.ips) > 0 {
		var recs []map[string]any
		for _, ip := range a.ips {
			recs = append(recs, map[string]any{"name": said, "type": 1, "TTL": 60, "data": ip})
		}
		body["Answer"] = recs
	}
	w.Header().Set("Content-Type", "application/dns-json")
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeDNS) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

func (f *fakeDNS) times(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count[name]
}

// working wraps reply so that the two names of the self-test behave like a filter that works.
func working(reply map[string]answer, def answer) func(string, int) answer {
	return func(name string, _ int) answer {
		switch name {
		case badCanary:
			return blocked()
		case goodCanary:
			return ok()
		}
		if a, found := reply[name]; found {
			return a
		}
		return def
	}
}

func newDNS(t *testing.T, reply func(string, int) answer) (*safehttp.Client, *fakeDNS) {
	t.Helper()
	f := &fakeDNS{reply: reply}
	c, _ := safehttptest.New(t, f, resolverHost)
	return c, f
}

func fillers(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("h%04d.example.net", i)
	}
	return out
}

func TestResolveBlockedGoneAndBroken(t *testing.T) {
	reply := map[string]answer{
		"bad.example.com":    blocked(),
		"gone.example.net":   nx(),
		"broken.example.org": servfail(),
		"fine.example.io":    ok(),
	}
	c, f := newDNS(t, working(reply, ok()))
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, []string{"fine.example.io", "gone.example.net", "broken.example.org", "bad.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(b, []string{"bad.example.com"}) || !slices.Equal(g, []string{"gone.example.net"}) {
		t.Fatalf("blocked %v, gone %v", b, g)
	}
	if len(f.problems) != 0 {
		t.Fatalf("the questions were not the documented ones: %v", f.problems)
	}
}

func TestOtherStatusesAreNeitherBlockedNorGone(t *testing.T) {
	reply := map[string]answer{}
	for i, status := range []int{1, 2, 4, 5, 9, 16, -1, 100} {
		reply[fmt.Sprintf("s%d.example.org", i)] = answer{status: status}
	}
	hosts := append(fillers(50), "s0.example.org", "s1.example.org", "s2.example.org", "s3.example.org", "s4.example.org", "s5.example.org", "s6.example.org", "s7.example.org")
	c, _ := newDNS(t, working(reply, ok()))
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
	if err != nil || len(b) != 0 || len(g) != 0 {
		t.Fatalf("%v %v %v", b, g, err)
	}
}

func TestOnlyAnAnswerOfZerosIsBlocked(t *testing.T) {
	reply := map[string]answer{
		"zeros.example.com":    {ips: []string{"0.0.0.0"}},
		"zeros2.example.com":   {ips: []string{"93.184.216.34", "0.0.0.0"}},
		"cname.example.com":    {raw: `{"Status":0,"Question":[{"name":"cname.example.com","type":1}],"Answer":[{"name":"cname.example.com","type":5,"data":"0.0.0.0"}]}`},
		"aaaa.example.com":     {raw: `{"Status":0,"Question":[{"name":"aaaa.example.com","type":1}],"Answer":[{"name":"aaaa.example.com","type":28,"data":"::"}]}`},
		"other.example.com":    {ips: []string{"10.0.0.0"}},
		"almost.example.com":   {ips: []string{"0.0.0.01"}},
		"noanswer.example.com": {raw: `{"Status":0,"Question":[{"name":"noanswer.example.com","type":1}]}`},
		"nxzeros.example.com":  {status: 3, ips: []string{"0.0.0.0"}},
	}
	hosts := append(fillers(20), slices.Sorted(func(yield func(string) bool) {
		for k := range reply {
			if !yield(k) {
				return
			}
		}
	})...)
	c, _ := newDNS(t, working(reply, ok()))
	b, _, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"zeros.example.com", "zeros2.example.com"}; !slices.Equal(b, want) {
		t.Fatalf("blocked %v, want %v", b, want)
	}
}

func TestResolveNeedsAWorkingFilter(t *testing.T) {
	cases := map[string]func(string, int) answer{
		"lets the test domain through": func(name string, _ int) answer { return ok() },
		"blocks example.com": func(name string, _ int) answer {
			if name == goodCanary || name == badCanary {
				return blocked()
			}
			return ok()
		},
		"example.com is gone": func(name string, _ int) answer {
			if name == goodCanary {
				return nx()
			}
			return blocked()
		},
		"example.com does not answer": func(name string, _ int) answer {
			if name == goodCanary {
				return servfail()
			}
			return blocked()
		},
		"the test domain is gone": func(name string, _ int) answer {
			if name == badCanary {
				return nx()
			}
			return ok()
		},
		"does not answer": func(string, int) answer { return down() },
		"talks nonsense":  func(string, int) answer { return answer{raw: "<html>captive portal</html>"} },
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			c, f := newDNS(t, reply)
			b, g, err := threats.Resolve(context.Background(), c, resolverURL, []string{"a.example.org", "b.example.org"})
			if !errors.Is(err, threats.ErrFilterOff) {
				t.Fatalf("got %v, want ErrFilterOff", err)
			}
			if len(b) != 0 || len(g) != 0 {
				t.Fatalf("answers of a filter that does not work were used: %v %v", b, g)
			}
			for _, n := range f.log() {
				if n != goodCanary && n != badCanary {
					t.Fatalf("%s was asked before the filter was tested", n)
				}
			}
		})
	}
}

func TestFilterThatStopsFilteringDuringTheRunIsAnError(t *testing.T) {
	reply := func(name string, n int) answer {
		switch name {
		case badCanary:
			if n == 1 {
				return blocked()
			}
			return ok() // the second time, at the end, nothing is blocked any more
		case goodCanary:
			return ok()
		}
		return nx() // and everything is "gone"
	}
	c, _ := newDNS(t, reply)
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, fillers(30))
	if !errors.Is(err, threats.ErrFilterOff) || len(b) != 0 || len(g) != 0 {
		t.Fatalf("got %v %v %v", b, g, err)
	}
}

func TestResolverThatAnswersEverythingWithNoSuchNameIsAnError(t *testing.T) {
	// The outage the second question can not see: it lasts the whole run, and every host "is gone" for good.
	reply := func(name string, _ int) answer {
		if name == badCanary {
			return blocked()
		}
		return nx()
	}
	c, _ := newDNS(t, reply)
	_, g, err := threats.Resolve(context.Background(), c, resolverURL, fillers(30))
	if !errors.Is(err, threats.ErrFilterOff) || len(g) != 0 {
		t.Fatalf("got %v %v", g, err)
	}
}

// ---- gone ----

func TestGoneNeedsASecondAnswer(t *testing.T) {
	hosts := append(fillers(40), "flaky.example.org", "dead.example.org")
	reply := func(name string, n int) answer {
		switch name {
		case "flaky.example.org":
			if n == 1 {
				return nx()
			}
			return ok()
		case "dead.example.org":
			return nx()
		}
		return working(nil, ok())(name, n)
	}
	c, f := newDNS(t, reply)
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
	if err != nil || len(b) != 0 || !slices.Equal(g, []string{"dead.example.org"}) {
		t.Fatalf("%v %v %v", b, g, err)
	}
	if f.times("dead.example.org") != 2 || f.times("flaky.example.org") != 2 || f.times("h0001.example.net") != 1 {
		t.Fatalf("dead %d, flaky %d, other %d", f.times("dead.example.org"), f.times("flaky.example.org"), f.times("h0001.example.net"))
	}
	// The second question is asked after all the others, not right after the first.
	log := f.log()
	lastFirst, firstSecond := -1, len(log)
	seen := map[string]bool{}
	for i, n := range log {
		if n == badCanary || n == goodCanary {
			continue
		}
		if seen[n] {
			firstSecond = min(firstSecond, i)
		} else {
			seen[n] = true
			lastFirst = i
		}
	}
	if firstSecond < lastFirst {
		t.Fatalf("a second question (at %d) came before the last first question (at %d): %v", firstSecond, lastFirst, log)
	}
}

func TestGoneNeedsTheSameSecondAnswerNotAnyAnswer(t *testing.T) {
	for name, second := range map[string]answer{"blocked": blocked(), "servfail": servfail(), "fine": ok(), "other": {status: 5}} {
		t.Run(name, func(t *testing.T) {
			reply := func(host string, n int) answer {
				if host == "x.example.org" {
					if n == 1 {
						return nx()
					}
					return second
				}
				return working(nil, ok())(host, n)
			}
			c, _ := newDNS(t, reply)
			b, g, err := threats.Resolve(context.Background(), c, resolverURL, append(fillers(10), "x.example.org"))
			if err != nil || len(g) != 0 {
				t.Fatalf("%v %v %v", b, g, err)
			}
			if name == "blocked" && !slices.Equal(b, []string{"x.example.org"}) {
				t.Fatalf("the second answer was a block, and a block counts: %v", b)
			}
		})
	}
}

func TestGoneHostWithALivingName(t *testing.T) {
	type tc struct {
		hosts, known []string
		reply        map[string]answer
		gone         []string
	}
	for name, tc := range map[string]tc{
		"alone": {hosts: []string{"example.org"}, reply: map[string]answer{"example.org": nx()}, gone: []string{"example.org"}},
		"a name below resolves": {
			hosts: []string{"example.org", "app.example.org"}, reply: map[string]answer{"example.org": nx()},
		},
		"a name far below resolves": {
			hosts: []string{"example.org", "a.b.c.example.org"}, reply: map[string]answer{"example.org": nx()},
		},
		"a name below is blocked": {
			hosts: []string{"example.org", "app.example.org"}, reply: map[string]answer{"example.org": nx(), "app.example.org": blocked()},
		},
		"a name below gives no clear answer": {
			hosts: []string{"example.org", "app.example.org"}, reply: map[string]answer{"example.org": nx(), "app.example.org": servfail()},
		},
		"a name below could not be asked": {
			hosts: []string{"example.org", "app.example.org"}, reply: map[string]answer{"example.org": nx(), "app.example.org": down()},
		},
		"all names below are gone too": {
			hosts: []string{"example.org", "app.example.org", "www2.app.example.org"}, reply: map[string]answer{"example.org": nx(), "app.example.org": nx(), "www2.app.example.org": nx()},
			gone: []string{"app.example.org", "example.org", "www2.app.example.org"},
		},
		"a name below is in the last catalog and was not asked today": {
			hosts: []string{"example.org"}, known: []string{"app.example.org"}, reply: map[string]answer{"example.org": nx()},
		},
		"a name below is in the last catalog and was asked": {
			hosts: []string{"example.org", "app.example.org"}, known: []string{"app.example.org"}, reply: map[string]answer{"example.org": nx(), "app.example.org": nx()},
			gone: []string{"app.example.org", "example.org"},
		},
		"a name that only ends the same is not below it": {
			hosts: []string{"example.org", "notexample.org", "xexample.org", "example.org.evil.net"}, reply: map[string]answer{"example.org": nx()},
			gone: []string{"example.org"},
		},
		"a name in the last catalog that is not below it": {
			hosts: []string{"example.org"}, known: []string{"other.org", "notexample.org"}, reply: map[string]answer{"example.org": nx()},
			gone: []string{"example.org"},
		},
		"the parent of a gone name": {
			hosts: []string{"app.example.org", "example.org"}, reply: map[string]answer{"app.example.org": nx()},
			gone: []string{"app.example.org"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			hosts := append(fillers(300), tc.hosts...)
			c, _ := newDNS(t, working(tc.reply, ok()))
			_, g, err := threats.ResolveWith(context.Background(), c, resolverURL, hosts, append(tc.known, tc.hosts...))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(g, tc.gone) {
				t.Fatalf("gone %v, want %v", g, tc.gone)
			}
		})
	}
}

// ---- hosts that can not be asked ----

func TestOneBadHostDoesNotStopTheRun(t *testing.T) {
	hosts := fillers(300)
	reply := map[string]answer{
		hosts[7]:   down(),
		hosts[8]:   {raw: "not json at all"},
		hosts[100]: nx(),
	}
	c, _ := newDNS(t, working(reply, ok()))
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 0 || !slices.Equal(g, []string{hosts[100]}) {
		t.Fatalf("blocked %v, gone %v: a host that can not be asked is neither", b, g)
	}
}

func TestStrangeHostNamesAreNeverAsked(t *testing.T) {
	strange := []string{
		"", " ", "localhost", "1.2.3.4", "[::1]", "a..b.com", ".com", "com.", "-a.com", "a-.com", "a b.com", "exa\x00mple.com",
		"a\nb.com", "x@y.com", "http://", "https://", "a/b.com", "a.com:99999", strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 140) + "com", "\xff\xfe.com", "ex%2eample.com", "*.example.com", "exa$mple.com", "<script>.com",
	}
	hosts := append(fillers(50), strange...)
	c, f := newDNS(t, working(nil, ok()))
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
	if err != nil || len(b) != 0 || len(g) != 0 {
		t.Fatalf("%v %v %v", b, g, err)
	}
	asked := map[string]bool{}
	for _, n := range f.log() {
		asked[n] = true
	}
	for _, n := range f.log() {
		if n != goodCanary && n != badCanary && !strings.HasSuffix(n, ".example.net") {
			t.Errorf("the strange name %q was asked", n)
		}
	}
	if len(asked) != 50+2 {
		t.Errorf("asked %d different names, want the 50 good ones and the 2 of the test", len(asked))
	}
}

func TestManyFailedQuestionsStopTheRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		total  int
		failed int
		stops  bool
	}{
		{"one in a hundred is fine", 100, 1, false},
		{"two in a hundred is not", 100, 2, true},
		{"ten in a thousand is fine", 1000, 10, false},
		{"eleven in a thousand is not", 1000, 11, true},
		{"all of them", 100, 100, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosts := fillers(tc.total)
			reply := map[string]answer{}
			for _, h := range hosts[:tc.failed] {
				reply[h] = down()
			}
			c, _ := newDNS(t, working(reply, ok()))
			b, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
			if tc.stops {
				if !errors.Is(err, threats.ErrFilterDown) {
					t.Fatalf("got %v, want ErrFilterDown", err)
				}
				if len(b) != 0 || len(g) != 0 {
					t.Fatalf("answers came back with the error: %v %v", b, g)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFailedSecondQuestionsCountToo(t *testing.T) {
	hosts := fillers(100)
	reply := func(name string, n int) answer {
		if strings.HasSuffix(name, ".example.net") {
			if n == 1 {
				return nx()
			}
			return down()
		}
		return working(nil, ok())(name, n)
	}
	c, _ := newDNS(t, reply)
	_, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
	if !errors.Is(err, threats.ErrFilterDown) || len(g) != 0 {
		t.Fatalf("got %v %v", g, err)
	}
}

func TestAResolverThatIsDownIsNoticedSoon(t *testing.T) {
	// Every failed question is tried three times, with pauses. A resolver that dies in the middle must not be asked
	// for the other 50,000 names.
	var died sync.Once
	var dead bool
	var mu sync.Mutex
	reply := func(name string, n int) answer {
		if name != goodCanary && name != badCanary {
			died.Do(func() { mu.Lock(); dead = true; mu.Unlock() })
			mu.Lock()
			d := dead
			mu.Unlock()
			if d {
				return down()
			}
		}
		return working(nil, ok())(name, n)
	}
	c, f := newDNS(t, reply)
	_, _, err := threats.Resolve(context.Background(), c, resolverURL, fillers(2000))
	if !errors.Is(err, threats.ErrFilterDown) {
		t.Fatalf("got %v", err)
	}
	if n := len(f.log()); n > 400 {
		t.Fatalf("%d requests were made to a resolver that was down", n)
	}
}

func TestBadAnswersAreFailedQuestions(t *testing.T) {
	bad := map[string]answer{
		"not json":        {raw: "<html>Bad gateway</html>"},
		"empty":           {raw: " "},
		"empty object":    {raw: "{}"},
		"no status":       {raw: `{"Question":[{"name":"x","type":1}],"Answer":[{"type":1,"data":"0.0.0.0"}]}`},
		"status as text":  {raw: `{"Status":"3"}`},
		"trailing data":   {raw: `{"Status":3}{"Status":0}`},
		"other question":  {status: 3, asked: "other.example.net"},
		"too large":       {raw: `{"Status":3,"Comment":"` + strings.Repeat("x", 200<<10) + `"}`},
		"client error":    {code: 400},
		"not found":       {code: 404},
		"too many":        {code: 429},
		"redirect":        {code: 302},
		"no content":      {code: 204},
		"array of status": {raw: `[{"Status":3}]`},
	}
	for name, a := range bad {
		t.Run(name, func(t *testing.T) {
			hosts := fillers(300)
			c, _ := newDNS(t, working(map[string]answer{hosts[3]: a}, ok()))
			b, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
			if err != nil || len(b) != 0 || len(g) != 0 {
				t.Fatalf("one bad answer must not decide anything: %v %v %v", b, g, err)
			}
		})
	}
}

func TestQuestionNamesMatchIgnoringCaseAndTheTrailingDot(t *testing.T) {
	reply := func(name string, n int) answer {
		a := working(nil, nx())(name, n)
		if name == "x.example.org" {
			a.asked = "X.Example.ORG."
		}
		return a
	}
	c, _ := newDNS(t, reply)
	_, g, err := threats.Resolve(context.Background(), c, resolverURL, []string{"x.example.org"})
	if err != nil || !slices.Equal(g, []string{"x.example.org"}) {
		t.Fatalf("%v %v", g, err)
	}
}

func TestContextEndsTheRunWithItsOwnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var n int
	var mu sync.Mutex
	reply := func(name string, k int) answer {
		mu.Lock()
		n++
		if n == 20 {
			cancel()
		}
		mu.Unlock()
		return working(nil, ok())(name, k)
	}
	c, f := newDNS(t, reply)
	_, _, err := threats.Resolve(ctx, c, resolverURL, fillers(500))
	if !errors.Is(err, context.Canceled) || errors.Is(err, threats.ErrFilterDown) {
		t.Fatalf("got %v", err)
	}
	if len(f.log()) > 60 {
		t.Fatalf("%d questions were asked after the context was over", len(f.log()))
	}
}

func TestResolveAsksSixAtATime(t *testing.T) {
	release := make(chan struct{})
	c, f := newDNS(t, working(nil, ok()))
	f.barrier = func(name string) {
		if strings.HasSuffix(name, ".example.net") {
			select {
			case <-release:
			case <-time.After(10 * time.Second): // only when the code asks fewer than six at once
			}
		}
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := threats.Resolve(context.Background(), c, resolverURL, fillers(60))
		done <- err
	}()
	// Wait until six questions are open, then give a seventh a moment to show up. It never should.
	for i := 0; i < 2000; i++ {
		f.mu.Lock()
		n := f.inflight
		f.mu.Unlock()
		if n >= 6 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if f.peak != 6 {
		t.Fatalf("up to %d questions at the same time, want 6", f.peak)
	}
}

func TestResolveNeedsAHostOfTheClient(t *testing.T) {
	f := &fakeDNS{reply: working(nil, ok())}
	c, _ := safehttptest.New(t, f, "other.example.net")
	_, _, err := threats.Resolve(context.Background(), c, resolverURL, []string{"a.example.org"})
	if !errors.Is(err, safehttp.ErrHost) {
		t.Fatalf("got %v", err)
	}
	if len(f.log()) != 0 {
		t.Fatal("something was asked")
	}
}

func TestResolveWithoutHostsAsksNothing(t *testing.T) {
	c, f := newDNS(t, working(nil, ok()))
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, nil)
	if err != nil || b != nil || g != nil || len(f.log()) != 0 {
		t.Fatalf("%v %v %v %v", b, g, err, f.log())
	}
}

func TestResolveNormalisesAndAsksEachHostOnce(t *testing.T) {
	c, f := newDNS(t, working(map[string]answer{"example.org": blocked(), "xn--mnchen-3ya.de": nx()}, ok()))
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, []string{
		"WWW.Example.ORG", "example.org", "www.example.org.", "https://www.example.org/x?y#z", "EXAMPLE.org",
		"münchen.de", "MÜNCHEN.de", "xn--mnchen-3ya.de",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(b, []string{"example.org"}) || !slices.Equal(g, []string{"xn--mnchen-3ya.de"}) {
		t.Fatalf("%v %v", b, g)
	}
	if f.times("example.org") != 1 || f.times("xn--mnchen-3ya.de") != 2 {
		t.Fatalf("example.org %d times, the other %d times", f.times("example.org"), f.times("xn--mnchen-3ya.de"))
	}
}

func TestResolveOutputIsSorted(t *testing.T) {
	hosts := []string{"z.example.org", "a.example.org", "m.example.org", "b.example.org"}
	reply := map[string]answer{}
	for _, h := range hosts {
		reply[h] = blocked()
	}
	for i := 0; i < 3; i++ {
		c, _ := newDNS(t, working(reply, ok()))
		b, _, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
		if err != nil || !slices.IsSorted(b) || len(b) != 4 {
			t.Fatalf("%v %v", b, err)
		}
	}
}

// ---- which hosts, and when ----

func TestHostOf(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string // empty: not a host name that is asked
	}{
		{"https://Example.COM/Path?q#f", "example.com"},
		{"http://www.example.com", ""}, // the gate refuses http
		{"https://www.example.com:8443/x", ""},
		{"https://www.example.com:443/x", "example.com"},
		{"https://user:pw@example.com/", ""},
		{"example.com", "example.com"},
		{"WWW.Example.com.", "example.com"}, // a bare name, as the hosts of the last catalog are written
		{"example.com/some/page", ""},
		{"//example.com/x", ""},
		{"https://münchen.de/", "xn--mnchen-3ya.de"},
		{"https://MÜNCHEN.de", "xn--mnchen-3ya.de"},
		{"https://bücher.example/", "xn--bcher-kva.example"},
		{"https://日本語.jp", "xn--wgv71a119e.jp"},
		{"https://under_score.example.com/", ""},
		{"under_score.example.com", ""},
		{"https://a.b.c.d.example.co.uk", "a.b.c.d.example.co.uk"},
		{"https://www.www.example.com", "www.example.com"},
		{"https://www.com", ""}, // the gate takes www. off, and what is left has no dot
		{"https://github.com/owner/repo", "github.com"},
		{"", ""},
		{"   ", ""},
		{"localhost", ""},
		{"https://localhost:3000", ""},
		{"https://127.0.0.1/", ""},
		{"https://[::1]/", ""},
		{"https://10.0.0.1", ""},
		{"1.2.3.4", ""},
		{"https://intranet/", ""},
		{"mailto:someone@example.com", ""},
		{"javascript:alert(1)", ""},
		{"https://", ""},
		{"https://exa mple.com", ""},
		{"https://a..b.com", ""},
		{"https://-a.com", ""},
		{"https://" + strings.Repeat("a", 64) + ".com", ""},
		{"https://" + strings.Repeat("a.", 130) + "com", ""},
		{"https://exa\x00mple.com", ""},
		{"https://\xff.com", ""},
		{"https://example.com\\@evil.com", ""},
		{"https://ex%41mple.com", ""},
		{"https://example.123", ""},
		{"file:///etc/passwd", ""},
		{"https://*.example.com", ""},
	} {
		got, ok := threats.HostOf(tc.in)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("HostOf(%q) = %q, %v; want %q", tc.in, got, ok, tc.want)
		}
	}
}

func TestHostsOfIsSortedAndUnique(t *testing.T) {
	got := threats.HostsOf([]string{"https://B.example.com/x", "a.example.com", "https://www.b.example.com", "", "localhost", "a.example.com"})
	if want := []string{"a.example.com", "b.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

func hash7(host string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(host))
	return int64(h.Sum64() % 7)
}

func TestKnownHostsOnceAWeek(t *testing.T) {
	var known []string
	for i := 0; i < 1000; i++ {
		known = append(known, fmt.Sprintf("known%d.example.org", i))
	}
	for _, start := range []int64{0, 1, 20_000, 20_813, 20_814, 99_999} {
		times := map[string]int{}
		for day := start; day < start+7; day++ {
			got := threats.Select(day, nil, known)
			per := len(got)
			if per < 80 || per > 220 {
				t.Errorf("day %d: %d of 1000 hosts, the days are uneven", day, per)
			}
			for _, h := range got {
				times[h]++
			}
		}
		for _, h := range known {
			if times[h] != 1 {
				t.Fatalf("from day %d, %s was resolved %d times in 7 days", start, h, times[h])
			}
		}
	}
}

func TestSelectUsesFNV1aOfTheHost(t *testing.T) {
	known := []string{"example.org", "example.com", "app.example.net", "x.y.z.example.io"}
	for day := int64(20_800); day < 20_814; day++ {
		got := threats.Select(day, nil, known)
		for _, h := range known {
			want := hash7(h) == day%7
			if slices.Contains(got, h) != want {
				t.Errorf("day %d, %s: due is %v, want %v", day, h, !want, want)
			}
		}
	}
}

func TestSelectAsksNewHostsEveryDay(t *testing.T) {
	cand := []string{"https://new1.example.org/", "new2.example.org", "https://known1.example.org/x"}
	known := []string{"known1.example.org", "known2.example.org", "WWW.known3.example.org"}
	for day := int64(20_800); day < 20_807; day++ {
		got := threats.Select(day, cand, known)
		for _, h := range []string{"new1.example.org", "new2.example.org"} {
			if !slices.Contains(got, h) {
				t.Errorf("day %d: %s is new and was not asked", day, h)
			}
		}
		if !slices.IsSorted(got) {
			t.Errorf("day %d: not sorted: %v", day, got)
		}
		if len(slices.Compact(slices.Clone(got))) != len(got) {
			t.Errorf("day %d: a host twice: %v", day, got)
		}
	}
	// A host the last catalog has is asked on its day, whether or not a candidate names it today.
	asked := map[string]int{}
	for day := int64(20_800); day < 20_807; day++ {
		for _, h := range threats.Select(day, cand, known) {
			asked[h]++
		}
	}
	for _, h := range []string{"known1.example.org", "known2.example.org", "known3.example.org"} {
		if asked[h] != 1 {
			t.Errorf("%s was asked %d times in a week", h, asked[h])
		}
	}
}

func TestSelectLeavesOutWhatIsNotAHost(t *testing.T) {
	got := threats.Select(20_800, []string{"", "localhost", "1.2.3.4", "a..b", "mailto:x@y.org"}, []string{"intranet", "[::1]"})
	if len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestDayNumber(t *testing.T) {
	a := time.Date(2026, 12, 26, 23, 59, 59, 0, time.UTC)
	b := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	if threats.DayNumber(b)-threats.DayNumber(a) != 1 {
		t.Fatal("midnight UTC starts a new day")
	}
	if threats.DayNumber(a) != threats.DayNumber(a.In(time.FixedZone("x", 14*3600))) {
		t.Fatal("the time zone changed the day")
	}
	if got, want := threats.DayNumber(time.Date(1970, 1, 2, 12, 0, 0, 0, time.UTC)), int64(1); got != want {
		t.Fatalf("got %d, want %d", got, want)
	}
	if got := threats.DayNumber(time.Date(1969, 12, 31, 12, 0, 0, 0, time.UTC)); got != -1 {
		t.Fatalf("before 1970: got %d", got)
	}
}

func TestSelectWorksBeforeTheEpoch(t *testing.T) {
	// A negative day number must still be a day of the week, or a host is asked twice or never.
	known := []string{"a.example.org", "b.example.org", "c.example.org", "d.example.org", "e.example.org", "f.example.org", "g.example.org", "h.example.org"}
	count := map[string]int{}
	for day := int64(-10); day < -3; day++ {
		for _, h := range threats.Select(day, nil, known) {
			count[h]++
		}
	}
	for _, h := range known {
		if count[h] != 1 {
			t.Fatalf("%s was asked %d times", h, count[h])
		}
	}
}

// ---- what counts as a failed question (ruling 21) ----

// hugeAnswer is a good answer about a name that has 3000 records: over 64 KB, like the answer that a stranger's name
// server gives for a name that he chose.
func hugeAnswer(name string) answer {
	var b strings.Builder
	fmt.Fprintf(&b, `{"Status":0,"Question":[{"name":%q,"type":1}],"Answer":[`, name)
	for i := 0; i < 3000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":%q,"type":1,"TTL":60,"data":"203.0.%d.%d"}`, name, i/250, i%250)
	}
	b.WriteString("]}")
	return answer{raw: b.String()}
}

func TestAnswersAboutOneNameDoNotCountAsAFailure(t *testing.T) {
	for name, make := range map[string]func(string) answer{
		"too large":  hugeAnswer,
		"bad name":   func(string) answer { return answer{code: 400} },
		"forbidden":  func(string) answer { return answer{code: 403} },
		"not found":  func(string) answer { return answer{code: 404} },
		"too long":   func(string) answer { return answer{code: 414} },
		"teapot":     func(string) answer { return answer{code: 418} },
		"unreadable": func(string) answer { return answer{code: 422} },
	} {
		t.Run(name, func(t *testing.T) {
			hosts := fillers(970)
			reply := map[string]answer{}
			for i := 0; i < 30; i++ {
				h := fmt.Sprintf("%s.n%d.big.example", strings.Repeat("a", 60), i)
				hosts = append(hosts, h)
				reply[h] = make(h)
			}
			c, _ := newDNS(t, working(reply, ok()))
			b, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
			if err != nil {
				t.Fatalf("30 names with %s answers stopped the run: %v", name, err)
			}
			if len(b) != 0 || len(g) != 0 {
				t.Fatalf("blocked %v, gone %v: those names are neither", b, g)
			}
		})
	}
}

func TestHugeAnswersAreNeitherBlockedNorGoneAndDoNotHideTheRest(t *testing.T) {
	hosts := append(fillers(100), "huge.example.org", "bad.example.org", "gone.example.org")
	reply := map[string]answer{"huge.example.org": hugeAnswer("huge.example.org"), "bad.example.org": blocked(), "gone.example.org": nx()}
	c, _ := newDNS(t, working(reply, ok()))
	b, g, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
	if err != nil || !slices.Equal(b, []string{"bad.example.org"}) || !slices.Equal(g, []string{"gone.example.org"}) {
		t.Fatalf("%v %v %v", b, g, err)
	}
}

func TestMissingAnswersStillStopTheRun(t *testing.T) {
	for name, a := range map[string]answer{
		"server error": {code: 500}, "bad gateway": {code: 502}, "unavailable": {code: 503}, "too many requests": {code: 429},
		"timeout": {code: 408}, "not dns": {raw: "<html>captive portal</html>"}, "redirect": {code: 302},
	} {
		t.Run(name, func(t *testing.T) {
			hosts := fillers(1000)
			reply := map[string]answer{}
			for _, h := range hosts[:30] {
				reply[h] = a
			}
			c, _ := newDNS(t, working(reply, ok()))
			_, _, err := threats.Resolve(context.Background(), c, resolverURL, hosts)
			if !errors.Is(err, threats.ErrFilterDown) {
				t.Fatalf("got %v, want ErrFilterDown", err)
			}
		})
	}
}

func TestAnErrorForEveryNameIsFoundByTheTestNames(t *testing.T) {
	// A resolver that answers 403 to everything is not a resolver: the questions are not counted, the test names are.
	c, _ := newDNS(t, func(string, int) answer { return answer{code: 403} })
	_, _, err := threats.Resolve(context.Background(), c, resolverURL, fillers(300))
	if !errors.Is(err, threats.ErrFilterOff) {
		t.Fatalf("got %v", err)
	}
}

// ---- the filter is tested during the run (ruling 22) ----

// outage is a filter that is fine except while between from and to questions about hosts have been asked. In it, mode
// says what it does: "open" answers the real address for everything, "servfail" answers Status 2.
func outage(from, to int, mode string) func(string, int) answer {
	var mu sync.Mutex
	asked := 0
	return func(name string, n int) answer {
		mu.Lock()
		defer mu.Unlock()
		isTest := name == badCanary || name == goodCanary
		if !isTest {
			asked++
		}
		if asked >= from && asked < to {
			if mode == "servfail" {
				return servfail()
			}
			return ok()
		}
		return working(nil, ok())(name, n)
	}
}

func TestFilterThatFailsInTheMiddleIsFoundEvenIfItRecoversBeforeTheEnd(t *testing.T) {
	for _, mode := range []string{"open", "servfail"} {
		t.Run(mode, func(t *testing.T) {
			c, f := newDNS(t, outage(300, 600, mode))
			b, g, err := threats.Resolve(context.Background(), c, resolverURL, fillers(1000))
			if !errors.Is(err, threats.ErrFilterOff) {
				t.Fatalf("got %v, want ErrFilterOff", err)
			}
			if len(b) != 0 || len(g) != 0 {
				t.Fatalf("answers came back with the error: %v %v", b, g)
			}
			// It is found at the first test after the filter went wrong, not at the end of the run.
			if n := len(f.log()); n > 800 {
				t.Fatalf("%d questions: the outage was found late", n)
			}
		})
	}
}

func TestFilterThatWorksIsNotStoppedByTheTests(t *testing.T) {
	c, _ := newDNS(t, outage(5000, 6000, "open"))
	if _, _, err := threats.Resolve(context.Background(), c, resolverURL, fillers(1000)); err != nil {
		t.Fatal(err)
	}
}

// testNameSchedule says after how many questions about hosts each test of the filter was made.
func testNameSchedule(f *fakeDNS) []int {
	var out []int
	n := 0
	for _, name := range f.log() {
		switch name {
		case badCanary:
			out = append(out, n)
		case goodCanary:
		default:
			n++
		}
	}
	return out
}

func TestFilterIsTestedAtTheStartEvery200QuestionsAndAtTheEnd(t *testing.T) {
	c, f := newDNS(t, working(nil, ok()))
	if _, _, err := threats.Resolve(context.Background(), c, resolverURL, fillers(1000)); err != nil {
		t.Fatal(err)
	}
	if got, want := testNameSchedule(f), []int{0, 200, 400, 600, 800, 1000}; !slices.Equal(got, want) {
		t.Fatalf("tested after %v questions, want %v", got, want)
	}
}

func TestFilterIsTestedBeforeTheSecondPass(t *testing.T) {
	hosts := fillers(300)
	c, f := newDNS(t, func(name string, n int) answer {
		if strings.HasSuffix(name, ".example.net") {
			if n == 1 {
				return nx()
			}
			return ok()
		}
		return working(nil, ok())(name, n)
	})
	if _, _, err := threats.Resolve(context.Background(), c, resolverURL, hosts); err != nil {
		t.Fatal(err)
	}
	// 300 first questions, a test, 300 second questions with a test after the first 200 of them, a test at the end.
	if got, want := testNameSchedule(f), []int{0, 200, 300, 500, 600}; !slices.Equal(got, want) {
		t.Fatalf("tested after %v questions, want %v", got, want)
	}
}

func TestFilterThatStopsFilteringBeforeTheSecondPassStopsTheRun(t *testing.T) {
	// Every host is "gone" at the first question. The filter then goes wrong, and the second questions would confirm it.
	var mu sync.Mutex
	asked := 0
	c, _ := newDNS(t, func(name string, n int) answer {
		mu.Lock()
		defer mu.Unlock()
		if name == goodCanary {
			return ok()
		}
		if name == badCanary {
			if asked >= 100 {
				return ok()
			}
			return blocked()
		}
		asked++
		return nx()
	})
	_, g, err := threats.Resolve(context.Background(), c, resolverURL, fillers(100))
	if !errors.Is(err, threats.ErrFilterOff) || len(g) != 0 {
		t.Fatalf("got %v %v", g, err)
	}
}
