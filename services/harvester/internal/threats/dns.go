package threats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

const (
	// askParallel is how many questions are open at the same time.
	askParallel = 6
	maxAnswer   = 64 << 10
	// testEvery is how many questions are asked between two tests of the filter.
	testEvery = 200

	// The two names that tell whether the filter filters: the first is one that every malware filter blocks, the second
	// one that none does.
	blockedName = "malware.testcategory.com"
	cleanName   = "example.com"
)

var (
	// ErrFilterOff is a filter that does not filter, or that can not be tested: the name that must be blocked is not, or
	// the one that must not be, is. Its answers are not used.
	ErrFilterOff = errors.New("the DNS filter is not filtering")
	// ErrFilterDown is a filter that fails too many questions. More than 1 in 100 means it is down, and what it did
	// answer can not be trusted to be the rest.
	ErrFilterDown = errors.New("the DNS filter is not answering")
)

// verdict is what one answer says about a host.
type verdict int

const (
	failed   verdict = iota // the question could not be asked, or the answer could not be read
	resolves                // an answer with an address that is not 0.0.0.0
	isBlocked
	noName // Status 3: no such name
	other  // any other Status: neither blocked nor gone
	isGone // noName twice, the second time after all other questions
)

type answerJSON struct {
	Status   *int `json:"Status"`
	Question []struct {
		Name string `json:"name"`
	} `json:"Question"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// Resolve asks the DNS filter about hosts. blocked are hosts the filter answers with 0.0.0.0: it has them on its malware
// list. gone are hosts that do not exist. It is ResolveWith without the hosts of the last catalog.
func Resolve(ctx context.Context, c *safehttp.Client, resolver string, hosts []string) (blocked, gone []string, err error) {
	return ResolveWith(ctx, c, resolver, hosts, nil)
}

// ResolveWith asks the DNS-over-HTTPS resolver at resolver (?name=HOST&type=A, six questions at a time) about each of
// hosts, once. Hosts are written the way HostsOf writes them. What is not a host name is left out and never asked, so
// one strange name can not stop the run.
//
// known are the hosts of the last catalog, asked today or not. They only matter for gone, see below.
//
//   - An A answer of 0.0.0.0 means blocked. Status 3 means no such name. Any other answer means neither.
//   - A host is gone only if a second question, asked after all the others, gets Status 3 again. The gate remembers a
//     gone host for good and holds everything below it, so it is also not gone while a name below it, in hosts or known,
//     is not itself gone: it resolves, it is blocked, it gave no clear answer, or it was not asked today.
//   - A question fails when there is no answer at all: a network error, 429 or 5xx after the tries of the client, or an
//     answer that is not DNS in JSON. The host is then neither. When more than 1 in 100 questions fail, the filter is
//     down and the error is ErrFilterDown. An answer that is too large, or a 4xx for one name, is an answer about that
//     name, and it is neither blocked nor gone and does not count: a stranger who owns a name server can make such
//     answers for names that he puts into listings, and must not be able to stop the run with them.
//   - The filter must block malware.testcategory.com and answer example.com without blocking it at the start, after
//     every 200 questions, before the second pass and at the end, or the error is ErrFilterOff. A filter that is off, that
//     answers SERVFAIL or "no such name" to everything, would otherwise make every host look clean or gone, also when it
//     only does it for a while in the middle of the run.
//
// Nothing is returned with an error. blocked and gone are sorted.
func ResolveWith(ctx context.Context, c *safehttp.Client, resolver string, hosts, known []string) (blocked, gone []string, err error) {
	base, perr := url.Parse(resolver)
	if perr != nil || base.Hostname() == "" {
		return nil, nil, detail(ErrBadPolicy, "the address of the resolver can not be read")
	}
	names := HostsOf(hosts)
	if len(names) == 0 {
		return nil, nil, nil
	}
	r := &resolverClient{c: c, base: base}
	if err := r.checkFilter(ctx); err != nil {
		return nil, nil, err
	}

	var fails atomic.Int64
	first, err := r.askAll(ctx, names, &fails, 2*len(names)) // at most all of them are asked a second time
	if err != nil {
		return nil, nil, err
	}
	final := make([]verdict, len(names))
	var again []int
	for i, o := range first {
		final[i] = o.v
		if o.v == noName {
			again = append(again, i)
		}
	}
	total := len(names) + len(again)
	if len(again) > 0 {
		// The second answers would confirm what a filter that went wrong said at the first.
		if err := r.checkFilter(ctx); err != nil {
			return nil, nil, fmt.Errorf("%w (checked again before the second questions)", err)
		}
		second, err := r.askAll(ctx, pick(names, again), &fails, total)
		if err != nil {
			return nil, nil, err
		}
		for k, i := range again {
			if final[i] = second[k].v; final[i] == noName {
				final[i] = isGone
			}
		}
	}
	if tooMany(fails.Load(), total) {
		return nil, nil, fmt.Errorf("%w: %d of %d questions failed", ErrFilterDown, fails.Load(), total)
	}
	if err := r.checkFilter(ctx); err != nil {
		return nil, nil, fmt.Errorf("%w (checked again at the end of the run)", err)
	}

	// A name below a host that is not gone, or that was not asked, keeps the host from being gone.
	below := map[string]bool{}
	taint := func(host string) {
		for p := host; ; {
			i := strings.IndexByte(p, '.')
			if i < 0 {
				return
			}
			p = p[i+1:]
			below[p] = true
		}
	}
	asked := make(map[string]verdict, len(names))
	for i, n := range names {
		asked[n] = final[i]
		if final[i] != isGone {
			taint(n)
		}
	}
	for _, k := range HostsOf(known) {
		if _, today := asked[k]; !today {
			taint(k)
		}
	}
	for i, n := range names {
		switch {
		case final[i] == isBlocked:
			blocked = append(blocked, n)
		case final[i] == isGone && !below[n]:
			gone = append(gone, n)
		}
	}
	return blocked, gone, nil
}

func pick(names []string, idx []int) []string {
	out := make([]string, len(idx))
	for k, i := range idx {
		out[k] = names[i]
	}
	return out
}

// tooMany says whether failed questions are more than 1 in 100.
func tooMany(failed int64, total int) bool { return failed*100 > int64(total) }

type resolverClient struct {
	c    *safehttp.Client
	base *url.URL
}

type outcome struct {
	v   verdict
	err error
}

// ask puts one question. The error holds a host and a fixed sentence, as errors of the client do.
func (r *resolverClient) ask(ctx context.Context, name string) (status int, blocked bool, err error) {
	u := *r.base
	q := u.Query()
	q.Set("name", name)
	q.Set("type", "A")
	u.RawQuery = q.Encode()
	reply, err := r.c.Get(ctx, u.String(), map[string]string{"Accept": "application/dns-json"}, maxAnswer)
	if err != nil {
		return 0, false, err
	}
	var a answerJSON
	if err := json.Unmarshal(reply.Body, &a); err != nil || a.Status == nil {
		return 0, false, errors.New("the answer is not DNS in JSON")
	}
	if len(a.Question) > 0 {
		said := strings.TrimSuffix(strings.ToLower(a.Question[0].Name), ".")
		if said != name {
			return 0, false, errors.New("the answer is for another name")
		}
	}
	if *a.Status == 0 {
		for _, rec := range a.Answer {
			if rec.Type == 1 && strings.TrimSpace(rec.Data) == "0.0.0.0" {
				blocked = true
			}
		}
	}
	return *a.Status, blocked, nil
}

// checkFilter asks the two names that tell whether the filter works.
func (r *resolverClient) checkFilter(ctx context.Context) error {
	for _, tc := range []struct {
		name        string
		wantBlocked bool
	}{{blockedName, true}, {cleanName, false}} {
		status, blocked, err := r.ask(ctx, tc.name)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			return fmt.Errorf("%w: the test of the filter could not be asked: %w", ErrFilterOff, err)
		case status != 0 || blocked != tc.wantBlocked:
			what := "is not blocked"
			if !tc.wantBlocked {
				what = "does not answer without a block"
			}
			return fmt.Errorf("%w: %s %s", ErrFilterOff, tc.name, what)
		}
	}
	return nil
}

// askAll asks every name, six at a time, and gives the verdicts in the order of names. After every testEvery questions,
// but not after the last ones (the caller tests the filter then), it tests the filter. A question that fails counts in
// fails. When the failures are more than 1 in 100 of limit, the number of questions that there can be, it stops at once:
// a resolver that died is not asked for the other 50,000 names, each with three tries and their pauses.
func (r *resolverClient) askAll(ctx context.Context, names []string, fails *atomic.Int64, limit int) ([]outcome, error) {
	out := make([]outcome, len(names))
	for start := 0; start < len(names); start += testEvery {
		end := min(start+testEvery, len(names))
		if err := r.askSome(ctx, names[start:end], out[start:end], fails, limit); err != nil {
			return nil, err
		}
		if end < len(names) {
			if err := r.checkFilter(ctx); err != nil {
				return nil, fmt.Errorf("%w (checked again after %d questions)", err, end)
			}
		}
	}
	return out, nil
}

// aboutOneName says whether the error of a question is an answer about that name and not a missing answer: the answer is
// too large, or the resolver refuses this name with a 4xx (not 429 and not 408, which are about the resolver).
func aboutOneName(err error) bool {
	var status *safehttp.StatusError
	switch {
	case errors.Is(err, safehttp.ErrTooLarge):
		return true
	case errors.As(err, &status):
		return status.Code >= 400 && status.Code < 500 && status.Code != 408 && status.Code != 429
	}
	return false
}

func (r *resolverClient) askSome(ctx context.Context, names []string, out []outcome, fails *atomic.Int64, limit int) error {
	var next atomic.Int64
	var stop atomic.Bool
	var wg sync.WaitGroup
	for w := 0; w < min(askParallel, len(names)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= len(names) || stop.Load() || ctx.Err() != nil {
					return
				}
				status, blocked, err := r.ask(ctx, names[i])
				switch {
				case ctx.Err() != nil:
					return
				case err != nil && aboutOneName(err):
					out[i].v = other
				case err != nil:
					out[i] = outcome{v: failed, err: err}
					if tooMany(fails.Add(1), limit) {
						stop.Store(true)
					}
				case status == 0 && blocked:
					out[i].v = isBlocked
				case status == 0:
					out[i].v = resolves
				case status == 3:
					out[i].v = noName
				default:
					out[i].v = other
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	if stop.Load() {
		return fmt.Errorf("%w: %d questions failed", ErrFilterDown, fails.Load())
	}
	return nil
}
