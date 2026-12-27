package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/source"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

// minute is the unit of minutes_per_source. A test makes it short.
var minute = time.Minute

// collectEnv is what a run takes from the outside: the environment and the way to make a client. A test gives it a
// client that talks to a handler instead of the network.
type collectEnv struct {
	getenv    func(string) string
	newClient func(hosts []string) *safehttp.Client
}

// collectCmd is `similaire-harvest collect`.
func collectCmd(args []string, out io.Writer) error {
	return runCollect(args, out, collectEnv{getenv: os.Getenv, newClient: safehttp.New})
}

// Why a listing is left out. They are the keys of the counts that standard output shows.
const (
	leftNoLink     = "no link"
	leftMainLink   = "main link can not be read"
	leftSourceURL  = "source_url can not be read"
	leftWrongName  = "names another source"
	githubSource   = "github"
	unreadKeysFile = "unread_keys.txt"
)

var sourceName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// collection is the state of one collect run.
type collection struct {
	env     collectEnv
	out     io.Writer
	dry     bool
	all     bool
	work    string
	sources []source.Source
	limits  source.Limits
	topics  []string
	lists   []threats.List
	client  *safehttp.Client
	now     time.Time
	token   string
	secrets []string
}

// result is what one source gave today.
type result struct {
	src    source.Source
	status string // answered, skipped, not due or paused
	reason string // for a skipped source: the host and what went wrong, never an address
	cands  []source.Candidate
	left   map[string]int
	counts source.Counts
	took   time.Duration
	gone   []string
	// fatal is an error that stops the run: the state of a launch site could not be saved.
	fatal error
}

func (r *result) leftTotal() int {
	n := 0
	for _, k := range r.left {
		n += k
	}
	return n
}

// scrubbed is an error whose text has no secret in it. It still unwraps to the real one for errors.Is.
type scrubbed struct {
	msg string
	err error
}

func (e *scrubbed) Error() string { return e.msg }
func (e *scrubbed) Unwrap() error { return e.err }

// runCollect reads every source, looks up the repos, fetches the threat lists, asks the DNS filter and writes the work
// folder that the gate reads. It either writes all of it or none.
func runCollect(args []string, out io.Writer, env collectEnv) (err error) {
	log.SetOutput(io.Discard) // Go's HTTP code logs up to 4 KB of an unexpected answer, and a server may echo our key
	c := &collection{env: env, out: out}
	defer func() {
		if err != nil {
			err = &scrubbed{msg: c.scrub(err.Error()), err: err}
		}
	}()

	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	policyDir := fs.String("policy", "policy", "folder with the policy files")
	fs.StringVar(&c.work, "work", "work", "work folder for the gate")
	fs.BoolVar(&c.dry, "dry-run", false, "leave out lists whose key is not set, and say so (for a laptop)")
	fs.BoolVar(&c.all, "all", false, "read every source today, whatever its every_days says")
	timeout := fs.Duration("timeout", 150*time.Minute, "the most time the whole run may take")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("collect takes flags and no files")
	}
	if *timeout <= 0 {
		return errors.New("-timeout must be above zero")
	}

	// An error that holds a path or a word of the environment must not hold a secret either.
	if token := strings.TrimSpace(env.getenv("GITHUB_TOKEN")); token != "" {
		c.secrets = append(c.secrets, token)
	}
	// What an earlier run wrote must never be read as the answer of this one, whatever stops it.
	if err := removeOutputs(c.work); err != nil {
		return err
	}
	if err := c.load(*policyDir); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	c.client = env.newClient(c.allowedHosts())
	c.now = c.client.Now().UTC().Truncate(time.Second)

	last, err := readLastCatalog(filepath.Join(c.work, "previous", "catalog.ndjson"))
	if err != nil {
		return err
	}
	before := readLastRead(filepath.Join(c.work, lastReadFile), c.now)

	// The threat lists come first: a missing key or a broken list stops the run within a minute, not after hours of
	// reading other people's sites.
	res, err := threats.FetchLists(ctx, c.client, c.lists, env.getenv, c.dry)
	if err != nil {
		return fmt.Errorf("threat lists: %w", err)
	}
	for _, l := range res.LeftOut {
		fmt.Fprintf(out, "left out: %s (%s)\n", l.Name, l.Reason)
	}
	resolver := c.resolver()
	if _, _, err := threats.Resolve(ctx, c.client, resolver, []string{"example.com"}); err != nil {
		return fmt.Errorf("DNS filter: %w", err)
	}

	results := c.readSources(ctx)
	for _, r := range results {
		if r.fatal != nil {
			return r.fatal
		}
	}
	c.printSources(results)

	cands := c.candidates(results)
	lookup, err := c.lookupRepos(ctx, cands, last, results)
	if err != nil {
		return err
	}
	cands = append(cands, lookup.found...)
	moved := moveRenamed(cands, lookup.renamed)
	fmt.Fprintf(out, "repos: %d looked up, %d gone, %d renamed (%d listings moved), %d unread\n",
		lookup.asked, len(lookup.gone), len(lookup.renamed), moved, len(lookup.unread))

	sortCandidates(cands, c.rank())
	var raws []string
	for _, k := range cands {
		for _, link := range []*string{k.URL, k.RepoURL} {
			if link != nil {
				raws = append(raws, *link)
			}
		}
	}
	hosts := threats.Select(threats.DayNumber(c.now), raws, last.hosts)
	blocked, gone, err := threats.ResolveWith(ctx, c.client, resolver, hosts, last.hosts)
	if err != nil {
		return fmt.Errorf("DNS filter: %w", err)
	}
	fmt.Fprintf(out, "hosts: %d asked, %d blocked, %d gone\n", len(hosts), len(blocked), len(gone))
	for _, st := range res.Status {
		fmt.Fprintf(out, "threat list %s: %d entries\n", st.Name, st.Entries)
	}

	files := outputs{
		lastRead:   before,
		readNow:    updatedLastRead(before, results, c.now),
		candidates: cands,
		results:    results,
		lists:      res,
		blocked:    blocked,
		goneHosts:  gone,
		goneKeys:   lookup.gone,
		unread:     lookup.unread,
	}
	if err := writeOutputs(c.work, files); err != nil {
		return err
	}
	fmt.Fprintf(out, "work folder written: %d listings\n", len(cands))
	return nil
}

// scrub takes the secrets out of a text.
func (c *collection) scrub(s string) string {
	for _, secret := range c.secrets {
		s = strings.ReplaceAll(s, secret, "[secret]")
	}
	return s
}

func (c *collection) load(policyDir string) error {
	sources, limits, err := source.Load(policyDir)
	if err != nil {
		return err
	}
	if limits.MinutesPerSource <= 0 {
		return errors.New("limits.json: minutes_per_source must be above zero")
	}
	topics, err := source.Topics(policyDir)
	if err != nil {
		return err
	}
	lists, err := readFeedsPolicy(filepath.Join(policyDir, "feeds.json"))
	if err != nil {
		return err
	}
	c.sources, c.limits, c.topics, c.lists = sources, limits, topics, lists

	c.token = strings.TrimSpace(c.env.getenv("GITHUB_TOKEN"))
	if c.token == "" {
		return errors.New("GITHUB_TOKEN is not set")
	}
	for _, l := range lists {
		if l.KeyEnv == "" {
			continue
		}
		key := strings.TrimSpace(c.env.getenv(l.KeyEnv))
		if key == "" {
			if c.dry {
				continue // FetchLists leaves the list out and says so
			}
			return fmt.Errorf("%s is not set: %w", l.KeyEnv, threats.ErrKeyNotSet)
		}
		c.secrets = append(c.secrets, key, url.QueryEscape(key), url.PathEscape(key))
	}
	return nil
}

// readFeedsPolicy reads policy/feeds.json. A field that the type does not know is an error.
func readFeedsPolicy(path string) ([]threats.List, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("feeds.json: %w", err)
	}
	var lists []threats.List
	if err := decodeStrict(raw, &lists); err != nil {
		return nil, fmt.Errorf("feeds.json: %w", err)
	}
	return lists, nil
}

func decodeStrict(raw []byte, into any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("there is more after the end of the value")
	}
	return nil
}

// allowedHosts are the hosts of policy/sources.json (the sources that are read) and of policy/feeds.json, and no others.
func (c *collection) allowedHosts() []string {
	set := map[string]struct{}{}
	for _, h := range threats.AllowedHosts(c.lists) {
		set[h] = struct{}{}
	}
	for _, s := range c.sources {
		if s.Paused != "" {
			continue
		}
		for _, raw := range s.URLs {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				set[strings.ToLower(u.Hostname())] = struct{}{}
			}
		}
	}
	hosts := make([]string, 0, len(set))
	for h := range set {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	return hosts
}

// resolver is the address of the DNS filter: the list of policy/feeds.json that has the kind dns.
func (c *collection) resolver() string {
	for _, l := range c.lists {
		if l.Kind == "dns" {
			return l.URL
		}
	}
	return ""
}

// rank is the place of each source in policy/sources.json.
func (c *collection) rank() map[string]int {
	rank := make(map[string]int, len(c.sources))
	for i, s := range c.sources {
		rank[s.Name] = i
	}
	return rank
}

// due says whether a source is read today: every_days means only on days whose day of the year divides by it.
func (c *collection) due(s source.Source) bool {
	return c.all || s.EveryDays <= 1 || c.now.YearDay()%s.EveryDays == 0
}

// readSources reads every source that is due at the same time. Each has its own deadline, so one that drips can not eat
// the time of the others.
func (c *collection) readSources(ctx context.Context) []*result {
	results := make([]*result, len(c.sources))
	var wg sync.WaitGroup
	for i, s := range c.sources {
		r := &result{src: s, left: map[string]int{}, counts: source.Counts{}}
		results[i] = r
		switch {
		case s.Paused != "":
			r.status = "paused"
		case !c.due(s):
			r.status = "not due"
		default:
			wg.Add(1)
			go func() {
				defer wg.Done()
				c.readOne(ctx, r)
			}()
		}
	}
	wg.Wait()
	return results
}

// readOne reads one source and says what became of it.
func (c *collection) readOne(ctx context.Context, r *result) {
	s := r.src
	sctx, cancel := context.WithTimeout(ctx, time.Duration(c.limits.MinutesPerSource)*minute)
	defer cancel()
	start := time.Now()
	var (
		list []source.Candidate
		err  error
	)
	if source.IsLaunchSite(s) {
		list, err = c.readSite(sctx, r)
	} else {
		list, r.counts, err = source.ReadCounted(sctx, c.client, s, c.limits, c.now, c.token, c.topics)
		if err != nil {
			list = nil // a store that failed has nothing to say
		}
	}
	r.took = time.Since(start)
	if r.fatal != nil {
		return
	}
	r.cands = c.tidyAll(r, list)
	switch {
	case err == nil:
		r.status = "answered"
	default:
		r.status = "skipped"
		r.reason = c.reasonOf(s, err, sctx, ctx)
	}
}

// reasonOf says why a source failed: its host and what went wrong, never an address, and no secret.
func (c *collection) reasonOf(s source.Source, err error, sctx, ctx context.Context) string {
	host := "no host"
	if len(s.URLs) > 0 {
		if u, perr := url.Parse(s.URLs[0]); perr == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	}
	what := ""
	switch {
	case ctx.Err() != nil:
		what = "the time of the whole run ran out"
	case errors.Is(sctx.Err(), context.DeadlineExceeded):
		what = fmt.Sprintf("it did not finish in its %d minutes", c.limits.MinutesPerSource)
	default:
		what = oneLine(addressesOut(c.scrub(err.Error())), 300)
	}
	return host + ": " + what
}

var addressPattern = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://\S*`)

// addressesOut replaces every address in a text. A reason of skipped.json names a host and never an address.
func addressesOut(s string) string { return addressPattern.ReplaceAllString(s, "[address]") }

// oneLine makes a text one line of at most n characters, without control characters.
func oneLine(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "..."
	}
	return s
}

// readSite reads one launch site. The state of its pages is read as a stream and written as soon as the reading is over:
// what the pages said stays true when a later step fails, and nobody has to ask for the same pages again.
func (c *collection) readSite(ctx context.Context, r *result) ([]source.Candidate, error) {
	s := r.src
	if !sourceName.MatchString(s.Name) {
		return nil, errors.New("the name of the source can not be a file name")
	}
	path := filepath.Join(c.work, "state", "pages", s.Name+".ndjson")
	known, err := readPageState(path)
	if err != nil {
		return nil, fmt.Errorf("the saved state of the pages can not be read: %w", err)
	}
	pages, gone, counts, readErr := source.ReadPagesCounted(ctx, c.client, s, c.limits, known, c.now)
	r.counts, r.gone = counts, gone
	// Nothing came back from a site that has pages in its state: the state stays as it is.
	if !(readErr != nil && len(pages) == 0 && len(known) > 0) {
		if err := writePageState(path, pages); err != nil {
			r.fatal = fmt.Errorf("%s: the state of the pages can not be written: %w", s.Name, err)
			return nil, r.fatal
		}
	}
	var list []source.Candidate
	for _, p := range pages {
		if p.Candidate != nil {
			k := *p.Candidate
			k.Source = s.Name // whatever the state file says, a page speaks for its own site
			list = append(list, k)
		}
	}
	return list, readErr
}

// tidyAll makes the candidates of a source fit what the gate reads, and counts what is left out.
func (c *collection) tidyAll(r *result, list []source.Candidate) []source.Candidate {
	out := make([]source.Candidate, 0, len(list))
	for _, k := range list {
		k, why := tidy(k, r.src.Name, c.now)
		if why != "" {
			r.left[why]++
			continue
		}
		out = append(out, k)
	}
	return out
}

func blank(s *string) bool { return s == nil || strings.TrimSpace(*s) == "" }

// tidy is the last look at a candidate before it is written. Only links that CleanLink reads go on, and what is written is
// the link that CleanLink gave, so that the host that the DNS filter is asked about is the host that the gate reads. A
// listing whose main link (the repo, else the homepage) can not be read is left out, and a homepage beside a repo that can
// not be read is set to null. That is no safety decision: what can not be read can not be checked. source_url is only
// checked, never changed: the gate compares it letter by letter with the pages that were taken down.
func tidy(k source.Candidate, name string, now time.Time) (source.Candidate, string) {
	if k.Source != name {
		return k, leftWrongName
	}
	k = source.Prepare(k, now) // an old http:// main link becomes https:// before CleanLink, which refuses http
	if _, _, ok := threats.CleanLink(k.SourceURL); !ok {
		return k, leftSourceURL
	}
	clean := func(p *string) *string {
		if blank(p) {
			return nil
		}
		link, _, ok := threats.CleanLink(*p)
		if !ok {
			return nil
		}
		return &link
	}
	switch {
	case blank(k.RepoURL) && blank(k.URL):
		return k, leftNoLink
	case !blank(k.RepoURL):
		repo := clean(k.RepoURL)
		if repo == nil {
			return k, leftMainLink
		}
		k.RepoURL, k.URL = repo, clean(k.URL)
	default:
		k.RepoURL = nil
		if k.URL = clean(k.URL); k.URL == nil {
			return k, leftMainLink
		}
	}
	return k, ""
}

// candidates are the listings of every source in the order of the policy.
func (c *collection) candidates(results []*result) []source.Candidate {
	var all []source.Candidate
	for _, r := range results {
		all = append(all, r.cands...)
	}
	return all
}

// lookedUp is what the lookup of repos gave.
type lookedUp struct {
	found   []source.Candidate
	gone    []string
	renamed map[string]string
	unread  []string
	asked   int
}

// lookupRepos asks GitHub about every repo that a listing or the last catalog names and that the GitHub search did not
// return: those are known. It stops the run when the lookup fails, and when so many repos stay unread that something is
// wrong with the token. Only the repos of the last catalog count for that: a broken token hides those too, and the
// listings, which are text from strangers, can name any number of repos that GitHub hides from us. Those are held as
// unread by the gate, one by one. With no last catalog every repo that was asked counts.
func (c *collection) lookupRepos(ctx context.Context, cands []source.Candidate, last lastCatalog, results []*result) (lookedUp, error) {
	known := map[string]bool{}
	for _, r := range results {
		if r.src.Name == githubSource && r.status == "answered" {
			for _, k := range r.cands {
				if key, ok := repoKeyOf(k); ok {
					known[key] = true
				}
			}
		}
	}
	want := map[string]bool{}
	for _, k := range cands {
		for _, link := range []*string{k.RepoURL, k.URL} {
			if link == nil {
				continue
			}
			if key, ok := threats.RepoKey(*link); ok && !known[key] {
				want[key] = true
			}
		}
	}
	for _, key := range last.repoKeys {
		if !known[key] {
			want[key] = true
		}
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	found, gone, renamed, err := source.GitHubLookup(ctx, c.client, c.token, keys)
	if err != nil {
		return lookedUp{}, fmt.Errorf("the lookup of %d repos failed, so the run stops: %w", len(keys), err)
	}
	slices.Sort(gone)
	gone = slices.Compact(gone)
	seen := map[string]bool{}
	for _, f := range found {
		if key, ok := repoKeyOf(f); ok {
			seen[key] = true
		}
	}
	for _, g := range gone {
		seen[g] = true
	}
	var unread []string
	for _, k := range keys {
		if !seen[k] {
			unread = append(unread, k)
		}
	}
	counted, countedUnread := len(keys), len(unread)
	if last.exists {
		counted, countedUnread = 0, 0
		for _, k := range keys {
			if last.has(k) {
				counted++
				if !seen[k] {
					countedUnread++
				}
			}
		}
	}
	if float64(countedUnread) > c.limits.MaxSourceLossRatio*float64(counted) {
		what := "repos"
		if last.exists {
			what = "repos of the last catalog"
		}
		return lookedUp{}, fmt.Errorf("GitHub left %d of %d %s unread, which is more than the %g that is allowed: something is wrong with the token", countedUnread, counted, what, c.limits.MaxSourceLossRatio)
	}
	// A renamed repo that the last catalog had under its old name is a repo that only a silent source may list. Its
	// record is no lookup then: nobody lists the new address, and the app would be lost with the move.
	moved := map[string]bool{}
	for old, now := range renamed {
		if last.has(old) {
			if key, ok := threats.RepoKey(now); ok {
				moved[key] = true
			}
		}
	}
	for i := range found {
		if key, ok := repoKeyOf(found[i]); ok && moved[key] {
			found[i].Lookup = false
		}
	}
	tidied := make([]source.Candidate, 0, len(found))
	for _, f := range found {
		if k, why := tidy(f, githubSource, c.now); why == "" {
			tidied = append(tidied, k)
		}
	}
	return lookedUp{found: tidied, gone: gone, renamed: renamed, unread: unread, asked: len(keys)}, nil
}

// repoKeyOf is the GitHub repo that a listing names, by its repo link, else by its homepage.
func repoKeyOf(k source.Candidate) (string, bool) {
	for _, link := range []*string{k.RepoURL, k.URL} {
		if link != nil {
			if key, ok := threats.RepoKey(*link); ok {
				return key, true
			}
		}
	}
	return "", false
}

// moveRenamed gives every listing whose link names the old address of a renamed repo the new one. It says how many it moved.
func moveRenamed(list []source.Candidate, renamed map[string]string) int {
	if len(renamed) == 0 {
		return 0
	}
	moved := 0
	for i := range list {
		changed := false
		for _, field := range []**string{&list[i].RepoURL, &list[i].URL} {
			if *field == nil {
				continue
			}
			key, ok := threats.RepoKey(**field)
			if !ok {
				continue
			}
			to, renamedKey := renamed[key]
			if !renamedKey {
				continue
			}
			if link, _, ok := threats.CleanLink(to); ok {
				*field = &link
				changed = true
			}
		}
		if changed {
			moved++
		}
	}
	return moved
}

// sortCandidates puts the candidates in a fixed order: the source as in the policy, then address, then name. Whatever is
// left that two listings share is decided by their text, so two runs on the same answers write the same file.
func sortCandidates(list []source.Candidate, rank map[string]int) {
	text := make(map[int]string, len(list))
	idx := make([]int, len(list))
	for i := range list {
		idx[i] = i
		b, _ := json.Marshal(list[i])
		text[i] = string(b)
	}
	sort.SliceStable(idx, func(a, b int) bool {
		x, y := list[idx[a]], list[idx[b]]
		if rx, ry := rank[x.Source], rank[y.Source]; rx != ry {
			return rx < ry
		}
		if x.SourceURL != y.SourceURL {
			return x.SourceURL < y.SourceURL
		}
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		return text[idx[a]] < text[idx[b]]
	})
	sorted := make([]source.Candidate, len(list))
	for i, j := range idx {
		sorted[i] = list[j]
	}
	copy(list, sorted)
}

// printSources is the table of standard output: one line per source, then the numbers each reader counted. Nothing
// here is a name, an address or a text of a listing.
func (c *collection) printSources(results []*result) {
	fmt.Fprintf(c.out, "%-20s %-9s %9s %9s %8s\n", "source", "status", "listings", "left out", "minutes")
	for _, r := range results {
		fmt.Fprintf(c.out, "%-20s %-9s %9d %9d %8.1f\n", r.src.Name, r.status, len(r.cands), r.leftTotal(), r.took.Minutes())
	}
	for _, r := range results {
		if r.status == "skipped" {
			fmt.Fprintf(c.out, "%s: skipped: %s\n", r.src.Name, r.reason)
		}
	}
	for _, r := range results {
		if len(r.counts) == 0 && len(r.left) == 0 {
			continue
		}
		var parts []string
		for label, n := range r.counts {
			parts = append(parts, fmt.Sprintf("%s %d", label, n))
		}
		for why, n := range r.left {
			parts = append(parts, fmt.Sprintf("left out by collect: %s %d", why, n))
		}
		slices.Sort(parts)
		fmt.Fprintf(c.out, "%s: %s\n", r.src.Name, strings.Join(parts, ", "))
	}
}
