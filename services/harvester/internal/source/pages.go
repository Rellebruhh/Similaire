package source

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// The launch sites (PeerPush, TinyLaunch, Uneed, DevHunt) have no API. Their pages are read one by one, and only as far
// as the robots.txt of the site allows. Pages is the reader; robots.go, sitemap.go and appdata.go are its parts.

const (
	// maxPageBytes is the most that is taken of a product page. A page is at most 2 MB.
	maxPageBytes = 2 << 20
	// maxRobotsBytes is the most that is taken of a robots.txt. RFC 9309 asks for 500 KiB at least.
	maxRobotsBytes = 1 << 20
	// maxChildSitemaps is the number of files of a sitemap index that are read.
	maxChildSitemaps = 50
	// failuresPerDay is the number of failed pages in a row that end the day for a site.
	failuresPerDay = 5
	// formatCheckPages is the number of pages that must be read before "no app data" can mean a changed format.
	formatCheckPages = 20
)

// The time one request may take. They are variables so that a test can lower them. The safehttp client has its own limits
// for a dead host and a slow first byte, and these make sure one page that trickles in can not hold up the run.
var (
	robotsTimeout  = 30 * time.Second
	pageTimeout    = 30 * time.Second
	sitemapTimeout = 3 * time.Minute
)

// The reasons Pages stops or doubts the day. Every error of Pages wraps one of them and starts with the name of the site.
// None of them holds the address of a page, because the addresses come from strangers and the logs are public.
var (
	errNoPermission  = errors.New("robots.txt does not allow reading")
	errNoPages       = errors.New("the sitemap lists no page that fits the pattern")
	errSitemap       = errors.New("the sitemap can not be read")
	errSitemapPart   = errors.New("a part of the sitemap can not be read")
	errBlocked       = errors.New("the site refuses us (403 or 429)")
	errFiveFailures  = errors.New("five pages in a row failed")
	errFormatChanged = errors.New("the site seems to have changed its format")
	errTimeUp        = errors.New("the time is up")
)

// Page is what one launch-site page said when it was last read. The state of a site is a list of them.
type Page struct {
	URL    string    `json:"url"`
	ReadAt time.Time `json:"read_at"`
	// Candidate is nil when the page has no app data, no usable link, or is gone.
	Candidate *Candidate `json:"candidate"`
	// GoneSince is set when the page was taken down. The page then stays in the state without a candidate, and Pages
	// lists it as gone on every run.
	GoneSince *time.Time `json:"gone_since,omitempty"`
	// NotBefore is the last complete reading of the sitemap that did not have this address (or did not have it any more,
	// for a page that was gone and came back), and the day we first saw it when there was none. The page can not be older
	// than that, whatever its author wrote. A page that waits for its turn is in the state with this and nothing else,
	// so that it is not lost.
	NotBefore *time.Time `json:"not_before,omitempty"`
}

// pageStats are the numbers of one run, for the report. They are not part of the result.
type pageStats struct {
	InSitemap     int // pages in the sitemap that fit the pattern
	Read          int // pages that answered with a page
	Candidates    int // of those, with an app
	FromPage      int // candidates whose date is the datePublished of the page
	FromLastmod   int // candidates whose date is the lastmod of the sitemap
	NoApp         int // pages without app data
	Requests      int
	Failed        int
	Waiting       int // addresses of the sitemap that are new in the state and were not read today
	Raised        int // dates that were raised to not_before
	GoneToday     int
	SitemapParts  int
	SitemapFailed int
}

// Pages reads what is due today of one launch site and returns everything known about it, sorted by address, and the
// addresses of all known pages that were taken down (also those found gone on an earlier day). The error says why reading
// stopped early or why the day is doubtful, and the results are valid either way.
//
// Permission comes first. robots.txt is read on every run, and without a robots.txt that can be read and that allows it,
// no page is requested. Which pages are read is told by the sitemap: unread pages come first, the newest first, then the
// pages that were read more than page_refresh_days ago, the oldest first, at most pages_per_site_per_run, one request
// every page_interval_seconds (or the Crawl-delay of the site when that is longer), counted from start to start.
func Pages(ctx context.Context, c *safehttp.Client, s Source, l Limits, known []Page, now time.Time) ([]Page, []string, error) {
	pages, gone, _, err := readPages(ctx, c, s, l, known, now)
	return pages, gone, err
}

type pageRun struct {
	c      *safehttp.Client
	s      Source
	l      Limits
	now    time.Time
	re     *regexp.Regexp
	host   string
	robots robots

	interval  time.Duration
	started   bool
	lastStart time.Time

	state map[string]*Page // by launchKey

	// sitemapKey names the one line of the state that is no page: it holds when the whole sitemap was last read.
	sitemapKey string
	sitemapURL string
	// prevComplete is the last complete reading before this run, and lineAt the one that the state will hold after it.
	prevComplete *time.Time
	lineAt       *time.Time
	lastmods     map[string]*time.Time
	inSitemap    map[string]bool
	stats        pageStats
}

func readPages(ctx context.Context, c *safehttp.Client, s Source, l Limits, known []Page, now time.Time) ([]Page, []string, pageStats, error) {
	r := &pageRun{c: c, s: s, l: l, now: now, state: map[string]*Page{}, lastmods: map[string]*time.Time{}}
	r.interval = time.Duration(l.PageIntervalSeconds) * time.Second
	setupErr := r.setup()
	for _, p := range known {
		r.ingest(p)
	}
	r.lineAt = r.prevComplete
	r.upgradeOldLines()
	if setupErr != nil {
		return r.result(), r.goneList(), r.stats, setupErr
	}
	var errs []error
	errs = append(errs, r.work(ctx)...)
	return r.result(), r.goneList(), r.stats, errors.Join(errs...)
}

// ingest takes a page of the state. The line of the sitemap is no page: of several, the latest time counts. Of two
// entries for one address, the one that was read later stays.
func (r *pageRun) ingest(p Page) {
	k := launchKey(p.URL)
	if k == r.sitemapKey && r.sitemapKey != "" {
		if t := cleanTime(&p.ReadAt, r.now); t != nil && (r.prevComplete == nil || t.After(*r.prevComplete)) {
			r.prevComplete = t
		}
		return
	}
	if old, ok := r.state[k]; ok && !p.ReadAt.After(old.ReadAt) {
		return
	}
	q := fitPage(p, r.now)
	r.state[k] = &q
}

// cleanTime is a time of the state in whole seconds and UTC, or nil when it is zero, before 1970 or more than a day
// after now: a time that the state should never hold is no time.
func cleanTime(t *time.Time, now time.Time) *time.Time {
	if t == nil || t.IsZero() || t.Before(time.Unix(0, 0)) || t.After(now.Add(24*time.Hour)) {
		return nil
	}
	w := t.UTC().Truncate(time.Second)
	return &w
}

// fitPage copies a page, and its candidate, and makes the candidate fit the gate. Whatever was written to the state file
// is treated like the answer of a stranger: a datePublished is whatever the author of the page wrote.
func fitPage(p Page, now time.Time) Page {
	if p.Candidate != nil {
		c := fit(*p.Candidate, now)
		p.Candidate = &c
	}
	if p.GoneSince != nil {
		g := *p.GoneSince
		p.GoneSince = &g
	}
	p.NotBefore = cleanTime(p.NotBefore, now)
	return p
}

// firstSeen is the earliest time that a page can have which the state did not know before this run: the last complete
// reading of the sitemap, which did not have it, or now when there was none (the first run, a lost state, a sitemap that
// is never read in full). A page is never older than the first time we saw its address.
func (r *pageRun) firstSeen() *time.Time {
	if r.prevComplete != nil {
		return copyTime(r.prevComplete)
	}
	t := r.now.UTC().Truncate(time.Second)
	return &t
}

// upgradeOldLines gives a page of the state that has no not_before one, and raises its date to it. Such a line was
// written before every address got a not_before on its first day. It counts from the day it was read, or from the last
// complete reading of the sitemap when it was not read yet, or from now. It is done as soon as the state is read, so that
// a page that is not read again today is not listed with a date that its first day would not allow.
func (r *pageRun) upgradeOldLines() {
	for _, p := range r.state {
		if p.NotBefore != nil || p.GoneSince != nil {
			continue
		}
		nb := cleanTime(&p.ReadAt, r.now)
		if nb == nil {
			nb = r.firstSeen()
		}
		p.NotBefore = nb
		r.raise(p)
	}
}

// raise lifts the date of the candidate of a page to its not_before when it is earlier. A page without a date stays
// without one.
func (r *pageRun) raise(p *Page) {
	if nb := p.NotBefore; nb != nil && p.Candidate != nil && p.Candidate.CreatedAt != nil && nb.After(*p.Candidate.CreatedAt) {
		p.Candidate.CreatedAt = copyTime(nb)
		r.stats.Raised++
	}
}

func (r *pageRun) name() string { return r.s.Name }

// fail is an error of the site: its name, the reason and a detail that holds no address.
func (r *pageRun) fail(kind error, detail string, cause error) error {
	if cause != nil {
		return fmt.Errorf("%s: %w: %s: %w", r.name(), kind, detail, cause)
	}
	return fmt.Errorf("%s: %w: %s", r.name(), kind, detail)
}

func (r *pageRun) timeUp(ctx context.Context) error {
	return fmt.Errorf("%s: %w after %d requests: %w", r.name(), errTimeUp, r.stats.Requests, ctx.Err())
}

func (r *pageRun) setup() error {
	if strings.TrimSpace(r.s.Page) == "" {
		return fmt.Errorf("%s: policy/sources.json has no page pattern", r.name())
	}
	re, err := regexp.Compile(r.s.Page)
	if err != nil {
		return fmt.Errorf("%s: the page pattern in policy/sources.json is not valid", r.name())
	}
	r.re = re
	addr, err := firstURL(r.s)
	if err != nil {
		return err
	}
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("%s: the address of the sitemap in policy/sources.json is not an https address", r.name())
	}
	r.host = strings.ToLower(u.Hostname())
	r.sitemapURL, r.sitemapKey = addr, launchKey(addr)
	return nil
}

// pace waits until one interval has passed since the start of the request before, and then notes the start of the next.
func (r *pageRun) pace(ctx context.Context) error {
	if r.started {
		if d := r.interval - r.c.Now().Sub(r.lastStart); d > 0 {
			if err := r.c.Sleep(ctx, d); err != nil {
				return err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.started = true
	r.lastStart = r.c.Now()
	r.stats.Requests++
	return nil
}

// get paces and requests one address within its own time.
func (r *pageRun) get(ctx context.Context, address string, limit time.Duration, maxBytes int64) (*safehttp.Reply, error) {
	if err := r.pace(ctx); err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return r.c.Get(rctx, address, nil, maxBytes)
}

// work does the whole day and returns the reasons it stopped or doubts the site. They may be several.
func (r *pageRun) work(ctx context.Context) []error {
	if ctx.Err() != nil {
		return []error{r.timeUp(ctx)}
	}
	if err := r.readRobots(ctx); err != nil {
		return []error{err}
	}
	entries, complete, serr := r.readSitemaps(ctx)
	if ctx.Err() != nil {
		return []error{r.timeUp(ctx)}
	}
	var errs []error
	if serr != nil {
		errs = append(errs, serr)
	}
	if entries == nil { // nothing could be read, or there is no permission
		return errs
	}
	if complete {
		r.markDeparted()
		now := r.now.UTC().Truncate(time.Second)
		r.lineAt = &now
	}
	if err := r.readQueue(ctx, r.queue(entries)); err != nil {
		errs = append(errs, err...)
	}
	return errs
}

func (r *pageRun) readRobots(ctx context.Context) error {
	reply, err := r.get(ctx, "https://"+r.host+"/robots.txt", robotsTimeout, maxRobotsBytes)
	if err != nil {
		if ctx.Err() != nil {
			return r.timeUp(ctx)
		}
		return r.fail(errNoPermission, "robots.txt can not be read, so nothing is requested", err)
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(reply.Header.Get("Content-Type"))), "text/html") {
		return r.fail(errNoPermission, "robots.txt is a web page, so nothing is requested", nil)
	}
	r.robots = parseRobots(reply.Body)
	if r.robots.refused {
		return r.fail(errNoPermission, "its Content-Signal says no to search or AI input", nil)
	}
	if r.robots.delay > maxCrawlDelay {
		return r.fail(errNoPermission, fmt.Sprintf("it asks for a pause of %v between requests, which is more than %v", r.robots.delay, maxCrawlDelay), nil)
	}
	r.interval = max(r.interval, r.robots.delay)
	return nil
}

// sitemapEntryOK says whether an address of a sitemap is a page of this site that fits the pattern.
func (r *pageRun) sitemapEntryOK(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Hostname(), r.host) || (u.Port() != "" && u.Port() != "443") {
		return nil, false
	}
	return u, r.re.MatchString(raw)
}

// readSitemaps reads the sitemap and up to 50 files of it. It returns the pages that fit the pattern and may be read, the
// newest date of each, and whether the sitemap was read as a whole. The list is nil when no page can be read today.
func (r *pageRun) readSitemaps(ctx context.Context) (entries []sitemapEntry, complete bool, err error) {
	complete = true
	best := map[string]sitemapEntry{}
	inMap := map[string]bool{}
	take := func(list []sitemapEntry) {
		for _, e := range list {
			e.URL = strings.TrimSpace(e.URL)
			if _, ok := r.sitemapEntryOK(e.URL); !ok {
				continue
			}
			k := launchKey(e.URL)
			inMap[k] = true
			if old, seen := best[k]; !seen || newer(e, old) {
				best[k] = e
			}
		}
	}
	var partErr bool
	for _, addr := range r.s.URLs {
		u, perr := url.Parse(addr)
		if perr != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), r.host) {
			return nil, false, r.fail(errSitemap, "an address of the sitemap is not on the site", nil)
		}
		if !r.robots.allows(u.RequestURI()) {
			return nil, false, r.fail(errNoPermission, "robots.txt does not allow the sitemap", nil)
		}
		r.stats.SitemapParts++
		reply, gerr := r.get(ctx, addr, sitemapTimeout, maxSitemapBytes)
		if gerr != nil {
			if ctx.Err() != nil {
				return nil, false, nil
			}
			return nil, false, r.fail(errSitemap, "the sitemap could not be fetched", gerr)
		}
		index, list, perr := parseSitemap(reply.Body)
		if perr != nil {
			return nil, false, r.fail(errSitemap, "the sitemap is not valid", perr)
		}
		if !index {
			take(list)
			continue
		}
		if len(list) > maxChildSitemaps {
			list = list[:maxChildSitemaps]
			partErr, complete = true, false
		}
		for _, child := range list {
			r.stats.SitemapParts++
			list, ok := r.readChild(ctx, strings.TrimSpace(child.URL))
			if ctx.Err() != nil {
				return nil, false, nil
			}
			if !ok {
				r.stats.SitemapFailed++
				partErr, complete = true, false
				continue
			}
			take(list)
		}
	}
	r.stats.InSitemap = len(inMap)
	var errs []error
	if partErr {
		errs = append(errs, r.fail(errSitemapPart, fmt.Sprintf("%d of %d parts could not be read or were left out, so no page is taken down because it is missing", r.stats.SitemapFailed, r.stats.SitemapParts-1), nil))
	}
	if len(inMap) == 0 {
		errs = append(errs, r.fail(errNoPages, "an empty sitemap is no sign that the site has no pages", nil))
		return nil, false, errors.Join(errs...)
	}
	for k, e := range best {
		if r.state[k] == nil {
			// New to us: it is in the state from now on. If a complete reading came before, it was not in it, so the page
			// is not older than that reading; without one it is not older than today.
			r.state[k] = &Page{URL: e.URL, NotBefore: r.firstSeen()}
			r.stats.Waiting++
		}
		r.lastmods[k] = e.Lastmod
		if r.robots.allows(requestURI(e.URL)) {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		errs = append(errs, r.fail(errNoPermission, "robots.txt allows none of the pages in the sitemap", nil))
		return nil, false, errors.Join(errs...)
	}
	r.inSitemap = inMap
	return entries, complete, errors.Join(errs...)
}

func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

// readChild fetches one file of a sitemap index. It says false when the file can not be used: the address is not on the
// site, robots.txt does not allow it, it can not be fetched or parsed, or it is another index.
func (r *pageRun) readChild(ctx context.Context, addr string) ([]sitemapEntry, bool) {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Hostname(), r.host) || (u.Port() != "" && u.Port() != "443") {
		return nil, false
	}
	if !r.robots.allows(u.RequestURI()) {
		return nil, false
	}
	reply, err := r.get(ctx, addr, sitemapTimeout, maxSitemapBytes)
	if err != nil {
		return nil, false
	}
	index, list, err := parseSitemap(reply.Body)
	if err != nil || index {
		return nil, false
	}
	return list, true
}

func requestURI(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "/"
	}
	return u.RequestURI()
}

// newer says whether a sitemap entry has a newer date than another, a date being newer than none, and the smaller
// address winning a tie, so that the choice never depends on the order of the file.
func newer(a, b sitemapEntry) bool {
	switch {
	case a.Lastmod != nil && b.Lastmod == nil:
		return true
	case a.Lastmod == nil && b.Lastmod != nil:
		return false
	case a.Lastmod != nil && !a.Lastmod.Equal(*b.Lastmod):
		return a.Lastmod.After(*b.Lastmod)
	}
	return a.URL < b.URL
}

// markDeparted marks the known pages that are no longer in the sitemap as gone. It is called only when the whole sitemap
// was read.
func (r *pageRun) markDeparted() {
	for k, p := range r.state {
		if p.GoneSince != nil || r.inSitemap[k] {
			continue
		}
		if p.ReadAt.IsZero() {
			delete(r.state, k) // it waited and never was a listing: nothing is gone
			continue
		}
		r.setGone(p, false)
	}
}

// setGone makes a page gone. The day it was first found is kept. A page that answered 404 or 410 was read today.
func (r *pageRun) setGone(p *Page, read bool) {
	if p.GoneSince == nil {
		t := r.now.UTC().Truncate(time.Second)
		p.GoneSince = &t
		r.stats.GoneToday++
	}
	p.Candidate = nil
	if read {
		p.ReadAt = r.now
	}
}

// queue lists the pages to read today: unread pages (and pages that were gone and are in the sitemap again) by newest
// date first, then the pages read more than page_refresh_days ago, the longest unread first. At most pages_per_site_per_run.
func (r *pageRun) queue(entries []sitemapEntry) []sitemapEntry {
	var unread, due []sitemapEntry
	refresh := time.Duration(r.l.PageRefreshDays) * 24 * time.Hour
	for _, e := range entries {
		p := r.state[launchKey(e.URL)]
		switch {
		case p == nil || p.GoneSince != nil || p.ReadAt.IsZero():
			unread = append(unread, e)
		case r.now.Sub(p.ReadAt) > refresh:
			due = append(due, e)
		}
	}
	sort.Slice(unread, func(i, j int) bool { return newer(unread[i], unread[j]) })
	sort.Slice(due, func(i, j int) bool {
		a, b := r.state[launchKey(due[i].URL)], r.state[launchKey(due[j].URL)]
		if !a.ReadAt.Equal(b.ReadAt) {
			return a.ReadAt.Before(b.ReadAt)
		}
		return due[i].URL < due[j].URL
	})
	q := append(unread, due...)
	if n := r.l.PagesPerSitePerRun; n >= 0 && len(q) > n {
		q = q[:n]
	}
	return q
}

// readQueue reads the pages, one at a time. It returns why it stopped early, and whether the format looks changed.
func (r *pageRun) readQueue(ctx context.Context, queue []sitemapEntry) []error {
	var errs []error
	failures := 0
	for _, e := range queue {
		if ctx.Err() != nil {
			errs = append(errs, r.timeUp(ctx))
			break
		}
		reply, err := r.get(ctx, e.URL, pageTimeout, maxPageBytes)
		if err != nil {
			if ctx.Err() != nil {
				errs = append(errs, r.timeUp(ctx))
				break
			}
			var se *safehttp.StatusError
			if errors.As(err, &se) {
				switch se.Code {
				case http.StatusNotFound, http.StatusGone:
					r.pageGone(e.URL)
					failures = 0
					continue
				case http.StatusForbidden, http.StatusTooManyRequests:
					errs = append(errs, r.fail(errBlocked, fmt.Sprintf("status %d after %d requests, so the day for this site ends", se.Code, r.stats.Requests), nil))
					return r.formatCheck(errs)
				}
			}
			r.stats.Failed++
			failures++
			if failures >= failuresPerDay {
				errs = append(errs, r.fail(errFiveFailures, fmt.Sprintf("after %d requests, so the day for this site ends", r.stats.Requests), nil))
				break
			}
			continue
		}
		failures = 0
		r.take(e, reply)
	}
	return r.formatCheck(errs)
}

func (r *pageRun) formatCheck(errs []error) []error {
	if r.stats.Read >= formatCheckPages && r.stats.NoApp*2 > r.stats.Read {
		errs = append(errs, r.fail(errFormatChanged, fmt.Sprintf("%d of %d pages read today have no app data", r.stats.NoApp, r.stats.Read), nil))
	}
	return errs
}

// pageGone records a page that answered 404 or 410, or ended on an address that is no product page.
func (r *pageRun) pageGone(address string) {
	k := launchKey(address)
	p := r.state[k]
	if p == nil {
		p = &Page{URL: address}
		r.state[k] = p
	}
	r.setGone(p, true)
}

// take handles the page that answered. Where it ended counts: a page that ended on another address of the site is that
// address, and if that is no product page the product is gone.
func (r *pageRun) take(e sitemapEntry, reply *safehttp.Reply) {
	target := e.URL
	if launchKey(reply.URL) != launchKey(e.URL) {
		final := reply.URL
		fu, err := url.Parse(final)
		switch {
		case err != nil || !strings.EqualFold(fu.Hostname(), r.host) || !r.re.MatchString(final):
			r.pageGone(e.URL)
			return
		case !r.robots.allows(fu.RequestURI()):
			// Nothing of it is used. A known page stays as it was, an unknown one is noted so that it is not asked daily.
			if r.state[launchKey(e.URL)] == nil {
				r.state[launchKey(e.URL)] = &Page{URL: e.URL, ReadAt: r.now}
			}
			return
		}
		r.pageGone(e.URL)
		target = final
	}
	r.stats.Read++
	key := launchKey(target)
	old := r.state[key]
	page := &Page{URL: target, ReadAt: r.now, NotBefore: r.notBefore(old)}
	cand := appData(reply.Body, target)
	if cand == nil {
		r.stats.NoApp++
		r.state[key] = page
		return
	}
	cand.Source = r.s.Name
	fromPage := cand.CreatedAt != nil
	if cand.CreatedAt == nil {
		cand.CreatedAt = r.lastmods[key]
	}
	out := finish([]Candidate{*cand}, r.now)
	if len(out) == 0 {
		r.state[key] = page // an app without any link: nothing the gate could list
		return
	}
	c := out[0]
	// Whatever the page says, it was not there at the last complete reading before it appeared. A page without a date
	// stays without one.
	page.Candidate = &c
	r.raise(page)
	if r.startsOver(old, c) {
		// The link changed since the last reading, there was none to compare with, or the page was gone: an old, trusted
		// page could have been pointed at something new. This reading has no date, and the page is not older than this
		// reading from now on, whatever it claims (ruling 20).
		c.CreatedAt = nil
		t := r.now.UTC().Truncate(time.Second)
		if page.NotBefore == nil || t.After(*page.NotBefore) {
			page.NotBefore = &t
		}
	}
	if c.CreatedAt != nil {
		if fromPage {
			r.stats.FromPage++
		} else {
			r.stats.FromLastmod++
		}
	}
	r.stats.Candidates++
	r.state[key] = page
}

// notBefore is the earliest time a page may claim to be from. A page that is in the state keeps what it has (every page
// of the state has one, see upgradeOldLines). An address that the state does not know, which happens for the address
// that a page ended on, is new: it was not in the sitemap at the last complete reading before this run, or today is the
// first day we saw it. A page that was gone is handled by startsOver.
func (r *pageRun) notBefore(old *Page) *time.Time {
	if old == nil {
		return r.firstSeen()
	}
	return copyTime(old.NotBefore)
}

// startsOver says whether the page we have just read is a new page for the purpose of its age: it was gone and is back
// (ruling 18, 20); it was read before and had no app then, so there is no link to compare with, and a link that was
// removed and put back can not be told from one that was replaced (ruling 19); or its link differs from the last
// reading. An address that waits and was never read, and one that the state does not know, are not: they have
// not_before from ruling 17.
func (r *pageRun) startsOver(old *Page, c Candidate) bool {
	switch {
	case old == nil:
		return false
	case old.GoneSince != nil:
		return true
	case old.ReadAt.IsZero():
		return false
	}
	return old.Candidate == nil || linksDiffer(*old.Candidate, c)
}

// linksDiffer says whether two readings of a page name different links, in url or in repo_url.
func linksDiffer(a, b Candidate) bool {
	return sameLink(Candidate{URL: a.URL}) != sameLink(Candidate{URL: b.URL}) ||
		sameLink(Candidate{URL: a.RepoURL}) != sameLink(Candidate{URL: b.RepoURL})
}

// result is every known page, sorted by address.
func (r *pageRun) result() []Page {
	out := make([]Page, 0, len(r.state))
	for _, p := range r.state {
		out = append(out, fitPage(*p, r.now))
	}
	if r.lineAt != nil {
		out = append(out, Page{URL: r.sitemapURL, ReadAt: *r.lineAt})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

// goneList is the address of every page that is gone, sorted.
func (r *pageRun) goneList() []string {
	out := []string{}
	for _, p := range r.state {
		if p.GoneSince != nil {
			out = append(out, p.URL)
		}
	}
	sort.Strings(out)
	return out
}
