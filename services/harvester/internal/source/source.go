// Package source collects listings of apps from public sources. Every source is one Reader, and what a Reader returns is
// raw text from strangers: it is passed on as the source wrote it, and the Rust side decides what is safe.
//
// What this package does do, for every source, is keep one odd item from failing the whole source (decodeEach), keep
// one odd value from making the gate refuse the whole file (fit), and leave out items that have no link at all (finish).
package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// Candidate is one listing of an app, as one source wrote it. It has the same JSON names as the one in the Rust gate
// (services/engine/crates/similaire-core/src/record.rs), which refuses a line with a name it does not know.
type Candidate struct {
	// Source is a name from policy/sources.json.
	Source    string  `json:"source"`
	SourceURL string  `json:"source_url"`
	Name      string  `json:"name"`
	Tagline   *string `json:"tagline"`
	URL       *string `json:"url"`
	RepoURL   *string `json:"repo_url"`
	License   *string `json:"license"`
	// Part is set when several products of one source share a link. It is added to the key as #part.
	Part           string     `json:"part,omitempty"`
	Topics         []string   `json:"topics"`
	CreatedAt      *time.Time `json:"created_at"`
	OwnerCreatedAt *time.Time `json:"owner_created_at"`
	LastActivityAt *time.Time `json:"last_activity_at"`
	Stars          *int64     `json:"stars"`
	HNPoints       *int64     `json:"hn_points"`
	Users          *int64     `json:"users"`
	Archived       bool       `json:"archived"`
	// Lookup is true for a repo record that was fetched only because something else named the repo. Only GitHubLookup
	// sets it.
	Lookup bool `json:"lookup"`
}

// MarshalJSON writes topics as [] and never as null, because the Rust side refuses the whole file for a null. Dates are
// written as they are held: fit has made them whole seconds in UTC.
func (c Candidate) MarshalJSON() ([]byte, error) {
	type plain Candidate // without the method, so this does not call itself
	if c.Topics == nil {
		c.Topics = []string{}
	}
	return json.Marshal(plain(c))
}

// Source is one item of policy/sources.json. A field that is not here is an error when the file is read.
type Source struct {
	Name         string   `json:"name"`
	Reviewed     bool     `json:"reviewed"`
	EditedByMany bool     `json:"edited_by_many"`
	Complete     bool     `json:"complete"`
	EveryDays    int      `json:"every_days"`
	URLs         []string `json:"urls"`
	OwnPages     string   `json:"own_pages"`
	Page         string   `json:"page"`
	MinUsers     int      `json:"min_users"`
	MinLikes     int      `json:"min_likes"`
	Terms        string   `json:"terms"`
	// Paused is a sentence that says why the source is not read for now. A paused source is treated like one that is not due.
	Paused string `json:"paused"`
}

// Limits is policy/limits.json. A field that is not here is an error when the file is read.
type Limits struct {
	CoolingOffDays         int      `json:"cooling_off_days"`
	MinOwnerAgeDays        int      `json:"min_owner_age_days"`
	HNMinPoints            int      `json:"hn_min_points"`
	HNWindowDays           int      `json:"hn_window_days"`
	GitHubMinStars         int      `json:"github_min_stars"`
	GitHubPushedWithinDays int      `json:"github_pushed_within_days"`
	GitHubMaxPagesPerTopic int      `json:"github_max_pages_per_topic"`
	MaxNewPerSource        int      `json:"max_new_per_source"`
	MaxRemovedRatio        float64  `json:"max_removed_ratio"`
	MaxSourceLossRatio     float64  `json:"max_source_loss_ratio"`
	ForgetWaitingAfterDays int      `json:"forget_waiting_after_days"`
	PagesPerSitePerRun     int      `json:"pages_per_site_per_run"`
	PageIntervalSeconds    int      `json:"page_interval_seconds"`
	MinutesPerSource       int      `json:"minutes_per_source"` // how long collect lets one source read
	PageRefreshDays        int      `json:"page_refresh_days"`
	MaxNameChars           int      `json:"max_name_chars"`
	MaxTaglineChars        int      `json:"max_tagline_chars"`
	MaxTags                int      `json:"max_tags"`
	SkipTopics             []string `json:"skip_topics"`
	// BoughtStars is the gate's rule for repos whose stars look bought. Only the gate applies it. The harvester reads
	// it so that a file with a misspelled or zero number is refused on both sides.
	BoughtStars BoughtStars `json:"bought_stars"`
}

// BoughtStars: the stars of a repo look bought when, counting the repo itself, at least Owners different owners have
// repos created within Hours hours before or after it whose stars differ from its own by at most StarRatio of its
// stars, or by at most Stars, whichever is more.
type BoughtStars struct {
	Hours     int     `json:"hours"`
	Owners    int     `json:"owners"`
	StarRatio float64 `json:"star_ratio"`
	Stars     int     `json:"stars"`
	// MaxAgeDays: a repo created longer ago than this is neither caught nor counted.
	MaxAgeDays int `json:"max_age_days"`
}

// check refuses a rule that could never fire, or would fire on everything.
func (b BoughtStars) check() error {
	for _, f := range []struct {
		name string
		ok   bool
	}{
		{"hours", b.Hours > 0}, {"owners", b.Owners > 0}, {"star_ratio", b.StarRatio > 0}, {"stars", b.Stars > 0},
		{"max_age_days", b.MaxAgeDays > 0},
	} {
		if !f.ok {
			return fmt.Errorf("limits.json: bought_stars.%s must be above zero", f.name)
		}
	}
	return nil
}

// Reader reads one source. It returns an error when it finds nothing, so that a changed format shows up as a failed
// source and not as an empty one.
type Reader func(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error)

// Load reads policy/sources.json and policy/limits.json from policyDir. Fields that the types don't know are errors,
// because a field that is silently dropped is a rule that silently stops.
func Load(policyDir string) ([]Source, Limits, error) {
	var sources []Source
	if err := readStrict(filepath.Join(policyDir, "sources.json"), &sources); err != nil {
		return nil, Limits{}, err
	}
	seen := make(map[string]bool, len(sources))
	for _, s := range sources {
		if s.Name == "" || seen[s.Name] {
			return nil, Limits{}, errors.New("sources.json: a source has no name, or two have the same one")
		}
		seen[s.Name] = true
	}
	var l Limits
	if err := readStrict(filepath.Join(policyDir, "limits.json"), &l); err != nil {
		return nil, Limits{}, err
	}
	if err := l.BoughtStars.check(); err != nil {
		return nil, Limits{}, err
	}
	return sources, l, nil
}

// Topics returns the GitHub topics of policy/categories.json without repeats, in the order of the file.
func Topics(policyDir string) ([]string, error) {
	var cats []struct {
		Slug     string   `json:"slug"`
		Topics   []string `json:"topics"`
		Labels   []string `json:"labels"`
		Keywords []string `json:"keywords"`
	}
	if err := readStrict(filepath.Join(policyDir, "categories.json"), &cats); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := []string{}
	for _, c := range cats {
		for _, t := range c.Topics {
			if t != "" && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out, nil
}

// readStrict reads one JSON value from a file. An unknown field, or anything after the value, is an error.
func readStrict(path string, into any) error {
	name := filepath.Base(path)
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: there is more after the end of the value", name)
	}
	return nil
}

// decodeEach decodes every item on its own, leaves out what doesn't fit and says how many that were. null is not an item.
func decodeEach[T any](items []json.RawMessage) (fit []T, odd int) {
	fit = make([]T, 0, len(items))
	for _, raw := range items {
		var v T
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &v) != nil {
			odd++
			continue
		}
		fit = append(fit, v)
	}
	return fit, odd
}

// tooOdd is an error with both numbers when more than l.MaxSourceLossRatio of all items of a source didn't fit: the
// format has changed. A reader that reads page by page adds up both numbers and asks once at the end, because a last
// page of 3 items with one odd one is no sign of a changed format.
func tooOdd(odd, all int, l Limits) error {
	if float64(odd) > l.MaxSourceLossRatio*float64(all) {
		return fmt.Errorf("%d of %d items do not fit, which is more than the %g that is allowed: the format has probably changed",
			odd, all, l.MaxSourceLossRatio)
	}
	return nil
}

// maxCount is the largest number the gate takes, 2^53, so that every number is exact in a double.
const maxCount = 1 << 53

// fit drops what the gate would refuse the whole file for: dates before 1970 or more than a day after now, and numbers
// below zero or above 2^53. They become null. Topics are never null. The input is not changed.
func fit(c Candidate, now time.Time) Candidate {
	date := func(t *time.Time) *time.Time {
		if t == nil || t.Before(time.Unix(0, 0)) || t.After(now.Add(24*time.Hour)) {
			return nil
		}
		whole := t.UTC().Truncate(time.Second)
		return &whole
	}
	count := func(n *int64) *int64 {
		if n == nil || *n < 0 || *n > maxCount {
			return nil
		}
		v := *n
		return &v
	}
	c.CreatedAt, c.OwnerCreatedAt, c.LastActivityAt = date(c.CreatedAt), date(c.OwnerCreatedAt), date(c.LastActivityAt)
	c.Stars, c.HNPoints, c.Users = count(c.Stars), count(c.HNPoints), count(c.Users)
	if c.Topics == nil {
		c.Topics = []string{}
	}
	return c
}

// blank says whether a link is missing.
func blank(s *string) bool { return s == nil || strings.TrimSpace(*s) == "" }

// upgradeHTTP writes an http:// main link as https://. The gate and the schema accept only https, so every app whose
// store still lists an old address would be held as bad_url. Listed sites are never opened to check, and a link that
// does not answer is better than a missing app. A homepage beside a repo_url stays as it is: the gate ignores it and
// uses the repo. It says whether it changed anything.
func upgradeHTTP(c Candidate) (Candidate, bool) {
	if !blank(c.RepoURL) || blank(c.URL) {
		return c, false
	}
	const scheme = "http://"
	u := strings.TrimSpace(*c.URL)
	if len(u) < len(scheme) || !strings.EqualFold(u[:len(scheme)], scheme) {
		return c, false
	}
	https := "https://" + u[len(scheme):]
	c.URL = &https
	return c, true
}

// finish is what every reader's result passes through: items without any usable link are left out, because the gate
// could only hold them as bad_url and the report would drown in them; old http:// main links become https://; and
// every candidate is made to fit the gate. Order is kept.
func finish(list []Candidate, now time.Time) []Candidate {
	out := make([]Candidate, 0, len(list))
	for _, c := range list {
		if blank(c.RepoURL) && blank(c.URL) {
			continue
		}
		c, _ = upgradeHTTP(c)
		out = append(out, fit(c, now))
	}
	return out
}

// splitShared keeps products of one source that name the same link apart: the shortest id keeps the link for itself,
// ties go to the first by name, and the others get part = their id. Links are the same when they are equal without a
// trailing slash and with the host in lower case. An id is lower-cased, and characters outside a-z 0-9 . _ @ + -
// become -. An id names one product: when a source lists the same id twice the first listing stays and the others go,
// and a listing whose id is empty names nothing and goes too. The list is returned in its own order; list and ids are
// not changed. They must have the same length.
func splitShared(list []Candidate, ids []string) []Candidate {
	if len(list) != len(ids) {
		panic("source: splitShared needs one id for every candidate")
	}
	type entry struct {
		c  Candidate
		id string
	}
	var kept []entry
	seen := make(map[string]bool, len(list))
	for i, c := range list {
		id := partID(ids[i])
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		kept = append(kept, entry{c, id})
	}
	groups := map[string][]int{}
	for i, e := range kept {
		if link := sameLink(e.c); link != "" {
			groups[link] = append(groups[link], i)
		}
	}
	for _, members := range groups {
		if len(members) < 2 {
			continue
		}
		winner := members[0]
		for _, i := range members[1:] {
			if shorter(kept[i].c, kept[i].id, kept[winner].c, kept[winner].id) {
				winner = i
			}
		}
		for _, i := range members {
			if i != winner {
				kept[i].c.Part = kept[i].id
			}
		}
	}
	out := make([]Candidate, len(kept))
	for i, e := range kept {
		out[i] = e.c
	}
	return out
}

// shorter says whether the first product keeps the link before the second: the shorter id, then the first by name, then
// the first by id, so that the answer never depends on the order of the list.
func shorter(a Candidate, aid string, b Candidate, bid string) bool {
	if len(aid) != len(bid) {
		return len(aid) < len(bid)
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return aid < bid
}

// partID is an id the way the gate writes a part.
func partID(id string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '@', r == '+', r == '-':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return '-'
	}, id)
}

// sameLink is the main link of a listing in the form in which two links are compared, or "" when it has none.
func sameLink(c Candidate) string {
	raw := c.RepoURL
	if blank(raw) {
		raw = c.URL
	}
	if blank(raw) {
		return ""
	}
	s := strings.TrimSpace(*raw)
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		u.Host = strings.ToLower(u.Host)
		s = u.String()
	}
	return strings.TrimRight(s, "/")
}

// text is a string of a source for a field that may be null: empty and blank are null, anything else is kept as it is.
func text(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &s
}

// licenseOf passes a licence on as the source writes it when it is one word. NOASSERTION and NONE, and anything that is
// not one word, are null: the gate knows which of the rest are open source.
func licenseOf(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' }) ||
		strings.EqualFold(s, "NOASSERTION") || strings.EqualFold(s, "NONE") {
		return nil
	}
	return &s
}

// firstURL is the address a reader asks. Every source of this package has one.
func firstURL(s Source) (string, error) {
	if len(s.URLs) == 0 || s.URLs[0] == "" {
		return "", fmt.Errorf("source %s has no address in policy/sources.json", s.Name)
	}
	return s.URLs[0], nil
}
