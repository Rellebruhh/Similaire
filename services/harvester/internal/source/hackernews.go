package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

const (
	hnPageSize = 1000
	// hnMaxPages stops a window that never ends. A year is about 4 pages today.
	hnMaxPages = 100
	hnMaxBytes = 32 << 20
)

// HackerNews reads the Show HN posts of the last hn_window_days that have at least hn_min_points points, from the
// search API of Algolia.
//
// A page has at most 1,000 hits and the API has no way to go on, so the end of the window moves back to the oldest hit
// until a page is short. nbHits is an estimate and is never used. Posts without a link are left out. One request a
// second.
func HackerNews(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	base, err := firstURL(s)
	if err != nil {
		return nil, err
	}
	start := now.UTC().AddDate(0, 0, -l.HNWindowDays).Unix()
	end := now.Unix()
	seen := map[string]bool{}
	var out []Candidate
	odd, all := 0, 0
	for page := 0; ; page++ {
		if page == hnMaxPages {
			return nil, fmt.Errorf("hackernews: still more than %d full pages: the window does not end", hnMaxPages)
		}
		if page > 0 {
			if err := c.Sleep(ctx, time.Second); err != nil {
				return nil, fmt.Errorf("hackernews: %w", err)
			}
		}
		q := url.Values{}
		q.Set("tags", "show_hn")
		q.Set("hitsPerPage", fmt.Sprint(hnPageSize))
		q.Set("numericFilters", fmt.Sprintf("points>=%d,created_at_i>%d,created_at_i<=%d", l.HNMinPoints, start, end))
		reply, err := c.Get(ctx, base+"?"+q.Encode(), nil, hnMaxBytes)
		if err != nil {
			return nil, fmt.Errorf("hackernews: %w", err)
		}
		var answer struct {
			Hits *[]json.RawMessage `json:"hits"`
		}
		if err := json.Unmarshal(reply.Body, &answer); err != nil || answer.Hits == nil {
			return nil, errors.New("hackernews: the answer is not a list of hits")
		}
		raw := *answer.Hits
		hits, n := decodeEach[hnPost](raw)
		odd, all = odd+n, all+len(raw)
		for _, h := range hits {
			if h.ObjectID == "" || h.URL == nil || strings.TrimSpace(*h.URL) == "" || seen[h.ObjectID] {
				continue
			}
			seen[h.ObjectID] = true
			name, tagline := splitTitle(h.Title)
			cand := Candidate{
				Source: s.Name, SourceURL: "https://news.ycombinator.com/item?id=" + url.QueryEscape(h.ObjectID),
				Name: name, Tagline: tagline, URL: h.URL, Topics: []string{}, HNPoints: h.Points,
			}
			if h.CreatedAtI != nil {
				t := time.Unix(*h.CreatedAtI, 0).UTC()
				cand.CreatedAt = &t
			}
			out = append(out, cand)
		}
		if len(raw) < hnPageSize {
			break
		}
		// The page is full: go on from the oldest hit. The window is closed at its end, so that hit comes back on the
		// next page, and the repeat is dropped above. A page of one second would never move the end, so it always
		// moves by at least a second.
		oldest, ok := oldestOf(raw)
		if !ok {
			return nil, errors.New("hackernews: a full page has no dates, so the next one cannot be asked")
		}
		if oldest >= end {
			oldest = end - 1
		}
		end = oldest
		if end <= start {
			break
		}
	}
	if err := tooOdd(odd, all, l); err != nil {
		return nil, fmt.Errorf("hackernews: %w", err)
	}
	out = finish(out, now)
	if len(out) == 0 {
		return nil, errors.New("hackernews: no post with a link was found")
	}
	return out, nil
}

type hnPost struct {
	ObjectID   string  `json:"objectID"`
	Title      string  `json:"title"`
	URL        *string `json:"url"`
	Points     *int64  `json:"points"`
	CreatedAtI *int64  `json:"created_at_i"`
}

// oldestOf is the oldest date of a page, from the items that have one.
func oldestOf(raw []json.RawMessage) (int64, bool) {
	var oldest int64
	found := false
	for _, r := range raw {
		var h struct {
			At *int64 `json:"created_at_i"`
		}
		if json.Unmarshal(r, &h) != nil || h.At == nil {
			continue
		}
		if !found || *h.At < oldest {
			oldest, found = *h.At, true
		}
	}
	return oldest, found
}

// showHN starts the title of every post that was found by the tag, in any capitals.
const showHN = "show hn:"

// titleSeparators end the name of a Show HN title. The earliest one in the title counts.
var titleSeparators = []string{" – ", " — ", " - ", ": "}

// splitTitle takes "Show HN: " off a title and splits it into a name and a tagline at the first separator, if the left
// part is at most 40 characters and 5 words. Otherwise the whole title is the name and the tagline is null.
func splitTitle(title string) (string, *string) {
	rest := strings.TrimSpace(title)
	if len(rest) >= len(showHN) && strings.EqualFold(rest[:len(showHN)], showHN) {
		rest = strings.TrimSpace(rest[len(showHN):])
	}
	cut, sep := -1, ""
	for _, s := range titleSeparators {
		if i := strings.Index(rest, s); i >= 0 && (cut < 0 || i < cut) {
			cut, sep = i, s
		}
	}
	if cut < 0 {
		return rest, nil
	}
	left, right := strings.TrimSpace(rest[:cut]), strings.TrimSpace(rest[cut+len(sep):])
	if left == "" || right == "" || utf8.RuneCountInString(left) > 40 || len(strings.Fields(left)) > 5 {
		return rest, nil
	}
	return left, &right
}
