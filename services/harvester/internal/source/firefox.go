package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// ffMaxBytes is the most that one page of 50 add-ons may be: it is 2 MB today, because every language is in it.
const ffMaxBytes = 32 << 20

type ffItem struct {
	Slug          string          `json:"slug"`
	Name          json.RawMessage `json:"name"`
	Summary       json.RawMessage `json:"summary"`
	DefaultLocale string          `json:"default_locale"`
	Created       string          `json:"created"`
	LastUpdated   string          `json:"last_updated"`
	Users         *float64        `json:"average_daily_users"`
	Categories    json.RawMessage `json:"categories"`
}

// FirefoxAddons reads the extensions of addons.mozilla.org, the most used first, fifty to a page, and stops after a page on
// which no add-on has min_users daily users. Name and summary are in en-US, else in the default language of the add-on.
// The link is the page of the add-on on addons.mozilla.org. Topics are its categories. One request a second.
func FirefoxAddons(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readFirefox(ctx, c, s, l, now)
	return list, err
}

func readFirefox(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) (_ []Candidate, st pagedStats, _ error) {
	base, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	if s.MinUsers <= 0 {
		return nil, st, fmt.Errorf("%s: policy/sources.json has no min_users, so the list would never end", s.Name)
	}
	p := newPager(ctx, c, s.Name, pgInterval, &st)
	defer p.stop()
	// A second reading asks for pages of another size, see wordpress.go.
	page, pageSize := 0, 50
	spec := pgList[ffItem]{
		name: s.Name, min: int64(s.MinUsers),
		fetch: func() (pgPage, error) {
			page++
			q := url.Values{}
			q.Set("type", "extension")
			q.Set("sort", "users")
			q.Set("page_size", fmt.Sprint(pageSize))
			q.Set("page", fmt.Sprint(page))
			reply, err := p.get(base+"?"+q.Encode(), nil, ffMaxBytes)
			if err != nil {
				return pgPage{}, err
			}
			var answer struct {
				Count   *int64             `json:"count"`
				Next    *string            `json:"next"`
				Results *[]json.RawMessage `json:"results"`
			}
			if err := json.Unmarshal(reply.Body, &answer); err != nil {
				return pgPage{}, readError(s.Name, err)
			}
			if answer.Results == nil {
				return pgPage{}, fmt.Errorf("%s: the answer has no list of add-ons", s.Name)
			}
			return pgPage{items: *answer.Results, more: answer.Next != nil && strings.TrimSpace(*answer.Next) != "", total: answer.Count}, nil
		},
		restart: func() { page, pageSize = 0, 40 },
		handle: func(v ffItem) pgOutcome {
			o := pgOutcome{score: pgCount(v.Users), id: v.Slug}
			name := ffText(v.Name, v.DefaultLocale)
			if strings.TrimSpace(name) == "" {
				o.left, o.bad = leftNoName, true
				return o
			}
			if !pgSegment(v.Slug) {
				o.left = leftNoLink
				return o
			}
			page := "https://addons.mozilla.org/firefox/addon/" + url.PathEscape(v.Slug) + "/"
			o.cand = Candidate{
				Source: s.Name, SourceURL: page, Name: name, URL: &page, Topics: ffTopics(v.Categories),
				CreatedAt: pgDate(time.RFC3339, v.Created), LastActivityAt: pgDate(time.RFC3339, v.LastUpdated), Users: count(v.Users),
			}
			o.cand.Tagline = text(ffText(v.Summary, v.DefaultLocale))
			return o
		},
	}
	list, err := pgWalk(spec, l, &st)
	if err != nil {
		return nil, st, err
	}
	out, err := st.conclude(s.Name, list, nil, now)
	return out, st, err
}

// ffText is a text of an add-on in en-US, else in its default language. AMO writes an object with a text for every
// language, and a plain string when the request names one. A blank text is none, and so is anything else.
func ffText(raw json.RawMessage, defaultLocale string) string {
	var plain string
	if json.Unmarshal(raw, &plain) == nil && strings.TrimSpace(plain) != "" {
		return plain
	}
	var byLang map[string]*string
	if json.Unmarshal(raw, &byLang) != nil {
		return ""
	}
	for _, lang := range []string{"en-US", defaultLocale} {
		if t := byLang[lang]; t != nil && strings.TrimSpace(*t) != "" {
			return *t
		}
	}
	return ""
}

// ffTopics are the categories of an add-on in lower case. A null entry, or a list that is not one, gives none.
func ffTopics(raw json.RawMessage) []string {
	var cats []*string
	if json.Unmarshal(raw, &cats) != nil {
		return []string{}
	}
	return topicsOf(cats)
}
