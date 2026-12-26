package source

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// wpMaxBytes is the most that one page of 100 plugins may be: it is 100 KB without the fields that are left out.
const wpMaxBytes = 16 << 20

// wpFields are the parts of a plugin that the request leaves out, because the answer is megabytes with them.
var wpFields = []string{"description", "sections", "icons", "ratings", "versions", "screenshots", "contributors"}

type wpItem struct {
	Name        string          `json:"name"`
	Slug        string          `json:"slug"`
	Short       string          `json:"short_description"`
	Installs    *float64        `json:"active_installs"`
	Added       string          `json:"added"`
	LastUpdated string          `json:"last_updated"`
	Tags        json.RawMessage `json:"tags"`
}

// WordPressPlugins reads the plugins of wordpress.org in the order of "popular", a hundred to a page, and stops after a
// page on which no plugin has min_users active installs. Name and short description are unescaped from HTML once. The link
// is the page of the plugin on wordpress.org, never the address its author typed in. Topics are the tags. One request a
// second.
func WordPressPlugins(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readWordPress(ctx, c, s, l, now)
	return list, err
}

func readWordPress(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) (_ []Candidate, st pagedStats, _ error) {
	base, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	if s.MinUsers <= 0 {
		return nil, st, fmt.Errorf("%s: policy/sources.json has no min_users, so the list would never end", s.Name)
	}
	p := newPager(ctx, c, s.Name, pgInterval, &st)
	defer p.stop()
	// A second reading asks for pages of another size. The source cuts its pages the same way every time, so with the same size
	// it repeats the same items and leaves out the same ones.
	page, perPage := 0, 100
	spec := pgList[wpItem]{
		name: s.Name, min: int64(s.MinUsers),
		fetch: func() (pgPage, error) {
			page++
			q := url.Values{}
			q.Set("action", "query_plugins")
			q.Set("request[browse]", "popular")
			q.Set("request[per_page]", fmt.Sprint(perPage))
			q.Set("request[page]", fmt.Sprint(page))
			for _, f := range wpFields {
				q.Set("request[fields]["+f+"]", "0")
			}
			reply, err := p.get(base+"?"+q.Encode(), nil, wpMaxBytes)
			if err != nil {
				return pgPage{}, err
			}
			var answer struct {
				Info struct {
					Pages   *int   `json:"pages"`
					Results *int64 `json:"results"`
				} `json:"info"`
				Plugins *[]json.RawMessage `json:"plugins"`
			}
			if err := json.Unmarshal(reply.Body, &answer); err != nil {
				return pgPage{}, readError(s.Name, err)
			}
			if answer.Plugins == nil {
				return pgPage{}, fmt.Errorf("%s: the answer has no list of plugins", s.Name)
			}
			return pgPage{items: *answer.Plugins, more: answer.Info.Pages == nil || page < *answer.Info.Pages, total: answer.Info.Results}, nil
		},
		restart: func() { page, perPage = 0, 80 },
		handle: func(v wpItem) pgOutcome {
			o := pgOutcome{score: pgCount(v.Installs), id: v.Slug}
			if strings.TrimSpace(v.Name) == "" {
				o.left, o.bad = leftNoName, true
				return o
			}
			if !pgSegment(v.Slug) {
				o.left = leftNoLink
				return o
			}
			page := "https://wordpress.org/plugins/" + url.PathEscape(v.Slug) + "/"
			o.cand = Candidate{
				Source: s.Name, SourceURL: page, Name: html.UnescapeString(v.Name), URL: &page, Topics: wpTopics(v.Tags),
				CreatedAt: pgDate(time.DateOnly, v.Added), LastActivityAt: pgDate("2006-01-02 3:04pm GMT", v.LastUpdated), Users: count(v.Installs),
			}
			if tag := html.UnescapeString(v.Short); strings.TrimSpace(tag) != "" {
				o.cand.Tagline = &tag
			}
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

// wpTopics are the keys of the tags of a plugin, in lower case and in alphabetical order. WordPress writes an object, or
// [] when there is none.
func wpTopics(raw json.RawMessage) []string {
	var tags map[string]json.RawMessage
	if json.Unmarshal(raw, &tags) != nil {
		return []string{}
	}
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return lowerTopics(keys)
}
