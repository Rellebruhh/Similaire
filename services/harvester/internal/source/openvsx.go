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

// ovMaxBytes is the most that one page of 100 extensions may be: it is 90 KB today.
const ovMaxBytes = 16 << 20

type ovItem struct {
	Namespace   string   `json:"namespace"`
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName"`
	Description string   `json:"description"`
	Downloads   *float64 `json:"downloadCount"`
	Deprecated  bool     `json:"deprecated"`
	Timestamp   string   `json:"timestamp"`
}

// OpenVSX reads the extensions of open-vsx.org, the most downloaded first, a hundred to a page, and stops after a page on
// which no extension has min_users downloads. The name is the display name, else the name. There is no creation date:
// timestamp is only the last update. Deprecated extensions are archived. The link is the page of the extension on
// open-vsx.org. One request a second.
func OpenVSX(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readOpenVSX(ctx, c, s, l, now)
	return list, err
}

func readOpenVSX(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) (_ []Candidate, st pagedStats, _ error) {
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
	offset, size := 0, 100
	spec := pgList[ovItem]{
		name: s.Name, min: int64(s.MinUsers),
		fetch: func() (pgPage, error) {
			q := url.Values{}
			q.Set("size", fmt.Sprint(size))
			q.Set("offset", fmt.Sprint(offset))
			q.Set("sortBy", "downloadCount")
			q.Set("sortOrder", "desc")
			reply, err := p.get(base+"?"+q.Encode(), nil, ovMaxBytes)
			if err != nil {
				return pgPage{}, err
			}
			var answer struct {
				TotalSize  *int64             `json:"totalSize"`
				Extensions *[]json.RawMessage `json:"extensions"`
			}
			if err := json.Unmarshal(reply.Body, &answer); err != nil {
				return pgPage{}, readError(s.Name, err)
			}
			if answer.Extensions == nil {
				return pgPage{}, fmt.Errorf("%s: the answer has no list of extensions", s.Name)
			}
			// The next page starts after the items that were got, so a server that gives fewer than asked skips none.
			offset += len(*answer.Extensions)
			return pgPage{items: *answer.Extensions, more: answer.TotalSize == nil || int64(offset) < *answer.TotalSize, total: answer.TotalSize}, nil
		},
		restart: func() { offset, size = 0, 80 },
		handle: func(v ovItem) pgOutcome {
			o := pgOutcome{score: pgCount(v.Downloads), id: v.Namespace + "/" + v.Name}
			name := v.DisplayName
			if strings.TrimSpace(name) == "" {
				name = v.Name
			}
			if strings.TrimSpace(name) == "" {
				o.left, o.bad = leftNoName, true
				return o
			}
			if !pgSegment(v.Namespace) || !pgSegment(v.Name) {
				o.left = leftNoLink
				return o
			}
			page := "https://open-vsx.org/extension/" + url.PathEscape(v.Namespace) + "/" + url.PathEscape(v.Name)
			o.cand = Candidate{
				Source: s.Name, SourceURL: page, Name: name, Tagline: text(v.Description), URL: &page, Topics: []string{},
				LastActivityAt: pgDate(time.RFC3339, v.Timestamp), Users: count(v.Downloads), Archived: v.Deprecated,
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
