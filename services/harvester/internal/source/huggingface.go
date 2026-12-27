package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// hfMaxBytes is the most that one page of 1,000 spaces may be: it is over 5 MB today.
const hfMaxBytes = 64 << 20

type hfItem struct {
	ID           string          `json:"id"`
	Likes        *float64        `json:"likes"`
	CreatedAt    string          `json:"createdAt"`
	LastModified string          `json:"lastModified"`
	CardData     json.RawMessage `json:"cardData"`
}

// HuggingFaceSpaces reads the spaces of huggingface.co, the most liked first, a thousand to a page, by the address in the
// Link header of each page, and stops after a page on which no space has min_likes likes. cardData is a file that the
// author writes: it can be missing, and its fields can be of any type, so title, short_description and license are used only
// when they are text. The next page must be on the same host and path as the list. One request a second.
func HuggingFaceSpaces(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readHuggingFace(ctx, c, s, l, now)
	return list, err
}

func readHuggingFace(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) (_ []Candidate, st pagedStats, _ error) {
	base, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	if s.MinLikes <= 0 {
		return nil, st, fmt.Errorf("%s: policy/sources.json has no min_likes, so the list would never end", s.Name)
	}
	list0, err := url.Parse(base)
	if err != nil {
		return nil, st, fmt.Errorf("%s: the address in policy/sources.json can not be read", s.Name)
	}
	p := newPager(ctx, c, s.Name, pgInterval, &st)
	defer p.stop()
	first := base + "?sort=likes&direction=-1&limit=1000&full=true"
	address := first
	used := map[string]bool{}
	spec := pgList[hfItem]{
		name: s.Name, min: int64(s.MinLikes),
		fetch: func() (pgPage, error) {
			reply, err := p.get(address, nil, hfMaxBytes)
			if err != nil {
				return pgPage{}, err
			}
			var items []json.RawMessage
			if err := json.Unmarshal(reply.Body, &items); err != nil {
				return pgPage{}, readError(s.Name, err)
			}
			current, _ := url.Parse(address)
			next, ok, err := hfNextLink(reply.Header, current, list0)
			if err != nil {
				return pgPage{}, fmt.Errorf("%s: %w", s.Name, err)
			}
			if !ok {
				return pgPage{items: items}, nil
			}
			// What counts as a cursor is the cursor parameter, or the whole address when there is none.
			key := next.Query().Get("cursor")
			if key == "" {
				key = next.String()
			}
			if used[key] {
				return pgPage{}, fmt.Errorf("%s: %w", s.Name, errRepeatedCursor)
			}
			used[key] = true
			address = next.String()
			return pgPage{items: items, more: true}, nil
		},
		restart: func() {
			address = first
			used = map[string]bool{}
		},
		handle: func(v hfItem) pgOutcome {
			o := pgOutcome{score: pgCount(v.Likes), id: v.ID}
			card := hfCard(v.CardData)
			parts := strings.Split(v.ID, "/")
			if len(parts) > 2 || !pgSegment(parts[0]) || (len(parts) == 2 && !pgSegment(parts[1])) {
				o.left = leftNoLink
				return o
			}
			name := card.text("title")
			if strings.TrimSpace(name) == "" {
				name = parts[len(parts)-1]
			}
			page := "https://huggingface.co/spaces/" + url.PathEscape(parts[0])
			if len(parts) == 2 {
				page += "/" + url.PathEscape(parts[1])
			}
			o.cand = Candidate{
				Source: s.Name, SourceURL: page, Name: name, Tagline: text(card.text("short_description")), URL: &page,
				License: licenseOf(card.text("license")), Topics: []string{},
				CreatedAt: pgDate(time.RFC3339, v.CreatedAt), LastActivityAt: pgDate(time.RFC3339, v.LastModified),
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

// hfCardData is the card of a space, as far as it is an object.
type hfCardData map[string]json.RawMessage

// hfCard reads cardData. It can be missing or null, and what the author wrote can be anything, so what is not an object is
// an empty card.
func hfCard(raw json.RawMessage) hfCardData {
	var card hfCardData
	if json.Unmarshal(raw, &card) != nil {
		return nil
	}
	return card
}

// text is a field of the card that is a string, or "".
func (c hfCardData) text(key string) string {
	var s string
	if json.Unmarshal(c[key], &s) != nil {
		return ""
	}
	return s
}

// hfNextLink finds the address of the next page in the Link headers of an answer. ok is false when there is none. The
// address must be on the host and path of the list, written with https and without a port or a login: anything else is an
// errNextOffHost, because a list must not be able to send the harvester somewhere else.
func hfNextLink(h http.Header, current, list *url.URL) (next *url.URL, ok bool, err error) {
	for _, value := range h.Values("Link") {
		for _, link := range pgLinks(value) {
			if !link.rel("next") {
				continue
			}
			ref, perr := url.Parse(link.target)
			if perr != nil {
				return nil, false, errNextOffHost
			}
			u := current.ResolveReference(ref)
			u.Fragment = ""
			if u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Port() != "" || !strings.EqualFold(u.Hostname(), list.Hostname()) || u.Path != list.Path {
				return nil, false, errNextOffHost
			}
			return u, true, nil
		}
	}
	return nil, false, nil
}

// pgLink is one entry of a Link header.
type pgLink struct {
	target string
	params []string
}

// rel says whether the link has the relation name, in any capitals. rel may hold several names, separated by blanks.
func (l pgLink) rel(name string) bool {
	for _, p := range l.params {
		key, value, found := strings.Cut(p, "=")
		if !found || !strings.EqualFold(strings.TrimSpace(key), "rel") {
			continue
		}
		for _, n := range strings.Fields(strings.Trim(strings.TrimSpace(value), `"`)) {
			if strings.EqualFold(n, name) {
				return true
			}
		}
	}
	return false
}

// pgLinks splits the value of a Link header into its links: <target>; param; param, <target>; param. A comma inside quotes
// or inside the target does not split.
func pgLinks(value string) []pgLink {
	var out []pgLink
	for {
		value = strings.TrimLeft(value, " \t,")
		if !strings.HasPrefix(value, "<") {
			return out
		}
		end := strings.IndexByte(value, '>')
		if end < 0 {
			return out
		}
		link := pgLink{target: value[1:end]}
		value = value[end+1:]
		for {
			value = strings.TrimLeft(value, " \t")
			if !strings.HasPrefix(value, ";") {
				break
			}
			value = value[1:]
			var param strings.Builder
			quoted := false
			i := 0
			for ; i < len(value); i++ {
				ch := value[i]
				if ch == '"' {
					quoted = !quoted
				} else if !quoted && (ch == ';' || ch == ',') {
					break
				}
				param.WriteByte(ch)
			}
			link.params = append(link.params, param.String())
			value = value[i:]
		}
		out = append(out, link)
	}
}
