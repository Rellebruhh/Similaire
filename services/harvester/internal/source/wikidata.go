package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// wdMaxBytes is the most that the answer to one query may be: the largest class is 3.5 MB today.
const wdMaxBytes = 64 << 20

// wdInterval is the pause between two queries. The service asked for one a minute on 2026-12-25 because of an outage.
const wdInterval = time.Minute

// wdClasses are the six classes of software that are read, in the order of the plan. The 35,865 video games are left out on
// purpose, because they would drown everything else.
var wdClasses = []string{"Q166142", "Q620615", "Q193424", "Q1254596", "Q218616", "Q341"}

// wdQuery asks for the items of one class that have an official website. The website must not have ended, and the item
// must not be a product that has ended (a service end, a dissolution, a discontinuation or a replacement): their old
// addresses may belong to someone else by now. The language of the website comes with it, because an item can have one
// website for every language.
const wdQuery = `SELECT ?item ?itemLabel ?itemDescription ?site ?lang WHERE {
  ?item wdt:P31 wd:%s; p:P856 ?st.
  ?st ps:P856 ?site; a wikibase:BestRank.
  FILTER NOT EXISTS { ?st pq:P582 []. }
  FILTER NOT EXISTS { ?item wdt:P2669|wdt:P576|wdt:P582|wdt:P730 []. }
  OPTIONAL { ?st pq:P407 ?lang. }
  SERVICE wikibase:label { bd:serviceParam wikibase:language "en". }
}`

// The kinds of language a website was given for, best first. English and none are equally good.
const (
	wdEnglish = iota
	wdNoLanguage
	wdOther
)

// wdEntity is the start of the address of an item, and wdEnglish is the address of the language English.
const (
	wdEntity     = "wikidata.org/entity/"
	wdEnglishURI = "http://www.wikidata.org/entity/Q1860"
)

// wdValue is one value of a row of the answer.
type wdValue struct {
	Value string `json:"value"`
}

// wdBinding is one row of the answer: one website of one item, and one language of it, if it has one.
type wdBinding struct {
	Item  wdValue  `json:"item"`
	Label *wdValue `json:"itemLabel"`
	Desc  *wdValue `json:"itemDescription"`
	Site  *wdValue `json:"site"`
	Lang  *wdValue `json:"lang"`
}

// wdItem is everything that is known about one item.
type wdItem struct {
	q     string
	label string
	desc  string
	// sites maps every website to the best kind of language it was given for: wdEnglish, wdNoLanguage or wdOther. The first
	// two are equally good.
	sites map[string]int
}

// Wikidata reads well-known software from Wikidata with one SPARQL query for each of six classes: the English label and
// description and the official website (P856). One listing for each item, also when it is in two classes. An item that
// has several websites gets the one in English or without a language that has the shortest address without its scheme
// and www., then the first by address. Labels that are only a Q number are left out, and so are products that have
// ended. An answer that breaks off in the middle is an error and never a short list. One query a minute.
func Wikidata(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readWikidata(ctx, c, s, l, now)
	return list, err
}

func readWikidata(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) (_ []Candidate, st pagedStats, _ error) {
	base, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	st.PerClass, st.ByLanguage = map[string]int{}, map[string]int{}
	p := newPager(ctx, c, s.Name, wdInterval, &st)
	defer p.stop()
	items := map[string]*wdItem{}
	odd := 0
	for _, class := range wdClasses {
		q := url.Values{}
		q.Set("query", fmt.Sprintf(wdQuery, class))
		reply, err := p.get(base+"?"+q.Encode(), map[string]string{"Accept": "application/sparql-results+json"}, wdMaxBytes)
		if err != nil {
			return nil, st, err
		}
		rows, err := wdRows(reply.Body)
		if err != nil {
			return nil, st, fmt.Errorf("%s: class %s: %w", s.Name, class, err)
		}
		if len(rows) == 0 {
			return nil, st, fmt.Errorf("%s: class %s: %w", s.Name, class, errEmptyClass)
		}
		st.Items += len(rows)
		st.PerClass[class] = len(rows)
		fit, n := decodeEach[wdBinding](rows)
		odd += n
		for range n {
			st.leave(leftOdd)
		}
		for _, r := range fit {
			q, ok := wdQNumber(r.Item.Value)
			if !ok {
				odd++
				st.leave(leftOdd)
				continue
			}
			it := items[q]
			if it == nil {
				it = &wdItem{q: q, sites: map[string]int{}}
				items[q] = it
			}
			// Rows of one item agree. When they do not, the smaller text wins, so that the order of the rows does not matter.
			it.label = wdSmaller(it.label, wdText(r.Label))
			it.desc = wdSmaller(it.desc, wdText(r.Desc))
			if r.Site != nil && strings.TrimSpace(r.Site.Value) != "" {
				site := strings.TrimSpace(r.Site.Value)
				rank := wdOther
				switch {
				case r.Lang == nil:
					rank = wdNoLanguage
				case r.Lang.Value == wdEnglishURI:
					rank = wdEnglish
				}
				if old, seen := it.sites[site]; !seen || rank < old {
					it.sites[site] = rank
				}
			}
		}
	}
	if err := tooOdd(odd, st.Items, l); err != nil {
		return nil, st, fmt.Errorf("%s: %w", s.Name, err)
	}
	st.Distinct = len(items)
	ordered := make([]*wdItem, 0, len(items))
	for _, it := range items {
		ordered = append(ordered, it)
	}
	sort.Slice(ordered, func(i, j int) bool { return wdQLess(ordered[i].q, ordered[j].q) })
	var list []Candidate
	var ids []string
	for _, it := range ordered {
		switch {
		case wdUnnamed(it.label, it.q):
			st.leave(leftNoName)
		case len(it.sites) == 0:
			st.leave(leftNoLink)
		default:
			site := wdBestSite(it.sites)
			if len(it.sites) > 1 {
				st.Multi++
			}
			st.ByLanguage[[...]string{"English", "no language", "other language"}[it.sites[site]]]++
			list = append(list, Candidate{
				Source: s.Name, SourceURL: "https://www.wikidata.org/wiki/" + it.q, Name: it.label, Tagline: text(it.desc), URL: &site, Topics: []string{},
			})
			ids = append(ids, it.q)
		}
	}
	out, err := st.conclude(s.Name, list, ids, now)
	return out, st, err
}

// wdRows takes the rows out of an answer. An answer that is cut off in the middle (the service does that when a query takes
// too long, with the status 200 all the same) does not parse, and an answer that is not a list of results is no answer.
func wdRows(body []byte) ([]json.RawMessage, error) {
	var answer struct {
		Results *struct {
			Bindings *[]json.RawMessage `json:"bindings"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, errCutOff
	}
	if answer.Results == nil || answer.Results.Bindings == nil {
		return nil, errCutOff
	}
	return *answer.Results.Bindings, nil
}

// wdText is the text of an optional value.
func wdText(v *wdValue) string {
	if v == nil {
		return ""
	}
	return v.Value
}

// wdSmaller joins two texts of one item: the one that is not empty, and the smaller of two.
func wdSmaller(a, b string) string {
	switch {
	case strings.TrimSpace(a) == "":
		return b
	case strings.TrimSpace(b) == "":
		return a
	case b < a:
		return b
	}
	return a
}

// wdQNumber is the Q number of the address of an item, and says whether the address is one of an item of Wikidata.
func wdQNumber(address string) (string, bool) {
	rest, ok := strings.CutPrefix(address, "http://www."+wdEntity)
	if !ok {
		rest, ok = strings.CutPrefix(address, "https://www."+wdEntity)
	}
	if !ok || len(rest) < 2 || len(rest) > 19 || rest[0] != 'Q' || rest[1] == '0' {
		return "", false
	}
	for _, r := range rest[1:] {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return rest, true
}

// wdQLess orders Q numbers by their number, so that Q9 comes before Q10.
func wdQLess(a, b string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

// wdUnnamed says whether an item has no label, or a label that is only its own Q number: Wikidata writes the number where
// it has no English label.
func wdUnnamed(label, q string) bool {
	label = strings.TrimSpace(label)
	return label == "" || label == q || wdIsQNumber(label)
}

func wdIsQNumber(s string) bool {
	if len(s) < 2 || s[0] != 'Q' {
		return false
	}
	for _, r := range s[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// wdBestSite chooses the website of an item: one in English or without a language before the others, then the one whose
// address is the shortest without its scheme and www., then the first by that address, then the first as written.
func wdBestSite(sites map[string]int) string {
	best, bestKey := "", ""
	bestRank := 2
	for site, rank := range sites {
		key := wdBare(site)
		switch {
		case best == "", rank/2 < bestRank/2:
		case rank/2 > bestRank/2:
			continue
		case len(key) != len(bestKey):
			if len(key) > len(bestKey) {
				continue
			}
		case key != bestKey:
			if key > bestKey {
				continue
			}
		case site >= best:
			continue
		}
		best, bestKey, bestRank = site, key, rank
	}
	return best
}

// wdBare is an address without its scheme and www., in lower case.
func wdBare(address string) string {
	a := strings.ToLower(strings.TrimSpace(address))
	for _, prefix := range []string{"https://", "http://"} {
		if rest, ok := strings.CutPrefix(a, prefix); ok {
			a = rest
			break
		}
	}
	return strings.TrimPrefix(a, "www.")
}
