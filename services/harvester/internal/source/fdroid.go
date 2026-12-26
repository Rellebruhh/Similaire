package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// fdroidMaxBytes is the most that is accepted of the index after unpacking: F-Droid's is 80 MB today. It is a variable so
// that a test can lower it.
var fdroidMaxBytes int64 = 256 << 20

// fdroidForges are the hosts where an address stops at the project, so that a source address on one of them is the
// repo of the app and can be merged with the same app in other sources.
var fdroidForges = map[string]bool{
	"github.com": true, "gitlab.com": true, "codeberg.org": true, "bitbucket.org": true, "gitlab.gnome.org": true,
	"gitlab.freedesktop.org": true, "invent.kde.org": true, "framagit.org": true,
}

// fdroidMeta is the part of the metadata of a package that is used. The record of an app also holds every language and
// every version, and none of that is decoded.
type fdroidMeta struct {
	Name        map[string]string `json:"name"`
	Summary     map[string]string `json:"summary"`
	WebSite     *string           `json:"webSite"`
	SourceCode  *string           `json:"sourceCode"`
	License     *string           `json:"license"`
	Categories  []*string         `json:"categories"`
	Added       *float64          `json:"added"`
	LastUpdated *float64          `json:"lastUpdated"`
}

// FDroid reads the index (index-v2.json) of F-Droid or of IzzyOnDroid, by the name of the source. The packages are read
// one at a time, because the file is 80 MB. The name and the summary are in en-US, else en, else the first language in
// alphabetical order. The link is the website, else the page of the app in the store. The repo is the source address when
// it is on a host where an address stops at the project, and is otherwise left out. Apps of one store that share a link
// are kept apart with a part.
func FDroid(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readFDroid(ctx, c, s, l, now)
	return list, err
}

func readFDroid(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, storeStats, error) {
	var st storeStats
	var storePage func(id string) string
	switch s.Name {
	case "f-droid":
		storePage = func(id string) string { return "https://f-droid.org/packages/" + url.PathEscape(id) + "/" }
	case "izzyondroid":
		storePage = func(id string) string { return "https://apt.izzysoft.de/fdroid/index/apk/" + url.PathEscape(id) }
	default:
		return nil, st, fmt.Errorf("fdroid: %q is not a store this reader knows", s.Name)
	}
	address, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	reply, err := c.Get(ctx, address, nil, fdroidMaxBytes)
	if err != nil {
		return nil, st, fmt.Errorf("%s: %w", s.Name, err)
	}
	var (
		list []Candidate
		ids  []string
		bad  int
	)
	err = eachPackage(reply.Body, func(id string, meta *fdroidMeta, fits bool) {
		st.Items++
		if !fits || meta == nil {
			st.leave(leftOdd)
			bad++
			return
		}
		name := pickLanguage(meta.Name)
		if strings.TrimSpace(name) == "" {
			st.leave(leftNoName)
			bad++
			return
		}
		page := storePage(id)
		cand := Candidate{
			Source: s.Name, SourceURL: page, Name: name, URL: &page, Topics: topicsOf(meta.Categories),
			CreatedAt: millis(meta.Added), LastActivityAt: millis(meta.LastUpdated),
		}
		if tag := pickLanguage(meta.Summary); strings.TrimSpace(tag) != "" {
			cand.Tagline = &tag
		}
		if meta.WebSite != nil {
			if site := text(strings.TrimSpace(*meta.WebSite)); site != nil {
				cand.URL = site
			}
		}
		if meta.SourceCode != nil {
			cand.RepoURL = forgeRepo(*meta.SourceCode)
		}
		if meta.License != nil {
			cand.License = licenseOf(*meta.License)
		}
		list = append(list, cand)
		ids = append(ids, id)
	})
	if err != nil {
		return nil, st, readError(s.Name, err)
	}
	if err := tooOdd(bad, st.Items, l); err != nil {
		return nil, st, fmt.Errorf("%s: %w", s.Name, err)
	}
	if list == nil {
		list, ids = []Candidate{}, []string{}
	}
	out, err := st.conclude(s.Name, list, ids, now)
	return out, st, err
}

var errNoPackages = errors.New("the index has no list of packages")

// eachPackage reads the index as a stream and calls visit for every package, one at a time and in the order of the
// file. A package that does not fit is reported with fits false and the stream goes on. A broken file is an error.
func eachPackage(body []byte, visit func(id string, meta *fdroidMeta, fits bool)) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := expectDelim(dec, '{'); err != nil {
		return err
	}
	seen := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		if key != "packages" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		if err := expectDelim(dec, '{'); err != nil {
			return errNoPackages
		}
		seen = true
		for dec.More() {
			id, err := dec.Token()
			if err != nil {
				return err
			}
			var rec struct {
				Metadata *fdroidMeta `json:"metadata"`
			}
			err = dec.Decode(&rec)
			var shape *json.UnmarshalTypeError
			switch {
			case err == nil:
				visit(id.(string), rec.Metadata, true)
			case errors.As(err, &shape):
				visit(id.(string), nil, false)
			default:
				return err
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("there is more after the end of the index")
	}
	if !seen {
		return errNoPackages
	}
	return nil
}

// expectDelim reads one token that must be the delimiter d.
func expectDelim(dec *json.Decoder, d json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if got, ok := tok.(json.Delim); !ok || got != d {
		return fmt.Errorf("expected %c in the index", d)
	}
	return nil
}

// pickLanguage is the text in en-US, else en, else the first language in alphabetical order. A language with a blank text
// does not count. Go's maps have no order, so the order is made here, and two runs on one file give one result.
func pickLanguage(m map[string]string) string {
	for _, l := range []string{"en-US", "en"} {
		if strings.TrimSpace(m[l]) != "" {
			return m[l]
		}
	}
	langs := make([]string, 0, len(m))
	for l := range m {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	for _, l := range langs {
		if strings.TrimSpace(m[l]) != "" {
			return m[l]
		}
	}
	return ""
}

// forgeRepo is the source address when it is a plain address on one of the hosts of fdroidForges, written with https.
// Anything else is nil: a host that is not on the list may put more than the project into the first two parts, and the
// store page of the app is then the better link.
func forgeRepo(raw string) *string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")) || u.User != nil || !fdroidForges[strings.ToLower(u.Host)] {
		return nil
	}
	_, rest, _ := strings.Cut(raw, "://")
	https := "https://" + rest
	return &https
}
