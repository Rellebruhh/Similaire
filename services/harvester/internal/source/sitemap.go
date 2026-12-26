package source

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// maxSitemapBytes is the most that is accepted of one sitemap file, packed or unpacked. It is a variable so that a test
// can lower it.
var maxSitemapBytes int64 = 50 << 20

// maxLocLength is the longest address that is taken from a sitemap. Longer ones are no product pages.
const maxLocLength = 2048

const sitemapNS = "http://www.sitemaps.org/schemas/sitemap/0.9"

// sitemapEntry is one address of a sitemap, with the date it was last changed when the sitemap says so.
type sitemapEntry struct {
	URL     string
	Lastmod *time.Time
}

// parseSitemap reads a sitemap file, which may be packed with gzip. index says that it is a list of other sitemaps and
// not of pages. Only a loc that is a direct child of a url (or sitemap) counts, so the images and translations that some
// sites list inside a url are not pages. A file that is not whole is an error and never a shorter list: a sitemap that
// breaks off would otherwise look like pages that were taken down.
func parseSitemap(b []byte) (index bool, entries []sitemapEntry, err error) {
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return false, nil, errors.New("the packed sitemap can not be read")
		}
		b, err = io.ReadAll(io.LimitReader(zr, maxSitemapBytes+1))
		if err != nil {
			return false, nil, errors.New("the packed sitemap can not be read")
		}
		if int64(len(b)) > maxSitemapBytes {
			return false, nil, errors.New("the sitemap is larger than allowed when unpacked")
		}
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	var (
		depth  int
		field  string // loc or lastmod while one is open
		text   strings.Builder
		loc    string
		mod    *time.Time
		seenIn bool
	)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, nil, fmt.Errorf("the sitemap is not valid XML or is cut off: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			name := t.Name.Local
			switch {
			case depth == 1:
				switch name {
				case "urlset":
				case "sitemapindex":
					index = true
				default:
					return false, nil, errors.New("the file is not a sitemap")
				}
				seenIn = true
			case depth == 2:
				loc, mod = "", nil
			case depth == 3 && (name == "loc" || name == "lastmod") && (t.Name.Space == sitemapNS || t.Name.Space == ""):
				field = name
				text.Reset()
			}
		case xml.CharData:
			if field != "" {
				text.Write(t)
			}
		case xml.EndElement:
			switch {
			case depth == 3 && field != "":
				if field == "loc" {
					loc = strings.TrimSpace(text.String())
				} else {
					mod = parseDate(text.String())
				}
				field = ""
			case depth == 2:
				if loc != "" && len(loc) <= maxLocLength {
					entries = append(entries, sitemapEntry{URL: loc, Lastmod: mod})
				}
			}
			depth--
		}
	}
	if !seenIn || depth != 0 {
		return false, nil, errors.New("the sitemap is empty or cut off")
	}
	return index, entries, nil
}

// dateLayouts are the forms of a date in a sitemap (W3C date and time) and in structured data.
var dateLayouts = []string{
	"2006-01-02T15:04:05.999999999Z07:00",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04Z07:00",
	"2006-01-02",
	"2006-01",
	"2006",
}

// parseDate reads a date in one of the forms above, in whole seconds and UTC, or returns nil. A date without a zone is UTC.
func parseDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range dateLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC().Truncate(time.Second)
			return &t
		}
	}
	return nil
}

// launchKey is the name of a page for comparing: the host and path in lower case, without the port, a final slash, the
// query and the fragment. Two addresses that differ only in these are the same page.
func launchKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
	}
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" && p != "443" {
		host += ":" + p
	}
	return host + strings.TrimRight(strings.ToLower(u.Path), "/")
}
