package source

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// flathubMaxBytes is the most that is accepted of the packed file, which is 12 MB today. It is a variable so that a
// test can lower it.
var flathubMaxBytes int64 = 64 << 20

// flathubKinds are the types of component that are apps: "desktop" is the old name of "desktop-application".
var flathubKinds = map[string]bool{"desktop-application": true, "desktop": true, "console-application": true}

// flatComp is what is used of one component of the appstream file. Everything else in it is skipped.
type flatComp struct {
	name, summary, license, homepage, vcs string
	bundles                               []string
	categories                            []string
	newest                                *time.Time
}

// Flathub reads the appstream file of Flathub: the components that are desktop or console applications. The app's id is
// the second part of its bundle and not the id of the component, which differs in 142 apps and then leads to a page that
// does not exist. An app that is listed once per branch is listed once, and apps that share a homepage are kept apart
// with a part. The link is the homepage, else the source browser, else the page of Flathub. The XML is read as a stream
// from a gzip file that may unpack to at most 256 MB.
func Flathub(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readFlathub(ctx, c, s, l, now)
	return list, err
}

func readFlathub(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, storeStats, error) {
	var st storeStats
	address, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	reply, err := c.Get(ctx, address, nil, flathubMaxBytes)
	if err != nil {
		return nil, st, fmt.Errorf("flathub: %w", err)
	}
	r, err := unpacked(reply.Body, newBudget())
	if err != nil {
		return nil, st, readError("flathub", err)
	}
	var (
		list []Candidate
		ids  []string
		odd  int
	)
	err = eachComponent(r, now, func(f flatComp) {
		st.Items++
		id := bundleID(f.bundles)
		name := strings.TrimSpace(f.name)
		switch {
		case id == "":
			st.leave(leftNoBundle)
			odd++
			return
		case name == "":
			st.leave(leftNoName)
			odd++
			return
		}
		page := "https://flathub.org/apps/" + url.PathEscape(id)
		link := page
		if h := strings.TrimSpace(f.homepage); h != "" {
			link = h
		} else if v := strings.TrimSpace(f.vcs); v != "" {
			link = v
		}
		list = append(list, Candidate{
			Source: s.Name, SourceURL: page, Name: name, Tagline: text(strings.TrimSpace(f.summary)), URL: &link,
			License: licenseOf(f.license), Topics: lowerTopics(f.categories), LastActivityAt: f.newest,
		})
		ids = append(ids, id)
	})
	if err != nil {
		return nil, st, readError("flathub", err)
	}
	if err := tooOdd(odd, st.Items, l); err != nil {
		return nil, st, fmt.Errorf("flathub: %w", err)
	}
	if list == nil {
		list, ids = []Candidate{}, []string{}
	}
	out, err := st.conclude("flathub", list, ids, now)
	return out, st, err
}

// bundleID is the id of the app in the first bundle that is one of an app, written app/ID/ARCH/BRANCH, or "".
func bundleID(bundles []string) string {
	for _, b := range bundles {
		parts := strings.Split(strings.TrimSpace(b), "/")
		if len(parts) >= 2 && parts[0] == "app" && parts[1] != "" {
			return parts[1]
		}
	}
	return ""
}

// eachComponent reads the XML as a stream and calls visit for every component that is an app, one at a time. The
// document is never held as a whole, and nothing is expanded: Go's decoder does not know entities that a file declares.
func eachComponent(r io.Reader, now time.Time, visit func(flatComp)) error {
	dec := xml.NewDecoder(r)
	open := 0 // elements that are open around the one that is read next
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if open == 0 { // the root
				open = 1
				continue
			}
			if t.Name.Local == "component" && flathubKinds[attr(t, "type")] {
				f, err := readComponent(dec, now)
				if err != nil {
					return err
				}
				visit(f)
				continue
			}
			if err := skipElement(dec, open); err != nil {
				return err
			}
		case xml.EndElement:
			open--
		}
	}
}

// attr is the value of an attribute without a name space, or "".
func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Space == "" && a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// translated says whether an element is written for one language: it has an xml:lang attribute.
func translated(t xml.StartElement) bool {
	for _, a := range t.Attr {
		if a.Name.Local == "lang" {
			return true
		}
	}
	return false
}

// skipElement reads up to the end of the element whose start was just read. depth is how many elements are open around it.
func skipElement(dec *xml.Decoder, depth int) error {
	inside := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok.(type) {
		case xml.StartElement:
			inside++
			if depth+inside >= maxXMLDepth {
				return errTooDeep
			}
		case xml.EndElement:
			if inside == 0 {
				return nil
			}
			inside--
		}
	}
}

// readComponent reads one component up to its end, and keeps only what the reader uses: the direct children name and
// summary without xml:lang, project_license, the url of type homepage and vcs-browser, the bundles, the categories, and
// the newest release.
func readComponent(dec *xml.Decoder, now time.Time) (flatComp, error) {
	var (
		f       flatComp
		path    []string // the names of the open elements below the component
		buf     strings.Builder
		keep    func(string) // what to do with the text of the element that is open, when it is one that is wanted
		latest  = now.Add(24 * time.Hour)
		started = func(t xml.StartElement) func(string) {
			switch {
			case len(path) == 1 && (path[0] == "name" || path[0] == "summary") && !translated(t):
				field := &f.name
				if path[0] == "summary" {
					field = &f.summary
				}
				return func(s string) {
					if strings.TrimSpace(*field) == "" {
						*field = s
					}
				}
			case len(path) == 1 && path[0] == "project_license":
				return func(s string) {
					if strings.TrimSpace(f.license) == "" {
						f.license = s
					}
				}
			case len(path) == 1 && path[0] == "url":
				var field *string
				switch attr(t, "type") {
				case "homepage":
					field = &f.homepage
				case "vcs-browser":
					field = &f.vcs
				default:
					return nil
				}
				return func(s string) {
					if strings.TrimSpace(*field) == "" {
						*field = s
					}
				}
			case len(path) == 1 && path[0] == "bundle":
				return func(s string) { f.bundles = append(f.bundles, s) }
			case len(path) == 2 && path[0] == "categories" && path[1] == "category":
				return func(s string) { f.categories = append(f.categories, s) }
			case len(path) == 2 && path[0] == "releases" && path[1] == "release":
				if when := releaseTime(t); when != nil && !when.After(latest) && (f.newest == nil || when.After(*f.newest)) {
					f.newest = when
				}
			}
			return nil
		}
	)
	for {
		tok, err := dec.Token()
		if err != nil {
			return f, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			if 2+len(path) >= maxXMLDepth { // the root and the component are open too
				return f, errTooDeep
			}
			buf.Reset()
			keep = started(t)
		case xml.CharData:
			if keep != nil {
				buf.Write(t)
			}
		case xml.EndElement:
			if len(path) == 0 {
				return f, nil // the end of the component
			}
			if keep != nil {
				keep(buf.String())
				keep = nil
			}
			buf.Reset()
			path = path[:len(path)-1]
		}
	}
}

// releaseTime is the date of a release from its timestamp (seconds) or its date, or nil. A date before 1970 is not one.
func releaseTime(t xml.StartElement) *time.Time {
	var when time.Time
	if ts := attr(t, "timestamp"); ts != "" {
		sec, err := strconv.ParseInt(ts, 10, 64)
		if err != nil || sec < 0 || sec > 1<<40 {
			return nil
		}
		when = time.Unix(sec, 0).UTC()
	} else if d := attr(t, "date"); d != "" {
		var err error
		if when, err = time.Parse(time.RFC3339, d); err != nil {
			if when, err = time.Parse("2006-01-02", d); err != nil {
				return nil
			}
		}
	} else {
		return nil
	}
	if when.Before(time.Unix(0, 0)) {
		return nil
	}
	return &when
}
