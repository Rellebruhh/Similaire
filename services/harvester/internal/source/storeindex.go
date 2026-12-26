package source

// What the five readers of app store index files have in common: the limits on what is unpacked, the numbers for the
// report of a run, and a few small helpers. The readers are in flathub.go, fdroid.go, scoop.go, appimage.go and
// obsidian.go.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

var (
	// errNoApps is what a reader returns when the answer is well formed but holds no app: a changed format shows up as
	// a failed source and not as an empty one.
	errNoApps = errors.New("no app was found")
	// errUnpackLimit is returned when more than unpackLimit bytes come out of an archive: a file built to explode.
	errUnpackLimit = errors.New("the unpacked data is larger than allowed")
	// errTooDeep is returned for XML that is nested deeper than any real file is.
	errTooDeep = errors.New("the XML is nested too deeply")
)

// unpackLimit is the most that may come out of the archives of one reader, 256 MB. It is a variable so that a test can
// lower it.
var unpackLimit int64 = 256 << 20

// unpackBudget is what is left of unpackLimit. Two archives of one reader share one budget.
type unpackBudget struct{ left int64 }

func newBudget() *unpackBudget { return &unpackBudget{left: unpackLimit} }

// budgetReader reads from r while the budget lasts. The first byte over it is an errUnpackLimit, however it is asked for,
// and whatever reads from it (an XML decoder, a tar reader, io.ReadAll) is stopped with that error.
type budgetReader struct {
	r io.Reader
	b *unpackBudget
}

func (br *budgetReader) Read(p []byte) (int, error) {
	if br.b.left < 0 {
		return 0, errUnpackLimit
	}
	if int64(len(p)) > br.b.left+1 {
		p = p[:br.b.left+1] // one byte more than is left, to notice
	}
	n, err := br.r.Read(p)
	br.b.left -= int64(n)
	if br.b.left < 0 {
		return n - 1, errUnpackLimit
	}
	return n, err
}

// unpacked returns what comes out of body, which is read as a stream and never as a whole. A gzip body is unpacked, and
// anything else is taken as it is: Go has already unpacked an answer that the server sent with Content-Encoding. The
// budget counts what comes out, not what goes in.
func unpacked(body []byte, b *unpackBudget) (io.Reader, error) {
	var r io.Reader = bytes.NewReader(body)
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		r = zr
	}
	return &budgetReader{r: r, b: b}, nil
}

// readError says what went wrong in reading an answer without repeating anything the source wrote: the logs of the job
// are public, and the message of an XML or JSON decoder can hold a piece of the text.
func readError(source string, err error) error {
	var (
		xs *xml.SyntaxError
		js *json.SyntaxError
		ut *json.UnmarshalTypeError
	)
	switch {
	case errors.Is(err, errUnpackLimit), errors.Is(err, errTooDeep), errors.Is(err, errNoApps):
		return fmt.Errorf("%s: %w", source, err)
	case errors.As(err, &xs):
		return fmt.Errorf("%s: the XML is broken at line %d", source, xs.Line)
	case errors.As(err, &js):
		return fmt.Errorf("%s: the JSON is broken at byte %d", source, js.Offset)
	case errors.As(err, &ut):
		return fmt.Errorf("%s: the JSON does not have the shape that is expected", source)
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return fmt.Errorf("%s: the data ends too early", source)
	case errors.Is(err, gzip.ErrHeader), errors.Is(err, gzip.ErrChecksum), errors.Is(err, tar.ErrHeader):
		return fmt.Errorf("%s: the archive is broken", source)
	}
	return fmt.Errorf("%s: the data can not be read", source)
}

// Why an item is left out. They are the keys of storeStats.Left.
const (
	leftOdd      = "does not fit the format"
	leftNoName   = "no name"
	leftNoBundle = "no bundle of an app"
	leftSameID   = "id listed again, or empty"
	leftSameRepo = "repo listed again"
	leftNoLink   = "no link"
	leftVariant  = "variant of another product"
	leftTooBig   = "manifest too large"
	leftNoRepo   = "no usable repo"
	leftBelowMin = "below min_users"
	leftNoStats  = "no downloads known"
)

const (
	// maxXMLDepth is how deep elements may be nested: the file of Flathub goes 8 deep.
	maxXMLDepth = 64
	// maxManifestSz is the largest manifest of Scoop that is read: they are a few KB.
	maxManifestSz = 1 << 20
)

// storeStats is what a reader found, for the report of a real run. The exported readers drop it.
type storeStats struct {
	// Items is the number of items in the file that the reader looked at.
	Items int
	// Out is the number of candidates returned.
	Out int
	// Left says how many items were left out, by the reason.
	Left map[string]int
	// HTTP is the number of main links that were changed from http:// to https://.
	HTTP int
	// Shared is the number of candidates that share their link with another.
	Shared int
}

func (st *storeStats) leave(reason string) {
	if st.Left == nil {
		st.Left = map[string]int{}
	}
	st.Left[reason]++
}

// conclude is the end of every reader. Old http:// main links become https:// before the links are compared, so that
// http://x and https://x are one. When ids is not nil, products of one source that share a link are kept apart (splitShared),
// and an id that is listed twice stays once. Items without a link are left out, and every candidate is made to fit the
// gate. It returns errNoApps when nothing is left.
func (st *storeStats) conclude(source string, list []Candidate, ids []string, now time.Time) ([]Candidate, error) {
	for i := range list {
		var changed bool
		if list[i], changed = upgradeHTTP(list[i]); changed {
			st.HTTP++
		}
	}
	if ids != nil {
		before := len(list)
		list = splitShared(list, ids)
		for ; before > len(list); before-- {
			st.leave(leftSameID)
		}
	}
	before := len(list)
	list = finish(list, now)
	for ; before > len(list); before-- {
		st.leave(leftNoLink)
	}
	st.Out = len(list)
	links := map[string]int{}
	for _, c := range list {
		if l := sameLink(c); l != "" {
			links[l]++
		}
	}
	for _, c := range list {
		if links[sameLink(c)] > 1 {
			st.Shared++
		}
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%s: %w", source, errNoApps)
	}
	return list, nil
}

// lowerTopics is a list of categories as topics: in lower case, without blanks and without repeats, in the order given.
// It is never nil.
func lowerTopics(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// topicsOf is lowerTopics for a list in which JSON null can stand for an entry.
func topicsOf(in []*string) []string {
	plain := make([]string, 0, len(in))
	for _, t := range in {
		if t != nil {
			plain = append(plain, *t)
		}
	}
	return lowerTopics(plain)
}

// githubRepo says whether s is owner/name in the characters that GitHub allows, and is only then a name that can be
// put after https://github.com/ without changing what the address points at.
func githubRepo(s string) bool {
	owner, name, ok := strings.Cut(s, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") || name == "." || name == ".." {
		return false
	}
	for _, r := range owner {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// millis is a number of milliseconds since 1970 as a date, or nil when the source did not give a number that can be one.
// fit then decides whether the date is one the gate takes.
func millis(f *float64) *time.Time {
	if f == nil || !(*f >= 0 && *f <= 1<<53) {
		return nil
	}
	t := time.UnixMilli(int64(*f))
	return &t
}

// count is a whole, non-negative number from a source, or nil.
func count(f *float64) *int64 {
	if f == nil || !(*f >= 0 && *f <= 1<<53) {
		return nil
	}
	n := int64(*f)
	return &n
}

// number reads a JSON value that must be a number. Anything else, even text that looks like one, is nil.
func number(raw json.RawMessage) *float64 {
	if len(raw) == 0 {
		return nil
	}
	var f float64
	if json.Unmarshal(raw, &f) != nil {
		return nil
	}
	return &f
}
