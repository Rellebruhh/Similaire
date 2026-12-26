package threats

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// The kinds of a List.
const (
	kindDomains = "domains"
	kindURLs    = "urls"
	kindDNS     = "dns"
)

const (
	maxDomainFile = 64 << 20  // the biggest domain list is about 10 MB
	maxURLFile    = 256 << 20 // the zip of the full dump of URLhaus is 14 MB, and the csv in it 111 MB
	maxManifest   = 1 << 20
	maxParts      = 64

	// dryRunDomain and dryRunAddress stand in for a list that a dry run leaves out, so the gate has something to read.
	// .invalid can never exist.
	dryRunDomain  = "dry-run.invalid"
	dryRunAddress = "https://dry-run.invalid/"
)

// maxUnpacked is the most that a zip of URLhaus may unpack to. A variable so a test can make it small.
var maxUnpacked int64 = 1 << 30

var (
	// ErrBadPolicy is a list that policy/feeds.json does not describe well enough to be read.
	ErrBadPolicy = errors.New("the list is not set up right")
	// ErrKeyNotSet is a list that needs a secret key, and the variable that holds it is empty.
	ErrKeyNotSet = errors.New("a secret key is not set")
	// ErrTooFew is a list with fewer valid entries than its min_entries, or a part of a split list with none.
	ErrTooFew = errors.New("the list has too few entries")
	// ErrNotAList is an answer that is not in the format of the list: no url column, a zip that is not one csv file.
	ErrNotAList = errors.New("the answer is not the list")
	// ErrBadManifest is the file that names the parts of a split list, when it names none or something that is not a file.
	ErrBadManifest = errors.New("the list of parts is not valid")
)

// detailError is an error of one of the kinds above with its own sentence. It never holds an address, a header or a
// body of an answer: a server may repeat the key it was asked with, and the logs are public.
type detailError struct {
	kind error
	msg  string
}

func (e *detailError) Error() string { return e.msg }
func (e *detailError) Unwrap() error { return e.kind }

func detail(kind error, format string, args ...any) error {
	return &detailError{kind: kind, msg: fmt.Sprintf(format, args...)}
}

// ListError says which list an error is about.
type ListError struct {
	List string
	Err  error
}

func (e *ListError) Error() string { return "threats: " + e.List + ": " + e.Err.Error() }
func (e *ListError) Unwrap() error { return e.Err }

// List is one item of policy/feeds.json.
type List struct {
	Name string `json:"name"`
	// Kind is "domains" (one host name per line), "urls" (URLhaus: a csv with the addresses in a column called url) or
	// "dns" (the resolver, which Fetch ignores).
	Kind string `json:"kind"`
	// URL is where the list is. It holds {key} when the list needs the key named by KeyEnv.
	URL string `json:"url"`
	// ManifestURL names the parts of a list that is split into several files in the same folder.
	ManifestURL string `json:"manifest_url"`
	KeyEnv      string `json:"key_env"`
	// MinEntries is the fewest valid entries that a whole list has. A smaller one is an error, never a smaller list.
	MinEntries int `json:"min_entries"`
	// Required says that the run stops when the list can not be read. Other lists are left out and named in Result.
	Required bool   `json:"required"`
	Terms    string `json:"terms"`
}

// LeftOut is a list that Fetch did not read, and why. The reason holds no address and no key.
type LeftOut struct {
	Name   string
	Reason string

	err error
}

// Result is what the threat lists say.
type Result struct {
	// Domains and URLs are every line of the lists except comments and empty ones, in the order of the policy. They are
	// not all valid: the gate has its own rules for reading them and is the one that decides.
	Domains, URLs []string
	// Status has one entry for each list that was read.
	Status []Status
	// LeftOut names the lists that were not read: those without their key in a dry run, and those that are not
	// required and failed. The caller says so.
	LeftOut []LeftOut
}

// AllowedHosts are the hosts of every address in lists, sorted. They are the hosts the client may reach.
func AllowedHosts(lists []List) []string {
	set := map[string]struct{}{}
	for _, l := range lists {
		for _, raw := range []string{l.URL, l.ManifestURL} {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				set[strings.ToLower(u.Hostname())] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// Fetch reads every list of policy/feeds.json except the resolver. It is FetchLists without a dry run, and it refuses to
// leave a list out, because it has no way to say which: a list that is not required and fails is an error here.
func Fetch(ctx context.Context, c *safehttp.Client, lists []List, getenv func(string) string) (domains, urls []string, status []Status, err error) {
	res, err := FetchLists(ctx, c, lists, getenv, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(res.LeftOut) > 0 {
		return nil, nil, nil, &ListError{List: res.LeftOut[0].Name, Err: res.LeftOut[0].err}
	}
	return res.Domains, res.URLs, res.Status, nil
}

// FetchLists reads every list except the resolver, one after the other, and gives all the lines of each in the order of
// the policy. A required list that fails stops it, and so does one that has fewer valid entries than its min_entries:
// an empty or broken answer must never pass for a list with nothing on it.
//
// With dryRun, and only then, a list that needs a key and has none is left out and replaced by one line that names no
// real host (dry-run.invalid), and it is not in the status. The gate refuses an empty list, and the manifest must not
// claim a list was read when it was not.
//
// No error holds an address, a header or a body.
func FetchLists(ctx context.Context, c *safehttp.Client, lists []List, getenv func(string) string, dryRun bool) (Result, error) {
	if err := checkLists(lists); err != nil {
		return Result{}, err
	}
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	var res Result
	for _, l := range lists {
		if l.Kind == kindDNS {
			continue
		}
		if err := ctx.Err(); err != nil {
			return Result{}, &ListError{List: l.Name, Err: err}
		}
		lines, entries, err := fetchList(ctx, c, l, getenv)
		switch {
		case err == nil:
			if l.Kind == kindDomains {
				res.Domains = append(res.Domains, lines...)
			} else {
				res.URLs = append(res.URLs, lines...)
			}
			res.Status = append(res.Status, Status{Name: l.Name, Entries: entries, FetchedAt: c.Now().UTC()})
		case ctx.Err() != nil:
			return Result{}, &ListError{List: l.Name, Err: err}
		case dryRun && errors.Is(err, ErrKeyNotSet):
			res.LeftOut = append(res.LeftOut, LeftOut{Name: l.Name, Reason: err.Error(), err: err})
			if l.Kind == kindDomains {
				res.Domains = append(res.Domains, dryRunDomain)
			} else {
				res.URLs = append(res.URLs, dryRunAddress)
			}
		case !l.Required:
			res.LeftOut = append(res.LeftOut, LeftOut{Name: l.Name, Reason: err.Error(), err: err})
		default:
			return Result{}, &ListError{List: l.Name, Err: err}
		}
	}
	return res, nil
}

// checkLists refuses a policy that would read nothing or read a list badly, before any request is made.
func checkLists(lists []List) error {
	names := map[string]bool{}
	fetchable := 0
	for _, l := range lists {
		bad := func(format string, args ...any) error {
			return &ListError{List: l.Name, Err: detail(ErrBadPolicy, format, args...)}
		}
		if l.Name == "" {
			return detail(ErrBadPolicy, "a list has no name")
		}
		if names[l.Name] {
			return bad("the name is used twice")
		}
		names[l.Name] = true
		switch l.Kind {
		case kindDNS:
			continue
		case kindDomains, kindURLs:
			fetchable++
		default:
			return bad("the kind is not domains, urls or dns")
		}
		switch {
		case (l.URL == "") == (l.ManifestURL == ""):
			return bad("it needs exactly one of url and manifest_url")
		case l.MinEntries <= 0:
			// With 0, an empty list is a good list, and every app is read as clean.
			return bad("min_entries is not set")
		case l.KeyEnv != "" && (!strings.Contains(l.URL, "{key}") || l.ManifestURL != ""):
			return bad("it has a key_env and no {key} in its url")
		case l.KeyEnv == "" && strings.Contains(l.URL, "{key}"):
			return bad("its url has {key} and there is no key_env")
		}
	}
	if fetchable == 0 {
		return detail(ErrBadPolicy, "there is no list to read")
	}
	return nil
}

// fetchList reads one list, in all its parts. It gives the lines to pass on and the number of different valid entries.
func fetchList(ctx context.Context, c *safehttp.Client, l List, getenv func(string) string) ([]string, int, error) {
	var files []string
	var limit int64 = maxDomainFile
	if l.Kind == kindURLs {
		limit = maxURLFile
	}
	if l.ManifestURL != "" {
		parts, err := manifestParts(ctx, c, l.ManifestURL)
		if err != nil {
			return nil, 0, err
		}
		files = parts
	} else {
		address := l.URL
		if l.KeyEnv != "" {
			key := strings.TrimSpace(getenv(l.KeyEnv))
			if key == "" {
				return nil, 0, &notSetError{env: l.KeyEnv}
			}
			address = strings.Replace(address, "{key}", url.PathEscape(key), 1)
		}
		files = []string{address}
	}

	var lines []string
	seen := map[string]struct{}{}
	for i, address := range files {
		reply, err := c.Get(ctx, address, nil, limit)
		if err != nil {
			return nil, 0, err
		}
		var got []string
		var valid int
		if l.Kind == kindDomains {
			got, valid = readDomains(reply.Body, seen)
		} else {
			got, valid, err = readAddresses(reply.Body, seen)
			if err != nil {
				return nil, 0, err
			}
		}
		if valid == 0 && len(files) > 1 {
			// The parts add up to min_entries even when one is missing, and then half a list would pass.
			return nil, 0, detail(ErrTooFew, "part %d of %d has no valid entry", i+1, len(files))
		}
		lines = append(lines, got...)
	}
	if len(seen) < l.MinEntries {
		return nil, 0, detail(ErrTooFew, "%d valid entries, at least %d are needed", len(seen), l.MinEntries)
	}
	return lines, len(seen), nil
}

// notSetError says which variable is empty, which is the only thing about the key that may be said.
type notSetError struct{ env string }

func (e *notSetError) Error() string        { return e.env + " is not set" }
func (e *notSetError) Is(target error) bool { return target == ErrKeyNotSet }

// manifestParts reads the file that names the parts of a split list and gives the address of each, once. The parts are
// in the folder of the manifest, and a name that is anything but a plain file name is an error: it comes from a stranger.
func manifestParts(ctx context.Context, c *safehttp.Client, manifest string) ([]string, error) {
	base, err := url.Parse(manifest)
	if err != nil {
		return nil, detail(ErrBadPolicy, "manifest_url can not be read")
	}
	reply, err := c.Get(ctx, manifest, nil, maxManifest)
	if err != nil {
		return nil, err
	}
	var parts []string
	seen := map[string]bool{}
	for _, line := range strings.Split(toText(reply.Body), "\n") {
		name := strings.TrimSpace(line)
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		if !plainFileName(name) {
			return nil, detail(ErrBadManifest, "a part is not a plain file name")
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		if len(seen) > maxParts {
			return nil, detail(ErrBadManifest, "more than %d parts", maxParts)
		}
		parts = append(parts, base.ResolveReference(&url.URL{Path: name}).String())
	}
	if len(parts) == 0 {
		return nil, detail(ErrBadManifest, "no part is named")
	}
	return parts, nil
}

func plainFileName(s string) bool {
	if s == "" || len(s) > 128 || s[0] == '.' || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// toText makes a body fit to be written to a file that the gate reads as text: a byte that is not UTF-8 would make it
// refuse the whole file, every day, until the list changes. A byte order mark at the start is taken off.
func toText(b []byte) string {
	return strings.TrimPrefix(strings.ToValidUTF8(string(b), "\uFFFD"), "\uFEFF")
}

// readDomains takes every line of a domain list except comments and empty lines, trimmed. seen collects the valid host
// names, in lower case and without a trailing dot, so a name that is listed twice counts once. valid is how many lines
// of this body were valid.
func readDomains(body []byte, seen map[string]struct{}) (lines []string, valid int) {
	for _, line := range strings.Split(toText(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
		if validHost(line) {
			valid++
			seen[strings.TrimSuffix(strings.ToLower(line), ".")] = struct{}{}
		}
	}
	return lines, valid
}

// readAddresses takes the addresses out of the csv of URLhaus, which may be in a zip. Which of the two it is, the bytes
// say. The column is the one called url in the header, which is the last comment (# id,dateadded,url,...) or the first
// line. The file is read as a stream, one line at a time, and rows are read one at a time, so a broken row costs one row.
// The lines are those of the url column, all of them: the gate looks only at host and path, and `ftp` and offline rows
// go on too. Only http and https addresses are counted as valid.
func readAddresses(body []byte, seen map[string]struct{}) (lines []string, valid int, err error) {
	var src io.Reader = bytes.NewReader(body)
	if bytes.HasPrefix(body, zipMagic) {
		rc, err := openZip(body)
		if err != nil {
			return nil, 0, err
		}
		defer rc.Close()
		src = rc
	}
	br := bufio.NewReaderSize(src, 64<<10)
	col := -1
	for n := 0; ; n++ {
		raw, rerr := br.ReadString('\n')
		if rerr != nil && rerr != io.EOF {
			return nil, 0, detail(ErrNotAList, "the file can not be read to its end")
		}
		line := strings.TrimSpace(strings.ToValidUTF8(raw, "\uFFFD"))
		if n == 0 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		switch {
		case line == "":
		case col < 0:
			if fields := splitCSV(strings.TrimSpace(strings.TrimLeft(line, "#"))); len(fields) >= 2 && allNames(fields) {
				col = slices.IndexFunc(fields, func(f string) bool { return strings.EqualFold(f, "url") })
				if col >= 0 {
					break
				}
			}
			if !strings.HasPrefix(line, "#") {
				return nil, 0, detail(ErrNotAList, "there is no header with a url column before the first row")
			}
		case strings.HasPrefix(line, "#"):
		default:
			fields := splitCSV(line)
			if col >= len(fields) {
				break
			}
			address := strings.TrimSpace(fields[col])
			if address == "" || strings.ContainsAny(address, "\r\n") {
				break
			}
			lines = append(lines, address)
			if validAddress(address) {
				valid++
				seen[address] = struct{}{}
			}
		}
		if rerr == io.EOF {
			break
		}
	}
	if col < 0 {
		return nil, 0, detail(ErrNotAList, "there is no header with a url column")
	}
	return lines, valid, nil
}

// allNames says whether every field looks like the name of a column and not like a sentence of a comment.
func allNames(fields []string) bool {
	for _, f := range fields {
		if f == "" || len(f) > 40 {
			return false
		}
		for i := 0; i < len(f); i++ {
			c := f[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

// splitCSV splits one line of a csv into its fields. A field may be in quotes, with "" for a quote inside. A quote that
// is never closed takes the rest of the line. Fields are trimmed of spaces outside the quotes.
func splitCSV(line string) []string {
	var fields []string
	for {
		line = strings.TrimLeft(line, " \t")
		if strings.HasPrefix(line, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(line); i++ {
				if line[i] == '"' {
					if i+1 < len(line) && line[i+1] == '"' {
						b.WriteByte('"')
						i++
						continue
					}
					break
				}
				b.WriteByte(line[i])
			}
			fields = append(fields, b.String())
			rest := line[min(i+1, len(line)):]
			j := strings.IndexByte(rest, ',')
			if j < 0 {
				return fields
			}
			line = rest[j+1:]
			continue
		}
		field, rest, more := strings.Cut(line, ",")
		fields = append(fields, strings.TrimSpace(field))
		if !more {
			return fields
		}
		line = rest
	}
}

var zipMagic = []byte("PK\x03\x04")

// openZip opens the one file inside a zip. A zip holds exactly one file, and it claims to unpack to at most maxUnpacked
// bytes. The caller reads it as a stream. The reader of archive/zip stops at the size that the header claims, and fails
// when the file has more or less than that, so a header that lies is an error and not a way round the limit.
func openZip(body []byte) (io.ReadCloser, error) {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, detail(ErrNotAList, "the zip file can not be read")
	}
	var file *zip.File
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if file != nil {
			return nil, detail(ErrNotAList, "the zip file holds more than one file")
		}
		file = f
	}
	if file == nil {
		return nil, detail(ErrNotAList, "the zip file holds no file")
	}
	if file.UncompressedSize64 > uint64(maxUnpacked) {
		return nil, detail(ErrNotAList, "the zip file unpacks to more than %d MB", maxUnpacked>>20)
	}
	rc, err := file.Open()
	if err != nil {
		return nil, detail(ErrNotAList, "the zip file can not be read")
	}
	return rc, nil
}
