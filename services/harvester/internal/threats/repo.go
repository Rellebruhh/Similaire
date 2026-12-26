package threats

import (
	"strings"
)

// RepoKey is the key of the GitHub repo that a link names, written the way the gate writes it (github_key in link.rs):
// github.com/owner/repo, in lower case, without a .git at the end and whatever follows the first two parts of the path
// left off. It says false when the link is not read by CleanLink, is not on github.com (www. does not count; gist.github.com
// is another host), or has no owner and repo that GitHub can be asked for: an owner of letters, digits and hyphens that
// does not start with a hyphen, a repo of letters, digits, dots, underscores and hyphens.
//
// The gate reads a path before it takes the key: the dots of ./ and ../ are resolved, an escape of a letter, a digit or
// - . _ ~ is decoded, other escapes are written in capitals and a double slash is one. The key is made from that, so
// github.com/Owner/Re%70o/tree/main/../docs and github.com/owner/repo are one repo. fixtures/links.json holds the cases
// and the gate's own test reads the file too.
//
// A key with anything else in it (an escape that is left, a letter that is not ASCII) is not a repo that can be asked for,
// so it is false here, and nothing depends on how the gate writes the rest.
func RepoKey(raw string) (string, bool) {
	link, host, ok := CleanLink(raw)
	if !ok || host != "github.com" {
		return "", false
	}
	path := link[len("https://"):]
	path = path[strings.IndexByte(path, '/'):]
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	segments := normalizeSegments(resolveDots(path))
	if len(segments) < 2 {
		return "", false
	}
	owner := strings.ToLower(segments[0])
	repo := strings.TrimSuffix(strings.ToLower(segments[1]), ".git")
	key := "github.com/" + owner + "/" + repo
	if owner == "" || repo == "" || !AskableKey(key) {
		return "", false
	}
	return key, true
}

// AskableKey says whether GitHub can be asked about a key: github.com/owner/repo in lower case, an owner of letters,
// digits and hyphens that does not start with a hyphen (at most 39), a repo of letters, digits, dots, underscores and
// hyphens (at most 100) that is not . or ..
func AskableKey(key string) bool {
	rest, ok := strings.CutPrefix(key, "github.com/")
	if !ok {
		return false
	}
	owner, repo, ok := strings.Cut(rest, "/")
	if !ok || owner == "" || len(owner) > 39 || owner[0] == '-' || repo == "" || len(repo) > 100 || repo == "." || repo == ".." {
		return false
	}
	for _, r := range owner {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	for _, r := range repo {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return true
}

// dotKind says whether a segment of a path is a single dot, a double dot or neither, the way the URL standard reads them:
// an escaped dot (%2e, in any capitals) is a dot too.
func dotKind(segment string) int {
	switch strings.ToLower(segment) {
	case ".", "%2e":
		return 1
	case "..", ".%2e", "%2e.", "%2e%2e":
		return 2
	}
	return 0
}

// resolveDots removes the segments . and .. of a path that starts with a slash, as a URL does before the path is used.
func resolveDots(path string) []string {
	var out []string
	parts := strings.Split(path[1:], "/")
	for i, p := range parts {
		last := i == len(parts)-1
		switch dotKind(p) {
		case 1:
			if last {
				out = append(out, "")
			}
		case 2:
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, p)
		}
	}
	return out
}

// normalizeSegments writes the escapes of segments the way normalize_path of the gate does, and drops the empty ones (a
// double slash is one, and the gate only looks at the parts that are there).
func normalizeSegments(segments []string) []string {
	out := make([]string, 0, len(segments))
	for _, s := range segments {
		if s = normalizeEscapes(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func normalizeEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			v := unhex(s[i+1])<<4 | unhex(s[i+2])
			c := rune(v)
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
				b.WriteRune(c)
			} else {
				b.WriteString("%" + strings.ToUpper(s[i+1:i+3]))
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	}
	return int(c-'A') + 10
}
