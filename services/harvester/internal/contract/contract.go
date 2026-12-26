// Package contract checks catalog files against the shared schema in schema/app.schema.json.
package contract

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// MaxLine is above the largest entry the schema allows, even with every character escaped, so a longer line is a
// broken file. TestLargestEntryFits guards this.
const MaxLine = 1 << 20

// Checker validates catalog entries.
type Checker struct {
	entry *jsonschema.Schema
}

// New loads the entry schema from path.
func New(path string) (*Checker, error) {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	s, err := c.Compile(path)
	if err != nil {
		return nil, fmt.Errorf("load schema: %w", err)
	}
	return &Checker{entry: s}, nil
}

// Catalog reads one JSON entry per line and returns how many it read. It fails on the first entry that breaks the
// schema, whose id is not derived from its key, or that is out of id order. Strict order also rules out duplicates.
//
// Entries are text from strangers and the logs of the daily job are public, so no error quotes an entry. An error says
// the line, the id of the entry once it is known to be a well-formed id, the field and the rule it broke.
func (c *Checker) Catalog(r io.Reader) (int, error) {
	return c.Each(r, nil)
}

// Each does what Catalog does and hands every entry that passed to fn, with its line number, its id and its line
// without the line break. The line is only valid until fn returns. The first error from fn stops the reading and is
// returned as it is.
func (c *Checker) Each(r io.Reader, fn func(n int, id string, line []byte) error) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, MaxLine)
	n, last := 0, ""
	for sc.Scan() {
		n++
		line := sc.Bytes()
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(line))
		if err != nil {
			return n, fmt.Errorf("line %d: not valid JSON", n)
		}
		if err := c.entry.Validate(v); err != nil {
			return n, fmt.Errorf("line %d%s: %s", n, idNote(line), Describe(err))
		}
		var e struct{ ID, Key string }
		if err := json.Unmarshal(line, &e); err != nil {
			return n, fmt.Errorf("line %d: not valid JSON", n)
		}
		if want := ID(e.Key); e.ID != want {
			return n, fmt.Errorf("line %d (id %s): id does not match its key, want %s", n, e.ID, want)
		}
		if e.ID <= last {
			return n, fmt.Errorf("line %d (id %s): id is a duplicate or out of order", n, e.ID)
		}
		last = e.ID
		if fn != nil {
			if err := fn(n, e.ID, line); err != nil {
				return n, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return n, fmt.Errorf("line %d: longer than %d bytes", n+1, MaxLine)
		}
		return n, fmt.Errorf("line %d: %w", n+1, err)
	}
	return n, nil
}

var wellFormedID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// idNote returns " (id X)" for the entry on this line if it has a well-formed id, and nothing otherwise, so that
// error messages never repeat what a stranger wrote in that field.
func idNote(line []byte) string {
	var e struct{ ID string }
	if json.Unmarshal(line, &e) == nil && wellFormedID.MatchString(e.ID) {
		return " (id " + e.ID + ")"
	}
	return ""
}

// Describe names the field and the rule of the first failure of a schema check and never the value, which the schema
// package quotes.
func Describe(err error) string {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return "does not match the schema"
	}
	for len(ve.Causes) > 0 {
		ve = ve.Causes[0]
	}
	field := "/" + strings.Join(safeNames(ve.InstanceLocation), "/")
	rule := "the schema"
	if path := ve.ErrorKind.KeywordPath(); len(path) > 0 {
		rule = path[len(path)-1]
	}
	switch k := ve.ErrorKind.(type) {
	case *kind.Required:
		return fmt.Sprintf("%s is missing %s", field, strings.Join(k.Missing, ", "))
	case *kind.AdditionalProperties:
		return fmt.Sprintf("%s has a field the schema does not know", field)
	}
	return fmt.Sprintf("%s breaks %q", field, rule)
}

var fieldName = regexp.MustCompile(`^[a-z_]{1,20}$|^[0-9]{1,5}$`)

// safeNames keeps the names of fields the schema defines. Anything else may have been written by a stranger.
func safeNames(loc []string) []string {
	out := make([]string, len(loc))
	for i, s := range loc {
		if fieldName.MatchString(s) {
			out[i] = s
		} else {
			out[i] = "?"
		}
	}
	return out
}

// ID derives the public id of an entry from its key.
func ID(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}
