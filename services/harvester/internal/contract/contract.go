// Package contract checks catalog files against the shared schema in schema/app.schema.json.
package contract

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// maxLine is above the largest entry the schema allows, even with every character escaped, so a longer line is a
// broken file. TestLargestEntryFits guards this.
const maxLine = 1 << 20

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
func (c *Checker) Catalog(r io.Reader) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, maxLine)
	n, last := 0, ""
	for sc.Scan() {
		n++
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(sc.Bytes()))
		if err != nil {
			return n, fmt.Errorf("line %d: %w", n, err)
		}
		if err := c.entry.Validate(v); err != nil {
			return n, fmt.Errorf("line %d: %w", n, err)
		}
		var e struct{ ID, Key string }
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return n, fmt.Errorf("line %d: %w", n, err)
		}
		if want := ID(e.Key); e.ID != want {
			return n, fmt.Errorf("line %d: id %s does not match its key, want %s", n, e.ID, want)
		}
		if e.ID <= last {
			return n, fmt.Errorf("line %d: id %s is a duplicate or out of order", n, e.ID)
		}
		last = e.ID
	}
	return n, sc.Err()
}

// ID derives the public id of an entry from its key.
func ID(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}
