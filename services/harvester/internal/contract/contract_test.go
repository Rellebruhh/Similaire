package contract

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const root = "../../../../"

func checker(t *testing.T) *Checker {
	t.Helper()
	c, err := New(root + "schema/app.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sampleLines(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(root + "fixtures/catalog.sample.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func TestSampleCatalogPasses(t *testing.T) {
	lines := sampleLines(t)
	n, err := checker(t).Catalog(strings.NewReader(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	if n != len(lines) || n < 20 {
		t.Fatalf("checked %d entries, file has %d", n, len(lines))
	}
}

func TestSampleUsesKnownCategories(t *testing.T) {
	raw, err := os.ReadFile(root + "policy/categories.json")
	if err != nil {
		t.Fatal(err)
	}
	var cats []struct{ Slug string }
	if err := json.Unmarshal(raw, &cats); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{"uncategorized": true}
	for _, c := range cats {
		known[c.Slug] = true
	}
	for _, line := range sampleLines(t) {
		var e struct {
			Key        string
			Categories []string
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		for _, c := range e.Categories {
			if !known[c] {
				t.Errorf("%s: unknown category %q", e.Key, c)
			}
		}
	}
}

func TestCatalogRejects(t *testing.T) {
	c, line := checker(t), sampleLines(t)[0]
	edit := func(field string, value any) string {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		e[field] = value
		out, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	cases := map[string]string{
		"markup in name":         edit("name", "<img src=x onerror=alert(1)>"),
		"hidden characters":      edit("tagline", "notes‮exe.app"),
		"line break in tagline":  edit("tagline", "one\ntwo"),
		"script link":            edit("url", "javascript:alert(1)"),
		"unencrypted link":       edit("url", "http://example.com"),
		"name too long":          edit("name", strings.Repeat("a", 81)),
		"unknown field":          edit("safe", true),
		"impossible date":        edit("checked_at", "2026-13-45T00:00:00Z"),
		"id from another key":    edit("id", "0000000000000000"),
		"same entry twice":       line + "\n" + line,
		"line that is not JSON":  "not json",
		"line far over the size": `{"name":"` + strings.Repeat("a", maxLine) + `"}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := c.Catalog(strings.NewReader(in)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
