package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../../../../"

const feeds = `[
 {"name":"cert-pl","entries":60000,"fetched_at":"2026-12-26T02:00:00Z"},
 {"name":"phishing-database","entries":200000,"fetched_at":"2026-12-26T02:00:10Z"},
 {"name":"urlhaus","entries":25000,"fetched_at":"2026-12-26T02:00:20Z"}
]`

func folders(t *testing.T, feedsJSON string) (work, dist string) {
	t.Helper()
	work, dist = t.TempDir(), t.TempDir()
	sample, err := os.ReadFile(root + "fixtures/catalog.sample.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		filepath.Join(work, "feeds.json"):      []byte(feedsJSON),
		filepath.Join(dist, "catalog.ndjson"):  sample,
		filepath.Join(dist, "delisted.ndjson"): nil,
	} {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return work, dist
}

func TestSnapshotThenVerify(t *testing.T) {
	work, dist := folders(t, feeds)
	var out bytes.Buffer
	sha := strings.Repeat("0123456789", 4)
	if err := run([]string{"snapshot", "-work", work, "-dir", dist, "-commit", sha, "-now", "2026-12-26T03:00:00Z"}, &out); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"verify", "-schemas", root + "schema", "-feeds", root + "policy/feeds.json", dist}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "38 entries") {
		t.Errorf("output: %q", out.String())
	}
	// Without the third list the policy refuses the snapshot, and a laptop run without the policy accepts it.
	short := feeds[:strings.Index(feeds, `,
 {"name":"urlhaus"`)] + "]"
	work, dist = folders(t, short)
	if err := run([]string{"snapshot", "-work", work, "-dir", dist, "-commit", sha}, &out); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-schemas", root + "schema", dist}, &out); err != nil {
		t.Errorf("a laptop run was refused: %v", err)
	}
	err := run([]string{"verify", "-schemas", root + "schema", "-feeds", root + "policy/feeds.json", dist}, &out)
	if err == nil || !strings.Contains(err.Error(), "urlhaus") {
		t.Errorf("a snapshot without URLhaus got through: %v", err)
	}
}

func TestSnapshotRefusesBadInput(t *testing.T) {
	good := strings.Repeat("a", 40)
	for name, c := range map[string]struct {
		feeds string
		args  []string
	}{
		"a commit that is no SHA": {feeds, []string{"-commit", "main"}},
		"no commit":               {feeds, nil},
		"feeds that are no list":  {`{"SECRETWORDS":1}`, []string{"-commit", good}},
		"feeds with a new field":  {`[{"name":"cert-pl","entries":1,"fetched_at":"2026-12-26T02:00:00Z","x":1}]`, []string{"-commit", good}},
		"two lists in one file":   {feeds + feeds, []string{"-commit", good}},
		"a date that is no date":  {feeds, []string{"-commit", good, "-now", "yesterday"}},
		"a file as an argument":   {feeds, []string{"-commit", good, "extra"}},
	} {
		t.Run(name, func(t *testing.T) {
			work, dist := folders(t, c.feeds)
			err := run(append([]string{"snapshot", "-work", work, "-dir", dist}, c.args...), &bytes.Buffer{})
			if err == nil {
				t.Fatal("built")
			}
			if strings.Contains(err.Error(), "SECRETWORDS") {
				t.Errorf("the error quotes the file: %v", err)
			}
			if _, statErr := os.Stat(filepath.Join(dist, "catalog.sqlite")); statErr == nil {
				t.Error("a database was left behind")
			}
		})
	}
}

func TestUnknownCommand(t *testing.T) {
	for _, args := range [][]string{nil, {"collect"}, {"snapshot", "-nothing"}, {"verify"}, {"check"}} {
		if err := run(args, &bytes.Buffer{}); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

func TestCheckStillWorks(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"check", "-schema", root + "schema/app.schema.json", root + "fixtures/catalog.sample.ndjson"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "38 entries match the contract") {
		t.Errorf("output: %q", out.String())
	}
}
