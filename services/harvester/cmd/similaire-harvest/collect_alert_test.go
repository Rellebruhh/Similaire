package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A person has to hear when a store goes quiet (final review, Important 3). collect keeps when every source was last read
// in full, and says so in skipped.json, so that the run can turn red when a source has been skipped for days.

const (
	runDay   = "2026-12-25T00:00:00Z" // what the clock of the tests says
	lastRead = "state/last_read.json"
)

type skippedLine struct {
	Source string  `json:"source"`
	Reason string  `json:"reason"`
	Since  *string `json:"since"`
}

func skippedOf(t *testing.T, o outcome) map[string]skippedLine {
	t.Helper()
	var list []skippedLine
	readJSON(t, filepath.Join(o.work, "skipped.json"), &list)
	out := map[string]skippedLine{}
	for _, s := range list {
		out[s.Source] = s
	}
	return out
}

func lastReadOf(t *testing.T, work string) map[string]string {
	t.Helper()
	var m map[string]string
	readJSON(t, filepath.Join(work, lastRead), &m)
	return m
}

func TestCollectKeepsWhenEverySourceWasLastRead(t *testing.T) {
	w := goodWorld(t)
	work := t.TempDir()
	o := w.run(basic(t), work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	// The sources that answered, by name, whole seconds, one line; the one that was skipped (github) is not there.
	want := `{"hackernews":"` + runDay + `","homebrew":"` + runDay + `"}` + "\n"
	if got := o.file(t, lastRead); got != want {
		t.Errorf("last_read.json:\n%s\nwant:\n%s", got, want)
	}
	// A source that is skipped has no earlier reading to name: since is there, and null.
	gh, ok := skippedOf(t, o)["github"]
	if !ok || gh.Since != nil {
		t.Errorf("github: %+v", gh)
	}
	if b := o.file(t, "skipped.json"); !strings.Contains(b, `"since":null`) {
		t.Errorf("skipped.json: %s", b)
	}
}

func TestASkippedSourceNamesItsLastFullReading(t *testing.T) {
	w := goodWorld(t)
	w.brew = nil // Homebrew answers 500
	work := t.TempDir()
	writeFile(t, filepath.Join(work, lastRead), `{"hackernews":"2026-12-24T00:00:00Z","homebrew":"2026-12-20T05:06:07Z","retired-source":"2026-12-01T00:00:00Z"}`+"\n")
	o := w.run(basic(t), work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	hb := skippedOf(t, o)["homebrew"]
	if hb.Since == nil || *hb.Since != "2026-12-20T05:06:07Z" {
		t.Errorf("homebrew: %+v", hb)
	}
	// A source that answered today moves to today, one that was skipped keeps its day, and one that is not in the policy
	// any more is dropped.
	got := lastReadOf(t, work)
	if got["hackernews"] != runDay || got["homebrew"] != "2026-12-20T05:06:07Z" || len(got) != 2 {
		t.Errorf("last_read.json: %v", got)
	}
}

// A file that can not be read, or says nothing sensible, counts as empty.
func TestAnUnreadableLastReadFileCountsAsEmpty(t *testing.T) {
	for name, text := range map[string]string{
		"garbage":        "SECRETWORDS this is not json",
		"a list":         `["homebrew"]`,
		"bad time":       `{"homebrew":"yesterday"}`,
		"a time of ours": `{"homebrew":"2099-01-01T00:00:00Z"}`,
		"not a string":   `{"homebrew":5}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := goodWorld(t)
			w.brew = nil
			work := t.TempDir()
			writeFile(t, filepath.Join(work, lastRead), text)
			o := w.run(basic(t), work, nil)
			if o.err != nil {
				t.Fatal(o.err, o.out)
			}
			if hb := skippedOf(t, o)["homebrew"]; hb.Since != nil {
				t.Errorf("homebrew since %v", *hb.Since)
			}
			if strings.Contains(o.out, "SECRETWORDS") || strings.Contains(o.file(t, "skipped.json"), "SECRETWORDS") {
				t.Error("the content of the file is in the output")
			}
			if got := lastReadOf(t, work); got["hackernews"] != runDay {
				t.Errorf("the file was not made again: %v", got)
			}
		})
	}
}

// Like every other output, it is written only by a run that succeeds.
func TestAFailedRunDoesNotMoveTheLastReadFile(t *testing.T) {
	w := goodWorld(t)
	work := t.TempDir()
	before := `{"homebrew":"2026-12-20T00:00:00Z"}` + "\n"
	writeFile(t, filepath.Join(work, lastRead), before)
	w.repoErr["someone/beta"] = "FORBIDDEN" // the one repo of the last catalog... there is none, so all asked repos count
	o := w.run(basic(t), work, nil)
	if o.err == nil {
		t.Fatal("the run did not stop")
	}
	b, err := os.ReadFile(filepath.Join(work, lastRead))
	if err != nil || string(b) != before {
		t.Errorf("last_read.json: %v %q", err, b)
	}
	if _, err := os.Stat(filepath.Join(work, lastRead+".tmp")); err == nil {
		t.Error("a temporary file is left")
	}
}

// Sources that were not read today keep what they had.
func TestASourceThatWasNotDueKeepsItsLastReading(t *testing.T) {
	w := goodWorld(t)
	policy := policyDir(t, []string{"homebrew", "github", "hackernews"}, nil, func(sources []map[string]any) {
		for _, s := range sources {
			if s["name"] == "hackernews" {
				s["every_days"] = 7
			}
		}
	})
	work := t.TempDir()
	writeFile(t, filepath.Join(work, lastRead), `{"hackernews":"2026-12-19T00:00:00Z"}`+"\n")
	o := w.run(policy, work, nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	// 2026-12-25 is day 359 of the year, which 7 does not divide.
	got := lastReadOf(t, work)
	if got["hackernews"] != "2026-12-19T00:00:00Z" || got["homebrew"] != runDay {
		t.Errorf("last_read.json: %v", got)
	}
}

func TestLastReadFileIsPlainJSON(t *testing.T) {
	w := goodWorld(t)
	o := w.run(basic(t), t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(o.file(t, lastRead)), &m); err != nil {
		t.Fatal(err)
	}
}
