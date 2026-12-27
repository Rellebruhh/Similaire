package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The two programs meet here: collect writes a work folder against made-up servers and the real gate reads it. The
// gate is built by `make test` and by the job go-harvester of the workflow, which set SIMILAIRE_GATE to its path.
func gatePath(t *testing.T) string {
	t.Helper()
	path := os.Getenv("SIMILAIRE_GATE")
	if path == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("SIMILAIRE_GATE is not set, and the gate is what this test is for")
		}
		t.Skip("SIMILAIRE_GATE is not set: build the gate (cargo build --release --locked in services/engine) and point it to the file")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

type gateRun struct {
	code   int
	output string
	out    string
}

func runGate(t *testing.T, policy, work string, extra ...string) gateRun {
	t.Helper()
	out := t.TempDir()
	args := append([]string{"--policy", policy, "--work", work, "--out", out, "--now", "2026-12-25T00:00:00Z"}, extra...)
	cmd := exec.Command(gatePath(t), args...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return gateRun{code: code, output: buf.String(), out: out}
}

func (g gateRun) catalog(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(g.out, "catalog.ndjson"))
	if err != nil {
		t.Fatal(err, g.output)
	}
	return string(b)
}

// nextDay is a work folder for the day after: what the gate published yesterday, and its waiting list.
func (g gateRun) nextDay(t *testing.T, yesterday string) string {
	t.Helper()
	work := t.TempDir()
	for from, to := range map[string]string{
		filepath.Join(g.out, "catalog.ndjson"):              "previous/catalog.ndjson",
		filepath.Join(g.out, "delisted.ndjson"):             "previous/delisted.ndjson",
		filepath.Join(yesterday, "state", "waiting.ndjson"): "state/waiting.ndjson",
	} {
		b, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(work, to), string(b))
	}
	return work
}

func TestTheGateReadsWhatCollectWrites(t *testing.T) {
	gatePath(t)
	w := goodWorld(t)
	policy := basic(t)
	o := w.run(policy, t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	g := runGate(t, policy, o.work, "--bootstrap")
	if g.code != 0 {
		t.Fatalf("the gate stopped with %d:\n%s", g.code, g.output)
	}
	if !strings.Contains(g.catalog(t), "alpha.example") {
		t.Errorf("the catalog:\n%s", g.catalog(t))
	}
	// The catalog that the gate wrote matches the contract.
	var out bytes.Buffer
	if err := run([]string{"check", "-schema", rootDir + "schema/app.schema.json", filepath.Join(g.out, "catalog.ndjson")}, &out); err != nil {
		t.Errorf("check: %v", err)
	}
}

// -dry-run still has to give the gate something to read: without URLhaus the list would be empty and the gate refuses that.
func TestTheGateAcceptsADryRunFolder(t *testing.T) {
	gatePath(t)
	w := goodWorld(t)
	policy := basic(t)
	o := w.run(policy, t.TempDir(), map[string]string{"GITHUB_TOKEN": testToken}, "-dry-run")
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	if g := runGate(t, policy, o.work, "--bootstrap"); g.code != 0 {
		t.Fatalf("the gate stopped with %d:\n%s", g.code, g.output)
	}
}

// One odd candidate must not make the gate refuse everything: whatever a source says, the folder is accepted.
func TestTheGateAcceptsAFolderFullOfOddValues(t *testing.T) {
	gatePath(t)
	w := newWorld(t)
	long := strings.Repeat("x", 100000)
	w.brew = []map[string]any{
		cask("alpha", "Alpha", "https://alpha.example/"),
		cask("nul", "Nul\x00Name \u202e\u200b \x1b[31m", "https://nul.example/\x00"),
		cask("long", long, "https://long.example/"+long),
		cask("tab", "Tab", "https://tab.example/\t"),
		cask("idn", "Idn", "https://\u00fcber.example/"),
		cask("ip", "Ip", "https://127.0.0.1/"),
		cask("port", "Port", "https://port.example:8443/"),
		cask("login", "Login", "https://a:b@login.example/"),
		cask("@weird", "Weird", "https://weird.example/"),
		cask("a b/c", "Slash", "https://slash.example/"),
	}
	hn := []map[string]any{
		hnPost("1", "Dates", "https://dates.example/"),
		hnPost("2", "Huge points", "https://huge.example/"),
		hnPost("3", "Repo", "https://github.com/O/R.git/../x?y=1"),
		hnPost("4", long, "https://github.com/"+long+"/x"),
	}
	hn[0]["created_at_i"] = int64(-99999999999)
	hn[1]["points"] = int64(9007199254740993)
	hn[2]["created_at_i"] = int64(99999999999)
	w.hn = hn
	w.repos["o/x"] = repoRecord("o/x")
	policy := basic(t)
	o := w.run(policy, t.TempDir(), nil)
	if o.err != nil {
		t.Fatal(o.err, o.out)
	}
	g := runGate(t, policy, o.work, "--bootstrap")
	if g.code != 0 {
		t.Fatalf("the gate stopped with %d:\n%s", g.code, g.output)
	}
}

// A source that fails today must not make its apps leave: the gate sees it in skipped.json and keeps what it had.
func TestAFailedSourceKeepsItsAppsInTheGate(t *testing.T) {
	gatePath(t)
	policy := basic(t)
	w := goodWorld(t)
	day1 := w.run(policy, t.TempDir(), nil)
	if day1.err != nil {
		t.Fatal(day1.err, day1.out)
	}
	g1 := runGate(t, policy, day1.work, "--bootstrap")
	if g1.code != 0 || !strings.Contains(g1.catalog(t), "alpha.example") {
		t.Fatalf("day one: %d\n%s\n%s", g1.code, g1.output, g1.catalog(t))
	}

	work := g1.nextDay(t, day1.work)
	w2 := goodWorld(t)
	w2.brew = nil // Homebrew is down today
	day2 := w2.run(policy, work, nil)
	if day2.err != nil {
		t.Fatal(day2.err, day2.out)
	}
	if !strings.Contains(day2.file(t, "skipped.json"), "homebrew") {
		t.Fatal("homebrew was not skipped")
	}
	g2 := runGate(t, policy, day2.work)
	if g2.code != 0 {
		t.Fatalf("day two: %d\n%s", g2.code, g2.output)
	}
	if !strings.Contains(g2.catalog(t), "alpha.example") {
		t.Errorf("the app of the failed source is gone:\n%s", g2.catalog(t))
	}
}

// An organization can hide its public repos from programs like ours. One such repo must not stop the day: its app is
// left out while GitHub hides it, nobody else's is, and it comes back by itself.
func TestARepoThatGitHubHidesLeavesAndComesBack(t *testing.T) {
	gatePath(t)
	policy := basic(t)
	const hidden = "github.com/owner03/repo"
	var work string
	for day, refused := range []bool{false, true, false} {
		w := newWorld(t)
		w.brew = []map[string]any{cask("alpha", "Alpha", "https://alpha.example/")}
		w.hn = hnManyRepos(20)
		for i := range 20 {
			w.repos[fmt.Sprintf("owner%02d/repo", i)] = repoRecord(fmt.Sprintf("owner%02d/repo", i))
		}
		if refused {
			w.repoErr["owner03/repo"] = "FORBIDDEN"
		}
		args := []string{}
		if day == 0 {
			work, args = t.TempDir(), []string{"--bootstrap"}
		}
		o := w.run(policy, work, nil)
		if o.err != nil {
			t.Fatalf("day %d: %v\n%s", day+1, o.err, o.out)
		}
		g := runGate(t, policy, work, args...)
		if g.code != 0 {
			t.Fatalf("day %d: the gate stopped with %d:\n%s", day+1, g.code, g.output)
		}
		if listed := strings.Contains(g.catalog(t), hidden); listed == refused {
			t.Errorf("day %d: listed is %v while GitHub hiding it is %v", day+1, listed, refused)
		}
		if n := strings.Count(g.catalog(t), "\n"); (refused && n != 20) || (!refused && n != 21) {
			t.Errorf("day %d: %d apps in the catalog", day+1, n)
		}
		if b, err := os.ReadFile(filepath.Join(g.out, "delisted.ndjson")); err != nil || strings.Contains(string(b), hidden) {
			t.Errorf("day %d: the app was taken down for good: %v\n%s", day+1, err, b)
		}
		work = g.nextDay(t, work)
	}
}
