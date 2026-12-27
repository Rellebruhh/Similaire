package source

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

const mcpMeta = "io.modelcontextprotocol.registry/official"

func mcpEntry(server map[string]any, status string) map[string]any {
	return map[string]any{"server": server, "_meta": map[string]any{mcpMeta: map[string]any{
		"status": status, "publishedAt": "2026-01-02T03:04:05.5Z", "updatedAt": "2026-12-01T03:04:05Z"}}}
}

func mcpServe(entries ...any) http.HandlerFunc {
	if entries == nil {
		entries = []any{}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		pgJSON(w, map[string]any{"servers": entries, "metadata": map[string]any{"count": len(entries)}})
	}
}

func TestMCPSkipsDeletedServers(t *testing.T) {
	srv := func(name string) map[string]any {
		return map[string]any{"name": "org.test/" + name, "websiteUrl": "https://" + name + ".example/"}
	}
	missing := map[string]any{"server": srv("nometa")}
	got, st, err, _, _ := pgRun(t, readMCPRegistry, "mcp-registry", mcpServe(
		mcpEntry(srv("alive"), "active"), mcpEntry(srv("gone"), "deleted"), mcpEntry(srv("old"), "deprecated"), mcpEntry(srv("odd"), "ACTIVE"), missing,
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "alive" || st.Left[leftNotActive] != 4 {
		t.Errorf("got %v, left %v", pgNames(got), st.Left)
	}
}

func TestMCPFields(t *testing.T) {
	full := map[string]any{
		"name": "io.github.someone/tool-server", "title": "The Tool Server", "description": "Does tool things",
		"websiteUrl": "https://tool.example/", "repository": map[string]any{"url": "https://github.com/someone/tool-server", "source": "github"},
	}
	plain := map[string]any{"name": "ac.example/plain-server", "description": "Plain", "websiteUrl": "https://plain.example/docs"}
	codeberg := map[string]any{"name": "org.x/cb", "repository": map[string]any{"url": "https://codeberg.org/x/cb"}}
	elsewhere := map[string]any{"name": "org.x/else", "websiteUrl": "https://else.example/", "repository": map[string]any{"url": "https://git.example.org/x/else"}}
	got, _, err, _, _ := pgRun(t, readMCPRegistry, "mcp-registry", mcpServe(
		mcpEntry(full, "active"), mcpEntry(plain, "active"), mcpEntry(codeberg, "active"), mcpEntry(elsewhere, "active")))
	if err != nil {
		t.Fatal(err)
	}
	want := []Candidate{
		{
			Source: "mcp-registry", SourceURL: "https://registry.modelcontextprotocol.io/?search=io.github.someone%2Ftool-server", Name: "The Tool Server",
			Tagline: str("Does tool things"), URL: str("https://tool.example/"), RepoURL: str("https://github.com/someone/tool-server"),
			Topics: []string{"mcp-server"}, CreatedAt: at("2026-01-02T03:04:05Z"), LastActivityAt: at("2026-12-01T03:04:05Z"),
		},
		{
			Source: "mcp-registry", SourceURL: "https://registry.modelcontextprotocol.io/?search=ac.example%2Fplain-server", Name: "plain-server",
			Tagline: str("Plain"), URL: str("https://plain.example/docs"), Topics: []string{"mcp-server"},
			CreatedAt: at("2026-01-02T03:04:05Z"), LastActivityAt: at("2026-12-01T03:04:05Z"),
		},
	}
	if !reflect.DeepEqual(got[:2], want) {
		t.Errorf("\n got %+v\nwant %+v", got[:2], want)
	}
	if strOf(got[2].RepoURL) != "https://codeberg.org/x/cb" {
		t.Errorf("a repo on a code host of ruling 6 counts: %v", strOf(got[2].RepoURL))
	}
	if got[3].RepoURL != nil || strOf(got[3].URL) != "https://else.example/" {
		t.Errorf("a repo on another host is no repo_url: %+v", got[3])
	}
}

func TestMCPServersOfOneRepoStayApart(t *testing.T) {
	// No splitShared: all servers of one repo are one app, and the key is the repo's. They must not get a part.
	one := map[string]any{"name": "a.b/one", "repository": map[string]any{"url": "https://github.com/o/mono"}}
	two := map[string]any{"name": "a.b/two", "repository": map[string]any{"url": "https://github.com/o/mono"}}
	got, _, err, _, _ := pgRun(t, readMCPRegistry, "mcp-registry", mcpServe(mcpEntry(one, "active"), mcpEntry(two, "active")))
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v and %v", got, err)
	}
	for _, c := range got {
		if c.Part != "" {
			t.Errorf("%s has a part: %q", c.Name, c.Part)
		}
	}
}

func TestMCPNameAfterTheSlash(t *testing.T) {
	cases := map[string]string{"a.b/c": "c", "a.b/c/d": "d", "noslash": "noslash", "a.b/": "a.b/"}
	var entries []any
	var order []string
	for n := range cases {
		order = append(order, n)
	}
	// Go's maps have no order: sort before use so that the test is the same every time.
	for i := range order {
		for j := i + 1; j < len(order); j++ {
			if order[j] < order[i] {
				order[i], order[j] = order[j], order[i]
			}
		}
	}
	for _, n := range order {
		entries = append(entries, mcpEntry(map[string]any{"name": n, "websiteUrl": "https://x.example/" + n}, "active"))
	}
	got, _, err, _, _ := pgRun(t, readMCPRegistry, "mcp-registry", mcpServe(entries...))
	if err != nil {
		t.Fatal(err)
	}
	for i, n := range order {
		if got[i].Name != cases[n] {
			t.Errorf("%q gives %q, want %q", n, got[i].Name, cases[n])
		}
	}
}

func TestMCPLeavesOutServersWithoutNameOrLink(t *testing.T) {
	entries := []any{
		mcpEntry(map[string]any{"name": "a.b/ok", "websiteUrl": "https://ok.example/"}, "active"),
		mcpEntry(map[string]any{"name": "a.b/nolink"}, "active"),
		mcpEntry(map[string]any{"name": "", "websiteUrl": "https://x.example/"}, "active"),
	}
	for i := 0; i < 27; i++ {
		entries = append(entries, mcpEntry(map[string]any{"name": fmt.Sprintf("a.b/more%d", i), "websiteUrl": "https://more.example/"}, "active"))
	}
	got, st, err, _, _ := pgRun(t, readMCPRegistry, "mcp-registry", mcpServe(entries...))
	if err != nil || len(got) != 28 || st.Left[leftNoLink] != 1 || st.Left[leftNoName] != 1 {
		t.Errorf("got %v, %v, left %v", pgNames(got), err, st.Left)
	}
}

func TestMCPFollowsTheCursorAndEscapesIt(t *testing.T) {
	var cursors []string
	h := func(w http.ResponseWriter, r *http.Request) {
		cur := r.URL.Query().Get("cursor")
		cursors = append(cursors, cur)
		srv := map[string]any{"name": "a.b/s" + cur, "websiteUrl": "https://x.example/"}
		meta := map[string]any{}
		if cur == "" {
			meta["nextCursor"] = "ai.a1lane/a1lane:1.16.0&x=1 y"
		}
		pgJSON(w, map[string]any{"servers": []any{mcpEntry(srv, "active")}, "metadata": meta})
	}
	got, _, err, log, _ := pgRun(t, readMCPRegistry, "mcp-registry", h)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v and %v", got, err)
	}
	if !reflect.DeepEqual(cursors, []string{"", "ai.a1lane/a1lane:1.16.0&x=1 y"}) {
		t.Errorf("cursors %q", cursors)
	}
	u, _ := url.Parse("https://" + log.all()[0])
	q := u.Query()
	if u.Path != "/v0/servers" || q.Get("version") != "latest" || q.Get("limit") != "100" || q.Has("cursor") {
		t.Errorf("first request %s", u)
	}
}

func TestMCPRealCut(t *testing.T) {
	body := readFile(t, "mcp_page.json")
	got, _, err, _, _ := pgRun(t, readMCPRegistry, "mcp-registry", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") == "" {
			_, _ = w.Write(body)
			return
		}
		mcpServe()(w, r)
	})
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, got, testNow)
	// 12 servers; two of them have neither a repository nor a website, so they have no link.
	if len(got) != 10 {
		t.Fatalf("got %d, want 10", len(got))
	}
	by := byURL(got)
	c := by["https://registry.modelcontextprotocol.io/?search=academy.pokerayou%2Fcobblemon-data"]
	if c.Name != "Cobblemon data" || strOf(c.RepoURL) != "https://github.com/NYL3E/cobblemon-mcp" || strOf(c.URL) != "https://pokerayou.academy/en/cobblemon-mcp-server/" {
		t.Errorf("cobblemon: %+v", c)
	}
	if n := by["https://registry.modelcontextprotocol.io/?search=ac.snag%2Fsnag"]; n.Name != "" {
		t.Errorf("a server with no link was listed: %+v", n)
	}
}
