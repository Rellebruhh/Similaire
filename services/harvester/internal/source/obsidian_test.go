package source

import (
	"fmt"
	"reflect"
	"testing"
)

func obPlugin(id, repo string) map[string]any {
	return map[string]any{"id": id, "name": "Plugin " + id, "author": "Someone", "description": "About " + id, "repo": repo}
}

// obsidian reads plugins with the downloads of each (by id), as the real source with min_users of the policy.
func obsidian(t *testing.T, plugins []any, downloads map[string]any) []Candidate {
	t.Helper()
	stats := map[string]any{}
	for id, n := range downloads {
		stats[id] = map[string]any{"downloads": n, "updated": 1797552069000}
	}
	return mustRead(t, ObsidianPlugins, "obsidian-plugins", jsonBytes(t, plugins), jsonBytes(t, stats))
}

func TestObsidianMinimumDownloads(t *testing.T) {
	s := sourceNamed(t, "obsidian-plugins")
	if s.MinUsers != 5000 {
		t.Fatalf("the policy has changed: min_users is %d", s.MinUsers)
	}
	var plugins []any
	downloads := map[string]any{}
	for id, n := range map[string]any{"below": 4999, "equal": 5000, "above": 5001, "zero": 0, "float": 6000.0, "text": "9000", "null": nil, "negative": -9000, "list": []int{9000}} {
		plugins = append(plugins, obPlugin(id, "o/"+id))
		downloads[id] = n
	}
	plugins = append(plugins, obPlugin("nostats", "o/nostats"))
	got := obsidian(t, plugins, downloads)
	have := names(got)
	want := []string{"Plugin above", "Plugin equal", "Plugin float"}
	sortStrings(have)
	if !reflect.DeepEqual(have, want) {
		t.Errorf("got %v, want %v", have, want)
	}
	// The limit is the one of the policy and not a number in the code.
	s.MinUsers = 100
	_, l := realPolicy(t)
	c, clock := serve(t, s, jsonBytes(t, plugins), jsonBytes(t, statsOf(downloads)))
	low, err := ObsidianPlugins(t.Context(), c, s, l, clock.Now())
	if err != nil || len(low) != 4 { // below, equal, above and float: "text" is not a number
		t.Errorf("min_users 100: %v, %v", err, names(low))
	}
}

func statsOf(downloads map[string]any) map[string]any {
	stats := map[string]any{}
	for id, n := range downloads {
		stats[id] = map[string]any{"downloads": n, "updated": 1797552069000}
	}
	return stats
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func TestObsidianFieldsAndLinks(t *testing.T) {
	got := obsidian(t, []any{obPlugin("my plugin/x", "Some-Owner/the.repo")}, map[string]any{"my plugin/x": 123456})
	want := Candidate{
		Source: "obsidian-plugins", SourceURL: "https://community.obsidian.md/plugins/my%20plugin%2Fx", Name: "Plugin my plugin/x",
		Tagline: str("About my plugin/x"), RepoURL: str("https://github.com/Some-Owner/the.repo"), Topics: []string{"obsidian-plugin"},
		LastActivityAt: at("2026-12-18T00:01:09Z"), Users: num(123456),
	}
	if len(got) != 1 || !reflect.DeepEqual(got[0], fit(want, testNow)) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
}

func TestObsidianRepoMustBeOwnerSlashName(t *testing.T) {
	var plugins []any
	downloads := map[string]any{}
	good := map[string]string{}
	for i, repo := range []string{"o/r", "o/r/extra", "o", "", "https://github.com/o/r", "o/r?x", " o/r", "o/..", "ö/r", "o/r.git"} {
		id := fmt.Sprintf("p%d", i)
		plugins = append(plugins, obPlugin(id, repo))
		downloads[id] = 9000
		if repo == "o/r" || repo == "o/r.git" {
			good[id] = "https://github.com/" + repo
		}
	}
	for i := 0; i < 90; i++ { // so that the odd repos are less than a tenth of all
		id := fmt.Sprintf("g%d", i)
		plugins = append(plugins, obPlugin(id, "g/"+id))
		downloads[id] = 9000
	}
	got := obsidian(t, plugins, downloads)
	if len(got) != 92 {
		t.Fatalf("got %d candidates, want 90 + the 2 with a good repo", len(got))
	}
	for _, c := range got {
		id := c.SourceURL[len("https://community.obsidian.md/plugins/"):]
		if want, ok := good[id]; ok && strOf(c.RepoURL) != want {
			t.Errorf("%s: %s", id, strOf(c.RepoURL))
		}
	}
}

func TestObsidianOneRepoIsOneApp(t *testing.T) {
	// Several ids on one repo are one app and get no part, and an id that is listed twice is one plugin.
	got := obsidian(t,
		[]any{
			obPlugin("small-fork", "famous/app"), // below the minimum: does not count
			obPlugin("first", "famous/app"),
			obPlugin("second", "Famous/App"),
			obPlugin("first", "someone/else"), // the same id again
			obPlugin("lone", "lone/app"),
		},
		map[string]any{"small-fork": 10, "first": 9000, "second": 20000, "lone": 6000},
	)
	if !reflect.DeepEqual(names(got), []string{"Plugin first", "Plugin lone"}) {
		t.Fatalf("got %v", names(got))
	}
	for _, c := range got {
		if c.Part != "" {
			t.Errorf("%s has a part", c.Name)
		}
	}
	if strOf(got[0].RepoURL) != "https://github.com/famous/app" || *got[0].Users != 9000 {
		t.Errorf("%+v", got[0])
	}
}

func TestObsidianOddStatsAreNoDownloads(t *testing.T) {
	var plugins []any
	for _, id := range []string{"a", "b", "c", "d"} {
		plugins = append(plugins, obPlugin(id, "o/"+id))
	}
	stats := []byte(`{"a":{"downloads":9000,"updated":"yesterday"},"b":"text","c":[1,2],"d":{"downloads":9000,"updated":1797552069000}}`)
	got := mustRead(t, ObsidianPlugins, "obsidian-plugins", jsonBytes(t, plugins), stats)
	// "a" has downloads and a date that is no number: the date is lost, the downloads are not. "b" and "c" have none.
	if !reflect.DeepEqual(names(got), []string{"Plugin a", "Plugin d"}) || got[0].LastActivityAt != nil || got[1].LastActivityAt == nil {
		t.Errorf("got %v", names(got))
	}
}

func TestObsidianNeedsBothFiles(t *testing.T) {
	s := sourceNamed(t, "obsidian-plugins")
	_, l := realPolicy(t)
	s.URLs = s.URLs[:1]
	c, clock := serve(t, s, jsonBytes(t, []any{obPlugin("a", "o/a")}))
	if _, err := ObsidianPlugins(t.Context(), c, s, l, clock.Now()); err == nil {
		t.Error("one address is not enough")
	}
	for name, bodies := range map[string][2]string{
		"plugins are an object": {`{"a":1}`, `{}`},
		"stats are a list":      {`[{"id":"a","name":"A","repo":"o/a"}]`, `[]`},
		"stats are cut":         {`[{"id":"a","name":"A","repo":"o/a"}]`, `{"a":{"downloads":9`},
		"plugins are cut":       {`[{"id":"a","name":"A"`, `{}`},
		"plugins empty":         {``, `{}`},
	} {
		got, err := readStore(t, ObsidianPlugins, "obsidian-plugins", []byte(bodies[0]), []byte(bodies[1]))
		if err == nil || len(got) != 0 {
			t.Errorf("%s: got %v and %d candidates", name, err, len(got))
		}
	}
}

func TestObsidianPluginNeedsANameAndAnID(t *testing.T) {
	var plugins []any
	downloads := map[string]any{}
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("good%d", i)
		plugins = append(plugins, obPlugin(id, "g/"+id))
		downloads[id] = 9000
	}
	noName := obPlugin("noname", "o/noname")
	noName["name"] = " "
	noID := obPlugin("", "o/noid")
	plugins = append(plugins, noName, noID)
	downloads["noname"], downloads[""] = 9000, 9000
	got, st, err := readStats(t, readObsidian, "obsidian-plugins", jsonBytes(t, plugins), jsonBytes(t, statsOf(downloads)))
	if err != nil || len(got) != 40 || st.Left[leftNoName] != 2 {
		t.Errorf("%v %d %+v", err, len(got), st)
	}
}

func TestObsidianRealFiles(t *testing.T) {
	got, st, err := readStats(t, readObsidian, "obsidian-plugins", readFile(t, "obsidian_plugins.json"), readFile(t, "obsidian_stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Items != 4 || st.Out != 3 || st.Left[leftBelowMin] != 1 {
		t.Errorf("%+v", st)
	}
	m := map[string]Candidate{}
	for _, c := range got {
		m[c.SourceURL] = c
	}
	git := m["https://community.obsidian.md/plugins/obsidian-git"]
	want := Candidate{
		Source: "obsidian-plugins", SourceURL: "https://community.obsidian.md/plugins/obsidian-git", Name: "Git",
		Tagline: str("Integrate Git version control with automatic backup and other advanced features."),
		RepoURL: str("https://github.com/vinzent03/obsidian-git"), Topics: []string{"obsidian-plugin"},
		LastActivityAt: at("2026-12-18T00:01:09Z"), Users: num(3672784),
	}
	if !reflect.DeepEqual(git, fit(want, testNow)) {
		t.Errorf("\n got %+v\nwant %+v", git, want)
	}
	if _, ok := m["https://community.obsidian.md/plugins/cloud-netdisk"]; ok {
		t.Error("66 downloads is below the minimum")
	}
	if hk := m["https://community.obsidian.md/plugins/hotkeysplus-obsidian"]; *hk.Users != 109092 || hk.LastActivityAt.Format("2006-01-02") != "2021-12-08" {
		t.Errorf("%+v", hk)
	}
}
