package source

import (
	"fmt"
	"reflect"
	"testing"
)

func aiItem(name, github string) map[string]any {
	return map[string]any{
		"name": name, "description": "About " + name, "categories": []any{"Network"}, "license": nil,
		"links": []any{map[string]any{"type": "GitHub", "url": github}, map[string]any{"type": "Download", "url": "https://github.com/" + github + "/releases"}},
	}
}

func aiFeed(t testing.TB, items ...any) []byte {
	t.Helper()
	if items == nil {
		items = []any{}
	}
	return jsonBytes(t, map[string]any{"version": 1, "items": items})
}

func appImages(t *testing.T, items ...any) []Candidate {
	t.Helper()
	return mustRead(t, AppImageHub, "appimagehub", aiFeed(t, items...))
}

func TestAppImageWithoutRepoIsSkipped(t *testing.T) {
	noGitHub := func(name string, links any) map[string]any {
		return map[string]any{"name": name, "description": "d", "categories": []any{"Game"}, "links": links}
	}
	got := appImages(t,
		aiItem("Good", "o/good"),
		noGitHub("DownloadOnly", []any{map[string]any{"type": "Download", "url": "https://example.org/x.AppImage"}}),
		noGitHub("GitLab", []any{map[string]any{"type": "GitLab", "url": "o/r"}}),
		noGitHub("NullLinks", nil),
		noGitHub("EmptyLinks", []any{}),
		noGitHub("NoLinksAtAll", nil),
		noGitHub("OddLink", []any{nil, map[string]any{"type": 5, "url": "o/r"}}),
	)
	if len(got) != 1 || got[0].Name != "Good" {
		t.Fatalf("got %v", names(got))
	}
	// None of those is odd: a feed in which every second item has no GitHub link is not a changed format.
	_, st, err := readStats(t, readAppImage, "appimagehub", aiFeed(t, aiItem("Good", "o/good"), map[string]any{"name": "NoLinks", "links": nil}))
	if err != nil || st.Left[leftNoRepo] != 1 {
		t.Errorf("%v %+v", err, st)
	}
}

func TestAppImageTakesTheFirstUsableGitHubLink(t *testing.T) {
	item := aiItem("Two", "ignored/x")
	item["links"] = []any{
		map[string]any{"type": "Download", "url": "https://example.org"},
		map[string]any{"type": "GitHub", "url": "not a repo"},
		map[string]any{"type": "github", "url": "o/second"},
		map[string]any{"type": "GitHub", "url": "o/third"},
	}
	got := appImages(t, item)
	if len(got) != 1 || strOf(got[0].RepoURL) != "https://github.com/o/second" {
		t.Errorf("%+v", got)
	}
}

func TestAppImageRepoMustBeOwnerSlashName(t *testing.T) {
	for repo, want := range map[string]string{
		"o/r":                    "https://github.com/o/r",
		"Some-Owner/Some.Repo_1": "https://github.com/Some-Owner/Some.Repo_1",
		"o/r/extra":              "",
		"o":                      "",
		"":                       "",
		"/r":                     "",
		"o/":                     "",
		"/":                      "",
		"//":                     "",
		"https://github.com/o/r": "",
		"github.com/o/r":         "",
		"o/r ":                   "",
		" o/r":                   "",
		"o /r":                   "",
		"o/r?x=1":                "",
		"o/r#frag":               "",
		"o/..":                   "",
		"../r":                   "",
		"o/.":                    "",
		"ö/r":                    "",
		"o/r\n":                  "",
		"o/r%2f":                 "",
		"o\\r":                   "",
		"o/r:8080":               "",
	} {
		var got []Candidate
		var err error
		items := []any{aiItem("Probe", repo)}
		for i := 0; i < 20; i++ { // enough good ones that one that is left out is not a changed format
			items = append(items, aiItem(fmt.Sprintf("Good%d", i), fmt.Sprintf("o/good%d", i)))
		}
		got, err = readStore(t, AppImageHub, "appimagehub", aiFeed(t, items...))
		if err != nil {
			t.Fatalf("%q: %v", repo, err)
		}
		var probe *Candidate
		for i := range got {
			if got[i].Name == "Probe" {
				probe = &got[i]
			}
		}
		switch {
		case want == "" && probe != nil:
			t.Errorf("%q was taken as %s", repo, strOf(probe.RepoURL))
		case want != "" && (probe == nil || strOf(probe.RepoURL) != want):
			t.Errorf("%q: got %+v, want %s", repo, probe, want)
		}
	}
}

func TestAppImageNullCategory(t *testing.T) {
	item := func(name string, cats any) map[string]any {
		i := aiItem(name, "o/"+name)
		i["categories"] = cats
		return i
	}
	got := appImages(t,
		item("a", []any{nil, "Game", nil, "  ", "Network", "game"}),
		item("b", []any{nil}),
		item("c", nil),
		func() map[string]any { i := aiItem("d", "o/d"); delete(i, "categories"); return i }(),
	)
	have := map[string][]string{}
	for _, c := range got {
		if c.Topics == nil {
			t.Errorf("%s: topics is null", c.Name)
		}
		have[c.Name] = c.Topics
	}
	want := map[string][]string{"a": {"game", "network"}, "b": {}, "c": {}, "d": {}}
	if !reflect.DeepEqual(have, want) {
		t.Errorf("got %v, want %v", have, want)
	}
}

func TestAppImageOneRepoIsOneApp(t *testing.T) {
	// Anyone can add an entry, so a part would let anyone add copies of a famous repo. All entries of a repo are one app.
	got := appImages(t,
		aiItem("Original", "famous/app"),
		aiItem("Copy", "Famous/App"),
		aiItem("AnotherCopy", "famous/app"),
		aiItem("Other", "someone/else"),
		aiItem("Original", "someone/third"), // the same name again: the first listing of a name stays
	)
	if !reflect.DeepEqual(names(got), []string{"Original", "Other"}) {
		t.Fatalf("got %v", names(got))
	}
	for _, c := range got {
		if c.Part != "" {
			t.Errorf("%s has a part: %q", c.Name, c.Part)
		}
	}
	if strOf(got[0].RepoURL) != "https://github.com/famous/app" {
		t.Errorf("%+v", got[0])
	}
}

func TestAppImageSourceURLAndFields(t *testing.T) {
	item := aiItem("My App/2 ?", "o/app")
	item["license"] = "MIT"
	item["description"] = "<p>Written as it is &amp; kept</p>"
	got := appImages(t, item, aiItem("-_ICQ", "o/icq"))
	m := map[string]Candidate{}
	for _, c := range got {
		m[c.Name] = c
	}
	c := m["My App/2 ?"]
	want := Candidate{
		Source: "appimagehub", SourceURL: "https://appimage.github.io/My%20App%2F2%20%3F/", Name: "My App/2 ?",
		Tagline: str("<p>Written as it is &amp; kept</p>"), RepoURL: str("https://github.com/o/app"), License: str("MIT"), Topics: []string{"network"},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("\n got %+v\nwant %+v", c, want)
	}
	if m["-_ICQ"].SourceURL != "https://appimage.github.io/-_ICQ/" || m["-_ICQ"].License != nil {
		t.Errorf("%+v", m["-_ICQ"])
	}
}

func TestAppImageFeedWithoutItemsIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"no items":   `{"version":1}`,
		"items null": `{"items":null}`,
		"a list":     `[{"name":"x"}]`,
		"items text": `{"items":"x"}`,
		"cut":        `{"items":[{"name":"x","links":[{"type":"GitHub","url":"o/x"}]},`,
		"empty":      ``,
	} {
		got, err := readStore(t, AppImageHub, "appimagehub", []byte(body))
		if err == nil || len(got) != 0 {
			t.Errorf("%s: got %v and %d candidates", name, err, len(got))
		}
	}
}

func TestAppImageRealItems(t *testing.T) {
	got, st, err := readStats(t, readAppImage, "appimagehub", readFile(t, "appimage_feed.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(names(got), []string{"-_ICQ", "007-NightFire-Remastered", "Agent_Farm", "Agent_GC"}) || st.Items != 6 || st.Left[leftNoRepo] != 2 {
		t.Fatalf("%v %+v", names(got), st)
	}
	m := map[string]Candidate{}
	for _, c := range got {
		m[c.Name] = c
	}
	icq := m["-_ICQ"]
	want := Candidate{
		Source: "appimagehub", SourceURL: "https://appimage.github.io/-_ICQ/", Name: "-_ICQ", Tagline: str("Retro ICQ-style multi-messenger for WhatsApp and Telegram"),
		RepoURL: str("https://github.com/Felix-Helleckes/ICQ"), Topics: []string{"network"},
	}
	if !reflect.DeepEqual(icq, want) {
		t.Errorf("\n got %+v\nwant %+v", icq, want)
	}
	if gc := m["Agent_GC"]; gc.Tagline != nil || len(gc.Topics) != 0 || strOf(gc.License) != "MIT" {
		t.Errorf("%+v", gc)
	}
}
