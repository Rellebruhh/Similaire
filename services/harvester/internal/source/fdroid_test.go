package source

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fdPkg(meta map[string]any) map[string]any {
	return map[string]any{"metadata": meta, "versions": map[string]any{"0a1b": map[string]any{"manifest": map[string]any{"versionName": "1.0"}}}}
}

func fdIndex(t testing.TB, pkgs map[string]any) []byte {
	t.Helper()
	return jsonBytes(t, map[string]any{"repo": map[string]any{"name": map[string]string{"en-US": "Repo"}}, "packages": pkgs})
}

func lang(m map[string]string) map[string]string { return m }

// fdroid reads packages as the f-droid source.
func fdroid(t *testing.T, pkgs map[string]any) []Candidate {
	t.Helper()
	return mustRead(t, FDroid, "f-droid", fdIndex(t, pkgs))
}

func TestFDroidFallsBackToAnotherLanguage(t *testing.T) {
	for name, tc := range map[string]struct {
		names, summaries map[string]string
		name, summary    string
	}{
		"en-US wins":              {lang(map[string]string{"de": "Name", "en-US": "Name US", "en": "Name en"}), lang(map[string]string{"en-US": "Sum US", "en": "Sum en"}), "Name US", "Sum US"},
		"then en":                 {lang(map[string]string{"de": "Name", "en": "Name en", "fr": "Nom"}), lang(map[string]string{"de": "Zusammen", "en": "Sum en"}), "Name en", "Sum en"},
		"then the first by order": {lang(map[string]string{"ru": "Имя", "fr": "Nom", "de": "Name", "en-GB": "Name GB"}), lang(map[string]string{"zh": "x", "es": "Resumen", "it": "Sommario"}), "Name", "Resumen"},
		"an empty one is none":    {lang(map[string]string{"en-US": "  ", "en": "", "fr": "Nom"}), lang(map[string]string{"en-US": "", "ja": "Sum ja"}), "Nom", "Sum ja"},
		"no summary":              {lang(map[string]string{"en-US": "Name US"}), nil, "Name US", "<nil>"},
	} {
		meta := map[string]any{"name": tc.names}
		if tc.summaries != nil {
			meta["summary"] = tc.summaries
		}
		got := fdroid(t, map[string]any{"org.lang.app": fdPkg(meta)})
		if len(got) != 1 || got[0].Name != tc.name || strOf(got[0].Tagline) != tc.summary {
			t.Errorf("%s: got %+v, want name %q, summary %q", name, got, tc.name, tc.summary)
		}
	}
}

func TestFDroidLanguageOrderIsFixed(t *testing.T) {
	// Go's maps have no order, so a reader that takes "the first" language of a map gives another one on every run.
	names := map[string]string{}
	sums := map[string]string{}
	for _, l := range []string{"ru", "fr", "de", "ja", "pt-BR", "es", "it", "ar", "zh-CN", "ko"} {
		names[l] = "Name " + l
		sums[l] = "Summary " + l
	}
	body := fdIndex(t, map[string]any{"org.order.app": fdPkg(map[string]any{"name": names, "summary": sums})})
	for i := 0; i < 50; i++ {
		got := mustRead(t, FDroid, "f-droid", body)
		if got[0].Name != "Name ar" || strOf(got[0].Tagline) != "Summary ar" {
			t.Fatalf("run %d: %+v", i, got[0])
		}
	}
}

func TestFDroidSourceOnCodeberg(t *testing.T) {
	for source, want := range map[string]string{
		"https://github.com/o/r":                      "https://github.com/o/r",
		"https://gitlab.com/o/r":                      "https://gitlab.com/o/r",
		"https://codeberg.org/o/r":                    "https://codeberg.org/o/r",
		"https://bitbucket.org/o/r":                   "https://bitbucket.org/o/r",
		"https://gitlab.gnome.org/GNOME/r":            "https://gitlab.gnome.org/GNOME/r",
		"https://gitlab.freedesktop.org/o/r":          "https://gitlab.freedesktop.org/o/r",
		"https://invent.kde.org/o/r":                  "https://invent.kde.org/o/r",
		"https://framagit.org/o/r":                    "https://framagit.org/o/r",
		"https://GitHub.com/O/R":                      "https://GitHub.com/O/R",
		"http://github.com/o/r":                       "https://github.com/o/r",
		"https://github.com/o/r/tree/main/app":        "https://github.com/o/r/tree/main/app",
		"https://git.example.org/o/r":                 "<nil>",
		"https://sourceforge.net/projects/r":          "<nil>",
		"https://www.github.com/o/r":                  "<nil>",
		"https://github.com.evil.example/o/r":         "<nil>",
		"https://user@github.com/o/r":                 "<nil>",
		"https://github.com:8443/o/r":                 "<nil>",
		"ftp://github.com/o/r":                        "<nil>",
		"github.com/o/r":                              "<nil>",
		"":                                            "<nil>",
		"not a link":                                  "<nil>",
		"https://evil.example/?u=https://github.com/": "<nil>",
	} {
		got := fdroid(t, map[string]any{"org.src.app": fdPkg(map[string]any{"name": lang(map[string]string{"en": "A"}), "sourceCode": source, "webSite": "https://site.example/"})})
		if len(got) != 1 || strOf(got[0].RepoURL) != want {
			t.Errorf("%q: repo_url %q, want %q", source, strOf(got[0].RepoURL), want)
		}
	}
}

func TestFDroidStoreByTheNameOfTheSource(t *testing.T) {
	pkgs := map[string]any{
		"org.example.app":   fdPkg(map[string]any{"name": lang(map[string]string{"en": "A"})}),
		"org.example/odd?#": fdPkg(map[string]any{"name": lang(map[string]string{"en": "B"})}),
	}
	body := fdIndex(t, pkgs)
	f := byURL(mustRead(t, FDroid, "f-droid", body))
	if c, ok := f["https://f-droid.org/packages/org.example.app/"]; !ok || strOf(c.URL) != c.SourceURL || c.Source != "f-droid" {
		t.Errorf("f-droid: %+v", f)
	}
	if _, ok := f["https://f-droid.org/packages/org.example%2Fodd%3F%23/"]; !ok {
		t.Errorf("an id must be escaped in the address: %v", f)
	}
	iz := byURL(mustRead(t, FDroid, "izzyondroid", body))
	if c, ok := iz["https://apt.izzysoft.de/fdroid/index/apk/org.example.app"]; !ok || strOf(c.URL) != c.SourceURL || c.Source != "izzyondroid" {
		t.Errorf("izzyondroid: %+v", iz)
	}
	// A source that is neither is a mistake of the caller, not a reason to guess an address.
	s := sourceNamed(t, "f-droid")
	s.Name = "fdroid-two"
	_, l := realPolicy(t)
	c, clock := serve(t, s, body)
	if _, err := FDroid(t.Context(), c, s, l, clock.Now()); err == nil {
		t.Error("an unknown store gave no error")
	}
}

func TestFDroidWithoutAWebSiteLinksToTheStore(t *testing.T) {
	got := fdroid(t, map[string]any{
		"org.a.app": fdPkg(map[string]any{"name": lang(map[string]string{"en": "A"})}),
		"org.b.app": fdPkg(map[string]any{"name": lang(map[string]string{"en": "B"}), "webSite": "  "}),
		"org.c.app": fdPkg(map[string]any{"name": lang(map[string]string{"en": "C"}), "webSite": "https://c.example/"}),
	})
	m := byURL(got)
	if strOf(m["https://f-droid.org/packages/org.a.app/"].URL) != "https://f-droid.org/packages/org.a.app/" ||
		strOf(m["https://f-droid.org/packages/org.b.app/"].URL) != "https://f-droid.org/packages/org.b.app/" ||
		strOf(m["https://f-droid.org/packages/org.c.app/"].URL) != "https://c.example/" {
		t.Errorf("%+v", m)
	}
}

func TestFDroidDates(t *testing.T) {
	meta := func(extra map[string]any) map[string]any {
		m := map[string]any{"name": lang(map[string]string{"en": "A"})}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for name, tc := range map[string]struct {
		meta           map[string]any
		created, newer string
	}{
		"milliseconds":           {meta(map[string]any{"added": 1750700050123, "lastUpdated": 1788976726999}), "2025-06-23T17:34:10Z", "2026-09-09T17:58:46Z"},
		"missing":                {meta(nil), "", ""},
		"null":                   {meta(map[string]any{"added": nil, "lastUpdated": nil}), "", ""},
		"negative":               {meta(map[string]any{"added": -5, "lastUpdated": -1750700050000}), "", ""},
		"in the far future":      {meta(map[string]any{"added": 253402300799000, "lastUpdated": 9007199254740991}), "", ""},
		"days ahead is too much": {meta(map[string]any{"added": 1798416000000}), "", ""},
		"as a float":             {meta(map[string]any{"added": 1.7507e12}), "2025-06-23T17:33:20Z", ""},
	} {
		got := fdroid(t, map[string]any{"org.date.app": fdPkg(tc.meta)})
		var created, newer string
		if got[0].CreatedAt != nil {
			created = got[0].CreatedAt.Format(time.RFC3339)
		}
		if got[0].LastActivityAt != nil {
			newer = got[0].LastActivityAt.Format(time.RFC3339)
		}
		if created != tc.created || newer != tc.newer {
			t.Errorf("%s: created %q, last %q; want %q, %q", name, created, newer, tc.created, tc.newer)
		}
	}
}

func TestFDroidSharedLinkIsSplitByPackage(t *testing.T) {
	repo := "https://github.com/o/app"
	got := fdroid(t, map[string]any{
		"org.app.fdroid":  fdPkg(map[string]any{"name": lang(map[string]string{"en": "App F"}), "sourceCode": repo}),
		"org.app":         fdPkg(map[string]any{"name": lang(map[string]string{"en": "App"}), "sourceCode": repo + "/"}),
		"org.app.nightly": fdPkg(map[string]any{"name": lang(map[string]string{"en": "App N"}), "sourceCode": strings.ToUpper(repo[:8]) + repo[8:]}),
		"org.other":       fdPkg(map[string]any{"name": lang(map[string]string{"en": "Other"}), "sourceCode": "https://github.com/o/other"}),
	})
	parts := map[string]string{}
	for _, c := range got {
		parts[c.Name] = c.Part
	}
	want := map[string]string{"App": "", "App F": "org.app.fdroid", "App N": "org.app.nightly", "Other": ""}
	if !reflect.DeepEqual(parts, want) {
		t.Errorf("got %v, want %v", parts, want)
	}
}

func TestFDroidSharedWebSiteWithoutRepoIsSplitToo(t *testing.T) {
	got := fdroid(t, map[string]any{
		"org.one":      fdPkg(map[string]any{"name": lang(map[string]string{"en": "One"}), "webSite": "https://same.example/"}),
		"org.one.more": fdPkg(map[string]any{"name": lang(map[string]string{"en": "Two"}), "webSite": "http://same.example"}),
	})
	m := map[string]Candidate{}
	for _, c := range got {
		m[c.Name] = c
	}
	if m["One"].Part != "" || m["Two"].Part != "org.one.more" || strOf(m["Two"].URL) != "https://same.example" {
		t.Errorf("%+v", got)
	}
}

func TestFDroidOldWebSiteBecomesHTTPSOnlyWithoutARepo(t *testing.T) {
	got := fdroid(t, map[string]any{
		"org.old": fdPkg(map[string]any{"name": lang(map[string]string{"en": "Old"}), "webSite": "http://old.example/"}),
		"org.rep": fdPkg(map[string]any{"name": lang(map[string]string{"en": "Rep"}), "webSite": "http://rep.example/", "sourceCode": "https://github.com/o/rep"}),
	})
	m := map[string]Candidate{}
	for _, c := range got {
		m[c.Name] = c
	}
	if strOf(m["Old"].URL) != "https://old.example/" || strOf(m["Rep"].URL) != "http://rep.example/" || strOf(m["Rep"].RepoURL) != "https://github.com/o/rep" {
		t.Errorf("%+v", m)
	}
}

func TestFDroidTopicsAndLicence(t *testing.T) {
	got := fdroid(t, map[string]any{
		"org.a": fdPkg(map[string]any{"name": lang(map[string]string{"en": "A"}), "categories": []any{"Science & Education", nil, "Games", " ", "games"}, "license": "GPL-3.0-or-later"}),
		"org.b": fdPkg(map[string]any{"name": lang(map[string]string{"en": "B"}), "license": "GPL-3.0-only OR MIT"}),
		"org.c": fdPkg(map[string]any{"name": lang(map[string]string{"en": "C"}), "license": "NONE"}),
		"org.d": fdPkg(map[string]any{"name": lang(map[string]string{"en": "D"}), "categories": nil}),
	})
	m := map[string]Candidate{}
	for _, c := range got {
		m[c.Name] = c
	}
	if !reflect.DeepEqual(m["A"].Topics, []string{"science & education", "games"}) || strOf(m["A"].License) != "GPL-3.0-or-later" ||
		m["B"].License != nil || m["C"].License != nil || m["D"].Topics == nil || len(m["D"].Topics) != 0 {
		t.Errorf("%+v", m)
	}
}

func TestFDroidOddRecordsAreLeftOutOneByOne(t *testing.T) {
	pkgs := map[string]any{
		"org.odd.metadata-null":   map[string]any{"metadata": nil},
		"org.odd.metadata-array":  map[string]any{"metadata": []int{1}},
		"org.odd.name-number":     fdPkg(map[string]any{"name": map[string]any{"en-US": 5}}),
		"org.odd.categories-text": fdPkg(map[string]any{"name": lang(map[string]string{"en": "X"}), "categories": "games"}),
		"org.odd.no-name":         fdPkg(map[string]any{"summary": lang(map[string]string{"en": "no name"})}),
		"org.odd.all-blank":       fdPkg(map[string]any{"name": lang(map[string]string{"en": " ", "de": ""})}),
		"org.odd.record-null":     nil,
		"org.odd.record-text":     "text",
	}
	for i := 0; i < 120; i++ {
		pkgs[fmt.Sprintf("org.good.app%03d", i)] = fdPkg(map[string]any{"name": lang(map[string]string{"en": "Good"})})
	}
	got, st, err := readStats(t, readFDroid, "f-droid", fdIndex(t, pkgs))
	if err != nil || len(got) != 120 {
		t.Fatalf("%v, %d candidates", err, len(got))
	}
	if st.Items != 128 || st.Left[leftOdd] != 6 || st.Left[leftNoName] != 2 {
		t.Errorf("%+v", st)
	}
}

func TestFDroidRepeatedPackageKeepsTheFirst(t *testing.T) {
	body := []byte(`{"packages":{"org.same":{"metadata":{"name":{"en":"First"}}},"org.other":{"metadata":{"name":{"en":"Other"}}},"org.same":{"metadata":{"name":{"en":"Second"}}}}}`)
	got := mustRead(t, FDroid, "f-droid", body)
	if len(got) != 2 || got[0].Name != "First" || got[1].Name != "Other" {
		t.Errorf("%+v", got)
	}
}

func TestFDroidReadsWhatIsUsedWhereverItIs(t *testing.T) {
	// The record of an app holds every language and version. Only the fields in use are looked at, so what is in the
	// others, and the order of the top level, makes no difference.
	body := []byte(`{"packages":{"org.x":{"versions":"not even an object","metadata":{"description":{"en":["a","list"]},"screenshots":5,"name":{"en":"X"},"authorEmail":7}}},"repo":["not","an","object"],"extra":null}`)
	got := mustRead(t, FDroid, "f-droid", body)
	if len(got) != 1 || got[0].Name != "X" {
		t.Errorf("%+v", got)
	}
}

func TestFDroidBrokenIndexIsAnError(t *testing.T) {
	good := `{"repo":{},"packages":{"org.a":{"metadata":{"name":{"en":"A"}}},"org.b":{"metadata":{"name":{"en":"B"}}}}}`
	for name, body := range map[string]string{
		"cut in the middle":  good[:len(good)-30],
		"no packages":        `{"repo":{}}`,
		"a list of packages": `{"packages":[{"metadata":{"name":{"en":"A"}}}]}`,
		"text after":         good + ` x`,
		"not an object":      `[1,2]`,
		"empty":              ``,
	} {
		got, err := readStore(t, FDroid, "f-droid", []byte(body))
		if err == nil || len(got) != 0 {
			t.Errorf("%s: got %v and %d candidates", name, err, len(got))
		}
	}
}

func TestFDroidRealIndex(t *testing.T) {
	body := readFile(t, "fdroid_index.json")
	got := mustRead(t, FDroid, "izzyondroid", body)
	if len(got) != 5 {
		t.Fatalf("got %d candidates, want 5", len(got))
	}
	m := byURL(got)
	family := m["https://apt.izzysoft.de/fdroid/index/apk/app.familygem"]
	want := Candidate{
		Source: "izzyondroid", SourceURL: "https://apt.izzysoft.de/fdroid/index/apk/app.familygem", Name: "Family Gem",
		Tagline: str("Create your own family tree"), URL: str("https://www.familygem.app/"), RepoURL: str("https://github.com/michelesalvador/FamilyGem"),
		License: str("GPL-3.0-or-later"), Topics: []string{"science & education"},
		CreatedAt: at("2025-06-23T17:34:10Z"), LastActivityAt: at("2026-09-09T17:58:46Z"),
	}
	if !reflect.DeepEqual(family, fit(want, testNow)) {
		t.Errorf("\n got %+v\nwant %+v", family, want)
	}
	co := m["https://apt.izzysoft.de/fdroid/index/apk/app.comaps"]
	if strOf(co.RepoURL) != "https://codeberg.org/comaps/comaps" || co.Name == "" {
		t.Errorf("a Codeberg repo must be the repo: %+v", co)
	}
	frozen := m["https://apt.izzysoft.de/fdroid/index/apk/ca.frozen.rpicameraviewer"]
	if strOf(frozen.URL) != "http://www.frozen.ca/" || strOf(frozen.RepoURL) != "https://github.com/ShawnBaker/RPiCameraViewer" {
		t.Errorf("an old homepage beside a repo stays as it is: %+v", frozen)
	}
	if sub := m["https://apt.izzysoft.de/fdroid/index/apk/acab.naiveha.subrosa"]; strOf(sub.URL) != sub.SourceURL {
		t.Errorf("without a webSite the link is the store's page: %+v", sub)
	}
	if st := m["https://apt.izzysoft.de/fdroid/index/apk/com.aurora.store"]; strOf(st.RepoURL) != "https://gitlab.com/AuroraOSS/AuroraStore" || st.Name != "Aurora Store" || strOf(st.Tagline) == "" {
		t.Errorf("%+v", st)
	}
	// The same file as the f-droid source gives the same apps with the addresses of F-Droid.
	f := mustRead(t, FDroid, "f-droid", body)
	for i := range f {
		if !strings.HasPrefix(f[i].SourceURL, "https://f-droid.org/packages/") || f[i].Name != got[i].Name {
			t.Errorf("%+v", f[i])
		}
	}
}

func TestFDroidStatsCountWhatTheyShould(t *testing.T) {
	pkgs := map[string]any{}
	for i := 0; i < 30; i++ {
		pkgs[fmt.Sprintf("org.good.app%02d", i)] = fdPkg(map[string]any{"name": lang(map[string]string{"en": "G"}), "webSite": "http://same.example/"})
	}
	pkgs["org.fine.app"] = fdPkg(map[string]any{"name": lang(map[string]string{"en": "F"}), "sourceCode": "https://codeberg.org/o/f", "webSite": "https://f.example/"})
	_, st, err := readStats(t, readFDroid, "f-droid", fdIndex(t, pkgs))
	if err != nil {
		t.Fatal(err)
	}
	if st.Items != 31 || st.Out != 31 || st.HTTP != 30 || st.Shared != 30 || len(st.Left) != 0 {
		t.Errorf("%+v", st)
	}
}
