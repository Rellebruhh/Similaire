package source

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fc builds one component of the appstream file of Flathub. "" is the default of a field and "-" leaves it out.
type fc struct {
	typ, id, name, summary, license, homepage, vcs string
	// bundle is the id inside the bundle text app/ID/x86_64/stable. bundleText replaces the whole text.
	bundle, bundleText string
	// before is raw XML in front of the name, after is raw XML at the end of the component.
	before, after string
	cats          []string
	releases      []string // the attributes of each release, such as `timestamp="1700000000"`
}

func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func (c fc) xml() string {
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	typ := or(c.typ, "desktop-application")
	bundle := or(c.bundle, c.id)
	var b strings.Builder
	fmt.Fprintf(&b, `<component type="%s"><id>%s</id>%s`, typ, esc(c.id), c.before)
	if c.name != "-" {
		fmt.Fprintf(&b, `<name>%s</name>`, esc(or(c.name, "Name of "+bundle)))
	}
	if c.summary != "-" {
		fmt.Fprintf(&b, `<summary>%s</summary>`, esc(or(c.summary, "Summary of "+bundle)))
	}
	if c.license != "" {
		fmt.Fprintf(&b, `<project_license>%s</project_license>`, esc(c.license))
	}
	switch c.homepage {
	case "-":
	default:
		fmt.Fprintf(&b, `<url type="bugtracker">https://bugs.example/%s</url><url type="homepage">%s</url>`, esc(c.id), esc(or(c.homepage, "https://home.example/"+c.id)))
	}
	if c.vcs != "" {
		fmt.Fprintf(&b, `<url type="vcs-browser">%s</url>`, esc(c.vcs))
	}
	if c.cats != nil {
		b.WriteString("<categories>")
		for _, k := range c.cats {
			fmt.Fprintf(&b, "<category>%s</category>", esc(k))
		}
		b.WriteString("</categories>")
	}
	if c.releases != nil {
		b.WriteString("<releases>")
		for _, r := range c.releases {
			fmt.Fprintf(&b, `<release %s type="stable"><description><p>text</p></description></release>`, r)
		}
		b.WriteString("</releases>")
	}
	switch {
	case c.bundleText != "":
		fmt.Fprintf(&b, `<bundle type="flatpak" runtime="r">%s</bundle>`, esc(c.bundleText))
	case c.bundle != "-":
		fmt.Fprintf(&b, `<bundle type="flatpak" runtime="r">app/%s/x86_64/stable</bundle>`, esc(bundle))
	}
	b.WriteString(c.after)
	b.WriteString("</component>")
	return b.String()
}

func flatXML(components ...string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><components version="0.8" origin="flatpak">` + strings.Join(components, "\n") + `</components>`)
}

func flat(t *testing.T, components ...fc) []Candidate {
	t.Helper()
	var xmls []string
	for _, c := range components {
		xmls = append(xmls, c.xml())
	}
	return mustRead(t, Flathub, "flathub", gz(t, flatXML(xmls...)))
}

func TestFlathubUsesTheUntranslatedName(t *testing.T) {
	got := flat(t, fc{
		id:      "org.example.App",
		before:  `<developer><name>Somebody Ltd</name></developer><name xml:lang="de">Deutscher Name</name><summary xml:lang="de">Deutsch</summary>`,
		name:    "The Name",
		summary: "The summary",
	})
	if len(got) != 1 || got[0].Name != "The Name" || strOf(got[0].Tagline) != "The summary" {
		t.Fatalf("%+v", got)
	}
}

func TestFlathubTakesNoNameOfADeveloper(t *testing.T) {
	// The only <name> in the first component is the developer's, and in the second there are only translations: neither
	// is the app's name, so both are left out. Twenty good components keep that below the share that is allowed.
	var xmls []string
	for i := 0; i < 40; i++ {
		xmls = append(xmls, fc{id: fmt.Sprintf("org.example.App%d", i)}.xml())
	}
	xmls = append(xmls,
		fc{id: "org.dev.Only", name: "-", before: `<developer><name>Dev</name></developer>`}.xml(),
		fc{id: "org.fr.Only", name: "-", before: `<name xml:lang="fr">Seulement</name>`}.xml(),
	)
	got := mustRead(t, Flathub, "flathub", gz(t, flatXML(xmls...)))
	if len(got) != 40 {
		t.Errorf("got %d candidates, want the 40 with a name", len(got))
	}
	for _, c := range got {
		if c.Name == "Dev" || c.Name == "Seulement" {
			t.Errorf("a name that is not the app's was taken: %+v", c)
		}
	}
}

func TestFlathubFallsBackToItsOwnPage(t *testing.T) {
	for name, tc := range map[string]struct {
		c    fc
		want string
	}{
		"homepage wins":            {fc{id: "a.b.C", homepage: "https://home.example/c", vcs: "https://github.com/o/c"}, "https://home.example/c"},
		"then the source browser":  {fc{id: "a.b.C", homepage: "-", vcs: "https://github.com/o/c"}, "https://github.com/o/c"},
		"a blank homepage is none": {fc{id: "a.b.C", homepage: " ", vcs: "https://gitlab.com/o/c"}, "https://gitlab.com/o/c"},
		"then the page of Flathub": {fc{id: "a.b.C", homepage: "-"}, "https://flathub.org/apps/a.b.C"},
	} {
		got := flat(t, tc.c)
		if len(got) != 1 || strOf(got[0].URL) != tc.want || got[0].RepoURL != nil {
			t.Errorf("%s: %+v", name, got)
		}
		if got[0].SourceURL != "https://flathub.org/apps/a.b.C" {
			t.Errorf("%s: source_url %q", name, got[0].SourceURL)
		}
	}
}

func TestFlathubUsesTheBundleID(t *testing.T) {
	got := flat(t,
		fc{id: "cc.arduino.arduinoide.desktop", bundle: "cc.arduino.arduinoide", homepage: "-"},
		fc{id: "org.plain.App", homepage: "-"},
		fc{id: "x.y.Two", bundleText: "app/x.y.Two/x86_64/stable/extra", homepage: "-"},
	)
	m := byURL(got)
	for _, want := range []string{"https://flathub.org/apps/cc.arduino.arduinoide", "https://flathub.org/apps/org.plain.App", "https://flathub.org/apps/x.y.Two"} {
		c, ok := m[want]
		if !ok || strOf(c.URL) != want {
			t.Errorf("%s: %+v", want, c)
		}
	}
	if _, ok := m["https://flathub.org/apps/cc.arduino.arduinoide.desktop"]; ok {
		t.Error("the id of the component was used, and flathub.org answers 404 for it")
	}
}

func TestFlathubLeavesOutWhatHasNoAppBundle(t *testing.T) {
	var xmls []string
	for i := 0; i < 80; i++ {
		xmls = append(xmls, fc{id: fmt.Sprintf("org.good.App%d", i)}.xml())
	}
	xmls = append(xmls,
		fc{id: "org.no.Bundle", bundle: "-"}.xml(),
		fc{id: "org.run.Time", bundleText: "runtime/org.run.Time/x86_64/21.08", typ: "desktop"}.xml(),
		fc{id: "org.odd.Bundle", bundleText: "app"}.xml(),
		fc{id: "org.empty.Bundle", bundleText: " "}.xml(),
	)
	got, st, err := readStats(t, readFlathub, "flathub", gz(t, flatXML(xmls...)))
	if err != nil || len(got) != 80 {
		t.Fatalf("%v, %d candidates", err, len(got))
	}
	if st.Left[leftNoBundle] != 4 {
		t.Errorf("%+v", st)
	}
	// An app that has two bundles is listed by the first that is one of an app.
	got = flat(t, fc{id: "org.two.Bundles", bundleText: "runtime/org.two.Bundles/x86_64/1", after: `<bundle type="flatpak">app/org.two.Bundles/x86_64/stable</bundle>`})
	if len(got) != 1 || got[0].SourceURL != "https://flathub.org/apps/org.two.Bundles" {
		t.Errorf("%+v", got)
	}
}

func TestFlathubListsAnAppOnce(t *testing.T) {
	got := flat(t,
		fc{id: "org.winehq.Wine", name: "Wine", homepage: "https://www.winehq.org"},
		fc{id: "org.winehq.Wine", name: "Wine 21.08", homepage: "https://www.winehq.org/"},
		fc{id: "org.winehq.Wine", name: "Wine 5", homepage: "https://old.winehq.org/"},
		fc{id: "org.other.App"},
	)
	if len(got) != 2 {
		t.Fatalf("got %d candidates, want 2", len(got))
	}
	m := byURL(got)
	wine := m["https://flathub.org/apps/org.winehq.Wine"]
	if wine.Name != "Wine" || strOf(wine.URL) != "https://www.winehq.org" || wine.Part != "" {
		t.Errorf("the first branch must stay: %+v", wine)
	}
}

func TestFlathubTypes(t *testing.T) {
	types := []string{"desktop-application", "desktop", "console-application", "addon", "runtime", "generic", "localization", "driver", "Desktop-Application"}
	var xmls []string
	for i, typ := range types {
		xmls = append(xmls, fc{typ: typ, id: fmt.Sprintf("org.kind.T%d", i)}.xml())
	}
	// A component without a type is not a desktop application either.
	xmls = append(xmls, strings.Replace(fc{id: "org.kind.NoType"}.xml(), ` type="desktop-application"`, "", 1))
	got := mustRead(t, Flathub, "flathub", gz(t, flatXML(xmls...)))
	var urls []string
	for _, c := range got {
		urls = append(urls, c.SourceURL)
	}
	want := []string{"https://flathub.org/apps/org.kind.T0", "https://flathub.org/apps/org.kind.T1", "https://flathub.org/apps/org.kind.T2"}
	if !reflect.DeepEqual(urls, want) {
		t.Errorf("got\n%v\nwant\n%v", urls, want)
	}
}

func TestFlathubLastActivity(t *testing.T) {
	for name, tc := range map[string]struct {
		releases []string
		want     string
	}{
		"newest by timestamp":      {[]string{`timestamp="1639612800"`, `timestamp="1793145600"`, `timestamp="1700000000"`}, "2026-10-28T00:00:00Z"},
		"newest by date":           {[]string{`date="2021-03-04"`, `date="2022-05-06T07:08:09Z"`}, "2022-05-06T07:08:09Z"},
		"both forms":               {[]string{`date="2023-01-01"`, `timestamp="1735689600"`}, "2025-01-01T00:00:00Z"},
		"a release in the future":  {[]string{`timestamp="1700000000"`, `timestamp="4102444800"`}, "2023-11-14T22:13:20Z"},
		"unreadable ones are left": {[]string{`timestamp="soon"`, `date="yesterday"`, `timestamp="1700000000"`}, "2023-11-14T22:13:20Z"},
		"no release":               {nil, ""},
		"none that can be read":    {[]string{`timestamp="soon"`}, ""},
		"a release without a date": {[]string{`version="1.0"`}, ""},
	} {
		got := flat(t, fc{id: "org.rel.App", releases: tc.releases})
		var s string
		if got[0].LastActivityAt != nil {
			s = got[0].LastActivityAt.Format(time.RFC3339)
		}
		if s != tc.want {
			t.Errorf("%s: got %q, want %q", name, s, tc.want)
		}
	}
}

func TestFlathubSharedHomepageIsSplit(t *testing.T) {
	got := flat(t,
		fc{id: "org.freedesktop.Platform.GlxInfo", homepage: "https://mesa.example/"},
		fc{id: "org.freedesktop.Platform.VaInfo", homepage: "https://MESA.example/"},
		fc{id: "org.freedesktop.Platform.VulkanInfo", homepage: "https://mesa.example"},
	)
	m := byURL(got)
	for id, part := range map[string]string{"VaInfo": "", "GlxInfo": "org.freedesktop.platform.glxinfo", "VulkanInfo": "org.freedesktop.platform.vulkaninfo"} {
		if p := m["https://flathub.org/apps/org.freedesktop.Platform."+id].Part; p != part {
			t.Errorf("%s: part %q, want %q", id, p, part)
		}
	}
}

func TestFlathubTopicsAreCategoriesInLowerCase(t *testing.T) {
	got := flat(t,
		fc{id: "org.t.One", cats: []string{"Utility", "Chat", " ", "Utility", "Network"}},
		fc{id: "org.t.Two"},
	)
	m := byURL(got)
	if !reflect.DeepEqual(m["https://flathub.org/apps/org.t.One"].Topics, []string{"utility", "chat", "network"}) {
		t.Errorf("%v", m["https://flathub.org/apps/org.t.One"].Topics)
	}
	if m["https://flathub.org/apps/org.t.Two"].Topics == nil {
		t.Error("topics must be [] and never null")
	}
}

func TestFlathubLicenceIsPassedOn(t *testing.T) {
	got := flat(t,
		fc{id: "org.l.Spdx", license: "Apache-2.0"},
		fc{id: "org.l.Expr", license: "GPL-2.0-only AND MIT"},
		fc{id: "org.l.Ref", license: "LicenseRef-proprietary=https://lmstudio.ai/app-terms"},
		fc{id: "org.l.No", license: "NOASSERTION"},
		fc{id: "org.l.None"},
	)
	m := byURL(got)
	want := map[string]string{"Spdx": "Apache-2.0", "Expr": "<nil>", "Ref": "LicenseRef-proprietary=https://lmstudio.ai/app-terms", "No": "<nil>", "None": "<nil>"}
	for id, w := range want {
		if g := strOf(m["https://flathub.org/apps/org.l."+id].License); g != w {
			t.Errorf("%s: %q, want %q", id, g, w)
		}
	}
}

func TestFlathubOldLinksBecomeHTTPS(t *testing.T) {
	got := flat(t, fc{id: "org.old.App", homepage: "http://old.example/app"})
	if strOf(got[0].URL) != "https://old.example/app" {
		t.Errorf("%+v", got[0])
	}
}

func TestFlathubRealComponents(t *testing.T) {
	got := mustRead(t, Flathub, "flathub", gz(t, readFile(t, "flathub_components.xml")))
	if len(got) != 4 {
		t.Fatalf("got %d candidates, want 4 (Wine is listed twice)", len(got))
	}
	m := byURL(got)
	jan := m["https://flathub.org/apps/ai.jan.Jan"]
	want := Candidate{
		Source: "flathub", SourceURL: "https://flathub.org/apps/ai.jan.Jan", Name: "Jan", Tagline: str("Private offline AI assistant"),
		URL: str("https://jan.ai/"), License: str("Apache-2.0"), Topics: []string{"utility", "education", "chat", "dictionary"},
		LastActivityAt: at("2026-10-28T00:00:00Z"),
	}
	if !reflect.DeepEqual(jan, fit(want, testNow)) {
		t.Errorf("\n got %+v\nwant %+v", jan, want)
	}
	ide := m["https://flathub.org/apps/cc.arduino.arduinoide"]
	if ide.Name != "Arduino IDE" || strOf(ide.URL) != "https://www.arduino.cc/" || strOf(ide.License) != "LGPL-2.1" {
		t.Errorf("%+v", ide)
	}
	wine := m["https://flathub.org/apps/org.winehq.Wine"]
	if strOf(wine.URL) != "https://www.winehq.org" || wine.LastActivityAt == nil || wine.LastActivityAt.Format(time.RFC3339) != "2026-01-13T00:00:00Z" {
		t.Errorf("the first listing of Wine must stay: %+v", wine)
	}
	if ssh := m["https://flathub.org/apps/at.ssh_mitm.server"]; strOf(ssh.URL) != "https://github.com/ssh-mitm/ssh-mitm" || ssh.Part != "" {
		t.Errorf("%+v", ssh)
	}
}

func TestFlathubStreamsWithoutGzipToo(t *testing.T) {
	// Go unpacks a gzip answer itself when the server says Content-Encoding: gzip, and then the body is the XML.
	got, err := readStore(t, Flathub, "flathub", flatXML(fc{id: "org.plain.App"}.xml()))
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestFlathubXMLThatIsBuiltToHurt(t *testing.T) {
	deep := string(flatXML(strings.Repeat("<a>", 100000) + strings.Repeat("</a>", 100000)))
	laughs := `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;"><!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]><components><component type="desktop-application"><id>a</id><name>&lol3;</name><bundle>app/a/x/y</bundle></component></components>`
	for name, body := range map[string]string{
		"nesting that never ends":    deep,
		"entities that multiply":     laughs,
		"a file cut short":           string(flatXML(fc{id: "org.cut.App"}.xml()))[:80],
		"text where elements belong": "not xml at all",
	} {
		got, err := readStore(t, Flathub, "flathub", gz(t, []byte(body)))
		if err == nil || len(got) != 0 {
			t.Errorf("%s: got %v and %d candidates, want an error and nothing", name, err, len(got))
		}
	}
	if _, err := readStore(t, Flathub, "flathub", gz(t, []byte(deep))); !errors.Is(err, errTooDeep) {
		t.Errorf("deep nesting must be errTooDeep, got %v", err)
	}
}

func TestFlathubStatsCountWhatIsLeftOut(t *testing.T) {
	var xmls []string
	for i := 0; i < 20; i++ {
		xmls = append(xmls, fc{id: fmt.Sprintf("org.good.App%d", i), homepage: "http://good.example/"}.xml())
	}
	xmls = append(xmls,
		fc{id: "org.no.Bundle", bundle: "-"}.xml(),
		fc{id: "org.winehq.Wine"}.xml(), fc{id: "org.winehq.Wine"}.xml(),
		fc{id: "org.addon.X", typ: "addon"}.xml(),
	)
	_, st, err := readStats(t, readFlathub, "flathub", gz(t, flatXML(xmls...)))
	if err != nil {
		t.Fatal(err)
	}
	if st.Items != 23 || st.Out != 21 || st.Left[leftNoBundle] != 1 || st.Left[leftSameID] != 1 || st.HTTP != 20 || st.Shared != 20 {
		t.Errorf("%+v", st)
	}
}

func TestFlathubDeepNestingInsideAComponentIsAnError(t *testing.T) {
	deep := fc{id: "org.deep.App", after: strings.Repeat("<a>", 100000) + strings.Repeat("</a>", 100000)}.xml()
	got, err := readStore(t, Flathub, "flathub", gz(t, flatXML(deep)))
	if !errors.Is(err, errTooDeep) || len(got) != 0 {
		t.Errorf("got %v and %d candidates", err, len(got))
	}
}
