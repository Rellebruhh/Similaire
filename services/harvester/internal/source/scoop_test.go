package source

import (
	"archive/tar"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// manifest is one file of a bucket in a test archive. The folder is the one GitHub makes: BUCKET-master.
func manifest(bucket, name, homepage string, extra ...string) tarEntry {
	body := fmt.Sprintf(`{"version":"1","description":"About %s","homepage":%q`, name, homepage)
	if len(extra) > 0 {
		body += "," + strings.Join(extra, ",")
	}
	return tarEntry{name: bucket + "-master/bucket/" + name + ".json", body: body + "}"}
}

// scoopTwo reads an Extras archive and a Main archive, in the order of policy/sources.json.
func scoopTwo(t *testing.T, extras, main []tarEntry) []Candidate {
	t.Helper()
	return mustRead(t, Scoop, "scoop", tgz(t, extras...), tgz(t, main...))
}

func names(list []Candidate) []string {
	out := []string{}
	for _, c := range list {
		out = append(out, c.Name)
	}
	return out
}

func TestScoopLicenceForms(t *testing.T) {
	var entries []tarEntry
	for name, license := range map[string]string{
		"string":     `"license":"MIT"`,
		"identifier": `"license":{"identifier":"GPL-3.0-only","url":"https://example.org/COPYING"}`,
		"several":    `"license":{"identifier":"BSD-2-Clause, BSD-3-Clause","url":"https://example.org/x"}`,
		"pipe":       `"license":"MIT|Apache-2.0"`,
		"freeware":   `"license":"Freeware"`,
		"none":       `"license":"NONE"`,
		"noassert":   `"license":"noassertion"`,
		"blank":      `"license":"  "`,
		"null":       `"license":null`,
		"number":     `"license":7`,
		"list":       `"license":["MIT"]`,
		"object":     `"license":{"url":"https://example.org/x"}`,
		"idnumber":   `"license":{"identifier":5}`,
		"absent":     `"x":1`,
	} {
		entries = append(entries, manifest("Main", name, "https://"+name+".example/", license))
	}
	got := scoopTwo(t, nil, entries)
	have := map[string]string{}
	for _, c := range got {
		have[c.Name] = strOf(c.License)
	}
	want := map[string]string{
		"string": "MIT", "identifier": "GPL-3.0-only", "several": "<nil>", "pipe": "MIT|Apache-2.0", "freeware": "Freeware", "none": "<nil>",
		"noassert": "<nil>", "blank": "<nil>", "null": "<nil>", "number": "<nil>", "list": "<nil>", "object": "<nil>", "idnumber": "<nil>", "absent": "<nil>",
	}
	if !reflect.DeepEqual(have, want) {
		t.Errorf("got %v\nwant %v", have, want)
	}
}

func TestScoopLeavesOutVariants(t *testing.T) {
	extras := []tarEntry{
		manifest("Extras", "foo-bar", "https://foo.example/"),      // a variant of foo in the other bucket
		manifest("Extras", "git-extras", "https://other.example/"), // starts like git, but is another product
		manifest("Extras", "php-nts", "https://windows.php.net/"),
		manifest("Extras", "php", "https://windows.php.net"),
	}
	main := []tarEntry{
		manifest("Main", "foo", "http://FOO.example"), // the same homepage in other letters, and http
		manifest("Main", "git", "https://gitforwindows.org"),
		manifest("Main", "git-with-openssh", "https://gitforwindows.org/"),
		manifest("Main", "nodejs", "https://nodejs.org"),
		manifest("Main", "nodejs-lts", "https://nodejs.org"),
		manifest("Main", "nodejsx", "https://nodejs.org"), // no dash: not a variant
		manifest("Main", "openssl", "https://openssl.org"),
		manifest("Main", "openssl-lts", "https://openssl.org"),
		manifest("Main", "openssl-lts-light", "https://openssl.org"),
		manifest("Main", "gh", "https://gh.example"),
		manifest("Main", "gh-cli", "https://other-gh.example"), // another homepage: stays
	}
	got := scoopTwo(t, extras, main)
	want := []string{"foo", "gh", "gh-cli", "git", "git-extras", "nodejs", "nodejsx", "openssl", "php"}
	// nodejsx shares nodejs.org with nodejs and is kept apart with a part.
	if !reflect.DeepEqual(names(got), want) {
		t.Fatalf("got\n%v\nwant\n%v", names(got), want)
	}
	m := map[string]Candidate{}
	for _, c := range got {
		m[c.Name] = c
	}
	if m["nodejs"].Part != "" || m["nodejsx"].Part != "nodejsx" {
		t.Errorf("parts: %q %q", m["nodejs"].Part, m["nodejsx"].Part)
	}
}

func TestScoopVariantsAreCountedInTheStats(t *testing.T) {
	var main []tarEntry
	for i := 0; i < 30; i++ {
		main = append(main, manifest("Main", fmt.Sprintf("app%d", i), fmt.Sprintf("https://app%d.example", i)))
	}
	main = append(main, manifest("Main", "app1-lts", "https://app1.example"), manifest("Main", "app2-nts", "https://app2.example"))
	_, st, err := readStats(t, readScoop, "scoop", tgz(t), tgz(t, main...))
	if err != nil || st.Items != 32 || st.Out != 30 || st.Left[leftVariant] != 2 {
		t.Errorf("%v %+v", err, st)
	}
}

func TestScoopTakesOnlyFilesDirectlyInBucket(t *testing.T) {
	good := manifest("Main", "good", "https://good.example/")
	body := func(n string) string { return `{"homepage":"https://` + n + `.example/"}` }
	entries := []tarEntry{
		{name: "Main-master/", kind: tar.TypeDir},
		{name: "Main-master/bucket/", kind: tar.TypeDir},
		good,
		{name: "Main-master/deprecated/old.json", body: body("old")},
		{name: "Main-master/bucket/sub/nested.json", body: body("nested")},
		{name: "Main-master/bucket/readme.txt", body: "x"},
		{name: "Main-master/bucket/linked.json", kind: tar.TypeSymlink, body: "../../etc/passwd"},
		{name: "Main-master/bucket/hard.json", kind: tar.TypeLink, body: "Main-master/bucket/good.json"},
		{name: "Main-master/bucket/.json", body: body("nameless")},
		{name: "bucket/toplevel.json", body: body("toplevel")},
		{name: "Main-master/scripts/bucket/deep.json", body: body("deep")},
		{name: "Main-master/Bucket/case.json", body: body("case")},
		{name: "Main-master/bucket/UPPER.JSON", body: body("upper")},
		{name: "Main-master/bucket//double.json", body: body("double")},
		{name: "a/b/bucket/c.json", body: body("c")},
		{name: "Main-master/bucket/folder.json/inner.json", body: body("inner")},
	}
	got := scoopTwo(t, nil, entries)
	if !reflect.DeepEqual(names(got), []string{"good"}) {
		t.Errorf("got %v, want only good", names(got))
	}
}

func TestScoopSourceURLNamesTheBucketAndTheFile(t *testing.T) {
	got := scoopTwo(t,
		[]tarEntry{manifest("Extras", "telegram", "https://telegram.org")},
		[]tarEntry{manifest("Main", "git", "https://gitforwindows.org"), manifest("Main", "odd name?#", "https://odd.example")})
	m := byURL(got)
	for _, want := range []string{
		"https://github.com/ScoopInstaller/Extras/blob/master/bucket/telegram.json",
		"https://github.com/ScoopInstaller/Main/blob/master/bucket/git.json",
		"https://github.com/ScoopInstaller/Main/blob/master/bucket/odd%20name%3F%23.json",
	} {
		if _, ok := m[want]; !ok {
			t.Errorf("no candidate with %s in %v", want, m)
		}
	}
}

func TestScoopSameNameInBothBucketsIsOneProduct(t *testing.T) {
	got := scoopTwo(t,
		[]tarEntry{manifest("Extras", "flux", "https://justgetflux.com")},
		[]tarEntry{manifest("Main", "flux", "https://fluxcd.io"), manifest("Main", "other", "https://other.example")})
	if len(got) != 2 || strOf(got[0].URL) != "https://justgetflux.com" || !strings.Contains(got[0].SourceURL, "/Extras/") {
		t.Errorf("the first address (Extras) must keep the name: %+v", got)
	}
}

func TestScoopOneNameTwiceInOneArchiveKeepsTheFirstInTheArchive(t *testing.T) {
	got := scoopTwo(t, []tarEntry{
		manifest("Extras", "twice", "https://first.example"),
		manifest("Extras", "other", "https://other.example"),
		manifest("Extras", "twice", "https://second.example"),
	}, nil)
	if len(got) != 2 || strOf(got[1].URL) != "https://first.example" {
		t.Errorf("%+v", got)
	}
}

func TestScoopOrderDoesNotDependOnTheArchive(t *testing.T) {
	a := []tarEntry{manifest("Main", "b", "https://b.example"), manifest("Main", "a", "https://a.example"), manifest("Main", "c", "https://c.example")}
	b := []tarEntry{a[2], a[0], a[1]}
	x, y := scoopTwo(t, nil, a), scoopTwo(t, nil, b)
	if !reflect.DeepEqual(x, y) || !reflect.DeepEqual(names(x), []string{"a", "b", "c"}) {
		t.Errorf("%v %v", names(x), names(y))
	}
}

func TestScoopNeedsAHomepage(t *testing.T) {
	good := []tarEntry{}
	for i := 0; i < 20; i++ {
		good = append(good, manifest("Main", fmt.Sprintf("good%d", i), fmt.Sprintf("https://good%d.example", i)))
	}
	good = append(good,
		tarEntry{name: "Main-master/bucket/nohome.json", body: `{"description":"no homepage"}`},
		tarEntry{name: "Main-master/bucket/blank.json", body: `{"homepage":"  ","description":"x"}`},
	)
	got, st, err := readStats(t, readScoop, "scoop", tgz(t), tgz(t, good...))
	if err != nil || len(got) != 20 || st.Left[leftNoLink] != 2 {
		t.Errorf("%v %d %+v", err, len(got), st)
	}
}

func TestScoopOldHomepageBecomesHTTPS(t *testing.T) {
	got := scoopTwo(t, nil, []tarEntry{manifest("Main", "old", "http://old.example/app")})
	if strOf(got[0].URL) != "https://old.example/app" || got[0].RepoURL != nil {
		t.Errorf("%+v", got[0])
	}
}

func TestScoopManifestThatIsTooLargeIsLeftOut(t *testing.T) {
	var entries []tarEntry
	for i := 0; i < 30; i++ {
		entries = append(entries, manifest("Main", fmt.Sprintf("good%d", i), fmt.Sprintf("https://good%d.example", i)))
	}
	big := manifest("Main", "big", "https://big.example", `"notes":"`+strings.Repeat("x", 2<<20)+`"`)
	entries = append(entries, big)
	got, st, err := readStats(t, readScoop, "scoop", tgz(t), tgz(t, entries...))
	if err != nil || len(got) != 30 || st.Left[leftTooBig] != 1 {
		t.Errorf("%v %d %+v", err, len(got), st)
	}
}

func TestScoopBrokenArchiveIsAnError(t *testing.T) {
	good := tgz(t, manifest("Main", "a", "https://a.example"), manifest("Main", "b", "https://b.example"))
	for name, body := range map[string][]byte{
		"cut short":         good[:len(good)-20],
		"not gzip":          []byte("plain text"),
		"gzip of not a tar": gz(t, []byte("this is not a tar archive at all, just text, long enough to fill a block ........................................................................................................................................................................................................................")),
	} {
		got, err := readStore(t, Scoop, "scoop", body, tgz(t))
		if err == nil || len(got) != 0 {
			t.Errorf("%s: got %v and %d candidates", name, err, len(got))
		}
	}
}

func TestScoopRealManifests(t *testing.T) {
	extras, main := scoopArchive(t, "Extras", "Extras-master"), scoopArchive(t, "Main", "Main-master")
	got := mustRead(t, Scoop, "scoop", extras, main)
	if !reflect.DeepEqual(names(got), []string{"010editor", "7zip", "git", "nodejs", "telegram"}) {
		t.Fatalf("got %v (git-with-openssh and nodejs-lts are variants)", names(got))
	}
	m := map[string]Candidate{}
	for _, c := range got {
		m[c.Name] = c
	}
	git := m["git"]
	want := Candidate{
		Source: "scoop", SourceURL: "https://github.com/ScoopInstaller/Main/blob/master/bucket/git.json", Name: "git",
		Tagline: str("A free and open source distributed version control system designed to handle everything from small to very large projects with speed and efficiency."),
		URL:     str("https://gitforwindows.org"), License: str("GPL-2.0-only"), Topics: []string{},
	}
	if git.Tagline == nil || !strings.HasPrefix(*git.Tagline, "A free and open source distributed version control system") {
		t.Fatalf("%+v", git)
	}
	want.Tagline = git.Tagline
	if !reflect.DeepEqual(git, want) {
		t.Errorf("\n got %+v\nwant %+v", git, want)
	}
	if strOf(m["7zip"].License) != "<nil>" || strOf(m["010editor"].License) != "Proprietary" || strOf(m["telegram"].License) != "GPL-3.0-only" {
		t.Errorf("licences: %s %s %s", strOf(m["7zip"].License), strOf(m["010editor"].License), strOf(m["telegram"].License))
	}
	if !strings.Contains(m["telegram"].SourceURL, "/Extras/") || !strings.Contains(m["nodejs"].SourceURL, "/Main/") {
		t.Errorf("%s %s", m["telegram"].SourceURL, m["nodejs"].SourceURL)
	}
}

func TestScoopLimitCoversBothArchivesTogether(t *testing.T) {
	lowerLimit(t, &unpackLimit, 1<<20)
	pad := strings.Repeat(" ", 300<<10)
	archive := func(bucket string) []byte {
		return tgz(t, manifest(bucket, "a", "https://a-"+bucket+".example", `"notes":"`+pad+`"`), manifest(bucket, "b", "https://b-"+bucket+".example", `"notes":"`+pad+`"`))
	}
	// Each archive unpacks to about 600 KiB, which is within the limit alone.
	if _, err := readStore(t, Scoop, "scoop", archive("Extras"), tgz(t)); err != nil {
		t.Fatalf("one archive of 600 KiB: %v", err)
	}
	got, err := readStore(t, Scoop, "scoop", archive("Extras"), archive("Main"))
	if !errors.Is(err, errUnpackLimit) || len(got) != 0 {
		t.Errorf("two archives of 600 KiB with a limit of 1 MiB: got %v and %d candidates", err, len(got))
	}
}
