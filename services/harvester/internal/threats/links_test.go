package threats_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

type linkCase struct {
	Raw  string  `json:"raw"`
	Link *string `json:"link"`
	Host *string `json:"host"`
	// Repo is the key of the GitHub repo that the link names, or null.
	Repo *string `json:"repo"`
}

// linkCases is fixtures/links.json, which the gate's own tests read too (link.rs): for every link that is not null,
// parse_link of the gate finds the same host.
func linkCases(t *testing.T) []linkCase {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "fixtures", "links.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []linkCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 60 {
		t.Fatalf("only %d cases", len(cases))
	}
	return cases
}

func TestCleanLinkMatchesTheFixture(t *testing.T) {
	for _, tc := range linkCases(t) {
		link, host, ok := threats.CleanLink(tc.Raw)
		if tc.Link == nil {
			if ok || link != "" || host != "" {
				t.Errorf("CleanLink(%q) = %q, %q, %v; want not ok", tc.Raw, link, host, ok)
			}
			continue
		}
		if !ok || link != *tc.Link || host != *tc.Host {
			t.Errorf("CleanLink(%q) = %q, %q, %v; want %q, %q", tc.Raw, link, host, ok, *tc.Link, *tc.Host)
		}
	}
}

// RepoKey is the key that the gate writes for the same link (link.rs checks parse_link(link).key against the same file).
func TestRepoKeyMatchesTheFixture(t *testing.T) {
	github := 0
	for _, tc := range linkCases(t) {
		key, ok := threats.RepoKey(tc.Raw)
		if tc.Repo == nil {
			if ok || key != "" {
				t.Errorf("RepoKey(%q) = %q, %v; want none", tc.Raw, key, ok)
			}
			continue
		}
		github++
		if !ok || key != *tc.Repo {
			t.Errorf("RepoKey(%q) = %q, %v; want %q", tc.Raw, key, ok, *tc.Repo)
		}
	}
	if github < 15 {
		t.Errorf("only %d repos in the fixture", github)
	}
}

// A repo needs a link that CleanLink reads, so a key never comes out of an address that the gate would read differently.
func TestRepoKeyNeedsAReadableLink(t *testing.T) {
	for _, raw := range []string{"http://github.com/o/r", "https://github.com\\@evil.example/o/r", "github.com/o/r", "https://evil.example/https://github.com/o/r", ""} {
		if key, ok := threats.RepoKey(raw); ok {
			t.Errorf("RepoKey(%q) = %q", raw, key)
		}
	}
}

func TestAskableKey(t *testing.T) {
	for key, want := range map[string]bool{
		"github.com/o/r": true, "github.com/a-b/c_d.e": true, "github.com/Owner/repo": false, "github.com/-a/r": false,
		"github.com/a_b/r": false, "github.com/o/.": false, "github.com/o/..": false, "github.com/o": false, "github.com/o/r/x": false,
		"gitlab.com/o/r": false, "github.com/" + strings.Repeat("a", 39) + "/r": true, "github.com/" + strings.Repeat("a", 40) + "/r": false,
		"github.com/o/" + strings.Repeat("r", 100): true, "github.com/o/" + strings.Repeat("r", 101): false, "": false,
	} {
		if got := threats.AskableKey(key); got != want {
			t.Errorf("AskableKey(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestFixtureHasTheInputsOfTheReview(t *testing.T) {
	have := map[string]bool{}
	for _, tc := range linkCases(t) {
		have[tc.Raw] = true
	}
	for _, raw := range []string{
		"https://evil.example\\", "https://ev%69l.example/", "https://ev\til.example/", "https://ev\nil.example/",
		"https://good.example\\@evil.example/", "https:/evil.example", "HTTPS://Evil.Example./x",
		"https://user:pw@evil.example/", "https://evil.example:443/x", "https://evil.example:8443/",
		"https://ｅｖｉｌ.example/", "https://пример.example/", "https://straße.example/",
		"https://ev\u00adil.example/", "https://1.2.3.4/",
	} {
		if !have[raw] {
			t.Errorf("the fixture does not have %q", raw)
		}
	}
}

// What CleanLink gives is what it read: reading it again changes nothing, so the link that is written is the link
// that was checked.
func TestCleanLinkIsStable(t *testing.T) {
	for _, tc := range linkCases(t) {
		if tc.Link == nil {
			continue
		}
		link, host, ok := threats.CleanLink(*tc.Link)
		if !ok || link != *tc.Link || host != *tc.Host {
			t.Errorf("CleanLink(%q) = %q, %q, %v", *tc.Link, link, host, ok)
		}
	}
}

func TestHostOfReadsLinksWithCleanLink(t *testing.T) {
	for _, tc := range linkCases(t) {
		got, ok := threats.HostOf(tc.Raw)
		switch {
		case tc.Link == nil && ok && !strings.Contains(tc.Raw, "://") && !strings.ContainsAny(tc.Raw, "/\\"):
			// a bare host name of the last catalog is read as a host, see TestHostOf
		case tc.Link == nil && ok:
			t.Errorf("HostOf(%q) = %q for a link that is not read", tc.Raw, got)
		case tc.Link != nil && (!ok || got != *tc.Host):
			t.Errorf("HostOf(%q) = %q, %v; want %q", tc.Raw, got, ok, *tc.Host)
		}
	}
}

// A host that the gate can read must be a host that the filter is asked about. These are the four addresses that
// Go once did not read and the gate did. Now collect never writes them, and Select never has them.
func TestAddressesThatTwoReadersReadDifferentlyAreNotReadAtAll(t *testing.T) {
	for _, raw := range []string{"https://evil.example\\", "https://ev%69l.example/", "https://ev\til.example/", "https://ev\nil.example/"} {
		if _, _, ok := threats.CleanLink(raw); ok {
			t.Errorf("CleanLink(%q) is ok", raw)
		}
		if got := threats.Select(20_800, []string{raw}, nil); !slices.Equal(got, nil) && len(got) != 0 {
			t.Errorf("Select asks %v for %q", got, raw)
		}
	}
}

func TestCleanLinkOfVeryLongAddresses(t *testing.T) {
	long := "https://good.example/" + strings.Repeat("a", 3000)
	if _, _, ok := threats.CleanLink(long); ok {
		t.Error("the gate refuses a link of more than 2048 characters, so there is no reason to write one")
	}
	if _, _, ok := threats.CleanLink("https://good.example/" + strings.Repeat("a", 1000)); !ok {
		t.Error("a link of 1000 characters is fine")
	}
}

// alternating is a label of letters and different Han characters. The punycode step of x/net v0.62.0 took 18 seconds for
// 30,000 of each (GO-2026-7051).
func alternating(n int) string {
	var b strings.Builder
	for r := rune(0x4e00); r < rune(0x4e00+n); r++ {
		b.WriteByte('a')
		b.WriteRune(r)
	}
	return b.String() + ".example"
}

// A host of a megabyte of characters that need work must be refused at once, before the rules of an address bar see it.
func TestHugeHostsAreRefusedBeforeAnyUnicodeWork(t *testing.T) {
	for name, host := range map[string]string{
		"letters and Han": alternating(30_000),
		"combining marks": "a" + strings.Repeat("́", 500_000) + ".example",
		"wide letters":    strings.Repeat("ｅ", 350_000) + ".example",
		"many labels":     strings.Repeat("ü.", 400_000) + "example",
		"punycode":        "xn--" + strings.Repeat("a", 1<<20) + ".example",
		"just over limit": strings.Repeat("a", 1001) + ".example",
		"cyrillic":        strings.Repeat("п", 600) + ".example",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			if link, h, ok := threats.CleanLink("https://" + host + "/x"); ok || link != "" || h != "" {
				t.Fatalf("read a link with %d bytes of host", len(host))
			}
			if _, ok := threats.HostOf(host); ok {
				t.Fatalf("HostOf read %d bytes of host", len(host))
			}
			if d := time.Since(start); d > 250*time.Millisecond {
				t.Fatalf("took %v: the host was worked on before it was refused", d)
			}
		})
	}
}

func TestHostsJustWithinTheLimitAreStillRead(t *testing.T) {
	// 60 + 1 + 60 + ... the longest name a DNS can have is 253 characters, and its writing may be longer than that.
	name := strings.Repeat(strings.Repeat("a", 60)+".", 3) + "example"
	if _, _, ok := threats.CleanLink("https://" + name + "/"); !ok {
		t.Fatal("a host of 190 characters is fine")
	}
	cy := strings.Repeat("п", 40) + ".example" // 80 bytes, 40 letters
	if _, _, ok := threats.CleanLink("https://" + cy + "/"); !ok {
		t.Fatal("a Cyrillic label of 40 letters is fine")
	}
}

// The limit on the host as written, with no timing: a soft hyphen is two bytes and the conversion takes it away, so the
// host is good.example whatever their number, and only the limit decides.
func TestHostLongerThan1000BytesIsRefusedAndOneOf1000IsRead(t *testing.T) {
	const soft = "\u00ad" // two bytes
	atLimit := "good" + strings.Repeat(soft, 494) + ".example"
	overLimit := "good" + strings.Repeat(soft, 500) + ".example"
	if len(atLimit) != 1000 || len(overLimit) != 1012 {
		t.Fatalf("the hosts are %d and %d bytes", len(atLimit), len(overLimit))
	}
	link, host, ok := threats.CleanLink("https://" + atLimit + "/")
	if !ok || host != "good.example" || link != "https://good.example/" {
		t.Fatalf("a host of 1000 bytes: %q, %q, %v", link, host, ok)
	}
	if got, ok := threats.HostOf(atLimit); !ok || got != "good.example" {
		t.Fatalf("HostOf of 1000 bytes: %q, %v", got, ok)
	}
	if link, host, ok := threats.CleanLink("https://" + overLimit + "/"); ok || link != "" || host != "" {
		t.Fatalf("a host of 1012 bytes was read: %q, %q", link, host)
	}
	if got, ok := threats.HostOf(overLimit); ok {
		t.Fatalf("HostOf of 1012 bytes was read: %q", got)
	}
}
