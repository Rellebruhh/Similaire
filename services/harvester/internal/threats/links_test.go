package threats_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

type linkCase struct {
	Raw  string  `json:"raw"`
	Link *string `json:"link"`
	Host *string `json:"host"`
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
