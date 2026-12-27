package source

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func wpPluginJSON(slug, name, tagline string, installs int64, tags any) map[string]any {
	return map[string]any{
		"name": name, "slug": slug, "short_description": tagline, "active_installs": installs,
		"added": "2020-01-02", "last_updated": "2026-12-01 3:04pm GMT", "tags": tags,
	}
}

// wpServe answers every page with the given plugins, and says there is one page.
func wpServe(plugins ...any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pgJSON(w, map[string]any{"info": map[string]any{"page": 1, "pages": 1}, "plugins": plugins})
	}
}

func TestWordPressNamesAreUnescaped(t *testing.T) {
	// Escaped once for HTML, and once only: an &amp; that was written as &amp;amp; stays an &amp;.
	h := wpServe(
		wpPluginJSON("security-optimizer", "Security Optimizer &#8211; The All-In-One", "Keeps it safe &amp; sound &hellip;", 2000, map[string]string{}),
		wpPluginJSON("double", "Tom &amp;amp; Jerry", "x", 2000, map[string]string{}),
		wpPluginJSON("small", "Small", "x", 5, map[string]string{}),
	)
	got, _, err, _, _ := pgRun(t, readWordPress, "wordpress-plugins", h)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Name != "Security Optimizer – The All-In-One" || strOf(got[0].Tagline) != "Keeps it safe & sound …" {
		t.Errorf("got %q and %q", got[0].Name, strOf(got[0].Tagline))
	}
	if got[1].Name != "Tom &amp; Jerry" {
		t.Errorf("unescaped twice or not at all: %q", got[1].Name)
	}
}

func TestWordPressFields(t *testing.T) {
	h := wpServe(wpPluginJSON("my-plugin", "My Plugin", "Does things", 3000, map[string]string{"seo": "SEO", "forms": "Forms", "Block-Editor": "x"}), wpPluginJSON("small", "S", "x", 1, []any{}))
	got, st, err, _, _ := pgRun(t, readWordPress, "wordpress-plugins", h)
	if err != nil {
		t.Fatal(err)
	}
	c := got[0]
	want := Candidate{
		Source: "wordpress-plugins", SourceURL: "https://wordpress.org/plugins/my-plugin/", Name: "My Plugin", Tagline: str("Does things"),
		URL: str("https://wordpress.org/plugins/my-plugin/"), Topics: []string{"block-editor", "forms", "seo"},
		CreatedAt: at("2020-01-02T00:00:00Z"), LastActivityAt: at("2026-12-01T15:04:00Z"), Users: num(3000),
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("\n got %+v\nwant %+v", c, want)
	}
	if st.Items != 2 || st.Out != 1 {
		t.Errorf("stats %+v", st)
	}
}

func TestWordPressEmptyTags(t *testing.T) {
	// WordPress writes [] where it normally writes an object.
	h := wpServe(
		wpPluginJSON("a", "A", "x", 2000, []any{}),
		wpPluginJSON("b", "B", "x", 2000, nil),
		wpPluginJSON("c", "C", "x", 2000, map[string]string{}),
		wpPluginJSON("small", "Small", "x", 2, map[string]string{}),
	)
	got, _, err, _, _ := pgRun(t, readWordPress, "wordpress-plugins", h)
	if err != nil || len(got) != 3 {
		t.Fatalf("got %d items and %v", len(got), err)
	}
	for _, c := range got {
		if c.Topics == nil || len(c.Topics) != 0 {
			t.Errorf("%s: topics %#v, want []", c.Name, c.Topics)
		}
	}
}

func TestWordPressSlugIsOneSegment(t *testing.T) {
	h := wpServe(
		wpPluginJSON("a/../b", "Slash", "x", 2000, map[string]string{}),
		wpPluginJSON("..", "Dots", "x", 2000, map[string]string{}),
		wpPluginJSON("", "Empty", "x", 2000, map[string]string{}),
		wpPluginJSON("ok slug?x=1#y", "Odd", "x", 2000, map[string]string{}),
		wpPluginJSON("small", "Small", "x", 2, map[string]string{}),
	)
	got, st, err, _, _ := pgRun(t, readWordPress, "wordpress-plugins", h)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got {
		if strings.ContainsAny(c.SourceURL, "?# ") || strings.Count(c.SourceURL, "/") != 5 {
			t.Errorf("link %q leaves its place", c.SourceURL)
		}
	}
	if len(got) != 2 || st.Left[leftNoLink] != 2 {
		t.Errorf("got %v, left %v", pgNames(got), st.Left)
	}
}

func TestWordPressAsksWithoutTheBigFields(t *testing.T) {
	_, _, err, log, _ := pgRun(t, readWordPress, "wordpress-plugins", wpServe(wpPluginJSON("small", "S", "x", 1, nil)))
	if err == nil {
		t.Fatal("a list of one small item must not be a result")
	}
	u, perr := url.Parse("https://" + log.all()[0])
	if perr != nil {
		t.Fatal(perr)
	}
	q := u.Query()
	want := map[string]string{
		"action": "query_plugins", "request[browse]": "popular", "request[per_page]": "100", "request[page]": "1",
		"request[fields][description]": "0", "request[fields][sections]": "0", "request[fields][icons]": "0",
		"request[fields][ratings]": "0", "request[fields][versions]": "0", "request[fields][screenshots]": "0", "request[fields][contributors]": "0",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q (%s)", k, q.Get(k), v, u.RawQuery)
		}
	}
	if u.Path != "/plugins/info/1.2/" {
		t.Errorf("path %q", u.Path)
	}
}

func TestWordPressDatesThatDoNotParseAreNull(t *testing.T) {
	odd := wpPluginJSON("odd", "Odd", "x", 2000, nil)
	odd["added"], odd["last_updated"] = "yesterday", "2026-12-01 25:99pm GMT"
	got, _, err, _, _ := pgRun(t, readWordPress, "wordpress-plugins", wpServe(odd, wpPluginJSON("small", "S", "x", 1, nil)))
	if err != nil || len(got) != 1 || got[0].CreatedAt != nil || got[0].LastActivityAt != nil || got[0].Users == nil {
		t.Errorf("got %+v and %v", got, err)
	}
}

func TestWordPressMissingInstallsIsBelowTheMinimum(t *testing.T) {
	p := wpPluginJSON("noinstalls", "N", "x", 0, nil)
	delete(p, "active_installs")
	got, st, err, _, _ := pgRun(t, readWordPress, "wordpress-plugins", wpServe(wpPluginJSON("a", "A", "x", 2000, nil), p))
	if err != nil || len(got) != 1 || st.Left[leftBelowMin] != 1 {
		t.Errorf("got %v, %v, left %v", pgNames(got), err, st.Left)
	}
}

func TestWordPressRealCut(t *testing.T) {
	body := readFile(t, "wordpress_page.json")
	pages := 0
	got, st, err, _, _ := pgRun(t, readWordPress, "wordpress-plugins", func(w http.ResponseWriter, r *http.Request) {
		pages++
		if pages == 1 {
			_, _ = w.Write(body)
			return
		}
		wpServe(wpPluginJSON("small", "S", "x", 1, nil))(w, r)
	})
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, got, testNow)
	by := byURL(got)
	y := by["https://wordpress.org/plugins/wordpress-seo/"]
	if y.Name != "Yoast SEO – Advanced SEO with real-time guidance and built-in AI" || *y.Users != 10000000 || len(y.Topics) != 5 || y.Topics[0] != "llms-txt" {
		t.Errorf("yoast: %+v", y)
	}
	// The cut holds 4 popular plugins, then 2 at the minimum, so the minimum itself is kept. The last page has one small.
	if len(got) != 6 || st.Items != 7 {
		t.Errorf("got %d of %d", len(got), st.Items)
	}
}
