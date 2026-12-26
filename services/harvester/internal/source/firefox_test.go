package source

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

func ffAddon(slug string, name, summary any, users int64) map[string]any {
	return map[string]any{
		"slug": slug, "name": name, "summary": summary, "default_locale": "en-US", "created": "2020-01-02T03:04:05Z",
		"last_updated": "2026-12-01T03:04:05Z", "average_daily_users": users, "categories": []string{"privacy-security", "Bookmarks"},
	}
}

func ffServe(results ...any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pgJSON(w, map[string]any{"page_size": 50, "count": 1000, "next": nil, "results": results})
	}
}

func TestFirefoxFallsBackToTheDefaultLanguage(t *testing.T) {
	de := ffAddon("de-only", map[string]string{"de": "Nur Deutsch", "fr": "Seulement"}, map[string]string{"de": "Eine Zusammenfassung"}, 5000)
	de["default_locale"] = "de"
	en := ffAddon("both", map[string]string{"de": "Deutsch", "en-US": "English"}, map[string]string{"de": "Zusammenfassung", "en-US": "Summary"}, 5000)
	en["default_locale"] = "de" // en-US still comes first
	got, _, err, _, _ := pgRun(t, readFirefox, "firefox-addons", ffServe(de, en, ffAddon("small", map[string]string{"en-US": "S"}, nil, 3)))
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Name != "Nur Deutsch" || strOf(got[0].Tagline) != "Eine Zusammenfassung" {
		t.Errorf("default language: %q, %q", got[0].Name, strOf(got[0].Tagline))
	}
	if got[1].Name != "English" || strOf(got[1].Tagline) != "Summary" {
		t.Errorf("en-US first: %q, %q", got[1].Name, strOf(got[1].Tagline))
	}
}

func TestFirefoxFields(t *testing.T) {
	a := ffAddon("my-addon", map[string]string{"en-US": "My Addon"}, nil, 12345)
	got, st, err, _, _ := pgRun(t, readFirefox, "firefox-addons", ffServe(a, ffAddon("small", map[string]string{"en-US": "S"}, nil, 3)))
	if err != nil {
		t.Fatal(err)
	}
	want := Candidate{
		Source: "firefox-addons", SourceURL: "https://addons.mozilla.org/firefox/addon/my-addon/", Name: "My Addon",
		URL: str("https://addons.mozilla.org/firefox/addon/my-addon/"), Topics: []string{"privacy-security", "bookmarks"},
		CreatedAt: at("2020-01-02T03:04:05Z"), LastActivityAt: at("2026-12-01T03:04:05Z"), Users: num(12345),
	}
	if len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
	if st.Left[leftBelowMin] != 1 {
		t.Errorf("left %v", st.Left)
	}
}

func TestFirefoxSummaryCanBeNullAndNameCanBeAPlainString(t *testing.T) {
	// With a language in the request AMO writes plain strings, and a summary may be null.
	a := ffAddon("plain", "Plain Name", "Plain summary", 5000)
	b := ffAddon("nosummary", map[string]string{"en-US": "No Summary"}, nil, 5000)
	got, _, err, _, _ := pgRun(t, readFirefox, "firefox-addons", ffServe(a, b, ffAddon("small", "S", nil, 3)))
	if err != nil || len(got) != 2 || got[0].Name != "Plain Name" || strOf(got[0].Tagline) != "Plain summary" || got[1].Tagline != nil {
		t.Errorf("got %+v and %v", got, err)
	}
}

func TestFirefoxLeavesOutNamelessAddons(t *testing.T) {
	a := ffAddon("nameless", map[string]string{"de": "  "}, nil, 5000)
	results := []any{a, ffAddon("ok", map[string]string{"en-US": "Ok"}, nil, 5000), ffAddon("small", "S", nil, 3)}
	for i := 0; i < 27; i++ { // one nameless add-on in 30 is no changed format
		results = append(results, ffAddon(fmt.Sprintf("more%d", i), "More", nil, 4000))
	}
	got, st, err, _, _ := pgRun(t, readFirefox, "firefox-addons", ffServe(results...))
	if err != nil || len(got) != 28 || st.Left[leftNoName] != 1 {
		t.Errorf("got %v, %v, left %v", pgNames(got), err, st.Left)
	}
}

func TestFirefoxAsksForThePagesOfTheUsersList(t *testing.T) {
	small := ffAddon("small", "S", nil, 3)
	_, _, _, log, _ := pgRun(t, readFirefox, "firefox-addons", ffServe(small))
	u, err := url.Parse("https://" + log.all()[0])
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/api/v5/addons/search/" || q.Get("type") != "extension" || q.Get("sort") != "users" || q.Get("page_size") != "50" || q.Get("page") != "1" {
		t.Errorf("asked %s", u)
	}
}

func TestFirefoxRealCut(t *testing.T) {
	body := readFile(t, "firefox_page.json")
	pages := 0
	got, _, err, _, _ := pgRun(t, readFirefox, "firefox-addons", func(w http.ResponseWriter, r *http.Request) {
		pages++
		if pages == 1 {
			_, _ = w.Write(body)
			return
		}
		ffServe(ffAddon("small", "S", nil, 3))(w, r)
	})
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, got, testNow)
	u := byURL(got)["https://addons.mozilla.org/firefox/addon/ublock-origin/"]
	if u.Name != "uBlock Origin" || *u.Users != 11569186 || strOf(u.Tagline) != "Finally, an efficient wide-spectrum content blocker. Easy on CPU and memory." || u.Topics[0] != "privacy-security" {
		t.Errorf("ublock: %+v", u)
	}
}
