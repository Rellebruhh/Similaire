package source

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func hfSpace(id string, likes int64, card any) map[string]any {
	m := map[string]any{"id": id, "likes": likes, "createdAt": "2025-03-26T19:26:05.000Z", "lastModified": "2026-02-06T12:47:43.000Z"}
	if card != nil {
		m["cardData"] = card
	}
	return m
}

func hfServe(items ...any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { pgJSON(w, items) }
}

func TestHuggingFaceFields(t *testing.T) {
	a := hfSpace("owner/deepsite", 500, map[string]any{"title": "DeepSite v4", "short_description": "Vibe coding", "license": "mit"})
	b := hfSpace("owner/plain-name", 400, map[string]any{"emoji": "x"})
	got, st, err, _, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfServe(a, b, hfSpace("owner/small", 19, nil)))
	if err != nil {
		t.Fatal(err)
	}
	want := Candidate{
		Source: "huggingface-spaces", SourceURL: "https://huggingface.co/spaces/owner/deepsite", Name: "DeepSite v4", Tagline: str("Vibe coding"),
		URL: str("https://huggingface.co/spaces/owner/deepsite"), License: str("mit"), Topics: []string{},
		CreatedAt: at("2025-03-26T19:26:05Z"), LastActivityAt: at("2026-02-06T12:47:43Z"),
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("\n got %+v\nwant %+v", got[0], want)
	}
	if got[1].Name != "plain-name" || got[1].Tagline != nil || got[1].License != nil {
		t.Errorf("without a title: %+v", got[1])
	}
	if st.Left[leftBelowMin] != 1 {
		t.Errorf("left %v", st.Left)
	}
}

func TestHuggingFaceOddCardData(t *testing.T) {
	// cardData is a file the author writes: it can be missing, and its fields can have any type.
	items := []any{
		hfSpace("o/number", 500, map[string]any{"title": 12345, "short_description": 7, "license": 3}),
		hfSpace("o/nocard", 500, nil),
		hfSpace("o/listcard", 500, []any{"title", "x"}),
		hfSpace("o/stringcard", 500, "title: Hi"),
		hfSpace("o/nullcard", 500, nil),
		hfSpace("o/lists", 500, map[string]any{"title": []string{"a"}, "short_description": map[string]any{"a": 1}, "license": []string{"mit", "gpl-3.0"}}),
		hfSpace("o/blank", 500, map[string]any{"title": "   ", "short_description": " ", "license": "  "}),
		hfSpace("o/multiword", 500, map[string]any{"license": "gpl 3 or later"}),
		hfSpace("o/small", 1, nil),
	}
	items[4].(map[string]any)["cardData"] = nil
	got, st, err, _, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfServe(items...))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8 || st.Left[leftOdd] != 0 {
		t.Fatalf("got %d, left %v: one odd cardData must not take an item out", len(got), st.Left)
	}
	for _, c := range got {
		want := strings.TrimPrefix(strings.TrimPrefix(c.SourceURL, "https://huggingface.co/spaces/o/"), "")
		if c.Name != want || c.Tagline != nil || c.License != nil {
			t.Errorf("%s: name %q, tagline %v, licence %v", want, c.Name, c.Tagline, c.License)
		}
	}
}

func TestHuggingFaceOddTypesOutsideTheCard(t *testing.T) {
	// The fields outside cardData are written by Hugging Face, but a wrong type is an odd item and not a failed source.
	bad := map[string]any{"id": "o/badlikes", "likes": "many"}
	noid := map[string]any{"likes": 500}
	items := []any{bad, noid, hfSpace("o/ok", 500, nil)}
	for i := 0; i < 20; i++ {
		items = append(items, hfSpace("o/small"+strings.Repeat("x", i), 1, nil))
	}
	got, st, err, _, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfServe(items...))
	if err != nil || len(got) != 1 || st.Left[leftOdd] != 1 || st.Left[leftNoLink] != 1 {
		t.Errorf("got %v, %v, left %v", pgNames(got), err, st.Left)
	}
}

func TestHuggingFaceLinkNeedsOneOrTwoCleanSegments(t *testing.T) {
	got, st, err, _, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfServe(
		hfSpace("o/ok", 500, nil), hfSpace("legacy", 500, nil), hfSpace("a/b/c", 500, nil), hfSpace("../x", 500, nil), hfSpace("", 500, nil),
		hfSpace("o/sp ace?x#y", 500, nil), hfSpace("o/small", 1, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var links []string
	for _, c := range got {
		links = append(links, c.SourceURL)
	}
	want := []string{"https://huggingface.co/spaces/o/ok", "https://huggingface.co/spaces/legacy", "https://huggingface.co/spaces/o/sp%20ace%3Fx%23y"}
	if !reflect.DeepEqual(links, want) || st.Left[leftNoLink] != 3 {
		t.Errorf("links %v, left %v", links, st.Left)
	}
}

// hfNext serves two pages, the first one with a Link header that is given.
func hfNext(link string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") == "" {
			w.Header().Set("Link", link)
			pgJSON(w, []any{hfSpace("o/first", 500, nil)})
			return
		}
		pgJSON(w, []any{hfSpace("o/second", 1, nil)})
	}
}

func TestHuggingFaceRefusesANextLinkOnAnotherHost(t *testing.T) {
	bad := map[string]string{
		"other host":      `<https://evil.example/api/spaces?cursor=x>; rel="next"`,
		"subdomain":       `<https://cdn.huggingface.co/api/spaces?cursor=x>; rel="next"`,
		"similar host":    `<https://huggingface.co.evil.example/api/spaces?cursor=x>; rel="next"`,
		"login same host": `<https://user:pw@huggingface.co/api/spaces?cursor=x>; rel="next"`,
		"login in url":    `<https://huggingface.co@evil.example/api/spaces?cursor=x>; rel="next"`,
		"other path":      `<https://huggingface.co/api/models?cursor=x>; rel="next"`,
		"path with more":  `<https://huggingface.co/api/spaces/x?cursor=x>; rel="next"`,
		"http":            `<http://huggingface.co/api/spaces?cursor=x>; rel="next"`,
		"other port":      `<https://huggingface.co:8443/api/spaces?cursor=x>; rel="next"`,
		"capitals":        `<https://huggingface.co/API/spaces?cursor=x>; rel="next"`,
	}
	for what, link := range bad {
		t.Run(what, func(t *testing.T) {
			// evil.example is allowed for the client, so that it is the reader that refuses and not the client.
			list, _, err, log, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfNext(link), "evil.example", "cdn.huggingface.co", "huggingface.co.evil.example")
			if !errors.Is(err, errNextOffHost) || list != nil {
				t.Fatalf("got %d items and %v", len(list), err)
			}
			if log.n() != 1 {
				t.Errorf("the link was followed: %v", log.all())
			}
			if strings.Contains(err.Error(), "evil") || strings.Contains(err.Error(), "cursor") {
				t.Errorf("the error repeats the address: %v", err)
			}
		})
	}
}

func TestHuggingFaceFollowsTheLinkOfTheSameHost(t *testing.T) {
	good := map[string]string{
		"absolute":       `<https://huggingface.co/api/spaces?sort=likes&cursor=abc%3D>; rel="next"`,
		"relative":       `</api/spaces?sort=likes&cursor=abc>; rel="next"`,
		"capital host":   `<https://HuggingFace.co/api/spaces?cursor=abc>; rel="next"`,
		"more relations": `<https://huggingface.co/api/spaces?cursor=prev>; rel="prev", <https://huggingface.co/api/spaces?cursor=abc>; rel="next"`,
		"quoted":         `<https://huggingface.co/api/spaces?cursor=abc>; title="x"; rel="next"`,
		"capital rel":    `<https://huggingface.co/api/spaces?cursor=abc>; REL="Next"`,
	}
	for what, link := range good {
		t.Run(what, func(t *testing.T) {
			list, _, err, log, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfNext(link))
			if err != nil || len(list) != 1 || log.n() != 2 {
				t.Errorf("got %d items, %v, %d requests", len(list), err, log.n())
			}
		})
	}
}

func TestHuggingFaceWithoutALinkIsTheEnd(t *testing.T) {
	// The last page has no next link. With items below the minimum on it, that is a whole list.
	got, _, err, log, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfServe(hfSpace("o/a", 500, nil), hfSpace("o/b", 2, nil)))
	if err != nil || len(got) != 1 || log.n() != 1 {
		t.Errorf("got %v, %v, %d requests", pgNames(got), err, log.n())
	}
}

func TestHuggingFaceAsksForTheMostLikedFirst(t *testing.T) {
	_, _, _, log, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfServe(hfSpace("o/s", 1, nil)))
	u, err := url.Parse("https://" + log.all()[0])
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/api/spaces" || q.Get("sort") != "likes" || q.Get("direction") != "-1" || q.Get("limit") != "1000" || q.Get("full") != "true" || q.Has("cursor") {
		t.Errorf("asked %s", u)
	}
}

func TestHuggingFaceTheLinkMayRepeatOnlyOnce(t *testing.T) {
	// A link to the page itself is a repeat of the cursor.
	h := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://huggingface.co/api/spaces?cursor=c1>; rel="next"`)
		pgJSON(w, []any{hfSpace("o/x"+r.URL.Query().Get("cursor"), 500, nil)})
	}
	list, _, err, log, _ := pgRun(t, readHuggingFace, "huggingface-spaces", h)
	if !errors.Is(err, errRepeatedCursor) || list != nil || log.n() != 2 {
		t.Errorf("got %d items, %v, %d requests", len(list), err, log.n())
	}
}

func TestHuggingFaceRealCut(t *testing.T) {
	var cut []json.RawMessage
	if err := json.Unmarshal(readFile(t, "huggingface_page.json"), &cut); err != nil {
		t.Fatal(err)
	}
	// The cut holds only well liked spaces, so a space below the minimum ends the list.
	items := []any{hfSpace("o/small", 1, nil)}
	for _, c := range cut {
		items = append([]any{c}, items...)
	}
	got, _, err, _, _ := pgRun(t, readHuggingFace, "huggingface-spaces", hfServe(items...))
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, got, testNow)
	d := byURL(got)["https://huggingface.co/spaces/enzostvs/deepsite"]
	if d.Name != "DeepSite v4" || strOf(d.Tagline) != "Generate any application by Vibe Coding it" || strOf(d.License) != "mit" {
		t.Errorf("deepsite: %+v", d)
	}
}
