package source

import (
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

func ovExt(ns, name string, extra map[string]any, downloads int64) map[string]any {
	m := map[string]any{
		"namespace": ns, "name": name, "displayName": "Display " + name, "description": "About " + name,
		"downloadCount": downloads, "deprecated": false, "timestamp": "2026-12-01T03:04:05.123456Z",
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func ovServe(exts ...any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pgJSON(w, map[string]any{"offset": 0, "totalSize": len(exts), "extensions": exts})
	}
}

func TestOpenVSXHasNoDate(t *testing.T) {
	// timestamp is the last update, so it is never the creation date.
	got, _, err, _, _ := pgRun(t, readOpenVSX, "open-vsx", ovServe(ovExt("pub", "one", nil, 20000), ovExt("pub", "small", nil, 5)))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v and %v", got, err)
	}
	if got[0].CreatedAt != nil {
		t.Errorf("created_at = %v: Open VSX has no creation date", got[0].CreatedAt)
	}
	if got[0].LastActivityAt == nil || !got[0].LastActivityAt.Equal(*at("2026-12-01T03:04:05Z")) {
		t.Errorf("last_activity_at = %v", got[0].LastActivityAt)
	}
}

func TestOpenVSXFields(t *testing.T) {
	deprecated := ovExt("pub", "old", map[string]any{"deprecated": true}, 30000)
	noDisplay := ovExt("my pub", "plain/name", nil, 40000)
	delete(noDisplay, "displayName")
	blank := ovExt("pub", "blank", map[string]any{"displayName": "  "}, 50000)
	got, _, err, _, _ := pgRun(t, readOpenVSX, "open-vsx", ovServe(ovExt("pub", "one", nil, 20000), deprecated, noDisplay, blank, ovExt("pub", "small", nil, 5)))
	if err != nil {
		t.Fatal(err)
	}
	want := Candidate{
		Source: "open-vsx", SourceURL: "https://open-vsx.org/extension/pub/one", Name: "Display one", Tagline: str("About one"),
		URL: str("https://open-vsx.org/extension/pub/one"), Topics: []string{}, LastActivityAt: at("2026-12-01T03:04:05Z"), Users: num(20000),
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("\n got %+v\nwant %+v", got[0], want)
	}
	if !got[1].Archived || got[0].Archived {
		t.Errorf("deprecated is archived: %v and %v", got[0].Archived, got[1].Archived)
	}
	if got[2].Name != "plain/name" || got[2].SourceURL != "https://open-vsx.org/extension/my%20pub/plain%2Fname" {
		t.Errorf("without a display name: %q, %q", got[2].Name, got[2].SourceURL)
	}
	if got[3].Name != "blank" {
		t.Errorf("a blank display name is no name: %q", got[3].Name)
	}
}

func TestOpenVSXLeavesOutWhatHasNoNameOrNamespace(t *testing.T) {
	got, st, err, _, _ := pgRun(t, readOpenVSX, "open-vsx", ovServe(
		ovExt("pub", "one", nil, 20000), ovExt("", "nons", nil, 20000), ovExt("pub", "", nil, 20000), ovExt("..", "x", nil, 20000), ovExt("pub", "small", nil, 5)))
	if err != nil || len(got) != 1 || st.Left[leftNoLink] != 3 {
		t.Errorf("got %v, %v, left %v", pgNames(got), err, st.Left)
	}
}

func TestOpenVSXAsksForTheMostDownloadedFirst(t *testing.T) {
	_, _, _, log, _ := pgRun(t, readOpenVSX, "open-vsx", ovServe(ovExt("pub", "small", nil, 5)))
	u, err := url.Parse("https://" + log.all()[0])
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/api/-/search" || q.Get("size") != "100" || q.Get("offset") != "0" || q.Get("sortBy") != "downloadCount" || q.Get("sortOrder") != "desc" {
		t.Errorf("asked %s", u)
	}
}

func TestOpenVSXGoesOnByTheNumberItGot(t *testing.T) {
	// A server that gives fewer items than asked for must not make the reader skip the ones in between.
	var offsets []string
	h := func(w http.ResponseWriter, r *http.Request) {
		off := r.URL.Query().Get("offset")
		offsets = append(offsets, off)
		switch off {
		case "0":
			pgJSON(w, map[string]any{"offset": 0, "totalSize": 4, "extensions": []any{ovExt("p", "a", nil, 50000), ovExt("p", "b", nil, 50000)}})
		case "2":
			pgJSON(w, map[string]any{"offset": 2, "totalSize": 4, "extensions": []any{ovExt("p", "c", nil, 50000), ovExt("p", "small", nil, 5)}})
		default:
			http.NotFound(w, r)
		}
	}
	got, _, err, _, _ := pgRun(t, readOpenVSX, "open-vsx", h)
	if err != nil || len(got) != 3 || !reflect.DeepEqual(offsets, []string{"0", "2"}) {
		t.Errorf("got %v, %v, asked %v", pgNames(got), err, offsets)
	}
}

func TestOpenVSXRealCut(t *testing.T) {
	body := readFile(t, "openvsx_page.json")
	calls := 0
	got, _, err, _, _ := pgRun(t, readOpenVSX, "open-vsx", func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_, _ = w.Write(body)
			return
		}
		ovServe(ovExt("p", "small", nil, 5))(w, r)
	})
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, got, testNow)
	p := byURL(got)["https://open-vsx.org/extension/meta/pyrefly"]
	if p.Name != "Pyrefly - Python Language Tooling" || *p.Users != 100352112 || p.CreatedAt != nil {
		t.Errorf("pyrefly: %+v", p)
	}
}
