package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

// This file holds what the tests of the five store readers share, and the tests that go over all five.

// reply is what a test server answers for one address.
type reply struct {
	body []byte
	// packed says that the body is sent with Content-Encoding: gzip, so that Go unpacks it on the way.
	packed bool
}

// serve answers the addresses of a source, in the order of policy/sources.json, with the given bodies. Every other
// address is a 404.
func serve(t testing.TB, s Source, bodies ...[]byte) (*safehttp.Client, *safehttptest.Clock) {
	t.Helper()
	replies := make([]reply, len(bodies))
	for i, b := range bodies {
		replies[i] = reply{body: b}
	}
	return serveReplies(t, s, replies...)
}

func serveReplies(t testing.TB, s Source, replies ...reply) (*safehttp.Client, *safehttptest.Clock) {
	t.Helper()
	if len(replies) > len(s.URLs) {
		t.Fatalf("source %s has %d addresses, got %d bodies", s.Name, len(s.URLs), len(replies))
	}
	byAddress := map[string]reply{}
	var hosts []string
	for i, raw := range s.URLs {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, u.Host)
		if i < len(replies) {
			byAddress[u.Host+u.Path] = replies[i]
		}
	}
	return safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := byAddress[r.Host+r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if got.packed {
			w.Header().Set("Content-Encoding", "gzip")
		}
		_, _ = w.Write(got.body)
	}), hosts...)
}

// readStore runs a reader against a test server that answers with bodies.
func readStore(t testing.TB, rd Reader, source string, bodies ...[]byte) ([]Candidate, error) {
	t.Helper()
	s := sourceNamed(t, source)
	_, l := realPolicy(t)
	c, clock := serve(t, s, bodies...)
	return rd(t.Context(), c, s, l, clock.Now())
}

// readStats runs the reader behind a Reader that also tells what it left out.
func readStats(t testing.TB, rd func(context.Context, *safehttp.Client, Source, Limits, time.Time) ([]Candidate, storeStats, error), source string, bodies ...[]byte) ([]Candidate, storeStats, error) {
	t.Helper()
	s := sourceNamed(t, source)
	_, l := realPolicy(t)
	c, clock := serve(t, s, bodies...)
	return rd(t.Context(), c, s, l, clock.Now())
}

func mustRead(t *testing.T, rd Reader, source string, bodies ...[]byte) []Candidate {
	t.Helper()
	got, err := readStore(t, rd, source, bodies...)
	if err != nil {
		t.Fatalf("%s: %v", source, err)
	}
	wellFormed(t, got, testNow)
	return got
}

func gz(t testing.TB, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// tarEntry is one file of a test archive.
type tarEntry struct {
	name string
	body string
	// kind is a tar type flag, '0' (a file) when it is zero.
	kind byte
	// size is what the header says, the length of the body when it is zero.
	size int64
}

func tgz(t testing.TB, entries ...tarEntry) []byte {
	t.Helper()
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: kind, Mode: 0o644, ModTime: time.Unix(0, 0)}
		if kind == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if kind == tar.TypeSymlink {
			h.Linkname = e.body
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if kind == tar.TypeReg {
			if _, err := w.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return gz(t, raw.Bytes())
}

func jsonBytes(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readFile(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lowerLimit(t testing.TB, p *int64, v int64) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func byURL(list []Candidate) map[string]Candidate {
	m := map[string]Candidate{}
	for _, c := range list {
		m[c.SourceURL] = c
	}
	return m
}

func strOf(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

// storeCase is one of the five readers, with a way to make answers for it.
type storeCase struct {
	name   string
	source string
	reader Reader
	// build is an answer (one body for every address of the source) with good apps that can be read, and odd items that
	// can't, because a field has the wrong type.
	build func(t *testing.T, good, odd int) [][]byte
	// empty is a well-formed answer that holds no app.
	empty func(t *testing.T) [][]byte
	// bomb is an answer that explodes when it is unpacked, to be read with the limit lowered to 1 MiB.
	bomb func(t *testing.T) []reply
	// limit is the variable that holds the largest answer that is accepted.
	limit *int64
	// explodes is the error the bomb must give.
	explodes error
}

func storeCases() []storeCase {
	return []storeCase{
		{
			name: "Flathub", source: "flathub", reader: Flathub,
			build: func(t *testing.T, good, odd int) [][]byte {
				var parts []string
				for i := 0; i < good; i++ {
					parts = append(parts, fc{id: fmt.Sprintf("org.good.App%d", i)}.xml())
				}
				for i := 0; i < odd; i++ {
					parts = append(parts, `<component type="desktop-application"><id>org.odd.App</id></component>`) // no name, no bundle
				}
				return [][]byte{gz(t, flatXML(parts...))}
			},
			empty: func(t *testing.T) [][]byte {
				return [][]byte{gz(t, flatXML(fc{typ: "addon", id: "org.good.Addon"}.xml()))}
			},
			bomb: func(t *testing.T) []reply {
				return []reply{{body: gz(t, flatXML(strings.Repeat("<!-- -->", 1<<18)))}}
			},
			limit: &unpackLimit, explodes: errUnpackLimit,
		},
		{
			name: "FDroid", source: "f-droid", reader: FDroid,
			build: func(t *testing.T, good, odd int) [][]byte {
				pkgs := map[string]any{}
				for i := 0; i < good; i++ {
					pkgs[fmt.Sprintf("org.good.app%d", i)] = fdPkg(map[string]any{"name": map[string]string{"en-US": "Good"}})
				}
				for i := 0; i < odd; i++ {
					pkgs[fmt.Sprintf("org.odd.app%d", i)] = fdPkg(map[string]any{"name": 5})
				}
				return [][]byte{fdIndex(t, pkgs)}
			},
			empty: func(t *testing.T) [][]byte { return [][]byte{fdIndex(t, map[string]any{})} },
			bomb: func(t *testing.T) []reply {
				return []reply{{body: gz(t, []byte(`{"packages":{"x":{"metadata":{"summary":{"en":"`+strings.Repeat("a", 4<<20)+`"}}}}}`)), packed: true}}
			},
			limit: &fdroidMaxBytes, explodes: safehttp.ErrTooLarge,
		},
		{
			name: "Scoop", source: "scoop", reader: Scoop,
			build: func(t *testing.T, good, odd int) [][]byte {
				var entries []tarEntry
				for i := 0; i < good; i++ {
					entries = append(entries, tarEntry{name: fmt.Sprintf("Extras-master/bucket/good%d.json", i), body: fmt.Sprintf(`{"homepage":"https://good%d.example/","description":"d"}`, i)})
				}
				for i := 0; i < odd; i++ {
					entries = append(entries, tarEntry{name: fmt.Sprintf("Extras-master/bucket/odd%d.json", i), body: `{"homepage":["not","a","string"]}`})
				}
				return [][]byte{tgz(t, entries...), tgz(t)}
			},
			empty: func(t *testing.T) [][]byte {
				return [][]byte{tgz(t, tarEntry{name: "Extras-master/README.md", body: "x"}), tgz(t)}
			},
			bomb: func(t *testing.T) []reply {
				return []reply{{body: tgz(t, tarEntry{name: "Extras-master/bucket/big.json", body: strings.Repeat(" ", 4<<20)})}, {body: tgz(t)}}
			},
			limit: &unpackLimit, explodes: errUnpackLimit,
		},
		{
			name: "AppImageHub", source: "appimagehub", reader: AppImageHub,
			build: func(t *testing.T, good, odd int) [][]byte {
				items := []any{}
				for i := 0; i < good; i++ {
					items = append(items, aiItem(fmt.Sprintf("Good%d", i), fmt.Sprintf("o/good%d", i)))
				}
				for i := 0; i < odd; i++ {
					items = append(items, map[string]any{"name": 7})
				}
				return [][]byte{jsonBytes(t, map[string]any{"items": items})}
			},
			empty: func(t *testing.T) [][]byte { return [][]byte{jsonBytes(t, map[string]any{"items": []any{}})} },
			bomb: func(t *testing.T) []reply {
				return []reply{{body: gz(t, []byte(`{"items":[{"name":"`+strings.Repeat("a", 4<<20)+`"}]}`)), packed: true}}
			},
			limit: &appimageMaxBytes, explodes: safehttp.ErrTooLarge,
		},
		{
			name: "ObsidianPlugins", source: "obsidian-plugins", reader: ObsidianPlugins,
			build: func(t *testing.T, good, odd int) [][]byte {
				plugins, stats := []any{}, map[string]any{}
				for i := 0; i < good; i++ {
					id := fmt.Sprintf("good%d", i)
					plugins = append(plugins, obPlugin(id, "o/"+id))
					stats[id] = map[string]any{"downloads": 6000, "updated": 1797552069000}
				}
				for i := 0; i < odd; i++ {
					plugins = append(plugins, map[string]any{"id": 5, "name": []int{1}})
				}
				return [][]byte{jsonBytes(t, plugins), jsonBytes(t, stats)}
			},
			empty: func(t *testing.T) [][]byte {
				return [][]byte{jsonBytes(t, []any{obPlugin("small", "o/small")}), jsonBytes(t, map[string]any{"small": map[string]any{"downloads": 1}})}
			},
			bomb: func(t *testing.T) []reply {
				return []reply{{body: jsonBytes(t, []any{obPlugin("good", "o/good")})}, {body: gz(t, []byte(`{"x":{"pad":"`+strings.Repeat("a", 4<<20)+`"}}`)), packed: true}}
			},
			limit: &obsidianMaxBytes, explodes: safehttp.ErrTooLarge,
		},
	}
}

func TestEmptyIndexIsAnError(t *testing.T) {
	for _, tc := range storeCases() {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readStore(t, tc.reader, tc.source, tc.empty(t)...)
			if !errors.Is(err, errNoApps) {
				t.Fatalf("got %v and %d candidates, want errNoApps", err, len(got))
			}
			if _, err := readStore(t, tc.reader, tc.source, tc.build(t, 1, 0)...); err != nil {
				t.Errorf("the same reader on a good answer: %v", err)
			}
		})
	}
}

func TestOddItemIsLeftOut(t *testing.T) {
	for _, tc := range storeCases() {
		t.Run(tc.name, func(t *testing.T) {
			got := mustRead(t, tc.reader, tc.source, tc.build(t, 20, 1)...)
			if len(got) != 20 {
				t.Fatalf("got %d candidates, want the 20 good ones and not the odd one", len(got))
			}
		})
	}
}

func TestTooManyOddItemsIsAnError(t *testing.T) {
	for _, tc := range storeCases() {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readStore(t, tc.reader, tc.source, tc.build(t, 8, 2)...) // 2 of 10 is more than the 10 percent allowed
			if err == nil || !strings.Contains(err.Error(), "2 of 10 items do not fit") || len(got) != 0 {
				t.Fatalf("got %v and %d candidates", err, len(got))
			}
			if _, err := readStore(t, tc.reader, tc.source, tc.build(t, 9, 1)...); err != nil {
				t.Errorf("1 of 10 is exactly what is allowed: %v", err)
			}
		})
	}
}

func TestReadersAreDeterministic(t *testing.T) {
	flat := gz(t, readFile(t, "flathub_components.xml"))
	scoopMain := scoopArchive(t, "Main", "Main-master")
	scoopExtras := scoopArchive(t, "Extras", "Extras-master")
	runs := []struct {
		name   string
		rd     Reader
		source string
		bodies [][]byte
	}{
		{"flathub", Flathub, "flathub", [][]byte{flat}},
		{"f-droid", FDroid, "f-droid", [][]byte{readFile(t, "fdroid_index.json")}},
		{"izzyondroid", FDroid, "izzyondroid", [][]byte{readFile(t, "fdroid_index.json")}},
		{"scoop", Scoop, "scoop", [][]byte{scoopExtras, scoopMain}},
		{"appimagehub", AppImageHub, "appimagehub", [][]byte{readFile(t, "appimage_feed.json")}},
		{"obsidian-plugins", ObsidianPlugins, "obsidian-plugins", [][]byte{readFile(t, "obsidian_plugins.json"), readFile(t, "obsidian_stats.json")}},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			first := mustRead(t, r.rd, r.source, r.bodies...)
			if len(first) == 0 {
				t.Fatal("nothing was read")
			}
			for i := 0; i < 5; i++ {
				again := mustRead(t, r.rd, r.source, r.bodies...)
				if !reflect.DeepEqual(first, again) {
					a, _ := json.Marshal(first)
					b, _ := json.Marshal(again)
					t.Fatalf("two runs on the same files differ:\n%s\n%s", a, b)
				}
			}
		})
	}
}

// scoopArchive packs the real manifests of testdata/scoop/BUCKET the way GitHub does: one folder, and bucket/ in it.
func scoopArchive(t testing.TB, bucket, top string) []byte {
	t.Helper()
	dir, err := os.ReadDir("testdata/scoop/" + bucket)
	if err != nil {
		t.Fatal(err)
	}
	entries := []tarEntry{{name: top + "/", kind: tar.TypeDir}, {name: top + "/bucket/", kind: tar.TypeDir}}
	for _, f := range dir {
		entries = append(entries, tarEntry{name: top + "/bucket/" + f.Name(), body: string(readFile(t, "scoop/"+bucket+"/"+f.Name()))})
	}
	return tgz(t, entries...)
}

func TestUnpackingStopsAtTheLimit(t *testing.T) {
	for _, tc := range storeCases() {
		t.Run(tc.name, func(t *testing.T) {
			lowerLimit(t, tc.limit, 1<<20)
			s := sourceNamed(t, tc.source)
			_, l := realPolicy(t)
			c, clock := serveReplies(t, s, tc.bomb(t)...)
			got, err := tc.reader(t.Context(), c, s, l, clock.Now())
			if !errors.Is(err, tc.explodes) || len(got) != 0 {
				t.Fatalf("got %v and %d candidates, want %v", err, len(got), tc.explodes)
			}
		})
	}
}

func TestTheLimitsAreThoseOfThePlan(t *testing.T) {
	if unpackLimit != 256<<20 {
		t.Errorf("unpacked data is limited to %d, the plan says 256 MB", unpackLimit)
	}
	for name, got := range map[string]int64{"flathub": flathubMaxBytes, "scoop": scoopMaxBytes, "appimagehub": appimageMaxBytes, "obsidian": obsidianMaxBytes} {
		if got != 64<<20 {
			t.Errorf("%s accepts %d bytes, ruling 16 says 64 MB", name, got)
		}
	}
	if fdroidMaxBytes != 256<<20 {
		t.Errorf("f-droid accepts %d bytes, ruling 16 says 256 MB", fdroidMaxBytes)
	}
}

func TestStoresAskOnlyTheirListedHosts(t *testing.T) {
	_, l := realPolicy(t)
	for _, tc := range storeCases() {
		t.Run(tc.name, func(t *testing.T) {
			c, clock := safehttptest.New(t, http.NotFoundHandler(), "other.example.org")
			s := sourceNamed(t, tc.source)
			if _, err := tc.reader(t.Context(), c, s, l, clock.Now()); !errors.Is(err, safehttp.ErrHost) {
				t.Errorf("got %v", err)
			}
			s.URLs = nil
			if _, err := tc.reader(t.Context(), c, s, l, clock.Now()); err == nil {
				t.Error("a source without an address is no error")
			}
		})
	}
}

func TestStoresPassServerErrorsOn(t *testing.T) {
	_, l := realPolicy(t)
	for _, tc := range storeCases() {
		t.Run(tc.name, func(t *testing.T) {
			s := sourceNamed(t, tc.source)
			var hosts []string
			for _, raw := range s.URLs {
				u, _ := url.Parse(raw)
				hosts = append(hosts, u.Host)
			}
			c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusNotFound) }), hosts...)
			_, err := tc.reader(t.Context(), c, s, l, clock.Now())
			var status *safehttp.StatusError
			if !errors.As(err, &status) || status.Code != http.StatusNotFound {
				t.Errorf("got %v, want the 404", err)
			}
		})
	}
}

func TestStoresReturnNothingForABrokenAnswer(t *testing.T) {
	for _, tc := range storeCases() {
		t.Run(tc.name, func(t *testing.T) {
			bodies := tc.build(t, 1, 0)
			for i := range bodies {
				bodies[i] = []byte("this is not the format")
			}
			got, err := readStore(t, tc.reader, tc.source, bodies...)
			if err == nil || len(got) != 0 {
				t.Errorf("got %v and %d candidates", err, len(got))
			}
		})
	}
}

func TestStoreResultsAreWritableAndMatchTheirSource(t *testing.T) {
	for _, tc := range storeCases() {
		t.Run(tc.name, func(t *testing.T) {
			got := mustRead(t, tc.reader, tc.source, tc.build(t, 1, 0)...)
			if len(got) != 1 {
				t.Fatalf("got %d candidates", len(got))
			}
			if got[0].Source != tc.source || got[0].Topics == nil || got[0].Lookup || got[0].Archived {
				t.Errorf("%+v", got[0])
			}
		})
	}
}

func TestErrorsNeverRepeatWhatTheSourceWrote(t *testing.T) {
	// The logs of the job are public and everything a source writes is text from a stranger.
	const marker = "LEAKYWORD"
	bodies := map[string][][]byte{
		"flathub":          {gz(t, []byte(`<components><component type="desktop-application"><id>&`+marker+`;</id></component></components>`))},
		"f-droid":          {[]byte(`{"packages":{"a":{"metadata":` + marker + `}}}`)},
		"scoop":            {gz(t, []byte(marker+strings.Repeat(" ", 600))), tgz(t)},
		"appimagehub":      {[]byte(`{"items": ` + marker + `}`)},
		"obsidian-plugins": {[]byte(`[` + marker + `]`), []byte(`{}`)},
	}
	readers := map[string]Reader{"flathub": Flathub, "f-droid": FDroid, "scoop": Scoop, "appimagehub": AppImageHub, "obsidian-plugins": ObsidianPlugins}
	for source, body := range bodies {
		got, err := readStore(t, readers[source], source, body...)
		if err == nil || len(got) != 0 {
			t.Errorf("%s: got %v and %d candidates", source, err, len(got))
			continue
		}
		// A JSON decoder names the one character it did not expect, and an XML decoder the entity.
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "invalid character") {
			t.Errorf("%s: the error repeats the text of the source: %v", source, err)
		}
	}
}
