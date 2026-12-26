package source

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

var wdWant = []string{"Q166142", "Q620615", "Q193424", "Q1254596", "Q218616", "Q341"}

var wdClassIn = regexp.MustCompile(`wd:(Q[0-9]+)`)

// wdRow is one binding of a SPARQL answer. lang is the Q number of the language of the website, or "".
func wdRow(q, label, desc, site, lang string) map[string]any {
	row := map[string]any{"item": map[string]any{"type": "uri", "value": "http://www.wikidata.org/entity/" + q}}
	if label != "" {
		row["itemLabel"] = map[string]any{"xml:lang": "en", "type": "literal", "value": label}
	}
	if desc != "" {
		row["itemDescription"] = map[string]any{"xml:lang": "en", "type": "literal", "value": desc}
	}
	if site != "" {
		row["site"] = map[string]any{"type": "uri", "value": site}
	}
	if lang != "" {
		row["lang"] = map[string]any{"type": "uri", "value": "http://www.wikidata.org/entity/" + lang}
	}
	return row
}

func wdAnswer(rows ...map[string]any) []byte {
	if rows == nil {
		rows = []map[string]any{}
	}
	b, err := json.Marshal(map[string]any{
		"head":    map[string]any{"vars": []string{"item", "itemLabel", "itemDescription", "site", "lang"}},
		"results": map[string]any{"bindings": rows},
	})
	if err != nil {
		panic(err)
	}
	return b
}

// wdServer answers the query of every class with the given body. A class without a body gets one row of its own, so that
// no class is empty.
type wdServer struct {
	bodies  map[string][]byte
	queries []string
	accepts []string
}

func (s *wdServer) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		s.queries = append(s.queries, q)
		s.accepts = append(s.accepts, r.Header.Get("Accept"))
		m := wdClassIn.FindStringSubmatch(q)
		if m == nil {
			http.Error(w, "no class", http.StatusBadRequest)
			return
		}
		body, ok := s.bodies[m[1]]
		if !ok {
			body = wdAnswer(wdRow("Q9"+m[1][1:], "Filler "+m[1], "", "https://filler"+strings.ToLower(m[1])+".example/", ""))
		}
		w.Header().Set("Content-Type", "application/sparql-results+json;charset=utf-8")
		_, _ = w.Write(body)
	}
}

func wdRun(t testing.TB, bodies map[string][]byte) ([]Candidate, pagedStats, error, *wdServer, *pgLog, []time.Duration) {
	t.Helper()
	srv := &wdServer{bodies: bodies}
	list, st, err, log, clock := pgRun(t, readWikidata, "wikidata", srv.handler())
	return list, st, err, srv, log, clock.Slept()
}

func TestWikidataSkipsUnnamedItems(t *testing.T) {
	list, st, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(
		wdRow("Q1", "Real Name", "A thing", "https://real.example/", ""),
		wdRow("Q80689", "Q80689", "", "https://microsoft.example/access", ""), // the label is only the Q number
		wdRow("Q7", "", "no label at all", "https://nolabel.example/", ""),    // no label
		wdRow("Q8", "   ", "blank label", "https://blank.example/", ""),       // a blank label
		wdRow("Q10", "Q10 Browser", "", "https://q10.example/", ""),           // a name that starts with a Q number is a name
		wdRow("Q11", "Q", "", "https://justq.example/", ""),                   // so is "Q"
	)})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range list {
		if !strings.HasPrefix(c.Name, "Filler") {
			names = append(names, c.Name)
		}
	}
	if !reflect.DeepEqual(names, []string{"Real Name", "Q10 Browser", "Q"}) {
		t.Errorf("got %v", names)
	}
	if st.Left[leftNoName] != 3 {
		t.Errorf("left out: %v", st.Left)
	}
}

func TestWikidataFields(t *testing.T) {
	list, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(wdRow("Q42", "Douglas App", "An app for answers", "https://app.example/", "Q1860"))})
	if err != nil {
		t.Fatal(err)
	}
	want := Candidate{
		Source: "wikidata", SourceURL: "https://www.wikidata.org/wiki/Q42", Name: "Douglas App", Tagline: str("An app for answers"),
		URL: str("https://app.example/"), Topics: []string{},
	}
	if !reflect.DeepEqual(list[0], want) {
		t.Errorf("\n got %+v\nwant %+v", list[0], want)
	}
}

func TestWikidataWaitsAMinute(t *testing.T) {
	_, st, err, _, log, slept := wdRun(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if log.n() != 6 || st.Requests != 6 {
		t.Fatalf("%d requests, want one for each of the six classes", log.n())
	}
	// A pause before every request but the first, and none after the last.
	want := []time.Duration{time.Minute, time.Minute, time.Minute, time.Minute, time.Minute}
	if !reflect.DeepEqual(slept, want) {
		t.Errorf("pauses %v, want %v", slept, want)
	}
	if st.Took != 5*time.Minute {
		t.Errorf("took %v", st.Took)
	}
}

func TestWikidataAsksOneClassAtATimeInTheOrderOfThePlan(t *testing.T) {
	_, _, err, srv, _, _ := wdRun(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, q := range srv.queries {
		got = append(got, wdClassIn.FindStringSubmatch(q)[1])
		if n := len(wdClassIn.FindAllString(q, -1)); n != 1 {
			t.Errorf("a query names %d classes", n)
		}
	}
	if !reflect.DeepEqual(got, wdWant) {
		t.Errorf("classes %v, want %v", got, wdWant)
	}
	for _, a := range srv.accepts {
		if a != "application/sparql-results+json" {
			t.Errorf("accept %q", a)
		}
	}
}

func TestWikidataQueryLeavesOutEndedProducts(t *testing.T) {
	_, _, err, srv, log, _ := wdRun(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range srv.queries {
		for _, part := range []string{
			"wdt:P31 wd:Q", "p:P856 ?st.", "?st ps:P856 ?site; a wikibase:BestRank.",
			"FILTER NOT EXISTS { ?st pq:P582 []. }",
			"FILTER NOT EXISTS { ?item wdt:P2669|wdt:P576|wdt:P582|wdt:P730 []. }",
			"OPTIONAL { ?st pq:P407 ?lang. }",
			"?itemLabel", "?itemDescription", `wikibase:language "en"`,
		} {
			if !strings.Contains(q, part) {
				t.Errorf("the query has no %q:\n%s", part, q)
			}
		}
	}
	u, perr := url.Parse("https://" + log.all()[0])
	if perr != nil || u.Path != "/sparql" || u.Query().Get("query") == "" {
		t.Errorf("asked %v: %v", u, perr)
	}
}

func TestWikidataOneListingPerItem(t *testing.T) {
	// The same item is in two classes, and in one of them with another site.
	list, st, err, _, _, _ := wdRun(t, map[string][]byte{
		"Q166142": wdAnswer(wdRow("Q42", "Twice", "d", "https://twice.example/", "")),
		"Q620615": wdAnswer(wdRow("Q42", "Twice", "d", "https://twice.example/", ""), wdRow("Q43", "Once", "d", "https://once.example/", "")),
	})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range list {
		if c.SourceURL == "https://www.wikidata.org/wiki/Q42" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("Q42 is listed %d times", n)
	}
	if st.Items != 7 || len(list) != 1+1+4 {
		t.Errorf("items %d, listings %d", st.Items, len(list))
	}
}

func TestWikidataPicksTheEnglishWebsite(t *testing.T) {
	const (
		de, en = "Q188", "Q1860"
	)
	cases := []struct {
		name string
		rows []map[string]any
		want string
	}{
		{"english beats german", []map[string]any{wdRow("Q5", "X", "", "https://de.example.de/", de), wdRow("Q5", "X", "", "https://example.com/very/long/address", en)}, "https://example.com/very/long/address"},
		{"no language is as good as english", []map[string]any{wdRow("Q5", "X", "", "https://short.de/", de), wdRow("Q5", "X", "", "https://example.com/very/long", "")}, "https://example.com/very/long"},
		{"the shortest without scheme and www", []map[string]any{wdRow("Q5", "X", "", "https://www.longer-name.example/", en), wdRow("Q5", "X", "", "http://short.io", en)}, "https://short.io"},
		{"www does not count", []map[string]any{wdRow("Q5", "X", "", "https://www.ab.example/", ""), wdRow("Q5", "X", "", "https://abc.example/", "")}, "https://www.ab.example/"},
		{"a tie goes to the first by address", []map[string]any{wdRow("Q5", "X", "", "https://bbb.example/", ""), wdRow("Q5", "X", "", "https://aaa.example/", "")}, "https://aaa.example/"},
		{"no english at all: still the shortest", []map[string]any{wdRow("Q5", "X", "", "https://long-address.example/", de), wdRow("Q5", "X", "", "https://s.example/", "Q150")}, "https://s.example/"},
		{"one site in many languages", []map[string]any{wdRow("Q5", "X", "", "https://one.example/", de), wdRow("Q5", "X", "", "https://one.example/", en), wdRow("Q5", "X", "", "https://one.example/", "Q150")}, "https://one.example/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen []string
			for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 0, 2}} {
				var rows []map[string]any
				for _, i := range order {
					if i < len(tc.rows) {
						rows = append(rows, tc.rows[i])
					}
				}
				list, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(rows...)})
				if err != nil {
					t.Fatal(err)
				}
				for _, c := range list {
					if c.SourceURL == "https://www.wikidata.org/wiki/Q5" {
						seen = append(seen, strOf(c.URL))
					}
				}
			}
			for _, got := range seen {
				if got != tc.want {
					t.Fatalf("got %v, want %q every time", seen, tc.want)
				}
			}
			if len(seen) < 3 {
				t.Fatalf("Q5 was not listed every time: %v", seen)
			}
		})
	}
}

func TestWikidataSharedSiteIsSplitByQNumber(t *testing.T) {
	list, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(
		wdRow("Q100", "Hundred", "", "https://shared.example/", ""),
		wdRow("Q5", "Five", "", "https://shared.example", ""),
		wdRow("Q70", "Seventy", "", "https://other.example/", ""),
	)})
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string]string{}
	for _, c := range list {
		parts[c.Name] = c.Part
	}
	if parts["Five"] != "" || parts["Hundred"] != "q100" || parts["Seventy"] != "" {
		t.Errorf("parts %v", parts)
	}
}

func TestWikidataHTTPLinksBecomeHTTPS(t *testing.T) {
	list, st, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(wdRow("Q5", "Old", "", "http://old.example/", ""), wdRow("Q6", "New", "", "https://new.example/", ""))})
	if err != nil {
		t.Fatal(err)
	}
	if strOf(list[0].URL) != "https://old.example/" || st.HTTP != 1 {
		t.Errorf("got %q, %d changed", strOf(list[0].URL), st.HTTP)
	}
}

func TestWikidataOddRowsAreLeftOut(t *testing.T) {
	good := make([]map[string]any, 0, 30)
	for i := 1; i <= 29; i++ {
		good = append(good, wdRow(fmt.Sprintf("Q%d", i), fmt.Sprintf("App %d", i), "", fmt.Sprintf("https://app%d.example/", i), ""))
	}
	odd := []map[string]any{
		{"item": map[string]any{"type": "uri", "value": "http://www.wikidata.org/entity/Q500"}, "itemLabel": 5, "site": map[string]any{"value": "https://x.example/"}}, // a number as a label
		wdRow("Q501", "Elsewhere", "", "https://x.example/", ""),
	}
	odd[1]["item"] = map[string]any{"type": "uri", "value": "http://evil.example/entity/Q501"} // not an item of Wikidata
	odd = append(odd, wdRow("Q502", "Bare", "", "https://bare.example/", ""))
	odd[2]["item"] = map[string]any{"type": "uri", "value": "Q502"} // only the number, no address
	list, st, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(append(good, odd...)...)})
	if err != nil {
		t.Fatal(err)
	}
	if st.Left[leftOdd] != 3 {
		t.Errorf("left out %v", st.Left)
	}
	for _, c := range list {
		if strings.Contains(c.SourceURL, "Q500") || strings.Contains(c.SourceURL, "Q501") {
			t.Errorf("odd row listed: %+v", c)
		}
	}
	// 3 of 20 is too many
	var rows []map[string]any
	for i := 0; i < 3; i++ {
		rows = append(rows, map[string]any{"item": 7})
	}
	for i := 1; i <= 17; i++ {
		rows = append(rows, wdRow(fmt.Sprintf("Q%d", i), fmt.Sprintf("App %d", i), "", fmt.Sprintf("https://app%d.example/", i), ""))
	}
	if _, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(rows...), "Q620615": wdAnswer(wdRow("Q601", "A", "", "https://a.example/", "")), "Q193424": wdAnswer(wdRow("Q602", "B", "", "https://b.example/", ""))}); err == nil {
		t.Error("3 odd rows of 22 are more than a tenth, and that is no error")
	}
}

func TestWikidataCutOffAnswerIsAnError(t *testing.T) {
	whole := wdAnswer(
		wdRow("Q1", "One", "d", "https://one.example/", ""), wdRow("Q2", "Two", "d", "https://two.example/", ""),
		wdRow("Q3", "Three", "d", "https://three.example/", ""))
	cuts := map[string][]byte{
		"in the middle of a row":    whole[:len(whole)*2/3],
		"after a whole row":         whole[:strings.Index(string(whole), `},{"item"`)+1],
		"after the opening bracket": whole[:strings.Index(string(whole), `"bindings":[`)+len(`"bindings":[`)],
		"an error text at the end":  append(append([]byte(nil), whole[:len(whole)/2]...), []byte("\njava.util.concurrent.TimeoutException\n")...),
		"only the head":             whole[:strings.Index(string(whole), `"results"`)-1],
	}
	for what, body := range cuts {
		t.Run(what, func(t *testing.T) {
			for _, class := range []string{"Q166142", "Q341"} { // the first and the last class
				list, _, err, _, _, _ := wdRun(t, map[string][]byte{class: body})
				if !errors.Is(err, errCutOff) || list != nil {
					t.Errorf("class %s: got %d items and %v", class, len(list), err)
				}
			}
		})
	}
	if _, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": whole}); err != nil {
		t.Errorf("the whole answer: %v", err)
	}
}

func TestWikidataAnAnswerWithoutResultsIsAnError(t *testing.T) {
	for what, body := range map[string]string{
		"no results":    `{"head":{"vars":[]}}`,
		"no bindings":   `{"head":{"vars":[]},"results":{}}`,
		"a list":        `[]`,
		"bindings null": `{"results":{"bindings":null}}`,
		"a string":      `"timeout"`,
	} {
		t.Run(what, func(t *testing.T) {
			list, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q620615": []byte(body)})
			if err == nil || list != nil {
				t.Errorf("got %d items and %v", len(list), err)
			}
		})
	}
}

func TestWikidataAClassWithoutRowsIsAnError(t *testing.T) {
	// Every class has thousands of items: none is a sign that the query broke, not a short list.
	list, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q193424": wdAnswer()})
	if !errors.Is(err, errEmptyClass) || list != nil {
		t.Errorf("got %d items and %v", len(list), err)
	}
}

func TestWikidataOrderDoesNotDependOnTheAnswer(t *testing.T) {
	rows := []map[string]any{
		wdRow("Q10", "Ten", "", "https://ten.example/", ""), wdRow("Q9", "Nine", "", "https://nine.example/", ""),
		wdRow("Q100", "Hundred", "", "https://hundred.example/", ""), wdRow("Q2", "Two", "", "https://two.example/", ""),
	}
	var first []Candidate
	for i := 0; i < 4; i++ {
		shuffled := append([]map[string]any(nil), rows...)
		shuffled[0], shuffled[i] = shuffled[i], shuffled[0]
		list, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(shuffled...)})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = list
		} else if !reflect.DeepEqual(list, first) {
			t.Fatalf("a different order of rows gave another list")
		}
	}
	want := []string{"Two", "Nine", "Ten", "Hundred"}
	var got []string
	for _, c := range first {
		if !strings.HasPrefix(c.Name, "Filler") {
			got = append(got, c.Name)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order %v, want by the number of the item: %v", got, want)
	}
}

func TestWikidataRealCut(t *testing.T) {
	list, st, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": readFile(t, "wikidata_class.json"), "Q620615": readFile(t, "wikidata_lang.json")})
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, list, testNow)
	by := byURL(list)
	if c := by["https://www.wikidata.org/wiki/Q80689"]; c.Name != "" {
		t.Errorf("an item whose label is its Q number was listed: %+v", c)
	}
	if c := by["https://www.wikidata.org/wiki/Q104856562"]; strOf(c.URL) != "https://vega.github.io/vega/" {
		t.Errorf("vega: %+v", c)
	}
	if c := by["https://www.wikidata.org/wiki/Q1050986"]; strOf(c.URL) != "http://www.iopus.com/iMacros/" && strOf(c.URL) != "https://www.iopus.com/iMacros/" {
		t.Errorf("imacros: %+v", c)
	}
	if c := by["https://www.wikidata.org/wiki/Q1062467"]; strOf(c.URL) != "https://tortoisesvn.net/" || c.Name != "TortoiseSVN" {
		t.Errorf("tortoise: %+v", c)
	}
	if st.Items == 0 || st.Out != len(list) {
		t.Errorf("stats %+v", st)
	}
}

func TestWikidataRowsThatDisagreeGiveTheSameListingInAnyOrder(t *testing.T) {
	a := wdRow("Q5", "Zeta", "second", "https://x.example/", "")
	b := wdRow("Q5", "Alpha", "first", "https://x.example/", "")
	var seen []string
	for _, rows := range [][]map[string]any{{a, b}, {b, a}} {
		list, _, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(rows...)})
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, list[0].Name+"/"+strOf(list[0].Tagline))
	}
	if seen[0] != seen[1] {
		t.Errorf("the order of the rows changed the listing: %v", seen)
	}
}

func TestWikidataStatsSayWhichLanguageWasChosen(t *testing.T) {
	_, st, err, _, _, _ := wdRun(t, map[string][]byte{"Q166142": wdAnswer(
		wdRow("Q1", "One", "", "https://one.example/", "Q1860"),
		wdRow("Q2", "Two", "", "https://two.example/", ""),
		wdRow("Q3", "Three", "", "https://three.example/", "Q188"),
		wdRow("Q3", "Three", "", "https://three-too.example/", "Q150"),
	)})
	if err != nil {
		t.Fatal(err)
	}
	// The five other classes get one filler row each, with no language.
	want := map[string]int{"English": 1, "no language": 6, "other language": 1}
	if !reflect.DeepEqual(st.ByLanguage, want) || st.Multi != 1 || st.PerClass["Q166142"] != 4 || st.PerClass["Q341"] != 1 {
		t.Errorf("by language %v, several websites %d, per class %v", st.ByLanguage, st.Multi, st.PerClass)
	}
}

func TestWikidataTriesAreAMinuteApart(t *testing.T) {
	// A 503 without Retry-After, twice, then an answer: the client's own pause of a second and four seconds would send a
	// heavy query three times in five seconds. Every pause, between tries or between queries, must be a minute.
	srv := &wdServer{}
	inner := srv.handler()
	fails := 0
	h := func(w http.ResponseWriter, r *http.Request) {
		if fails < 2 {
			fails++
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		inner(w, r)
	}
	_, st, err, _, clock := pgRun(t, readWikidata, "wikidata", h)
	if err != nil {
		t.Fatal(err)
	}
	slept := clock.Slept()
	if len(slept) != 2+5 {
		t.Fatalf("pauses %v, want two between tries and five between queries", slept)
	}
	for _, d := range slept {
		if d < time.Minute {
			t.Errorf("a pause of %v: pauses %v", d, slept)
		}
	}
	if st.Took < 7*time.Minute {
		t.Errorf("took %v", st.Took)
	}
}

func TestWikidataAnswerWithARetryAfterOfASecondIsStillAMinute(t *testing.T) {
	srv := &wdServer{}
	inner := srv.handler()
	fails := 0
	h := func(w http.ResponseWriter, r *http.Request) {
		if fails < 1 {
			fails++
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		inner(w, r)
	}
	_, _, err, _, clock := pgRun(t, readWikidata, "wikidata", h)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range clock.Slept() {
		if d < time.Minute {
			t.Errorf("a pause of %v: %v", d, clock.Slept())
		}
	}
}
