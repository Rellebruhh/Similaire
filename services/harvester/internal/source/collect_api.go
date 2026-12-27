package source

import (
	"context"
	"fmt"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// This file is what the collect command needs from the package and the readers keep to themselves: the numbers that a
// reader counts (the exported readers drop them), the rules that make a candidate fit the gate, and the pattern of a
// repo that GitHub can be asked for. Nothing here reads anything of its own.

// Counts are the numbers one reader counted, by a label that the code chose. A label never holds text of a listing, so a
// count is safe to print in a public log.
type Counts map[string]int

func (n Counts) add(label string, value int) {
	if value != 0 {
		n[label] += value
	}
}

func (st storeStats) counts(n Counts) {
	n.add("items", st.Items)
	n.add("listings", st.Out)
	n.add("http links made https", st.HTTP)
	n.add("listings that share a link", st.Shared)
	for reason, k := range st.Left {
		n.add("left out: "+reason, k)
	}
}

func (st pagedStats) counts(n Counts) {
	st.storeStats.counts(n)
	n.add("requests", st.Requests)
	n.add("distinct items", st.Distinct)
	n.add("items with more than one website", st.Multi)
	for class, k := range st.PerClass {
		n.add("rows of "+class, k)
	}
	for language, k := range st.ByLanguage {
		n.add("websites: "+language, k)
	}
}

func (st pageStats) counts() Counts {
	n := Counts{}
	n.add("pages in the sitemap", st.InSitemap)
	n.add("pages read", st.Read)
	n.add("pages with an app", st.Candidates)
	n.add("dates from the page", st.FromPage)
	n.add("dates from the sitemap", st.FromLastmod)
	n.add("pages without app data", st.NoApp)
	n.add("requests", st.Requests)
	n.add("pages that failed", st.Failed)
	n.add("pages that wait", st.Waiting)
	n.add("dates raised", st.Raised)
	n.add("pages taken down today", st.GoneToday)
	n.add("sitemap parts", st.SitemapParts)
	n.add("sitemap parts that failed", st.SitemapFailed)
	return n
}

// IsLaunchSite says whether a source is read page by page (Pages) and not with a reader.
func IsLaunchSite(s Source) bool { return s.Page != "" }

// ReadCounted reads one source that is not a launch site with the reader of its name, and says what the reader counted.
// A source that no reader knows is an error, so that a new line of policy/sources.json shows up as a failed source.
func ReadCounted(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time, token string, topics []string) ([]Candidate, Counts, error) {
	n := Counts{}
	var (
		list []Candidate
		err  error
	)
	storeOf := func(read func(context.Context, *safehttp.Client, Source, Limits, time.Time) ([]Candidate, storeStats, error)) {
		var st storeStats
		list, st, err = read(ctx, c, s, l, now)
		st.counts(n)
	}
	pagedOf := func(read func(context.Context, *safehttp.Client, Source, Limits, time.Time) ([]Candidate, pagedStats, error)) {
		var st pagedStats
		list, st, err = read(ctx, c, s, l, now)
		st.counts(n)
	}
	plain := func(read Reader) {
		list, err = read(ctx, c, s, l, now)
		n.add("listings", len(list))
	}
	switch s.Name {
	case "homebrew":
		plain(Homebrew)
	case "flathub":
		storeOf(readFlathub)
	case "f-droid", "izzyondroid":
		storeOf(readFDroid)
	case "scoop":
		storeOf(readScoop)
	case "appimagehub":
		storeOf(readAppImage)
	case "obsidian-plugins":
		storeOf(readObsidian)
	case "wordpress-plugins":
		pagedOf(readWordPress)
	case "firefox-addons":
		pagedOf(readFirefox)
	case "open-vsx":
		pagedOf(readOpenVSX)
	case "mcp-registry":
		pagedOf(readMCPRegistry)
	case "huggingface-spaces":
		pagedOf(readHuggingFace)
	case "wikidata":
		pagedOf(readWikidata)
	case "hackernews":
		plain(HackerNews)
	case githubSource:
		storeOf(func(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, storeStats, error) {
			return readGitHubSearch(ctx, c, token, topics, s, l, now)
		})
	default:
		return nil, n, fmt.Errorf("%s: there is no reader for this source", s.Name)
	}
	return list, n, err
}

// ReadPagesCounted is Pages with the numbers of the run.
func ReadPagesCounted(ctx context.Context, c *safehttp.Client, s Source, l Limits, known []Page, now time.Time) ([]Page, []string, Counts, error) {
	pages, gone, st, err := readPages(ctx, c, s, l, known, now)
	return pages, gone, st.counts(), err
}

// Prepare is the last thing that happens to a candidate before it is written: an old http:// main link becomes https://
// (the gate takes only https) and every value is made to fit the gate. The input is not changed.
func Prepare(c Candidate, now time.Time) Candidate {
	c, _ = upgradeHTTP(c)
	return fit(c, now)
}
