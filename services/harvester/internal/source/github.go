package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/contract"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

const (
	githubSource  = "github"
	githubGraphQL = "https://api.github.com/graphql"
	ghMaxBytes    = 16 << 20
	// ghChunk is how many repos one lookup asks for. A query for 100 took 8.5 to 9.2 seconds and GitHub gives up after
	// 10, so a slow day would stop the run.
	ghChunk = 50
	// ghSmallest is where a query that GitHub does not answer in time is no longer split: it fails the lookup.
	ghSmallest = 5
	// ghLowPoints is where the job waits for the reset: GitHub gives 1,000 points an hour, the search costs about 230
	// and a lookup of 50 repos costs 1.
	ghLowPoints = 50
	// ghAgain is how many times a request is asked again when GitHub says to slow down.
	ghAgain = 5
	// ghForbiddenTries is how often a repo that answers FORBIDDEN is asked for before it is left out.
	ghForbiddenTries = 3
	// ghMaxWait is the longest single pause, whatever GitHub asks for.
	ghMaxWait = time.Hour
)

// ghRepoFields is what is asked of every repo, in a search and in a lookup.
const ghRepoFields = `
fragment repoFields on Repository {
  nameWithOwner
  description
  homepageUrl
  isArchived
  isDisabled
  isPrivate
  pushedAt
  createdAt
  stargazerCount
  licenseInfo { spdxId }
  repositoryTopics(first: 20) { nodes { topic { name } } }
  owner { __typename ... on User { createdAt } ... on Organization { createdAt } }
}`

// ghNamesQuery asks for names only: a page of 100 with all fields takes about as long as GitHub allows.
const ghNamesQuery = `query($q: String!, $after: String, $first: Int!) {
  rateLimit { cost remaining resetAt }
  search(query: $q, type: REPOSITORY, first: $first, after: $after) {
    pageInfo { hasNextPage endCursor }
    nodes { ... on Repository { nameWithOwner } }
  }
}`

// ghRecord is a repo as GitHub describes it.
type ghRecord struct {
	NameWithOwner  string  `json:"nameWithOwner"`
	Description    *string `json:"description"`
	HomepageURL    *string `json:"homepageUrl"`
	IsArchived     bool    `json:"isArchived"`
	IsDisabled     bool    `json:"isDisabled"`
	IsPrivate      bool    `json:"isPrivate"`
	PushedAt       *string `json:"pushedAt"`
	CreatedAt      *string `json:"createdAt"`
	StargazerCount *int64  `json:"stargazerCount"`
	LicenseInfo    *struct {
		SpdxID *string `json:"spdxId"`
	} `json:"licenseInfo"`
	RepositoryTopics *struct {
		Nodes []struct {
			Topic *struct {
				Name string `json:"name"`
			} `json:"topic"`
		} `json:"nodes"`
	} `json:"repositoryTopics"`
	Owner *struct {
		CreatedAt *string `json:"createdAt"`
	} `json:"owner"`
}

// owner and name split nameWithOwner. ok is false for anything but two parts.
func (r ghRecord) split() (owner, name string, ok bool) {
	owner, name, ok = strings.Cut(r.NameWithOwner, "/")
	return owner, name, ok && owner != "" && name != "" && !strings.Contains(name, "/")
}

func (r ghRecord) topics() []string {
	out := []string{}
	if r.RepositoryTopics != nil {
		for _, n := range r.RepositoryTopics.Nodes {
			if n.Topic != nil && n.Topic.Name != "" {
				out = append(out, strings.ToLower(n.Topic.Name))
			}
		}
	}
	return out
}

// candidate is the listing of a repo: nameWithOwner after the slash as name, the homepage as url, the repo as repo_url
// and source_url, and NOASSERTION as no licence. A homepage without a scheme gets https://.
func (r ghRecord) candidate(source string, lookup bool) Candidate {
	_, name, _ := r.split()
	repo := "https://github.com/" + r.NameWithOwner
	c := Candidate{
		Source: source, SourceURL: repo, Name: name, RepoURL: &repo, Topics: r.topics(), Archived: r.IsArchived,
		Stars: r.StargazerCount, Lookup: lookup,
		CreatedAt: parseTime(r.CreatedAt), LastActivityAt: parseTime(r.PushedAt),
	}
	if r.Description != nil {
		c.Tagline = text(*r.Description)
	}
	if r.HomepageURL != nil {
		if home := text(strings.TrimSpace(*r.HomepageURL)); home != nil {
			if !strings.Contains(*home, "://") {
				s := "https://" + *home
				home = &s
			}
			c.URL = home
		}
	}
	if r.LicenseInfo != nil && r.LicenseInfo.SpdxID != nil {
		c.License = licenseOf(*r.LicenseInfo.SpdxID)
	}
	if r.Owner != nil {
		c.OwnerCreatedAt = parseTime(r.Owner.CreatedAt)
	}
	return c
}

func parseTime(s *string) *time.Time {
	if s == nil {
		return nil
	}
	t, err := time.Parse(time.RFC3339, *s)
	if err != nil {
		return nil
	}
	return &t
}

// ghClient asks the GraphQL API and keeps the count of points that GitHub reports, so that it can wait before it runs
// out.
type ghClient struct {
	c         *safehttp.Client
	token     string
	address   string
	known     bool
	remaining int
	resetAt   time.Time
}

// ghError is one error of a GraphQL answer. Its message is thrown away: it names the repo and can name anything.
type ghError struct {
	Type  string
	Alias string // the first element of the path, when it is a string
	// Exact is true when the path is that alias and nothing below it: the error is about the repo itself, not about a
	// field of it.
	Exact bool
	// Below is the rest of the path after the alias.
	Below []any
}

var errorTypePattern = regexp.MustCompile(`^[A-Z][A-Z_]{0,39}$`)

// raw is the error of an answer the way GitHub writes it.
func parseErrors(raw []json.RawMessage) []ghError {
	out := make([]ghError, 0, len(raw))
	for _, r := range raw {
		var e struct {
			Type string `json:"type"`
			Path []any  `json:"path"`
		}
		_ = json.Unmarshal(r, &e) // an error that cannot be read is an error of an unknown type
		if !errorTypePattern.MatchString(e.Type) {
			e.Type = "UNKNOWN"
		}
		alias := ""
		if len(e.Path) > 0 {
			alias, _ = e.Path[0].(string)
		}
		var below []any
		if len(e.Path) > 1 {
			below = e.Path[1:]
		}
		out = append(out, ghError{Type: e.Type, Alias: alias, Exact: alias != "" && len(e.Path) == 1, Below: below})
	}
	return out
}

// pace waits for the reset when the last answer said that few points are left.
func (g *ghClient) pace(ctx context.Context) error {
	if !g.known || g.remaining >= ghLowPoints {
		return nil
	}
	g.known = false
	if !g.resetAt.After(g.c.Now()) {
		return nil // the reset has passed
	}
	// A second after the reset, so that the clock of GitHub is surely past it.
	return g.c.Sleep(ctx, min(g.resetAt.Sub(g.c.Now())+time.Second, ghMaxWait))
}

// do sends one query and returns the data and the errors of the answer. When GitHub says to slow down it waits and asks
// again, up to five times.
func (g *ghClient) do(ctx context.Context, query string, vars map[string]any) (map[string]json.RawMessage, []ghError, error) {
	body, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return nil, nil, errors.New("github: the request cannot be written")
	}
	header := map[string]string{"Authorization": "Bearer " + g.token, "Content-Type": "application/json", "Accept": "application/json"}
	for try := 0; ; try++ {
		if err := g.pace(ctx); err != nil {
			return nil, nil, fmt.Errorf("github: %w", err)
		}
		reply, err := g.c.Post(ctx, g.address, header, body, ghMaxBytes)
		var wait time.Duration
		var se *safehttp.StatusError
		switch {
		case errors.As(err, &se) && se.Code == 403 && se.RetryAfter > 0:
			wait = se.RetryAfter
		case err != nil:
			return nil, nil, fmt.Errorf("github: %w", err)
		default:
			var answer struct {
				Data   json.RawMessage   `json:"data"`
				Errors []json.RawMessage `json:"errors"`
			}
			if json.Unmarshal(reply.Body, &answer) != nil {
				return nil, nil, errors.New("github: the answer is not a GraphQL answer")
			}
			errs := parseErrors(answer.Errors)
			limited := false
			for _, e := range errs {
				limited = limited || e.Type == "RATE_LIMITED"
			}
			if !limited {
				var data map[string]json.RawMessage
				if len(answer.Data) > 0 && string(answer.Data) != "null" {
					if json.Unmarshal(answer.Data, &data) != nil {
						return nil, nil, errors.New("github: the data of the answer is not an object")
					}
				}
				g.learn(data)
				return data, errs, nil
			}
			wait = time.Minute
		}
		if try == ghAgain {
			return nil, nil, fmt.Errorf("github: still rate limited after %d more tries", ghAgain)
		}
		if err := g.c.Sleep(ctx, min(wait, ghMaxWait)); err != nil {
			return nil, nil, fmt.Errorf("github: %w", err)
		}
	}
}

// learn takes the points that are left from an answer.
func (g *ghClient) learn(data map[string]json.RawMessage) {
	var rl struct {
		Remaining *int    `json:"remaining"`
		ResetAt   *string `json:"resetAt"`
	}
	if json.Unmarshal(data["rateLimit"], &rl) != nil || rl.Remaining == nil {
		return
	}
	reset := parseTime(rl.ResetAt)
	if reset == nil {
		return
	}
	g.known, g.remaining, g.resetAt = true, *rl.Remaining, *reset
}

// GitHubSearch finds repos by topic in two steps. First one GraphQL query per page asks for names only, 100 to a page, at
// most github_max_pages_per_topic pages for each topic, topic after topic; a page of 100 with all fields takes about as
// long as GitHub allows. The search text is sent as a variable. Then the details of all the different names come from
// the code of GitHubLookup, 50 repos to a query, so that a repo with several topics is asked for once. Repos that are
// gone, private, disabled or refused, and repos with a topic of skip_topics, are left out; a repo that has another name
// now is listed under it.
//
// A page that GitHub does not answer in time (502, 503 or 504, or an answer without data) is asked again from the same
// cursor with 50 names and then with 25. A topic for which 25 is too slow as well ends with the names it has and counts
// as cut short. When more than max_source_loss_ratio of the topics are cut short, the source fails at once.
//
// A repo that GitHub refuses to show us, as an organization with an IP allow list does, comes as a null node with an
// error whose path is search, nodes, N. That node is left out and counts as an odd item. Every other error fails the
// source.
func GitHubSearch(token string, topics []string) Reader {
	return func(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
		out, _, err := readGitHubSearch(ctx, c, token, topics, s, l, now)
		return out, err
	}
}

const (
	// ghNamesPage is how many names a page asks for, and ghSmallestPage the least that is still asked.
	ghNamesPage    = 100
	ghSmallestPage = 25
)

// Why a repo or a topic is left out of the search. They are the keys of storeStats.Left, with leftOdd and leftSameRepo.
const (
	leftGone      = "gone"
	leftRefused   = "refused by GitHub"
	leftHidden    = "private or disabled"
	leftSkipTopic = "topic of skip_topics"
	leftCutShort  = "topics cut short"
)

// namesPage is one answer to the search for names.
type namesPage struct {
	names   []string // as found, empty strings for nodes that gave none
	nodes   int
	odd     int // nodes that are null or do not fit
	refused int // of those, nodes that GitHub refused to show
	next    string
}

// namesPage asks for `first` names after the cursor. slow says that the error means that GitHub gave up on the query.
func (g *ghClient) namesPage(ctx context.Context, query string, after any, first int) (page namesPage, slow bool, err error) {
	data, errs, err := g.do(ctx, ghNamesQuery, map[string]any{"q": query, "after": after, "first": first})
	if err != nil {
		return page, timedOut(err), err
	}
	if len(data) == 0 {
		what := "the answer has no data"
		if len(errs) > 0 {
			what += ", the first error is of type " + errs[0].Type
		}
		return page, true, errors.New("github search: " + what)
	}
	var found struct {
		PageInfo struct {
			HasNextPage bool    `json:"hasNextPage"`
			EndCursor   *string `json:"endCursor"`
		} `json:"pageInfo"`
		Nodes []json.RawMessage `json:"nodes"`
	}
	readable := json.Unmarshal(data["search"], &found) == nil && found.Nodes != nil
	// A repo that GitHub refuses to show us is a null node with an error. It is left out like any other odd item, and
	// nothing else is excused: every other error fails the source.
	refused, ok := 0, true
	if len(errs) > 0 {
		refused, ok = 0, false
		if readable {
			refused, ok = nullNodes(errs, found.Nodes)
		}
	}
	if !ok {
		return page, false, fmt.Errorf("github search: the answer has %d errors, the first of type %s", len(errs), errs[0].Type)
	}
	if !readable {
		return page, false, errors.New("github search: the answer has no list of repos")
	}
	items, odd := decodeEach[struct {
		NameWithOwner string `json:"nameWithOwner"`
	}](found.Nodes)
	page = namesPage{nodes: len(found.Nodes), odd: odd, refused: refused}
	for _, it := range items {
		page.names = append(page.names, it.NameWithOwner)
	}
	if found.PageInfo.HasNextPage && found.PageInfo.EndCursor != nil {
		page.next = *found.PageInfo.EndCursor
	}
	return page, false, nil
}

// readGitHubSearch is GitHubSearch with the numbers of the run: Items is the number of different names that the search
// found, and Left says how many of them are not in the answer, by the reason, and how many topics were cut short.
func readGitHubSearch(ctx context.Context, c *safehttp.Client, token string, topics []string, s Source, l Limits, now time.Time) ([]Candidate, storeStats, error) {
	var st storeStats
	if token == "" {
		return nil, st, errors.New("github search: there is no token")
	}
	if len(topics) == 0 {
		return nil, st, errors.New("github search: there are no topics")
	}
	address, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	g := &ghClient{c: c, token: token, address: address}
	pushed := now.UTC().AddDate(0, 0, -l.GitHubPushedWithinDays).Format("2006-01-02")
	skip := make(map[string]bool, len(l.SkipTopics))
	for _, t := range l.SkipTopics {
		skip[strings.ToLower(t)] = true
	}

	// First the names, topic after topic, without repeats and in the order in which they were found.
	var names []string
	seen := map[string]bool{}
	odd, all, cut := 0, 0, 0
	for _, topic := range topics {
		query := fmt.Sprintf("topic:%s stars:>=%d fork:false archived:false pushed:>=%s sort:stars", topic, l.GitHubMinStars, pushed)
		var after any
		// At most this many names, and, for pages that come back short, at most as many pages as a topic of pages of the
		// smallest size would need.
		limit, maxPages := l.GitHubMaxPagesPerTopic*ghNamesPage, l.GitHubMaxPagesPerTopic*(ghNamesPage/ghSmallestPage)
		for got, pages := 0, 0; got < limit && pages < maxPages; pages++ {
			var page *namesPage
			asked := 0
			for size := ghNamesPage; size >= ghSmallestPage; size /= 2 {
				first := min(size, limit-got)
				if first == asked {
					continue
				}
				asked = first
				p, slow, err := g.namesPage(ctx, query, after, first)
				if err == nil {
					page = &p
					break
				}
				if !slow {
					return nil, st, err
				}
			}
			if page == nil {
				// Even the smallest page was too much for GitHub: the topic ends with the names it has.
				cut++
				st.leave(leftCutShort)
				if float64(cut) > l.MaxSourceLossRatio*float64(len(topics)) {
					return nil, st, fmt.Errorf("github search: %d of %d topics were too slow for GitHub, which is more than the %g that is allowed", cut, len(topics), l.MaxSourceLossRatio)
				}
				break
			}
			got += page.nodes
			odd, all = odd+page.odd, all+page.nodes
			for i := 0; i < page.refused; i++ {
				st.leave(leftRefused)
			}
			for _, n := range page.names {
				key := strings.ToLower(n)
				if _, _, ok := (ghRecord{NameWithOwner: n}).split(); !ok {
					st.leave(leftOdd)
				} else if !seen[key] {
					seen[key] = true
					names = append(names, n)
				}
			}
			if page.next == "" || page.nodes == 0 {
				break
			}
			after = page.next
		}
	}
	if err := tooOdd(odd, all, l); err != nil {
		return nil, st, fmt.Errorf("github search: %w", err)
	}
	st.Items = len(names)

	// Then their details, 50 to a query, from the code of the lookup.
	var asked []lookupKey
	for _, n := range names {
		k := "github.com/" + n
		if m := keyPattern.FindStringSubmatch(k); m != nil && m[2] != "." && m[2] != ".." {
			asked = append(asked, lookupKey{k, m[1], m[2]})
		} else {
			st.leave(leftOdd)
		}
	}
	listed := map[string]bool{}
	var out []Candidate
	for from := 0; from < len(asked); from += ghChunk {
		chunk := asked[from:min(from+ghChunk, len(asked))]
		results, err := g.lookupChunk(ctx, chunk, len(asked))
		if err != nil {
			return nil, st, fmt.Errorf("github search: %w", err)
		}
		// A repo that answers FORBIDDEN is not in the results at all.
		for i := len(results); i < len(chunk); i++ {
			st.leave(leftRefused)
		}
		for _, r := range results {
			switch {
			case r.record == nil && r.hidden:
				st.leave(leftHidden)
			case r.record == nil:
				st.leave(leftGone)
			case skipped(*r.record, skip):
				st.leave(leftSkipTopic)
			case listed[strings.ToLower(r.record.NameWithOwner)]:
				st.leave(leftSameRepo)
			default:
				listed[strings.ToLower(r.record.NameWithOwner)] = true
				out = append(out, r.record.candidate(s.Name, false))
			}
		}
	}
	out = finish(out, now)
	st.Out = len(out)
	if len(out) == 0 {
		return nil, st, errors.New("github search: no repo was found")
	}
	return out, st, nil
}

// nullNodes says how many different nodes the errors are about, and whether every error has the path search, nodes, N
// with node N of the list null.
func nullNodes(errs []ghError, nodes []json.RawMessage) (count int, ok bool) {
	about := map[int]bool{}
	for _, e := range errs {
		if e.Alias != "search" || len(e.Below) != 2 || e.Below[0] != "nodes" {
			return 0, false
		}
		n, isNumber := e.Below[1].(float64) // how a JSON number reads into any
		if !isNumber || n < 0 || n >= float64(len(nodes)) || n != math.Trunc(n) {
			return 0, false
		}
		if !bytes.Equal(bytes.TrimSpace(nodes[int(n)]), []byte("null")) {
			return 0, false
		}
		about[int(n)] = true
	}
	return len(about), true
}

func skipped(r ghRecord, skip map[string]bool) bool {
	for _, t := range r.topics() {
		if skip[t] {
			return true
		}
	}
	return false
}

// keyPattern is what GitHub allows in a key: an owner of letters, digits and hyphens that does not start with a hyphen,
// and a repo of letters, digits, dots, underscores and hyphens.
var keyPattern = regexp.MustCompile(`^github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})$`)

type lookupKey struct{ key, owner, name string }

// GitHubLookup asks GitHub about repos by their keys (github.com/owner/repo), 50 to a query, one query after the other, and says what it
// found and what is gone.
//
// A key is gone when GitHub says NOT_FOUND (deleted, private and blocked repos and impossible names all do), when the
// repo is disabled or private, or when it has another name now. In the last case the old key is also in renamed, which
// maps it to https://github.com/NEW/NAME, and the repo under its new name is in found. A change of capitals only is not
// a rename. Every record in found is marked lookup.
//
// A half answer is never read as deletions: any error other than the above, or an alias that is missing from the
// answer, fails the whole call and nothing is returned. The one exception is a repo that answers FORBIDDEN after three
// tries: it is left out of found and gone, so one strange repo cannot stop the job. Keys that are not
// github.com/owner/repo are not asked and not returned. Errors name no repo: they give the number of repos, the type of
// the error and the id of the repo (contract.ID of its key).
//
// When GitHub does not answer a query in time (502, 503 or 504 after the tries of safehttp, or an answer without
// data), the same repos are asked again in two halves, and again in halves of those, down to 5 repos. Only a query of at
// most 5 repos that fails too fails the lookup. The halves follow each other in order, so the result is the same
// however it was split. An error of one alias is no sign of slowness and is not split.
func GitHubLookup(ctx context.Context, c *safehttp.Client, token string, keys []string) (found []Candidate, gone []string, renamed map[string]string, err error) {
	if token == "" {
		return nil, nil, nil, errors.New("github lookup: there is no token")
	}
	asked := askable(keys)
	g := &ghClient{c: c, token: token, address: githubGraphQL}
	found, gone, renamed = []Candidate{}, []string{}, map[string]string{}
	seen := map[string]bool{}
	for from := 0; from < len(asked); from += ghChunk {
		chunk := asked[from:min(from+ghChunk, len(asked))]
		results, err := g.lookupChunk(ctx, chunk, len(asked))
		if err != nil {
			return nil, nil, nil, err
		}
		for _, r := range results {
			if r.gone {
				gone = append(gone, r.key.key)
			}
			if r.renamedTo != "" {
				renamed[r.key.key] = r.renamedTo
			}
			if r.record != nil {
				if k := strings.ToLower(r.record.NameWithOwner); !seen[k] {
					seen[k] = true
					found = append(found, r.record.candidate(githubSource, true))
				}
			}
		}
	}
	found = finish(found, c.Now())
	return found, gone, renamed, nil
}

// askable is the keys that can be asked, without repeats and sorted, so that the same keys in any order give the same
// queries and the same answer.
func askable(keys []string) []lookupKey {
	seen := map[string]bool{}
	var out []lookupKey
	for _, k := range keys {
		m := keyPattern.FindStringSubmatch(k)
		if m == nil || m[2] == "." || m[2] == ".." || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, lookupKey{k, m[1], m[2]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

type lookupResult struct {
	key       lookupKey
	gone      bool
	renamedTo string
	record    *ghRecord
	// hidden is true for a repo that is private or disabled, which is a kind of gone.
	hidden bool
}

// lookupChunk asks for the repos of chunk, in halves when GitHub is too slow for all of them. total is the number of
// repos of the whole call, for the errors.
func (g *ghClient) lookupChunk(ctx context.Context, chunk []lookupKey, total int) ([]lookupResult, error) {
	out, slow, err := g.queryChunk(ctx, chunk, total)
	if err == nil {
		return out, nil
	}
	if !slow || len(chunk) <= ghSmallest {
		return nil, err
	}
	half := len(chunk) / 2
	first, err := g.lookupChunk(ctx, chunk[:half], total)
	if err != nil {
		return nil, err
	}
	second, err := g.lookupChunk(ctx, chunk[half:], total)
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

// hasRecord says whether the answer holds a record for an alias.
func hasRecord(data map[string]json.RawMessage, alias string) bool {
	raw, ok := data[alias]
	return ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// timedOut says whether an error is GitHub giving up on a query.
func timedOut(err error) bool {
	var se *safehttp.StatusError
	return errors.As(err, &se) && (se.Code == 502 || se.Code == 503 || se.Code == 504)
}

// queryChunk asks for the repos of chunk with one query. slow says that the error means the query was too much for
// GitHub, so that asking for fewer repos may work.
func (g *ghClient) queryChunk(ctx context.Context, chunk []lookupKey, total int) (results []lookupResult, slow bool, err error) {
	var q strings.Builder
	vars := make(map[string]any, 2*len(chunk))
	var decl, body []string
	for i, k := range chunk {
		decl = append(decl, fmt.Sprintf("$o%d: String!, $n%d: String!", i, i))
		body = append(body, fmt.Sprintf("r%d: repository(owner: $o%d, name: $n%d) { ...repoFields }", i, i, i))
		vars[fmt.Sprintf("o%d", i)], vars[fmt.Sprintf("n%d", i)] = k.owner, k.name
	}
	q.WriteString("query(" + strings.Join(decl, ", ") + ") {\n  rateLimit { cost remaining resetAt }\n  " + strings.Join(body, "\n  ") + "\n}")
	q.WriteString(ghRepoFields)

	// An error names how many repos were asked, what went wrong and, when it is about one repo, its id: the logs of the
	// job are public and the name of a repo is text that a stranger chose.
	fail := func(what string, k *lookupKey) error {
		msg := fmt.Sprintf("github lookup of %d repos failed: %s", total, what)
		if k != nil {
			msg += " for repo " + contract.ID(k.key)
		}
		return errors.New(msg)
	}
	alias := func(a string) *lookupKey {
		for i := range chunk {
			if a == fmt.Sprintf("r%d", i) {
				return &chunk[i]
			}
		}
		return nil
	}

	var data map[string]json.RawMessage
	forbidden := map[string]bool{}
	notFound := map[string]bool{}
	for try := 0; try < ghForbiddenTries; try++ {
		if try > 0 {
			if err := g.c.Sleep(ctx, time.Second<<(2*(try-1))); err != nil { // 1 s, then 4 s
				return nil, false, fmt.Errorf("github lookup: %w", err)
			}
		}
		var errs []ghError
		var err error
		if data, errs, err = g.do(ctx, q.String(), vars); err != nil {
			return nil, timedOut(err), err
		}
		if len(data) == 0 {
			// GitHub answered, but with nothing in it: its way of saying that the query took too long.
			what := "the answer has no data"
			if len(errs) > 0 {
				what += ", the first error is of type " + errs[0].Type
			}
			return nil, true, fail(what, nil)
		}
		forbidden, notFound = map[string]bool{}, map[string]bool{}
		for _, e := range errs {
			k := alias(e.Alias)
			switch {
			case e.Type == "NOT_FOUND" && k != nil && e.Exact && !hasRecord(data, e.Alias):
				// Only the repo's own absence says it is gone. A NOT_FOUND below the alias, or next to a record, is an
				// answer that contradicts itself, and reading it as a deletion would take a living app down for good.
				notFound[e.Alias] = true
			case e.Type == "FORBIDDEN" && k != nil:
				forbidden[e.Alias] = true
			default:
				return nil, false, fail("error type "+e.Type, k)
			}
		}
		if len(forbidden) == 0 {
			break
		}
	}

	out := make([]lookupResult, 0, len(chunk))
	for i := range chunk {
		a := fmt.Sprintf("r%d", i)
		k := chunk[i]
		switch {
		case forbidden[a]:
			continue
		case notFound[a]:
			out = append(out, lookupResult{key: k, gone: true})
			continue
		}
		raw, present := data[a]
		if !present || string(raw) == "null" {
			return nil, false, fail("the answer has nothing for it and no error", &k)
		}
		var rec ghRecord
		if json.Unmarshal(raw, &rec) != nil {
			return nil, false, fail("the answer for it cannot be read", &k)
		}
		owner, name, ok := rec.split()
		if !ok {
			return nil, false, fail("the answer for it cannot be read", &k)
		}
		switch {
		case rec.IsDisabled || rec.IsPrivate:
			out = append(out, lookupResult{key: k, gone: true, hidden: true})
		case !strings.EqualFold(owner, k.owner) || !strings.EqualFold(name, k.name):
			out = append(out, lookupResult{key: k, gone: true, renamedTo: "https://github.com/" + rec.NameWithOwner, record: &rec})
		default:
			out = append(out, lookupResult{key: k, record: &rec})
		}
	}
	return out, false, nil
}
