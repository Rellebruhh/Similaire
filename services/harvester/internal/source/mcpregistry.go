package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// mcpMaxBytes is the most that one page of 100 servers may be: it is 70 KB today.
const mcpMaxBytes = 16 << 20

// mcpMetaKey is the key under _meta that holds what the registry itself says about a server.
const mcpMetaKey = "io.modelcontextprotocol.registry/official"

type mcpItem struct {
	Server struct {
		Name        string `json:"name"`
		Title       string `json:"title"`
		Description string `json:"description"`
		WebsiteURL  string `json:"websiteUrl"`
		Repository  *struct {
			URL string `json:"url"`
		} `json:"repository"`
	} `json:"server"`
	Meta map[string]json.RawMessage `json:"_meta"`
}

// MCPRegistry reads the servers of the official MCP registry, a hundred to a page, by the cursor that each page gives, in
// their latest version. Servers whose status is not active are left out. The name is the title, else what follows the
// slash in the name. A repository counts as repo_url when it is on one of the code hosts of FDroid's rule, and the website
// is the link. All servers of one repo are one app, so none gets a part. One request a second.
func MCPRegistry(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readMCPRegistry(ctx, c, s, l, now)
	return list, err
}

func readMCPRegistry(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) (_ []Candidate, st pagedStats, _ error) {
	base, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	p := newPager(ctx, c, s.Name, pgInterval, &st)
	defer p.stop()
	cursor := ""
	used := map[string]bool{"": true}
	spec := pgList[mcpItem]{
		name: s.Name,
		fetch: func() ([]json.RawMessage, bool, error) {
			address := base + "?version=latest&limit=100"
			if cursor != "" {
				address += "&cursor=" + url.QueryEscape(cursor)
			}
			reply, err := p.get(address, nil, mcpMaxBytes)
			if err != nil {
				return nil, false, err
			}
			var answer struct {
				Servers  *[]json.RawMessage `json:"servers"`
				Metadata struct {
					NextCursor *string `json:"nextCursor"`
				} `json:"metadata"`
			}
			if err := json.Unmarshal(reply.Body, &answer); err != nil {
				return nil, false, readError(s.Name, err)
			}
			if answer.Servers == nil {
				return nil, false, fmt.Errorf("%s: the answer has no list of servers", s.Name)
			}
			next := ""
			if answer.Metadata.NextCursor != nil {
				next = *answer.Metadata.NextCursor
			}
			if next != "" {
				if used[next] {
					return nil, false, fmt.Errorf("%s: %w", s.Name, errRepeatedCursor)
				}
				used[next] = true
			}
			cursor = next
			return *answer.Servers, next != "", nil
		},
		handle: func(v mcpItem) pgOutcome {
			sv := v.Server
			o := pgOutcome{id: sv.Name}
			name := sv.Title
			if strings.TrimSpace(name) == "" {
				name = sv.Name
				if i := strings.LastIndex(name, "/"); i >= 0 && strings.TrimSpace(name[i+1:]) != "" {
					name = name[i+1:]
				}
			}
			if strings.TrimSpace(sv.Name) == "" || strings.TrimSpace(name) == "" {
				o.left, o.bad = leftNoName, true
				return o
			}
			meta := mcpOfficialOf(v.Meta)
			if meta.Status != "active" {
				o.left = leftNotActive
				return o
			}
			o.cand = Candidate{
				Source: s.Name, SourceURL: "https://registry.modelcontextprotocol.io/?search=" + url.QueryEscape(sv.Name), Name: name,
				Tagline: text(sv.Description), URL: text(strings.TrimSpace(sv.WebsiteURL)), Topics: []string{"mcp-server"},
				CreatedAt: pgDate(time.RFC3339, meta.PublishedAt), LastActivityAt: pgDate(time.RFC3339, meta.UpdatedAt),
			}
			if sv.Repository != nil {
				o.cand.RepoURL = forgeRepo(sv.Repository.URL)
			}
			return o
		},
	}
	list, err := pgWalk(spec, l, &st)
	if err != nil {
		return nil, st, err
	}
	out, err := st.conclude(s.Name, list, nil, now)
	return out, st, err
}

// mcpOfficial is what the registry says about a server.
type mcpOfficial struct {
	Status      string `json:"status"`
	PublishedAt string `json:"publishedAt"`
	UpdatedAt   string `json:"updatedAt"`
}

// mcpOfficialOf reads what the registry says about a server from _meta. A server without it, or with something else there, has
// no status, and a server without a status is not active.
func mcpOfficialOf(meta map[string]json.RawMessage) mcpOfficial {
	var o mcpOfficial
	if raw, ok := meta[mcpMetaKey]; ok && json.Unmarshal(raw, &o) != nil {
		return mcpOfficial{}
	}
	return o
}
