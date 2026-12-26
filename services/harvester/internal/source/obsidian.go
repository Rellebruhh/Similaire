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

// obsidianMaxBytes is the most that is accepted of each of the two files, which are 3.8 MB each today. It is a variable
// so that a test can lower it.
var obsidianMaxBytes int64 = 64 << 20

// obsidianPlugin is an item of community-plugins.json.
type obsidianPlugin struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Repo        string  `json:"repo"`
}

// ObsidianPlugins reads the list of community plugins and the file of their downloads. The plugins below min_users
// downloads are skipped, the repo is owner/name and becomes the repo, and the topic is obsidian-plugin. Several ids on one
// repo are one app: the first that has enough downloads stays.
func ObsidianPlugins(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readObsidian(ctx, c, s, l, now)
	return list, err
}

func readObsidian(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, storeStats, error) {
	var st storeStats
	if len(s.URLs) < 2 || s.URLs[0] == "" || s.URLs[1] == "" {
		return nil, st, fmt.Errorf("source %s needs two addresses in policy/sources.json: the plugins and their downloads", s.Name)
	}
	reply, err := c.Get(ctx, s.URLs[0], nil, obsidianMaxBytes)
	if err != nil {
		return nil, st, fmt.Errorf("obsidian-plugins: %w", err)
	}
	var rawPlugins []json.RawMessage
	if err := json.Unmarshal(reply.Body, &rawPlugins); err != nil {
		return nil, st, readError("obsidian-plugins", err)
	}
	reply, err = c.Get(ctx, s.URLs[1], nil, obsidianMaxBytes)
	if err != nil {
		return nil, st, fmt.Errorf("obsidian-plugins: %w", err)
	}
	var stats map[string]json.RawMessage
	if err := json.Unmarshal(reply.Body, &stats); err != nil {
		return nil, st, readError("obsidian-plugins", err)
	}
	plugins, odd := decodeEach[obsidianPlugin](rawPlugins)
	st.Items = len(rawPlugins)
	for i := 0; i < odd; i++ {
		st.leave(leftOdd)
	}
	bad := odd
	list := make([]Candidate, 0, len(plugins))
	ids, repos := map[string]bool{}, map[string]bool{}
	for _, p := range plugins {
		if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Name) == "" {
			st.leave(leftNoName)
			bad++
			continue
		}
		users, updated, known := downloadsOf(stats[p.ID])
		switch {
		case !known:
			st.leave(leftNoStats)
			continue
		case float64(s.MinUsers) > users:
			st.leave(leftBelowMin)
			continue
		case !githubRepo(p.Repo):
			st.leave(leftNoRepo)
			continue
		case ids[p.ID]:
			st.leave(leftSameID)
			continue
		case repos[strings.ToLower(p.Repo)]:
			st.leave(leftSameRepo)
			continue
		}
		ids[p.ID], repos[strings.ToLower(p.Repo)] = true, true
		link := "https://github.com/" + p.Repo
		cand := Candidate{
			Source: s.Name, SourceURL: "https://community.obsidian.md/plugins/" + url.PathEscape(p.ID), Name: p.Name,
			RepoURL: &link, Topics: []string{"obsidian-plugin"}, Users: count(&users), LastActivityAt: millis(updated),
		}
		if p.Description != nil {
			cand.Tagline = text(*p.Description)
		}
		list = append(list, cand)
	}
	if err := tooOdd(bad, st.Items, l); err != nil {
		return nil, st, fmt.Errorf("obsidian-plugins: %w", err)
	}
	out, err := st.conclude("obsidian-plugins", list, nil, now)
	return out, st, err
}

// downloadsOf reads the record of one plugin in the file of downloads: how often it was downloaded and when it was last
// updated (milliseconds). known is false when the plugin has no record or the record has no number of downloads. A date
// that is not a number is lost, and the downloads are not.
func downloadsOf(raw json.RawMessage) (downloads float64, updated *float64, known bool) {
	var rec struct {
		Downloads json.RawMessage `json:"downloads"`
		Updated   json.RawMessage `json:"updated"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &rec) != nil {
		return 0, nil, false
	}
	n := number(rec.Downloads)
	if n == nil {
		return 0, nil, false
	}
	return *n, number(rec.Updated), true
}
