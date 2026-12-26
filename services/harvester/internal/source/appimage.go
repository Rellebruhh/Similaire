package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// appimageMaxBytes is the most that is accepted of the feed, which is 3.6 MB today. It is a variable so that a test can
// lower it.
var appimageMaxBytes int64 = 64 << 20

// appImageItem is the part of an item of the feed that is used. A link is decoded on its own, so that one odd link does not
// make the whole item odd.
type appImageItem struct {
	Name        string            `json:"name"`
	Description *string           `json:"description"`
	Categories  []*string         `json:"categories"`
	License     *string           `json:"license"`
	Links       []json.RawMessage `json:"links"`
}

// AppImageHub reads the feed of AppImageHub: the items that have a link of type GitHub, which is owner/name and becomes
// the repo. An item without one is skipped. Anyone can add an entry, so there is no part here, and all entries of one repo
// are one app: the first stays.
func AppImageHub(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readAppImage(ctx, c, s, l, now)
	return list, err
}

func readAppImage(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, storeStats, error) {
	var st storeStats
	address, err := firstURL(s)
	if err != nil {
		return nil, st, err
	}
	reply, err := c.Get(ctx, address, nil, appimageMaxBytes)
	if err != nil {
		return nil, st, fmt.Errorf("appimagehub: %w", err)
	}
	var feed struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(reply.Body, &feed); err != nil {
		return nil, st, readError("appimagehub", err)
	}
	if feed.Items == nil {
		return nil, st, errors.New("appimagehub: the feed has no list of items")
	}
	items, odd := decodeEach[appImageItem](feed.Items)
	st.Items = len(feed.Items)
	for i := 0; i < odd; i++ {
		st.leave(leftOdd)
	}
	bad := odd
	list := make([]Candidate, 0, len(items))
	names, repos := map[string]bool{}, map[string]bool{}
	for _, it := range items {
		if strings.TrimSpace(it.Name) == "" {
			st.leave(leftNoName)
			bad++
			continue
		}
		repo := appImageRepo(it.Links)
		switch {
		case repo == "":
			st.leave(leftNoRepo)
			continue
		case names[it.Name]:
			st.leave(leftSameID)
			continue
		case repos[strings.ToLower(repo)]:
			st.leave(leftSameRepo)
			continue
		}
		names[it.Name], repos[strings.ToLower(repo)] = true, true
		link := "https://github.com/" + repo
		cand := Candidate{
			Source: s.Name, SourceURL: "https://appimage.github.io/" + url.PathEscape(it.Name) + "/", Name: it.Name,
			RepoURL: &link, Topics: topicsOf(it.Categories),
		}
		if it.Description != nil {
			cand.Tagline = text(*it.Description)
		}
		if it.License != nil {
			cand.License = licenseOf(*it.License)
		}
		list = append(list, cand)
	}
	if err := tooOdd(bad, st.Items, l); err != nil {
		return nil, st, fmt.Errorf("appimagehub: %w", err)
	}
	out, err := st.conclude("appimagehub", list, nil, now)
	return out, st, err
}

// appImageRepo is the first link of type GitHub that is owner/name, or "".
func appImageRepo(links []json.RawMessage) string {
	for _, raw := range links {
		var l struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		}
		if json.Unmarshal(raw, &l) != nil || !strings.EqualFold(l.Type, "GitHub") || !githubRepo(l.URL) {
			continue
		}
		return l.URL
	}
	return ""
}
