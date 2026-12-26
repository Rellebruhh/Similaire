package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// homebrewMaxBytes is the most that is read of the file, which is about 20 MB today. It is a variable so that a test can
// lower it.
var homebrewMaxBytes int64 = 64 << 20

// brewCask is the part of an item of cask.json that is used. Everything else in the file is ignored.
type brewCask struct {
	Token      string   `json:"token"`
	Name       []string `json:"name"`
	Desc       *string  `json:"desc"`
	Homepage   *string  `json:"homepage"`
	Deprecated bool     `json:"deprecated"`
	Disabled   bool     `json:"disabled"`
}

// Homebrew reads the list of casks, the Mac apps of Homebrew. Fonts and disabled casks are left out, a deprecated cask is
// archived, casks that differ only after an @ are one product, and products that share a homepage are kept apart with
// a part. The list is in the order of the tokens.
func Homebrew(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	address, err := firstURL(s)
	if err != nil {
		return nil, err
	}
	reply, err := c.Get(ctx, address, nil, homebrewMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("homebrew: %w", err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(reply.Body, &items); err != nil {
		return nil, errors.New("homebrew: the answer is not a list")
	}
	casks, odd := decodeEach[brewCask](items)
	if err := tooOdd(odd, len(items), l); err != nil {
		return nil, fmt.Errorf("homebrew: %w", err)
	}
	var live []brewCask
	for _, k := range casks {
		if k.Token == "" || k.Disabled || strings.HasPrefix(k.Token, "font-") || k.Homepage == nil || strings.TrimSpace(*k.Homepage) == "" {
			continue // the last one has no link, and a cask without a link can not be listed
		}
		live = append(live, k)
	}
	// A repeated token is one product: the first stays. Then the order of the tokens is the order of the list, and
	// the first of a group of variants is the first by name.
	sort.SliceStable(live, func(i, j int) bool { return live[i].Token < live[j].Token })
	live = oneOfEachVariant(live)
	list := make([]Candidate, 0, len(live))
	ids := make([]string, 0, len(live))
	for _, k := range live {
		name := k.Token
		if len(k.Name) > 0 && strings.TrimSpace(k.Name[0]) != "" {
			name = k.Name[0]
		}
		cand := Candidate{
			Source: s.Name, SourceURL: "https://formulae.brew.sh/cask/" + url.PathEscape(k.Token), Name: name,
			Topics: []string{}, Archived: k.Deprecated,
		}
		if k.Desc != nil {
			cand.Tagline = text(*k.Desc)
		}
		cand.URL = text(*k.Homepage)
		// An old http:// link is written as https:// before the links are compared, so that http://x and https://x are one.
		cand, _ = upgradeHTTP(cand)
		list = append(list, cand)
		ids = append(ids, k.Token)
	}
	out := finish(splitShared(list, ids), now)
	if len(out) == 0 {
		return nil, errors.New("homebrew: no cask was found")
	}
	return out, nil
}

// oneOfEachVariant keeps one cask of every group whose tokens are the same up to an @: the one without it, or else the
// first by token. The list must be sorted by token. A token that is listed twice counts once.
func oneOfEachVariant(sorted []brewCask) []brewCask {
	chosen := map[string]int{} // base token to the place in out
	var out []brewCask
	for _, k := range sorted {
		base, _, _ := strings.Cut(k.Token, "@")
		i, ok := chosen[base]
		switch {
		case !ok:
			chosen[base] = len(out)
			out = append(out, k)
		case k.Token == base && out[i].Token != base:
			out[i] = k
		}
	}
	return out
}
