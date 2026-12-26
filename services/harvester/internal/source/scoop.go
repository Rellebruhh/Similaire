package source

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// scoopMaxBytes is the most that is accepted of one archive, which is under 1 MB today. It is a variable so that a test
// can lower it.
var scoopMaxBytes int64 = 64 << 20

// scoopManifest is the part of a manifest that is used. The rest of it, such as the download addresses and what to run,
// is neither read nor kept.
type scoopManifest struct {
	Description *string         `json:"description"`
	Homepage    *string         `json:"homepage"`
	License     json.RawMessage `json:"license"`
}

// scoopFile is one manifest of one bucket.
type scoopFile struct {
	name, owner, bucket string
	m                   scoopManifest
}

// Scoop reads the manifests of the buckets (two archives of GitHub): the files directly in bucket/, and for each the name
// of the file, the description, the homepage and the licence, which is a string or has an identifier. A manifest whose
// name starts with the name of another with the same homepage and a dash (git-with-openssh, nodejs-lts) is a variant of
// it and is left out. The archives are read as streams, and what comes out of them is limited to 256 MB for both.
func Scoop(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, error) {
	list, _, err := readScoop(ctx, c, s, l, now)
	return list, err
}

func readScoop(ctx context.Context, c *safehttp.Client, s Source, l Limits, now time.Time) ([]Candidate, storeStats, error) {
	var st storeStats
	if len(s.URLs) == 0 {
		return nil, st, fmt.Errorf("source %s has no address in policy/sources.json", s.Name)
	}
	budget := newBudget()
	var (
		files []scoopFile
		bad   int
	)
	for _, address := range s.URLs {
		owner, bucket, err := bucketOf(address)
		if err != nil {
			return nil, st, fmt.Errorf("scoop: %w", err)
		}
		reply, err := c.Get(ctx, address, nil, scoopMaxBytes)
		if err != nil {
			return nil, st, fmt.Errorf("scoop: %w", err)
		}
		r, err := unpacked(reply.Body, budget)
		if err != nil {
			return nil, st, readError("scoop", err)
		}
		if err := eachManifest(tar.NewReader(r), func(name string, data []byte, tooBig bool) {
			st.Items++
			var m scoopManifest
			switch {
			case tooBig:
				st.leave(leftTooBig)
				bad++
			case json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &m) != nil:
				st.leave(leftOdd)
				bad++
			default:
				files = append(files, scoopFile{name: name, owner: owner, bucket: bucket, m: m})
			}
		}); err != nil {
			return nil, st, readError("scoop", err)
		}
	}
	if err := tooOdd(bad, st.Items, l); err != nil {
		return nil, st, fmt.Errorf("scoop: %w", err)
	}
	// The order of an archive is not promised, so the result is in the order of the names. A name that is in both buckets
	// stays in the first, which is the order of the addresses.
	sort.SliceStable(files, func(i, j int) bool { return files[i].name < files[j].name })
	list := make([]Candidate, 0, len(files))
	for _, f := range files {
		cand := Candidate{
			Source: s.Name, Name: f.name, Topics: []string{}, License: scoopLicense(f.m.License),
			SourceURL: "https://github.com/" + url.PathEscape(f.owner) + "/" + url.PathEscape(f.bucket) + "/blob/master/bucket/" + url.PathEscape(f.name+".json"),
		}
		if f.m.Description != nil {
			cand.Tagline = text(*f.m.Description)
		}
		if f.m.Homepage != nil {
			cand.URL = text(strings.TrimSpace(*f.m.Homepage))
		}
		if cand.URL == nil {
			st.leave(leftNoLink)
			continue
		}
		var changed bool
		if cand, changed = upgradeHTTP(cand); changed {
			st.HTTP++ // counted here, and not again when the list is concluded
		}
		list = append(list, cand)
	}
	list = withoutVariants(list, &st)
	ids := make([]string, len(list))
	for i, c := range list {
		ids[i] = c.Name
	}
	out, err := st.conclude("scoop", list, ids, now)
	return out, st, err
}

// bucketOf is the owner and the name of the bucket in the address of an archive of GitHub: /OWNER/BUCKET/tar.gz/....
func bucketOf(address string) (owner, bucket string, err error) {
	u, perr := url.Parse(address)
	if perr != nil {
		return "", "", errors.New("an address of the source can not be read")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("an address of the source does not name a bucket")
	}
	return parts[0], parts[1], nil
}

// eachManifest calls visit for every regular file directly in bucket/ of the archive, whose first folder is the one that
// GitHub makes: FOLDER/bucket/NAME.json. visit gets the name without .json and the content, up to 1 MiB; a file that is
// larger is reported with tooBig and no content, and still counts against what may be unpacked.
func eachManifest(tr *tar.Reader, visit func(name string, data []byte, tooBig bool)) error {
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		parts := strings.Split(hdr.Name, "/")
		if len(parts) != 3 || parts[0] == "" || parts[1] != "bucket" || !strings.HasSuffix(parts[2], ".json") || len(parts[2]) == len(".json") {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxManifestSz+1))
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(parts[2], ".json")
		if len(data) > maxManifestSz {
			visit(name, nil, true)
			continue
		}
		visit(name, data, false)
	}
}

// scoopLicense is the licence of a manifest: a string, or the identifier of an object. Anything else is none.
func scoopLicense(raw json.RawMessage) *string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return licenseOf(s)
	}
	var o struct {
		Identifier string `json:"identifier"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return licenseOf(o.Identifier)
	}
	return nil
}

// withoutVariants leaves out every product whose name starts with the name of another product with the same homepage and a
// dash: git-with-openssh of git, nodejs-lts of nodejs, openssl-lts-light of openssl. A name with the dash but another
// homepage is another product. The list is returned in its order.
func withoutVariants(list []Candidate, st *storeStats) []Candidate {
	byHome := map[string][]string{}
	for _, c := range list {
		home := sameLink(c)
		byHome[home] = append(byHome[home], strings.ToLower(c.Name))
	}
	out := list[:0:0]
	for _, c := range list {
		name := strings.ToLower(c.Name)
		variant := false
		for _, other := range byHome[sameLink(c)] {
			if other != name && strings.HasPrefix(name, other+"-") {
				variant = true
				break
			}
		}
		if variant {
			st.leave(leftVariant)
			continue
		}
		out = append(out, c)
	}
	return out
}
