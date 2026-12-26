package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/snapshot"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/threats"
)

// snapshotCmd builds catalog.sqlite and manifest.json next to the files the gate wrote.
func snapshotCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	work := fs.String("work", "work", "folder with feeds.json, written by collect")
	dir := fs.String("dir", "dist", "folder with catalog.ndjson and delisted.ndjson, written by the gate")
	commit := fs.String("commit", "", "commit of this repository that made the snapshot, 40 hex characters")
	now := fs.String("now", "", "date of the snapshot as RFC 3339, the time of the run if empty")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("snapshot takes flags and no files")
	}
	at := time.Now()
	if *now != "" {
		var err error
		if at, err = time.Parse(time.RFC3339, *now); err != nil {
			return errors.New("-now is not an RFC 3339 date")
		}
	}
	feeds, err := readFeeds(filepath.Join(*work, "feeds.json"))
	if err != nil {
		return err
	}
	if err := snapshot.Build(*dir, snapshot.Meta{Commit: *commit, GeneratedAt: at, Feeds: feeds}); err != nil {
		return fmt.Errorf("build in %s: %w", *dir, err)
	}
	info, err := os.Stat(filepath.Join(*dir, "catalog.sqlite"))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s: catalog.sqlite has %d bytes, and manifest.json lists %d threat lists\n", *dir, info.Size(), len(feeds))
	return nil
}

// readFeeds reads work/feeds.json. The error never says what the file held.
func readFeeds(path string) ([]threats.Status, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var feeds []threats.Status
	if err := dec.Decode(&feeds); err != nil || dec.More() {
		return nil, fmt.Errorf("%s is not a list of {name, entries, fetched_at}", path)
	}
	return feeds, nil
}

// verifyCmd checks a snapshot the way a downloader would.
func verifyCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	schemas := fs.String("schemas", "schema", "folder with app.schema.json and manifest.schema.json")
	feeds := fs.String("feeds", "", "policy/feeds.json: demand every required threat list in the manifest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("verify needs exactly one folder")
	}
	var opts []snapshot.Option
	if *feeds != "" {
		opts = append(opts, snapshot.WithFeeds(*feeds))
	}
	n, err := snapshot.Verify(fs.Arg(0), *schemas, opts...)
	if err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}
	fmt.Fprintf(out, "%s: %d entries, and the files agree with each other and with the manifest\n", fs.Arg(0), n)
	return nil
}
