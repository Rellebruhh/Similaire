package source

import (
	"bytes"
	"compress/gzip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseSitemap(t *testing.T) {
	const ns = `xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"`
	t.Run("pages and their dates", func(t *testing.T) {
		index, got, err := parseSitemap([]byte(`<?xml version="1.0"?><urlset ` + ns + `>
			<url><loc>https://a.example/p/1</loc><lastmod>2026-12-04T22:33:15.985Z</lastmod></url>
			<url><loc> https://a.example/p/2 </loc><lastmod>2025-02-01</lastmod><changefreq>daily</changefreq></url>
			<url><loc>https://a.example/p/3</loc></url>
			<url><loc>https://a.example/p/4</loc><lastmod>sometime</lastmod></url>
			<url><loc></loc></url>
			<url><lastmod>2025-02-01</lastmod></url>
		</urlset>`))
		if err != nil || index {
			t.Fatalf("index %v, err %v", index, err)
		}
		want := []sitemapEntry{
			{"https://a.example/p/1", at("2026-12-04T22:33:15Z")},
			{"https://a.example/p/2", at("2025-02-01T00:00:00Z")},
			{"https://a.example/p/3", nil},
			{"https://a.example/p/4", nil},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})
	t.Run("a sitemap index", func(t *testing.T) {
		index, got, err := parseSitemap([]byte(`<sitemapindex ` + ns + `><sitemap><loc>https://a.example/s/1.xml</loc><lastmod>2026-01-01</lastmod></sitemap><sitemap><loc>https://a.example/s/2.xml</loc></sitemap></sitemapindex>`))
		if err != nil || !index {
			t.Fatalf("index %v, err %v", index, err)
		}
		if len(got) != 2 || got[0].URL != "https://a.example/s/1.xml" || got[1].URL != "https://a.example/s/2.xml" {
			t.Errorf("got %v", got)
		}
	})
	t.Run("extensions of other namespaces are not pages", func(t *testing.T) {
		_, got, err := parseSitemap([]byte(`<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="/s.xsl"?>
			<urlset xmlns:image="http://www.google.com/schemas/sitemap-image/1.1" xmlns:xhtml="http://www.w3.org/1999/xhtml" ` + ns + `>
			<url><loc>https://a.example/p/1</loc><image:image><image:loc>https://img.example/1.png</image:loc></image:image>
			<xhtml:link rel="alternate" hreflang="de" href="https://a.example/de/p/1"/><lastmod>2025-02-01</lastmod></url></urlset>`))
		if err != nil || len(got) != 1 || got[0].URL != "https://a.example/p/1" || got[0].Lastmod == nil {
			t.Fatalf("got %v, err %v", got, err)
		}
	})
	t.Run("a loc of another namespace next to the real one is not an address", func(t *testing.T) {
		_, got, err := parseSitemap([]byte(`<urlset ` + ns + ` xmlns:x="urn:other"><url><loc>https://a.example/p/1</loc><x:loc>https://evil.example/p/1</x:loc><x:lastmod>1999-01-01</x:lastmod></url></urlset>`))
		if err != nil || len(got) != 1 || got[0].URL != "https://a.example/p/1" || got[0].Lastmod != nil {
			t.Fatalf("got %v, err %v", got, err)
		}
	})
	t.Run("entities", func(t *testing.T) {
		_, got, err := parseSitemap([]byte(`<urlset ` + ns + `><url><loc>https://a.example/p/1?a=1&amp;b=2</loc></url></urlset>`))
		if err != nil || len(got) != 1 || got[0].URL != "https://a.example/p/1?a=1&b=2" {
			t.Fatalf("got %v, err %v", got, err)
		}
	})
	t.Run("packed", func(t *testing.T) {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(`<urlset ` + ns + `><url><loc>https://a.example/p/1</loc></url></urlset>`))
		_ = w.Close()
		_, got, err := parseSitemap(buf.Bytes())
		if err != nil || len(got) != 1 {
			t.Fatalf("got %v, err %v", got, err)
		}
	})
	t.Run("a long address is left out", func(t *testing.T) {
		_, got, err := parseSitemap([]byte(`<urlset ` + ns + `><url><loc>https://a.example/p/` + strings.Repeat("x", 5000) + `</loc></url><url><loc>https://a.example/p/ok</loc></url></urlset>`))
		if err != nil || len(got) != 1 || got[0].URL != "https://a.example/p/ok" {
			t.Fatalf("got %d entries, err %v", len(got), err)
		}
	})
	t.Run("a sitemap that is not whole is an error, never a shorter list", func(t *testing.T) {
		for name, body := range map[string]string{
			"cut off":              `<urlset ` + ns + `><url><loc>https://a.example/p/1</loc></url><url><loc>https://a.example/p/2`,
			"not XML":              `<html><body>nope</body></html>`,
			"an entity of its own": `<urlset ` + ns + `><url><loc>&bomb;</loc></url></urlset>`,
			"empty":                ``,
			"another root":         `<feed><entry><loc>https://a.example/p/1</loc></entry></feed>`,
			"a broken gzip":        "\x1f\x8b\x08\x00broken",
		} {
			if _, _, err := parseSitemap([]byte(body)); err == nil {
				t.Errorf("%s: no error", name)
			}
		}
	})
	t.Run("a packed bomb is cut", func(t *testing.T) {
		old := maxSitemapBytes
		maxSitemapBytes = 1 << 10
		defer func() { maxSitemapBytes = old }()
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(`<urlset ` + ns + `>` + strings.Repeat(`<url><loc>https://a.example/p/1</loc></url>`, 1000) + `</urlset>`))
		_ = w.Close()
		if _, _, err := parseSitemap(buf.Bytes()); err == nil {
			t.Error("no error")
		}
	})
}

func TestSitemapDates(t *testing.T) {
	for in, want := range map[string]string{
		"2026-12-04T22:33:15.985Z":  "2026-12-04T22:33:15Z",
		"2025-02-01":                "2025-02-01T00:00:00Z",
		"2025-02-01T10:00:00+01:00": "2025-02-01T09:00:00Z",
		"2025-02-01T10:00:00":       "2025-02-01T10:00:00Z",
		"2025-02":                   "2025-02-01T00:00:00Z",
		"2025":                      "2025-01-01T00:00:00Z",
		" 2025-02-01 ":              "2025-02-01T00:00:00Z",
		"":                          "",
		"yesterday":                 "",
		"2025-02-30":                "",
		"0000-00-00":                "",
	} {
		got := ""
		if d := parseDate(in); d != nil {
			got = d.UTC().Format(time.RFC3339)
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestLaunchKey(t *testing.T) {
	same := [][2]string{
		{"https://launch.example/p/a", "https://LAUNCH.example/p/a"},
		{"https://launch.example/p/a", "https://launch.example/p/A"},
		{"https://launch.example/p/a", "https://launch.example/p/a/"},
		{"https://launch.example/p/a", "https://launch.example/p/a?ref=x"},
		{"https://launch.example/p/a", "https://launch.example/p/a#top"},
		{"https://launch.example/p/a", "https://launch.example:443/p/a"},
		{"https://launch.example", "https://launch.example/"},
	}
	for _, p := range same {
		if launchKey(p[0]) != launchKey(p[1]) {
			t.Errorf("%q and %q are the same page", p[0], p[1])
		}
	}
	different := [][2]string{
		{"https://launch.example/p/a", "https://launch.example/p/b"},
		{"https://launch.example/p/a", "https://launch.example/q/a"},
		{"https://launch.example/p/a", "https://other.example/p/a"},
		{"https://launch.example/p/a", "https://launch.example/p/a/b"},
	}
	for _, p := range different {
		if launchKey(p[0]) == launchKey(p[1]) {
			t.Errorf("%q and %q are not the same page", p[0], p[1])
		}
	}
}
