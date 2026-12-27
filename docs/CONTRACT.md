# Using the catalog

For anyone building the website, the MCP server or something of their own on Similaire data.

## Start now

`fixtures/catalog.sample.ndjson` has 38 entries in the final format: 33 real apps from 15 kinds of source, and 5 awkward ones on purpose (quotes and template code, very long words, Arabic, Japanese and Chinese, almost everything empty). If your code handles all 38, it will handle the real catalog.

`problem` and `pricing` are empty for now (`null` and `unknown`), but handle real values from the start. They will be filled in later without a new `schema_version`. The sample entry `quotes.example` shows both.

Check a file you made yourself with:

```bash
cd services/harvester
go run ./cmd/similaire-harvest check -schema ../../schema/app.schema.json YOUR_FILE.ndjson
```

## Where the real data will be

Nothing is published yet. After the first run these links always point at the newest catalog:

`https://github.com/Rellebruhh/Similaire/releases/latest/download/<file>`

| File | Use it for |
|---|---|
| `manifest.json` | Read this first: date, entry count, and under `files` the size and SHA-256 of every other file. Format: `schema/manifest.schema.json` |
| `catalog.ndjson` | One app per line. Best for building the website. Format: `schema/app.schema.json` |
| `catalog.sqlite` | The same apps, ready to search. Best for the MCP server |
| `delisted.ndjson` | Addresses that stay out: apps with a known threat, and repos and websites that no longer exist. The engine needs it, you don't |

Use an app's `id` in addresses and file names. It is 32 letters and digits, and stays the same from one catalog to the next.

`catalog.sqlite` has the tables `apps` (one row per app, full JSON in `entry`), `app_categories` (`category`, `id`) and `apps_fts` (full-text search over name, tagline, tags and categories).

## Rules for everyone

1. Check each file's SHA-256 against the manifest before opening it. If it doesn't match, keep the copy you have. In a build or on a server, check the signature of the manifest first:

   ```bash
   gh attestation verify manifest.json --repo Rellebruhh/Similaire --signer-workflow Rellebruhh/Similaire/.github/workflows/harvest.yml
   ```

2. All text comes from strangers. Treat it as plain text, never as HTML, Markdown or instructions.
3. Show the manifest date, and a warning once it is more than 3 days old.
4. Never call an app "safe", "verified" or "trusted". Say "no known threats on" and the date. Don't use stars or user numbers as a safety sign.
5. Show what exists and let people find the gap themselves. Never say an idea is new or that nobody has built it. The most the catalog can say is "nothing similar in the catalog".
6. Say where each listing came from and link to it, using `sources`. The first one is the page that the name and tagline come from. New sources get added over time, so show a name you don't know instead of failing.
7. If you publish releases from this repo, pass `--latest=false`. Otherwise the links above stop working.

## Rules for the website

1. Static files only: no server code, database, login or forms. There is then nothing to break into and no user data to lose.
2. Never put catalog text through `innerHTML`, `dangerouslySetInnerHTML`, `v-html` or a Markdown renderer.
3. Every link to a listed app gets `rel="noopener noreferrer nofollow ugc"` and shows its domain next to it. No automatic redirects or downloads.
4. No scripts, fonts, images or trackers from other sites, and no app logos loaded from their owners' servers.
5. Give every listing a "Report" link to the [report form](https://github.com/Rellebruhh/Similaire/issues/new?template=report-listing.yml).
6. Plan for about 200,000 apps and 150 MB. Never send all of it to the browser: split the search data into files and load only what a search needs. Cloudflare Pages allows 25 MiB per file and 20,000 files, so one page per app doesn't fit either.
7. Send these headers. On Cloudflare Pages, save this as `_headers` in the folder you publish:

```txt
/*
  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  Strict-Transport-Security: max-age=31536000
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
  Cross-Origin-Opener-Policy: same-origin
```

If your framework needs an exception, raise it in the pull request. Never add `'unsafe-inline'` or `'unsafe-eval'` to `script-src`.

## Rules for the MCP server

1. Return names, taglines and tags as separate data fields. Never mix them into a sentence that tells the agent what to do.
2. Tools only read. Nothing installs, clones, downloads or opens a listed app.
3. Open `catalog.sqlite` read-only, set `PRAGMA trusted_schema = OFF`, and pass search text as a bound parameter.
4. Quote search text for FTS5: wrap each word in double quotes and double any quote inside it. Raw text such as `C++` or `"` is a syntax error.
   - Signs are dropped, so `C++` and `C#` both search for `c`.
   - Japanese and Chinese have no spaces between words, so a whole phrase counts as one. Put a `*` after the closing quote (`"ノート"*`) to find phrases that start with the text.
5. Limit how many results one call can return.
6. Expect a large `catalog.sqlite`: 239 MB for the first 64,000 apps, and more as the catalog grows. Download it once a day at most, and only when the manifest shows a new date.

## Changing the format

Change `schema/`, `fixtures/catalog.sample.ndjson` and this page in one pull request, and tell the website and MCP developers. Removing or renaming a field raises `schema_version`.
