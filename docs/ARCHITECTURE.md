# Architecture

Once a day, a free GitHub Actions job collects app listings from 18 public indexes, APIs and launch sites, holds back anything risky, and attaches a finished catalog to a GitHub Release. The website and the MCP server only read that catalog. There is no server, database or login to attack, and nothing that can run up a bill.

Similaire shows what already exists and leaves the thinking to the reader. It never says that an idea is new or that nobody has built it, because a catalog can only know what it found.

```mermaid
flowchart LR
  subgraph sources [Where apps are listed]
    ST[App stores and indexes]
    RG[GitHub and registries]
    LS[Launch sites]
  end
  subgraph lists [Threat lists]
    CP[CERT Polska]
    PD[Phishing.Database]
    UH[URLhaus]
    CF[Cloudflare DNS filter]
  end
  sources --> C["collect (Go)"]
  lists --> C
  C -->|plain files| G["gate (Rust, no network)"]
  POL[policy/] --> G
  G -->|held back, with reasons| REP[report for maintainers]
  G -->|catalog.ndjson| S["snapshot + verify (Go)"]
  S --> R[(GitHub Release, signed)]
  R --> WEB[apps/web]
  R --> MCP[services/mcp]
```

## Why Go and Rust

The split is the one renshu uses: Go handles everything that touches the outside world, and Rust is a pure core that always gives the same answer for the same input. Text from strangers is judged by code that can't reach the internet, so a hostile listing has nothing to steer.

One difference: renshu keeps its Rust engine running and talks to it over a socket. This is a once-a-day batch job, so Go writes files and Rust reads them. That leaves no open port and no shared secret to protect.

## Where listings come from

About 160,000 listings before duplicates, dead links and safety holds, all counted on 2026-12-27. Addresses, cut-offs and the terms we rely on are in `policy/sources.json`.

| Source | What it adds | Listings |
|---|---|---|
| **App stores and indexes, checked by a person before listing** | | |
| Homebrew | Mac apps | 4,269 |
| Flathub | Linux apps | 3,478 |
| F-Droid and IzzyOnDroid | Android apps | 6,590 |
| Scoop | Windows apps | 4,141 |
| WordPress plugins with 1,000+ installs | Website features | 6,756 |
| **Open to anyone** | | |
| GitHub, 91 topics with 50+ stars | Open-source apps, AI tools and MCP servers | 16,609 |
| Wikidata, without games | Well-known apps of every kind | 12,144 |
| Hugging Face Spaces with 20+ likes | AI apps | 6,137 |
| AppImageHub | Linux apps | 4,996 |
| Show HN posts from the last year with 10+ points | New launches | 3,784 |
| Open VSX extensions with 10,000+ downloads | Code editor extensions | 3,151 |
| Firefox add-ons with 1,000+ users | Browser extensions | 2,873 |
| Obsidian plugins with 5,000+ downloads | Note-taking extensions | 2,087 |
| **Launch sites, where makers post what they built** | | |
| TinyLaunch | New web, mobile and AI apps | 32,203 |
| PeerPush | New web, mobile and AI apps | 29,920 |
| Uneed | New web, mobile and AI apps | 12,828 |
| DevHunt | New developer tools | 7,708 |

### When we read web pages

Most sources offer a file or an API meant for programs. Only the four launch sites are read page by page, and only because all of this is true:

- Their robots.txt allows it. It is read again on every run, and a "no" stops us the same day.
- Their terms don't forbid it.
- Each page carries structured data with the app's name, description and link, so nothing is guessed from the layout. In a test of 60 pages per site, all 240 had it.

We read one page a second per site, credit the site and link back to it. If an owner objects, deleting the source from `policy/sources.json` removes its apps too.

### What we don't use

| Source | Why |
|---|---|
| Facebook | Meta [removed outside access to groups](https://developers.facebook.com/docs/graph-api/changelog/version19.0/) in 2024 and [bans automated collection](https://developers.facebook.com/documentation/development/terms-and-policies/automated-data-collection) |
| X | [Charges for every read](https://docs.x.com/x-api/getting-started/pricing) |
| Reddit | Reported to need approval first |
| Bluesky | Allowed, but 196 posts from app builders gave about 10 real apps |
| BetaList, Microlaunch, Fazier, StartupBase, Indie Hackers | Their terms forbid copying or scraping |
| Apple App Store | Its search API is [only for promoting the store](https://developer.apple.com/library/archive/documentation/AudioVideo/Conceptual/iTuneSearchAPI/index.html) |
| Chrome Web Store | Its [agreement](https://developer.chrome.com/docs/webstore/program-policies/terms) only allows access through Google's own interface |

### Later

| Source | What it adds | What it needs |
|---|---|---|
| MCP registry | Over 100,000 tools for AI agents. The reader exists but is paused | A way to tell which ones are used. Until then popular MCP servers come through GitHub topics |
| Product Hunt | The largest launch site | A free token from the architect. [Non-commercial use only](https://api.producthunt.com/v2/docs), with credit |
| winget | 17,672 Windows apps, MIT licence | Descriptions sit in one file per app and version, so a reader for them |
| Curated GitHub lists | 3,087 "awesome" lists with 100+ stars | A way to tell apps from articles and libraries |
| SaaSHub | Alternatives to known products, [CC BY-SA 4.0](https://www.saashub.com/site/terms) | Its pages have no structured data |

## What can go wrong, and what stops it

| Threat | What stops it |
|---|---|
| Malware listed as an app | Threat lists, bait phrases, a 30-day wait for new projects and 90 days for new GitHub accounts. After that the threat lists are checked every day and the malware filter every week |
| Bought popularity | Stars and user numbers never count towards safety. Researchers found [6 million suspected fake stars](https://arxiv.org/abs/2412.13459), many promoting short-lived malware repos. When repos of four or more owners were created within three hours of each other and have almost the same number of stars, the stars count as bought and the GitHub search counts for nothing: 392 of 16,609 repos on 2026-12-27. An app that is in the catalog and older than a year can't be pushed out this way |
| A stranger lists a real app with bait text or a different link | Only reviewed stores and the repo's own record speak for an app. Without one, its Wikidata entry does, or else its oldest listing. A newer page can't take the app down, rename it or change its link |
| Code hidden in a name or description | Stripped by the gate, refused by the schema, and shown as plain text by the website |
| Hidden instructions for AI agents | Invisible characters and known phrases put an entry on hold. The MCP server hands text over as data |
| A listing that points at a private or booby-trapped address | The engine never opens a listed link. It can only call the hosts in `policy/` |
| A deleted repo registered again by someone else | The repo's own creation date counts, never the age of a post about it. Apps that were taken down stay down until a maintainer clears them |
| A repo that moved, and a stranger who takes its old name | Every repo is looked up by name each day. Listings that name the old address get the new one, and the old address stays down |
| An old, trusted page or a Wikidata entry changed to point somewhere bad | A new address is a new app to us, so it waits 30 days like any other |
| Malware uploaded as a comment on an innocent repo | [Known trick](https://www.bleepingcomputer.com/news/security/github-comments-abused-to-push-malware-via-microsoft-repo-urls/). Attachment links don't count against the repo |
| A threat list is down or comes back empty | Each list has a minimum size. The run stops and yesterday's catalog stays up |
| A store takes an app down, for example because it was malware | It leaves our catalog on the next run that can read the store |
| One bad file is reported on a store | Only that app is held, not everything else on the store |
| A source is down, or sends half an answer | It is ignored for the day and named in the report. Its apps stay listed and are still checked. When a store can't be read for more than three days, the run turns red so that a person looks |
| Someone hides a listed repo from us to stop the run | Only that app is left out while it is hidden. It counts as new when it comes back |
| Spam floods one source | More than 3,000 new apps at once are ignored until a person allows them. The other sources, and takedowns, carry on |
| Part of the catalog vanishes | If more than 20% would disappear, the run stops and yesterday's catalog stays up |
| Someone alters the catalog | Checksums, which the website and the MCP server compare before they use a file, and a GitHub signature that anyone can check. The daily run checks both before it trusts yesterday's catalog |
| A malicious pull request or package | Pinned actions, vulnerability checks, read-only tokens. The job that can publish never handles raw listings |
| A flood of traffic at the website | Static files on Cloudflare Pages, where [static requests are free and unlimited](https://developers.cloudflare.com/pages/functions/pricing/). GitHub Pages has a [100 GB monthly limit](https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits) and can't set security headers |

### What this can't promise

These checks catch known threats. A brand-new one can get through, so nothing we publish may call an app "safe". Say "no known threats on" and the date.

GitHub is the riskiest source. Four scam phrases alone matched 8,729 repos created there in the last 120 days. The two lists that need no key only name whole domains, so they can't flag a single GitHub repo. URLhaus lists exact file addresses, which is why it is required even though it needs a free key.

## Threat lists

| List | Entries on 2026-12-27 | Terms | Real apps wrongly held |
|---|---|---|---|
| CERT Polska | 129,727 | [Any purpose](https://cert.pl/en/warning-list/) | None known |
| Phishing.Database | 387,806 | MIT | ArduPilot, and perhaps a few small ones |
| Cloudflare DNS filter (1.1.1.2) | Not published | Public resolver, no key | None known. It blocked 16 of 22,129 hosts |
| URLhaus | 430,133 addresses | [Free for not-for-profit use](https://abuse.ch/terms-of-use/), don't republish | 3proxy, a tool that attackers also use |

OpenPhish is out: its free feed is [for personal use only](https://openphish.com/terms.html).

## How duplicates are handled

Every listing gets a key from its own link: `github.com/owner/repo`, or the website address. The same key means the same app, so an app on Flathub, PeerPush and Hacker News becomes one entry with three sources. The name comes from a reviewed store or the repo itself. When none of them lists the app, the page that named it first keeps naming it.

A repo can put any address in its homepage field, including `notion.com`. That claim never merges two entries, or a stranger's repo could attach itself to a famous app. The cost is that some apps appear twice: once for the repo and once for the website.

## Categories

A fixed list in `policy/categories.json`. An app's GitHub topics or store labels decide first, and keywords in its name and description second. The topics stay as tags. Keywords alone leave 29% of Homebrew apps and 42% of Show HN posts uncategorized, which is the main quality gap to close later.

## Cost

| Need | Free service | Limit that matters |
|---|---|---|
| Daily run | GitHub Actions on a public repo | Standard runners only, 6 hours per job. The first run took 1 hour 45 minutes. GitHub [turns schedules off](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule) after 60 days without repo activity |
| GitHub data | The token Actions provides | [1,000 points an hour](https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api). A full run needs about 250 for the search and 1 per 50 repos looked up |
| Catalog downloads | GitHub Releases | [2 GiB per file, no bandwidth limit](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) |
| Website | Cloudflare Pages | [25 MiB per file, 20,000 files, 500 builds a month](https://developers.cloudflare.com/pages/platform/limits/) |

None of them needs a payment card, so an attack can't create a bill.

The launch sites fill up gradually. At 3,000 pages a day per site the largest takes about 11 days, and after that only new pages are read. Apps that only a launch site, Open VSX or Wikidata lists appear 30 days after we first see them: the date on a launch-site page is what its maker says, and the other two give none.

## Order of work

1. **Engine:** the [current plan](superpowers/plans/2026-12-25-scraping-engine.md).
2. **MCP server and website:** built by contributors against [CONTRACT.md](CONTRACT.md), starting now with the sample catalog.
3. **Website hardening and launch:** its own plan once the website code is here.
4. **Better data:** the sources under "Later", and search by meaning.
