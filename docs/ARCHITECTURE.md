# Architecture

Once a day, a free GitHub Actions job collects app listings from public APIs, holds back anything risky, and attaches a finished catalog to a GitHub Release. The website and the MCP server only read that catalog. There is no server, database or login to attack, and nothing that can run up a bill.

```mermaid
flowchart LR
  subgraph apis [Public APIs]
    GH[GitHub]
    HN[Hacker News]
    HB[Homebrew]
  end
  subgraph lists [Threat lists]
    CP[CERT Polska]
    PD[Phishing.Database]
    UH[URLhaus]
    CF[Cloudflare DNS filter]
  end
  apis --> C["collect (Go)"]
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

Official APIs only. Nothing scrapes web pages, which keeps us inside each site's terms and means the engine never visits an unknown website. Checked on 2026-12-25.

| Source | What it adds | Limits and terms | Decision |
|---|---|---|---|
| GitHub GraphQL | Open-source apps, including new AI tools | [1,000 points an hour](https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api) with the token Actions provides. A full sweep of our 88 topics costs about 230 | Now |
| Hacker News search | New launches, open or not. 838 posts with 10+ points in 90 days | No key. No limit published that we could find, so at most one request a second | Now |
| Homebrew casks | Mainstream desktop apps, reviewed by Homebrew's maintainers. 4,494 usable | No key, one 20 MB file | Now |
| F-Droid | 5,169 Android apps | No key. Licence of the descriptions isn't stated, so ask first | Later |
| Product Hunt | Launches | Needs a token, [non-commercial use only](https://api.producthunt.com/v2/docs) | Later |
| Reddit | Niche ideas | We couldn't open its API policy to check it | Not until checked |
| Chrome Web Store | Extensions | [Agreement](https://developer.chrome.com/docs/webstore/program-policies/terms) only allows access through Google's own interface | No |

## What can go wrong, and what stops it

| Threat | What stops it |
|---|---|
| Malware listed as an app | Threat lists, bait phrases, a 30-day wait for new projects and 90 days for new GitHub accounts, then a fresh check every day |
| Bought popularity | Stars never count towards safety. Researchers found [6 million suspected fake stars](https://arxiv.org/abs/2412.13459), many promoting short-lived malware repos |
| Code hidden in a name or description | Stripped by the gate, refused by the schema, and shown as plain text by the website |
| Hidden instructions for AI agents | Invisible characters and known phrases put an entry on hold. The MCP server hands text over as data |
| A listing that points at a private or booby-trapped address | The engine never opens a listed link. It can only call a fixed set of hosts |
| A deleted repo registered again by someone else | The repo's own creation date counts, never the age of a post about it. Apps that were taken down stay down until a maintainer clears them |
| Malware uploaded as a comment on an innocent repo | [Known trick](https://www.bleepingcomputer.com/news/security/github-comments-abused-to-push-malware-via-microsoft-repo-urls/). Attachment links don't count against the repo |
| A threat list is down or comes back empty | Each list has a minimum size. The run stops and yesterday's catalog stays up |
| Spam floods in, or half the catalog vanishes | A run that adds more than 500 or removes more than 20% stops for a human |
| Someone alters the catalog | Checksums plus a GitHub signature, checked by every reader |
| A malicious pull request or package | Pinned actions, vulnerability checks, read-only tokens. The job that can publish never handles raw listings |
| A flood of traffic at the website | Static files on Cloudflare Pages, where [static requests are free and unlimited](https://developers.cloudflare.com/pages/functions/pricing/). GitHub Pages has a [100 GB monthly limit](https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits) and can't set security headers |

### What this can't promise

These checks catch known threats. A brand-new one can get through, so nothing we publish may call an app "safe". Say "no known threats on" and the date.

GitHub is the riskiest source. Four scam phrases alone matched 8,729 repos created there in the last 120 days. The two lists that need no key only name whole domains, so they can't flag a single GitHub repo. URLhaus lists exact file addresses, which is why it is required even though it needs a free key.

## Threat lists

| List | Entries on 2026-12-25 | Terms | Real apps wrongly blocked |
|---|---|---|---|
| CERT Polska | 130,281 | [Any purpose](https://cert.pl/en/warning-list/) | 0 of about 3,700 hosts |
| Phishing.Database | 393,404 | MIT | 0 of about 3,700 hosts |
| Cloudflare DNS filter (1.1.1.2) | Not published | Public resolver, no key | 0 of 521 hosts |
| URLhaus | Not measured, needs the key | [Free for not-for-profit use](https://abuse.ch/terms-of-use/), don't republish | Not measured |

OpenPhish is out: its free feed is [for personal use only](https://openphish.com/terms.html).

## How duplicates are handled

Every listing gets a key from its own link: `github.com/owner/repo`, or the website address. The same key means the same app, so a Show HN post linking to a GitHub repo becomes one entry with two sources.

A repo can put any address in its homepage field, including `notion.com`. That claim never merges two entries, or a stranger's repo could attach itself to a famous app. The cost is that some apps appear twice: once for the repo and once for the website.

## Categories

A fixed list in `policy/categories.json`, matched by GitHub topic first and keyword second. The original topics stay as tags. Keywords alone leave 29% of Homebrew apps and 42% of Show HN posts uncategorized, which is the main quality gap to close later.

## Cost

| Need | Free service | Limit that matters |
|---|---|---|
| Daily run | GitHub Actions on a public repo | Standard runners only. GitHub [turns schedules off](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule) after 60 days without repo activity |
| Catalog downloads | GitHub Releases | [2 GiB per file, no bandwidth limit](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) |
| Website | Cloudflare Pages | [25 MiB per file, 20,000 files, 500 builds a month](https://developers.cloudflare.com/pages/platform/limits/) |

None of them needs a payment card, so an attack can't create a bill.

## Order of work

1. **Engine:** the [current plan](superpowers/plans/2026-12-25-scraping-engine.md).
2. **MCP server and website:** built by contributors against [CONTRACT.md](CONTRACT.md), starting now with the sample catalog.
3. **Website hardening and launch:** its own plan once the website code is here.
4. **Better data:** search by meaning, more sources, community submissions.
