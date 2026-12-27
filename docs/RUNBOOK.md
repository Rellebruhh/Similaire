# Runbook

For maintainers in a hurry. Every command runs from a clone of this repo, with `gh` signed in (`gh auth status`). Replace `KEY` with the key of the entry, for example `github.com/owner/repo`.

## What runs

`.github/workflows/harvest.yml` runs every day at 03:17 UTC and can be started by hand. Three jobs:

- **harvest** reads the sources, judges every app and builds the catalog. It can't write anything to the repo.
- **publish** signs the four files and creates the release `catalog-YYYY-MM-DD-RUNNUMBER`, marked latest. It runs on `main` only, in the environment `catalog`, and only when the run is the daily one or was started with `publish`.
- **alert** reads the report when `harvest` succeeded, whatever `publish` did, and turns the run red when a person has to look (see "The run is red but a catalog was published"). It can only read. It does not hold `publish` back: the catalog is out first. A run that publishes nothing (a try-run on a branch) has it too, as a rehearsal.

If anything fails, nothing is published and the last catalog stays up. Look at the run, fix the cause, run it again.

Secrets: only `URLHAUS_AUTH_KEY` (repository secret), and only the `collect` step gets it. It never comes to a laptop, so `make harvest` leaves URLhaus out. A new abuse.ch key goes under the same name: **Settings → Secrets and variables → Actions → URLHAUS_AUTH_KEY → Update**. Never paste it into a chat, an issue or a file.

## Run it and check it

```bash
gh workflow run harvest.yml --ref main -f publish=true      # add -f big_change=true or -f bootstrap=true when a job below says so
sleep 10                                                    # the run needs a few seconds to show up in the list
gh run watch --exit-status "$(gh run list --workflow harvest.yml --event workflow_dispatch --limit 1 --json databaseId --jq '.[0].databaseId')"
```

You see three jobs. `harvest` takes one to two hours (the GitHub search is the longest part: `collect` stops itself at 4 hours, the job at 5), `publish` and `alert` a few minutes. The run page shows a summary with counts, the names of sources and the names of reasons. It never shows an app's name or link.

It worked when the release exists, is signed and is today's:

```bash
curl -sL https://github.com/Rellebruhh/Similaire/releases/latest/download/manifest.json -o manifest.json
jq '{generated_at, entries}' manifest.json                  # today's date, more than 40,000 entries
gh attestation verify manifest.json --repo Rellebruhh/Similaire --signer-workflow Rellebruhh/Similaire/.github/workflows/harvest.yml
```

**The report.** Every run uploads `report.json` as the artifact `report`, for 14 days: counts per source, why apps are held, skipped and doubted sources, and the key of every held app. It is **not private**: anyone signed in to GitHub can download the artifact of a public repo, so don't put anything in it that you wouldn't say in public. Get it with `gh run download RUN_ID --name report`.

## 1. Take one app down

```bash
git fetch origin && git switch -c takedown origin/main
echo 'KEY' >> policy/deny.txt
git commit -am "takedown: KEY" && git push -u origin HEAD
gh pr create --fill --base main                             # merge it
gh workflow run harvest.yml --ref main -f publish=true
```

Worked when this prints `0` and the second command prints a line with `"reason":"denied"`:

```bash
curl -sL https://github.com/Rellebruhh/Similaire/releases/latest/download/catalog.ndjson | grep -c "\"key\":\"KEY\""
curl -sL https://github.com/Rellebruhh/Similaire/releases/latest/download/delisted.ndjson | grep "\"key\":\"KEY\""
```

The takedown is remembered in `delisted.ndjson` and carried into every later catalog. Removing the line from `deny.txt` later does not bring the app back.

## 2. Drop a source whose owner objects

Delete its object from `policy/sources.json`, merge, then run with `big_change` and `publish`, because its apps leave all at once and the size limits would stop the run:

```bash
git fetch origin && git switch -c drop-source origin/main
$EDITOR policy/sources.json
git commit -am "drop source NAME" && git push -u origin HEAD
gh pr create --fill --base main                             # merge it
gh workflow run harvest.yml --ref main -f big_change=true -f publish=true
```

Worked when this prints `0` (apps that other sources also list stay, with the other sources):

```bash
curl -sL https://github.com/Rellebruhh/Similaire/releases/latest/download/catalog.ndjson | grep -c '"kind":"NAME"'
```

## 3. Let a doubted source through

When a source sends far fewer or far more apps than yesterday (a new Wikidata that returns with 14,000 apps, for example), the run publishes without that change and lists the source under **Sources that are doubted** in its summary. Look at the report, and if the change is real, run it once with `big_change`:

```bash
gh run download RUN_ID --name report && jq '.doubted' report.json
gh workflow run harvest.yml --ref main -f big_change=true -f publish=true
```

Worked when the next summary has no doubted source. `big_change` skips the three size limits once. Don't use it to get past a run that stopped for another reason.

## 4. Go back to an older catalog

Only when the new one is broken. It brings back the apps that were taken down since: the older release doesn't know about them. Run the job again as soon as the cause is fixed.

```bash
gh release list --limit 10                                  # pick OLD_TAG, a tag that starts with catalog-
gh release edit OLD_TAG --latest
```

Worked when `curl -sL https://github.com/Rellebruhh/Similaire/releases/latest/download/manifest.json | jq .generated_at` shows the older date. The next run reads that release as "the last catalog". If GitHub refuses on an immutable release, write down what it says here and what you did instead.

The apps that were released since that catalog are new to the next run, so they start their 30 days again. Expect a doubted source in that run (Wikidata's apps come back as a flood): look at it as in 3, and run once with `big_change`.

## 5. Stop everything

```bash
gh workflow disable harvest.yml
```

Worked when `gh workflow list --all` shows `harvest` as `disabled_manually`. The catalog that is up stays up. Start again with `gh workflow enable harvest.yml`. GitHub also turns the schedule off by itself after 60 days without activity in the repo: enable the workflow again, and keep the repo active.

## When something else happens

**A false alarm** (an app is held and shouldn't be): add `KEY DATE` to `policy/allow.txt`, where `DATE` is the day you looked at it (`2027-01-05`), merge, run with `publish`. It clears the holds `too_new`, `owner_too_new`, `lure_text`, `hidden_text`, `lookalike_host` and `delisted` (a takedown from that day or before). It never clears a live threat listing, a bad link, `deny.txt` or a repo that is gone. When a threat list was wrong about a whole host, the keys of all its apps are in `report.json` (`jq '.held[] | select(.reasons | index("threat_listed")) | .key' report.json`), and the fix is the host in `policy/shared_hosts.txt`.

**A repo is missing although it should be listed.** Its stars may look bought: `jq '.bought_stars' report.json` names every repo that the search is not believed for (the summary of the run shows how many). An honest repo can be caught by chance, when it was created within three hours of a farm and has about the same stars. A line `github.com/owner/repo` in `policy/allow.txt` ends it. An app that is in the catalog and more than a year old is never taken out this way.

**The run is red but a catalog was published.** The `alert` job failed, after the catalog was out, so that GitHub mails you. It says which of three things happened. The summary of the run and `gh run download RUN_ID --name report` have the numbers.

- *Doubted sources.* A store lost more of its apps than a store does in a day, and the run kept all of them, so what the store took down stays listed. Look at the store: has it changed its format or dropped apps for real? Real: run once with `big_change` (3). A broken format: the source is skipped from the next day on, and the next point holds.
- *A source that lists everything it has was skipped for more than 3 days, or never read.* Its apps stay listed from the last catalog, and what it takes down is not seen. The log of the `Collect` step says why, with the host and no address. Fix the reader, or pause the source in `policy/sources.json` (`paused`) and say why. One bad day never raises this alarm.
- *Apps left today because a threat list names them (`threat_listed`).* A takedown is remembered for good, so somebody has to look whether the list was right: `jq '.left_apps[] | select(.reasons | index("threat_listed")) | .key' report.json`. Right: nothing to do, the run is red once. Wrong (a community list can name a real app, ArduPilot on Phishing.Database was one): the fix is the host in `policy/shared_hosts.txt`, or `KEY DATE` in `policy/allow.txt` as under "A false alarm".

The run turns green again by itself on the next day on which none of the three is true.

**The run says "There is no catalog yet".** It started before the first catalog was published. Run it once by hand with `bootstrap` and `publish`. `bootstrap` is refused as soon as any release has a tag that starts with `catalog-`, whichever one is marked latest: starting from nothing would forget every takedown. If every catalog is truly lost, the takedowns in `delisted.ndjson` are lost with them: put the keys you remember in `policy/deny.txt` before the first run, and ask the architect how to start over.

**The run says the latest release is not a catalog.** Somebody published another release without `--latest=false`. Fix with `gh release edit LAST_CATALOG_TAG --latest`. **Don't run with `bootstrap` to get past it:** that would forget every takedown, and the run refuses it anyway while a catalog release exists.

**An app is held as `unverified_repo`.** GitHub refuses to show us that repo (for example an organization with an IP allow list), so we can't tell that it exists. It comes back by itself when GitHub answers. Nothing to do. If many apps say it, the run stops by itself.

**The state can't be restored** (the run stops at "Stop without the state", before it reads anybody's site): the cache service may only have failed. Run the job again. Only if the state is really gone (`gh cache list --key catalog-state-` shows nothing), run it with `big_change`: the apps that were waiting out their 30 days start over, the launch sites are read from the start at the usual pace, and the report says `waiting_state_missing: true`. Nothing published is lost.

**The format changes** (`schema/app.schema.json`): the next run still has to read yesterday's catalog, so the engine must accept the old and the new format for one release. Don't start with `bootstrap` instead: that forgets every takedown.

**A run on another branch** collects and checks, but neither saves the state nor publishes. Use it to try a change to `policy/` or the code.

**On this machine** `GITHUB_TOKEN=$(gh auth token) make harvest` does the whole job into `work/` and `dist/` without URLhaus, about 80 minutes (it reads every source, as the first run does). It can't publish. `POLICY=`, `WORK=` and `DIST=` change the folders.

## Changing the workflow

`make check` holds the rules that keep the daily run safe. Three steps are pinned by checksum in `scripts/check_harvest.sh`, because they decide whether the run remembers the takedowns: **Plan the run**, **Get the last catalog** and **Stop without the state**. To change one, copy its script to a file, put a fake `gh` in front of the real one in `PATH`, and try these cases:

| Run | Has to |
|---|---|
| `bootstrap`, and any release has a tag that starts with `catalog-` | stop |
| `bootstrap`, and GitHub doesn't list the releases | stop |
| `bootstrap`, and there are no releases, or only others | go on without a catalog |
| daily, and there is no release, or the latest is not a catalog | stop |
| daily, and a signature is missing, or a file doesn't match its checksum | stop |
| daily on `main`, and no state was restored | stop, unless `big_change` is on |
| any run on another branch | save nothing and publish nothing |

Then write the new checksum, which `make check` prints, into the script. The change of the checksum is what tells a reviewer to look twice.
