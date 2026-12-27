#!/usr/bin/env bash
# Fails if .github/workflows/harvest.yml loses a rule that keeps the daily run safe. It reads the file as text, so it
# holds the layout of the file too: two spaces for a job, six for a step, eight for the keys of a step.
# Pass another file to try the rules on a copy.
set -euo pipefail
cd "$(dirname "$0")/.."
file=${1:-.github/workflows/harvest.yml}

awk '
  function fail(msg) { printf "ERROR: %s (line %d)\n", msg, NR > "/dev/stderr"; bad = 1 }
  /^jobs:/ { in_jobs = 1 }
  in_jobs && /^  [a-z-]+:/ { job = $1; sub(/:$/, "", job); step = ""; in_run = 0; rel = 0 }
  /^      - / { step = ""; in_run = 0; rel = 0 }
  /^        id:/ { step = $2 }
  # a run block is every line indented deeper than the key
  in_run && /[^ ]/ { match($0, /^ */); if (RLENGTH <= 8) in_run = 0 }
  in_run && /\$\{\{/ { fail("an expression inside a run script: pass it through env:") }
  /^        run:/ {
    if ($0 ~ /\$\{\{/) fail("an expression inside a run script: pass it through env:")
    if ($0 ~ /run: *[|>]/) in_run = 1
  }
  /secrets\./ && !/^ *#/ {
    if (job != "harvest" || step != "collect" || $0 !~ /secrets\.URLHAUS_AUTH_KEY/) fail("a secret outside the collect step, or another secret")
    secret++
  }
  /URLHAUS_AUTH_KEY/ && !/^ *#/ && !/secrets\./ && step != "collect" { fail("the name of the key outside the collect step") }
  job == "harvest" && /: *(write|admin)/ && !/^ *#/ { fail("harvest must not have a write permission") }
  /similaire-harvest verify/ && !/^ *#/ && !/-feeds policy\/feeds\.json/ { fail("verify without -feeds policy/feeds.json") }
  /work\/threats/ && !/^ *#/ { fail("work/threats is named outside a comment: the malware list must stay on the runner") }
  /gh release create/ { rel = 1 }
  rel && /report\.json/ && !/^ *#/ { fail("report.json goes into a release") }
  job == "publish" && /(cargo|rustup)/ && !/^ *#/ { fail("the publish job builds Rust") }
  rel && /--latest( |\\|$)/ { latest = 1 }
  /runs-on:/ && $2 != "ubuntu-latest" { fail("only ubuntu-latest: larger runners are billed") }
  /^    environment:/ { environment[job] = $2 }
  /^      - uses: actions\/setup-go/ && job == "publish" { publish_go = 1 }
  job == "publish" && /^          cache:/ { publish_cache = $2 }
  END {
    if (secret != 1) { print "ERROR: URLHAUS_AUTH_KEY must be used exactly once, in the collect step" > "/dev/stderr"; bad = 1 }
    if (!latest) { print "ERROR: gh release create without --latest" > "/dev/stderr"; bad = 1 }
    if (environment["publish"] != "catalog") { print "ERROR: the publish job must run in the environment catalog" > "/dev/stderr"; bad = 1 }
    if ("harvest" in environment) { print "ERROR: the harvest job must not run in the environment of the release" > "/dev/stderr"; bad = 1 }
    if (!publish_go || publish_cache != "false") { print "ERROR: the publish job must set up Go with cache: false" > "/dev/stderr"; bad = 1 }
    exit bad
  }
' "$file"
echo "The harvest workflow keeps its rules."
