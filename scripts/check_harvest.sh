#!/usr/bin/env bash
# Fails if .github/workflows/harvest.yml loses a rule that keeps the daily run safe. It reads the file as text, so it
# holds the layout of the file too: two spaces for a job, six for a step, eight for the keys of a step, ten for `with:`.
# The rules say what is allowed, not what is forbidden: a new way to leak something is not on a list of old ones.
# Pass another file to try the rules on a copy.
set -euo pipefail
cd "$(dirname "$0")/.."
file=${1:-.github/workflows/harvest.yml}

awk '
  function fail(msg) { printf "ERROR: %s (line %d)\n", msg, NR > "/dev/stderr"; bad = 1 }
  function miss(msg) { print "ERROR: " msg > "/dev/stderr"; bad = 1 }
  function allowed_upload(p) {
    return p == "dist/report.json" || p == "dist/manifest.json" || p == "dist/catalog.ndjson" || p == "dist/catalog.sqlite" || p == "dist/delisted.ndjson"
  }
  function end_step() {
    # What a finished step must have had.
    if (step_kind == "checkout" && !persist_off) fail_at(step_line, "a checkout without persist-credentials: false")
    if ((step_kind == "cache-restore" || step_kind == "cache-save") && !step_main) fail_at(step_line, "the state is restored or saved without steps.plan.outputs.main == true")
  }
  function fail_at(line, msg) { printf "ERROR: %s (step at line %d)\n", msg, line > "/dev/stderr"; bad = 1 }
  /^jobs:/ { in_jobs = 1 }
  in_jobs && /^  [a-z-]+:/ { end_step(); step_kind = ""; job = $1; sub(/:$/, "", job); step = ""; sname = ""; in_run = 0; rel = 0; in_path = 0 }
  /^      - / {
    end_step()
    step = ""; in_run = 0; rel = 0; in_path = 0; sname = ""; step_kind = ""; step_line = NR
    persist_off = 0; step_main = 0
    if ($0 ~ /^      - name:/) { sname = $0; sub(/^      - name: */, "", sname) }
  }
  /^        id:/ { step = $2 }
  /^        name:/ && !/^      - / { sname = $0; sub(/^        name: */, "", sname) }
  # what kind of step this is
  /^      - uses: actions\/checkout@|^        uses: actions\/checkout@/ { step_kind = "checkout"; uses_cur = "checkout" }
  /^      - uses: actions\/cache\/restore@|^        uses: actions\/cache\/restore@/ { step_kind = "cache-restore"; uses_cur = "cache" }
  /^      - uses: actions\/cache\/save@|^        uses: actions\/cache\/save@/ { step_kind = "cache-save"; uses_cur = "cache" }
  /^      - uses: actions\/cache@|^        uses: actions\/cache@/ { step_kind = "cache-restore"; uses_cur = "cache" }
  /^      - uses: actions\/upload-artifact@|^        uses: actions\/upload-artifact@/ { uses_cur = "upload" }
  /^      - uses: |^      - name:|^        uses: / { if ($0 !~ /uses: actions\/(checkout|cache|upload-artifact)/) uses_cur = "" }
  step_kind == "checkout" && /^          persist-credentials: false *$/ { persist_off = 1 }
  /^        if:/ && /steps\.plan\.outputs\.main == .true./ { step_main = 1 }
  # the cache holds work/state and nothing else
  uses_cur == "cache" && /^          path:/ && !/^ *#/ {
    p = $0; sub(/^          path: */, "", p)
    if (p != "work/state") fail("a cache path other than exactly work/state")
  }
  # an artifact holds the report or the four files, by name
  in_path && /[^ ]/ { match($0, /^ */); if (RLENGTH < 12) in_path = 0 }
  in_path && !/^ *#/ { p = $0; sub(/^ */, "", p); if (!allowed_upload(p)) fail("an artifact path other than dist/report.json or the four files: " p) }
  uses_cur == "upload" && /^          path:/ && !/^ *#/ {
    p = $0; sub(/^          path: */, "", p)
    if (p ~ /^[|>]/) in_path = 1
    else if (!allowed_upload(p)) fail("an artifact path other than dist/report.json or the four files: " p)
  }
  # a run block is every line indented deeper than the key
  in_run && /[^ ]/ { match($0, /^ */); if (RLENGTH <= 8) in_run = 0 }
  in_run && /\$\{\{/ { fail("an expression inside a run script: pass it through env:") }
  /^        run:/ {
    if ($0 ~ /\$\{\{/) fail("an expression inside a run script: pass it through env:")
    if ($0 ~ /run: *[|>]/) in_run = 1
  }
  # secrets: one, by name, in the step collect of the job harvest
  /secrets/ && !/^ *#/ {
    if (job == "harvest" && step == "collect" && $0 ~ /^          URLHAUS_AUTH_KEY: \$\{\{ secrets\.URLHAUS_AUTH_KEY \}\}$/) secret++
    else fail("secrets outside the one line of the collect step (toJSON(secrets), secrets[, secrets: inherit and every other name are refused)")
  }
  /URLHAUS_AUTH_KEY/ && !/^ *#/ && !/secrets\./ && step != "collect" { fail("the name of the key outside the collect step") }
  # the token only where it is needed
  /github\.token|github\[|GITHUB_TOKEN/ && !/^ *#/ {
    if (sname != "Get the last catalog" && sname != "Collect" && sname != "Release") fail("the token in a step that does not need it (" sname ")")
  }
  job == "harvest" && /: *(write|admin)/ && !/^ *#/ { fail("harvest must not have a write permission") }
  /similaire-harvest verify/ && !/^ *#/ && !/-feeds policy\/feeds\.json/ { fail("verify without -feeds policy/feeds.json") }
  /work\/threats/ && !/^ *#/ { fail("work/threats is named outside a comment: the malware list must stay on the runner") }
  /gh release create/ { rel = 1 }
  rel && /report\.json/ && !/^ *#/ { fail("report.json goes into a release") }
  job == "publish" && /(cargo|rustup)/ && !/^ *#/ { fail("the publish job builds Rust") }
  rel && /--latest( |\\|$)/ { latest = 1 }
  /runs-on:/ && $2 != "ubuntu-latest" { fail("only ubuntu-latest: larger runners are billed") }
  /^    environment:/ { environment[job] = $2 }
  /^    if:/ && job == "publish" { publish_if = $0 }
  /^      - uses: actions\/setup-go/ && job == "publish" { publish_go = 1 }
  job == "publish" && /^          cache:/ { publish_cache = $2 }
  # the signature of the last catalog is checked against this workflow and this branch
  /^ *gh attestation verify/ { att = 1; att_signer = 0; att_ref = 0; att_line = NR }
  att && /--signer-workflow "\$GITHUB_REPOSITORY\/\.github\/workflows\/harvest\.yml"/ { att_signer = 1 }
  att && /--source-ref refs\/heads\/main/ { att_ref = 1 }
  att && !/\\$/ { att = 0; if (!(att_signer && att_ref)) fail_at(att_line, "gh attestation verify without --signer-workflow for harvest.yml and --source-ref refs/heads/main"); attested++ }
  # main comes from the ref, once, in the plan step
  /\[ "\$REF" = refs\/heads\/main \]/ { main_from_ref = 1 }
  END {
    end_step()
    if (secret != 1) miss("URLHAUS_AUTH_KEY must be used exactly once, in the collect step")
    if (!latest) miss("gh release create without --latest")
    if (environment["publish"] != "catalog") miss("the publish job must run in the environment catalog")
    if ("harvest" in environment) miss("the harvest job must not run in the environment of the release")
    if (!publish_go || publish_cache != "false") miss("the publish job must set up Go with cache: false")
    if (publish_if !~ /github\.ref == .refs\/heads\/main./) miss("the if of the publish job must hold github.ref == refs/heads/main")
    if (!attested) miss("the last catalog is not checked with gh attestation verify")
    if (!main_from_ref) miss("the plan step must decide main from the ref (refs/heads/main)")
    exit bad
  }
' "$file"
echo "The harvest workflow keeps its rules."
