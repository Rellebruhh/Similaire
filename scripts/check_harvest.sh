#!/usr/bin/env bash
# Fails if .github/workflows/harvest.yml loses a rule that keeps the daily run safe. It reads the file as text, so it
# holds the layout of the file too: two spaces for a job, six for a step, eight for the keys of a step, ten for `with:`.
# The rules say what is allowed, not what is forbidden: a new way to leak something is not on a list of old ones.
# Pass another file to try the rules on a copy.
set -euo pipefail
cd "$(dirname "$0")/.."
file=${1:-.github/workflows/harvest.yml}
bad=0

# Three steps decide what a run starts from: the right branch, the last catalog with its takedowns, and the saved state.
# No rule about their text can tell whether they still work after an edit (`|| true` is enough to break one), so they
# are pinned. Whoever changes one tries the cases in docs/RUNBOOK.md ("Changing the workflow") and writes the new
# checksum here, where a reviewer sees it. Lines that are only a comment don't count.
pinned() {
  local got
  got=$(awk -v first="      - name: $1" '
    $0 == first { on = 1; print; next }
    on && (/^      - / || /^  [a-z]/) { exit }
    on && !/^ *#/ && /[^ ]/ { print }
  ' "$file" | sha256sum | cut -d' ' -f1)
  if [ "$got" != "$2" ]; then
    echo "ERROR: the step \"$1\" was changed or is missing (its checksum is $got)" >&2
    bad=1
  fi
}
pinned "Plan the run" c2a31c98d2dc637d2b095bc329caa45fe0cf69e2b0a67167385d6980c5def04c
pinned "Get the last catalog" acc543f88a35740ac8188ebf974fb33c0123193eb898e3b6b0a80a41e50a07a5
pinned "Stop without the state" f70869a8063b5a6d6439607cd1d8b921485485ac6adfae7747f146f1689b8af2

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
  # only the clock and a maintainer start it: any other trigger would run it with the secret for somebody else
  /^on:/ { in_on = 1; triggers = 1; if ($0 !~ /^on: *$/) fail("the triggers must be written as a block") ; next }
  in_on && /^[a-z]/ { in_on = 0 }
  in_on && /^  [a-z_]+:/ && $1 != "schedule:" && $1 != "workflow_dispatch:" { fail("a trigger other than schedule and workflow_dispatch: " $1) }
  # `shell: bash` runs a script with -e and pipefail, and the checks in the scripts rely on it
  /^    shell: bash *$/ && !in_jobs { strict = 1; next }
  /shell:/ && !/^ *#/ { fail("a shell other than the one for the whole file: bash, which stops at the first error") }
  /^jobs:/ { in_jobs = 1 }
  in_jobs && /^  [a-z-]+:/ { end_step(); step_kind = ""; job = $1; sub(/:$/, "", job); step = ""; sname = ""; in_run = 0; rel = 0; in_path = 0; in_perm = 0; jobs_seen[job] = 1; dl = 0 }
  # what a job may do: the lines of its own permissions block, who it waits for, and when it runs
  in_perm && /[^ ]/ && !/^ *#/ { match($0, /^ */); if (RLENGTH <= 4) in_perm = 0 }
  in_perm && /[^ ]/ && !/^ *#/ { p = $0; sub(/^ */, "", p); perms[job] = perms[job] (perms[job] == "" ? "" : "; ") p }
  in_jobs && /^    permissions:/ { in_perm = 1; has_perms[job] = 1 }
  in_jobs && /^    needs:/ { needs[job] = $0 }
  in_jobs && /^    if:/ { job_if[job] = $0 }
  # the job alert only downloads the report, and nothing else
  job == "alert" && /^      - uses: actions\/download-artifact@/ { dl = 1 }
  job == "alert" && dl && /^          name:/ { if ($2 == "report") alert_report = 1; else fail("the alert job downloads an artifact other than report: " $2); dl = 0 }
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
  (job == "harvest" || job == "alert") && /: *(write|admin)/ && !/^ *#/ { fail(job " must not have a write permission") }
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
    if (publish_if !~ /^    if: github\.ref == .refs\/heads\/main. && \(github\.event_name == .schedule. \|\| inputs\.publish\) *$/) miss("the publish job must run only on main, by the clock or with the input publish")
    if (!attested) miss("the last catalog is not checked with gh attestation verify")
    if (!triggers) miss("there is no line on: (without quotes), so the triggers can not be checked")
    if (!strict) miss("defaults.run.shell must be bash, which stops a script at the first error")
    if (!main_from_ref) miss("the plan step must decide main from the ref (refs/heads/main)")
    # the third job turns the run red when a person has to look, after the catalog was published or not
    if (!("alert" in jobs_seen)) miss("the alert job is missing: nobody is told when a store goes quiet")
    else {
      if (needs["alert"] !~ /^    needs: \[harvest, publish\] *$/) miss("the alert job must wait for harvest and publish (needs: [harvest, publish])")
      if (job_if["alert"] !~ /^    if: \$\{\{ always\(\) && needs\.harvest\.result == .success. \}\} *$/) miss("the alert job must run when harvest succeeded, whatever publish did (if: ${{ always() && needs.harvest.result == 'success' }})")
      if (perms["alert"] != "contents: read") miss("the alert job must have the permission contents: read and no other")
      if ("alert" in environment) miss("the alert job must not run in an environment")
      if (!alert_report) miss("the alert job must download the artifact report")
    }
    # publish must not wait for the alert, and the alert must not be a reason for the harvest to wait
    if (needs["publish"] !~ /^    needs: harvest *$/) miss("the publish job must wait for harvest and nothing else")
    if (needs["harvest"] != "") miss("the harvest job must not wait for any job")
    exit bad
  }
' "$file" || bad=1
if [ "$bad" != 0 ]; then exit 1; fi
echo "The harvest workflow keeps its rules."
