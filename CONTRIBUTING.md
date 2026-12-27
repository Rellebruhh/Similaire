# Contributing

## Who works where

| Path | Owner |
|---|---|
| `services/engine/`, `services/harvester/`, `schema/`, `policy/`, `fixtures/`, `.github/`, root files | Architect (@Rellebruhh) |
| `services/mcp/` and `.github/workflows/mcp.yml` | MCP developer |
| `apps/web/` and `.github/workflows/web.yml` | Website developer |

Staying in your own folder is what keeps us from causing each other merge conflicts. If you need a change somewhere else, ask its owner or open a small separate pull request.

## How a change lands

1. Update first: `git fetch origin && git switch -c feat/your-change origin/main`
2. Make one change per pull request. Use `feat:`, `fix:`, `docs:`, `test:` or `chore:` in the title.
3. Before pushing: `git fetch origin && git rebase origin/main`, then `make test lint check`.
4. Open the pull request. The architect reviews and merges. Nobody pushes to `main`.

## Rules that CI enforces

- No secrets in the repo. Keys go in repository secrets.
- No invisible characters in any file. They can hide code or instructions from reviewers. Write them as escapes.
- GitHub Actions are pinned to a full commit, with the version in a comment: `uses: actions/checkout@<40 characters> # v7.0.1`
- The Go and Rust code is formatted, linted, tested and free of known vulnerabilities.

## Changing what gets listed

- **Take an app down:** add its key to `policy/deny.txt`.
- **Clear an app that was held back by mistake:** add its key and today's date to `policy/allow.txt` and say in the pull request what you checked. An app that a threat list names today stays out all the same.
- **Fix a wrong name:** add the page that gives it to `policy/ignored_pages.txt`. It is the first of the app's `sources`.
- **Change a rule:** edit `policy/`, and add a case to `fixtures/gate-cases.json` that shows the difference.
