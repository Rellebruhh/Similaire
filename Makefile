.PHONY: build test lint check harvest

build:
	cd services/engine && cargo build --release --locked
	cd services/harvester && CGO_ENABLED=0 go build -trimpath -o ../../bin/ ./cmd/...

# The gate is built first: a test of the collect command gives the real gate the folder that it wrote.
test:
	cd services/engine && cargo test --locked
	cd services/engine && cargo build --locked -p similaire-gate
	cd services/harvester && SIMILAIRE_GATE=$(CURDIR)/services/engine/target/debug/similaire-gate go test -race ./...

lint:
	cd services/engine && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings
	cd services/harvester && test -z "$$(gofmt -l .)" && go vet ./...

check:
	bash scripts/check_secrets.sh
	bash scripts/check_pins.sh
	bash scripts/check_harvest.sh
	bash scripts/check_hidden_text.sh
	cd services/harvester && go run ./cmd/similaire-harvest check -schema ../../schema/app.schema.json ../../fixtures/catalog.sample.ndjson

# The whole daily run on this machine: collect, gate, snapshot and verify, into work/ and dist/. It needs GITHUB_TOKEN
# (GITHUB_TOKEN=$$(gh auth token) make harvest). The URLhaus key is a repository secret and never comes to a laptop, so
# collect runs with -dry-run: it leaves that list out and says so, and the gate gets a placeholder in its place. Nothing
# here can publish. It starts from nothing (--bootstrap), so -all reads every source, Wikidata too, whatever day it is.
# It takes over an hour: most of it is the GitHub search.
# Another policy, work or dist folder, for a try: make harvest POLICY=/path/to/policy WORK=/path/to/work DIST=/path/to/dist
POLICY ?= policy
WORK ?= work
DIST ?= dist
COMMIT := $(shell git rev-parse HEAD)

harvest: build
	bin/similaire-harvest collect -policy $(POLICY) -work $(WORK) -dry-run -all
	services/engine/target/release/similaire-gate --policy $(POLICY) --work $(WORK) --out $(DIST) --now $$(date -u +%Y-%m-%dT%H:%M:%SZ) --bootstrap
	bin/similaire-harvest snapshot -work $(WORK) -dir $(DIST) -commit $(COMMIT)
	bin/similaire-harvest verify -schemas schema $(DIST)
