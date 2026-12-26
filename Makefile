.PHONY: build test lint check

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
	bash scripts/check_hidden_text.sh
	cd services/harvester && go run ./cmd/similaire-harvest check -schema ../../schema/app.schema.json ../../fixtures/catalog.sample.ndjson
