BIN := bin/origin-trace
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build keyless test test-keyless lint demo bench e2e clean
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN) ./cmd/origin-trace
# origin-trace-keyless is its own module (sigstore-go): not part of ./...
keyless:
	cd cmd/origin-trace-keyless && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o ../../bin/origin-trace-keyless .
test:
	go test -race -cover ./...
test-keyless:
	cd cmd/origin-trace-keyless && go vet ./... && go test -race -cover ./... && sh modules.sh | diff -u modules.txt -
lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
demo: build
	-$(BIN) impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D
	-$(BIN) impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D -mode ancestry -policy consent-D
	cd examples/slsa-build && ../../$(BIN) verify -g graph.json -trust trust.json
	cd examples/openlineage && ../../$(BIN) impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"; test $$? -eq 3
	cd examples/openlineage && ../../$(BIN) audit -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads" -trust ../slsa-build/trust.json -reverify -base .. >/dev/null; test $$? -eq 3
	cd examples/uri-join && ../../$(BIN) impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"; test $$? -eq 3
	cd examples/openlineage-versions && ../../$(BIN) impact -g graph.json -e "dataset_right_revoked:iceberg://lake.example.com/sales.orders"; test $$? -eq 3
	cd examples/influence && ../../$(BIN) impact -g graph.json -e dataset_right_revoked:D -policy consent-D; test $$? -eq 3
	cd examples/warehouse-join && ../../$(BIN) impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders@2026-11-28"; test $$? -eq 3
bench:
	go run ./cmd/origin-bench -seed 1 -graphs 20 -queries 5 -out docs
# End-to-end test on real Airflow, dbt and Postgres; needs a Postgres server
# and Python 3.12 (e2e/README.md). CI runs it in .github/workflows/e2e.yml.
e2e:
	bash e2e/all.sh
clean:
	rm -rf bin e2e-out .e2e
