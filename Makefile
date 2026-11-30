BIN := bin/origin-trace
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test lint demo clean
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN) ./cmd/origin-trace
test:
	go test -race -cover ./...
lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
demo: build
	-$(BIN) impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D
	-$(BIN) impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D -mode ancestry -policy consent-D
	cd examples/slsa-build && ../../$(BIN) import intoto provenance.intoto.jsonl -into ../../bin/slsa-graph.json -trust trust.json
clean:
	rm -rf bin
