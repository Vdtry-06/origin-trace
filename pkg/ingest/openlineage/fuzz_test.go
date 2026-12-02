package openlineage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse: OpenLineage events (one object, JSON Lines, arrays) never make
// Parse or the graph merge panic, including version and digest facets.
//
//	go test ./pkg/ingest/openlineage -run '^$' -fuzz FuzzParse -fuzztime 3m
func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "*"))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{"eventType":"COMPLETE","eventTime":"2026-12-01T00:00:00Z","run":{"runId":"r"},"job":{"namespace":"j","name":"n"},` +
		`"inputs":[{"namespace":"iceberg://lake","name":"t","facets":{"version":{"datasetVersion":"1"},"originTrace_digest":{"sha256":"ab"}}}],` +
		`"outputs":[{"namespace":"iceberg://lake","name":"t","facets":{"version":{"datasetVersion":"2"}}}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		events, err := Parse(bytes.NewReader(b))
		if err != nil {
			return
		}
		g, _, _ := ToGraph(events, nil)
		if g != nil {
			ToGraph(events, g)
		}
	})
}
