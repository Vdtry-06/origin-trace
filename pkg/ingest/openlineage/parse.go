// Package openlineage imports OpenLineage run events into an origin-trace
// lineage graph.
//
// Specifications this parser follows (checked 2026-11-30 against the
// OpenLineage repository, main branch, latest release 1.55.0):
//
//	OpenLineage spec 2-0-2      https://openlineage.io/spec/2-0-2/OpenLineage.json
//	                            (source: https://github.com/OpenLineage/OpenLineage/blob/main/spec/OpenLineage.json)
//	Run cycle                   https://openlineage.io/docs/spec/run-cycle
//	Naming conventions          https://openlineage.io/docs/spec/naming
//	Custom facets               https://openlineage.io/docs/spec/facets/custom-facets
//	JobTypeJobFacet 2-0-4       https://openlineage.io/spec/facets/2-0-4/JobTypeJobFacet.json
//	DatasetVersionDatasetFacet 1-0-1
//	                            https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json
//	                            (checked 2026-12-01 at release 1.55.0: facet key "version" in a
//	                            dataset's facets, required string field "datasetVersion")
//	Dataset naming (for URIs)   https://openlineage.io/docs/spec/naming (checked 2026-12-01):
//	                            S3 s3://{bucket}, GCS gs://{bucket}, HDFS hdfs://{host}:{port},
//	                            WASBS wasbs://{container}@{service}.dfs.core.windows.net,
//	                            remote file file://{host}: name is the object key or path;
//	                            local file: namespace "file", name {path}
//	originTrace_digest (custom) https://raw.githubusercontent.com/Vdtry-06/origin-trace/main/docs/facets/originTrace_digest/1-0-0.json
//	                            (the unversioned originTrace_digest.json is the same schema)
//
// Only RunEvents produce lineage. Events of one run are accumulative ("Consumers
// need to combine all events for a specific run"), so inputs and outputs are
// merged across all events with the same runId, and only runs that reached
// COMPLETE produce edges. DatasetEvents and JobEvents (static lineage) are
// recognised and skipped. Facets are open-ended, so unknown fields are ignored.
package openlineage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Event types defined by the spec (RunEvent.eventType).
const (
	Start    = "START"
	Running  = "RUNNING"
	Complete = "COMPLETE"
	Abort    = "ABORT"
	Fail     = "FAIL"
	Other    = "OTHER"
)

// DigestFacet is the key of the custom dataset facet carrying an in-toto
// DigestSet, e.g. {"_producer": "...", "_schemaURL": "...", "sha256": "..."}.
const DigestFacet = "originTrace_digest"

// Event is one OpenLineage event (RunEvent, DatasetEvent or JobEvent), with
// only the fields origin-trace uses.
type Event struct {
	EventType string          `json:"eventType"`
	EventTime string          `json:"eventTime"`
	Producer  string          `json:"producer"`
	SchemaURL string          `json:"schemaURL"`
	Run       *Run            `json:"run"`
	Job       *Job            `json:"job"`
	Inputs    []Dataset       `json:"inputs"`
	Outputs   []Dataset       `json:"outputs"`
	Dataset   json.RawMessage `json:"dataset"` // DatasetEvent only

	// Source locates the event (file path); set by the caller.
	Source string `json:"-"`
}

// Run identifies one execution of a job.
type Run struct {
	RunID string `json:"runId"`
}

// Job is a recurring transformation, unique by namespace and name.
type Job struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Facets    struct {
		JobType *struct {
			ProcessingType string `json:"processingType"`
		} `json:"jobType"`
	} `json:"facets"`
}

// Dataset is an input or output dataset, unique by namespace and name.
type Dataset struct {
	Namespace string                     `json:"namespace"`
	Name      string                     `json:"name"`
	Facets    map[string]json.RawMessage `json:"facets"`
}

// Kind classifies an event as "run", "dataset" or "job" (the spec's oneOf).
func (e Event) Kind() string {
	switch {
	case e.Run != nil && e.Job != nil:
		return "run"
	case e.Dataset != nil && e.Run == nil:
		return "dataset"
	case e.Job != nil && e.Run == nil:
		return "job"
	}
	return ""
}

// ID returns the artifact ID of a dataset: namespace + "/" + name, unchanged.
func (d Dataset) ID() string { return d.Namespace + "/" + d.Name }

// joinableSchemes are the dataset namespaces whose name is a path, per the
// OpenLineage naming conventions: namespace + "/" + name is then a URI that
// can be compared with an in-toto descriptor's uri. Warehouses (postgres,
// snowflake, ...) name tables, not paths, and are not joined.
var joinableSchemes = map[string]bool{"s3": true, "gs": true, "hdfs": true, "file": true, "wasbs": true}

// URI returns the normalized URI of a dataset stored as a file or object,
// and false for any other dataset.
func (d Dataset) URI() (string, bool) {
	u, err := d.uri()
	return u, err == nil && u != ""
}

// azureNamespaces put the storage container in the user part of the
// authority (container@account.dfs.core.windows.net); it is kept.
var azureNamespaces = map[string]bool{"wasbs": true, "wasb": true, "abfs": true, "abfss": true}

// StripUserInfo removes user information, which may be a credential
// (s3://<token>@bucket, postgres://user:password@host), from the authority of
// a namespace "scheme://[userinfo@]host...". For wasbs, wasb, abfs and abfss
// the user name is the container and is kept, never a password. changed
// reports whether anything was removed; a namespace without user
// information is returned byte for byte, so existing IDs do not change.
func StripUserInfo(ns string) (clean string, changed bool) {
	scheme, rest, ok := strings.Cut(ns, "://")
	if !ok {
		return ns, false
	}
	authority, path := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return ns, false
	}
	userinfo, host := authority[:at], authority[at+1:]
	if azureNamespaces[strings.ToLower(scheme)] {
		user, _, hasPassword := strings.Cut(userinfo, ":")
		if !hasPassword {
			return ns, false // a container name, no credential
		}
		return scheme + "://" + user + "@" + host + path, true
	}
	return scheme + "://" + host + path, true
}

// rawLocation is namespace + "/" + name for datasets in joinable stores.
func (d Dataset) rawLocation() string {
	if d.Namespace == "file" {
		return "file://" + d.Name
	}
	return strings.TrimSuffix(d.Namespace, "/") + "/" + strings.TrimPrefix(d.Name, "/")
}

// uri is URI with the reason it failed: "" and nil for a dataset that is not
// in a joinable store, lineage.ErrURIUserInfo for a location with a possible
// credential in it.
func (d Dataset) uri() (string, error) {
	var raw string
	if d.Namespace == "file" { // local file system: name is the path
		if !strings.HasPrefix(d.Name, "/") {
			return "", nil
		}
		raw = d.rawLocation()
	} else {
		scheme, _, ok := strings.Cut(d.Namespace, "://")
		if !ok || !joinableSchemes[strings.ToLower(scheme)] || d.Name == "" {
			return "", nil
		}
		raw = d.rawLocation()
	}
	return lineage.NormalizeURI(raw)
}

// VersionFacet is the dataset facet key of DatasetVersionDatasetFacet.
const VersionFacet = "version"

// Version returns the datasetVersion of the version facet. present is false
// when the facet is absent or marked _deleted. A facet that is not a JSON
// object, or whose datasetVersion is missing or not a string, is an error,
// since the spec requires it; an empty string is returned as is.
func (d Dataset) Version() (v string, present bool, err error) {
	raw, ok := d.Facets[VersionFacet]
	if !ok {
		return "", false, nil
	}
	var f struct {
		Deleted        bool             `json:"_deleted"`
		DatasetVersion *json.RawMessage `json:"datasetVersion"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", true, fmt.Errorf("%s facet: %w", VersionFacet, err)
	}
	if f.Deleted {
		return "", false, nil
	}
	if f.DatasetVersion == nil {
		return "", true, fmt.Errorf("%s facet: datasetVersion is required", VersionFacet)
	}
	if err := json.Unmarshal(*f.DatasetVersion, &v); err != nil {
		return "", true, fmt.Errorf("%s facet: datasetVersion is not a string", VersionFacet)
	}
	return v, true, nil
}

// Digest returns the DigestSet of the originTrace_digest facet: every
// non-underscore string field. ok is false when the facet is absent.
func (d Dataset) Digest() (ds map[string]string, ok bool, err error) {
	raw, present := d.Facets[DigestFacet]
	if !present {
		return nil, false, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, true, fmt.Errorf("%s facet: %w", DigestFacet, err)
	}
	ds = map[string]string{}
	for k, v := range fields {
		if strings.HasPrefix(k, "_") {
			continue // _producer, _schemaURL, _deleted
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return nil, true, fmt.Errorf("%s facet: %s is not a string", DigestFacet, k)
		}
		ds[k] = s
	}
	return ds, true, nil
}

// Parse reads OpenLineage events from r: one JSON object, JSON Lines (one
// event per line, as the file transport writes), or JSON arrays of events.
// It checks what the spec requires of the fields origin-trace uses.
func Parse(r io.Reader) ([]Event, error) {
	dec := json.NewDecoder(r)
	var out []Event
	n := 0
	for {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("event %d: %w", n+1, err)
		}
		var items []json.RawMessage
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, fmt.Errorf("event %d: %w", n+1, err)
			}
		} else {
			items = []json.RawMessage{raw}
		}
		for _, it := range items {
			n++
			ev, err := parseEvent(it)
			if err != nil {
				return nil, fmt.Errorf("event %d: %w", n, err)
			}
			out = append(out, ev)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no OpenLineage event found")
	}
	return out, nil
}

func parseEvent(raw json.RawMessage) (Event, error) {
	var ev Event
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return ev, errors.New("not a JSON object")
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return ev, err
	}
	switch ev.Kind() {
	case "run":
		if ev.Run.RunID == "" {
			return ev, errors.New("run.runId is empty")
		}
	case "dataset", "job":
		return ev, nil // validated no further: skipped by ToGraph
	default:
		return ev, errors.New("not an OpenLineage RunEvent, DatasetEvent or JobEvent")
	}
	if err := checkName("job", ev.Job.Namespace, ev.Job.Name); err != nil {
		return ev, err
	}
	for i, d := range ev.Inputs {
		if err := checkName(fmt.Sprintf("inputs[%d]", i), d.Namespace, d.Name); err != nil {
			return ev, err
		}
	}
	for i, d := range ev.Outputs {
		if err := checkName(fmt.Sprintf("outputs[%d]", i), d.Namespace, d.Name); err != nil {
			return ev, err
		}
	}
	return ev, nil
}

// checkName enforces the spec's required namespace and name, and rejects
// control characters, which would corrupt IDs in text output. Names are
// otherwise kept exactly as sent: normalising them is the producer's job.
func checkName(where, namespace, name string) error {
	if namespace == "" || name == "" {
		return fmt.Errorf("%s: namespace and name are required", where)
	}
	for _, s := range []string{namespace, name} {
		for _, c := range s {
			if c < 0x20 || c == 0x7f {
				return fmt.Errorf("%s: %q contains a control character", where, s)
			}
		}
	}
	return nil
}
