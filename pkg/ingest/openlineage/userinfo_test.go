package openlineage

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStripUserInfo(t *testing.T) {
	for in, want := range map[string]string{
		"s3://ghp_secret@bucket":                            "s3://bucket",
		"s3://u:ghp_secret@bucket/prefix":                   "s3://bucket/prefix",
		"postgres://app:ghp_secret@db:5432":                 "postgres://db:5432",
		"https://ghp_secret@host/x?a=b":                     "https://host/x?a=b",
		"wasbs://data:ghp_secret@acct.dfs.core.windows.net": "wasbs://data@acct.dfs.core.windows.net", // password never kept
		"airflow://admin:ghp_secret@scheduler":              "airflow://scheduler",
	} {
		got, changed := StripUserInfo(in)
		if got != want || !changed || strings.Contains(got, "ghp_secret") {
			t.Errorf("StripUserInfo(%q) = %q, %v; want %q, true", in, got, changed, want)
		}
	}
	// Unchanged, byte for byte: no user information, or an Azure container name.
	for _, in := range []string{
		"s3://bucket", "S3://Bucket/", "postgres://db.example.com:5432", "bigquery", "file", "kafka://h:9092",
		"wasbs://data@acct.dfs.core.windows.net", "abfss://Data@acct.dfs.core.windows.net",
		"s3://bucket/path@with-at", // "@" after the authority is not user information
		"iceberg://lake.example.com",
	} {
		if got, changed := StripUserInfo(in); got != in || changed {
			t.Errorf("StripUserInfo(%q) = %q, %v; want unchanged", in, got, changed)
		}
	}
}

func TestNamespaceUserInfoBeforeIDs(t *testing.T) {
	events := []Event{complete("r", []Dataset{ds("s3://ghp_secret@bucket", "in", "")}, []Dataset{ds("s3://bucket", "out", "")})}
	events[0].Job = &Job{Namespace: "airflow://admin:ghp_secret@scheduler", Name: "export"}
	g, issues, _ := ToGraph(events, nil)
	if artifact(g, "s3://bucket/in") == nil || edge(g, "s3://bucket/in", "s3://bucket/out") == nil {
		t.Fatalf("artifacts %+v edges %+v", g.Artifacts, g.Edges)
	}
	if g.Edges[0].Relation != "airflow://scheduler/export" {
		t.Errorf("relation %q", g.Edges[0].Relation)
	}
	b, _ := json.Marshal(g)
	if strings.Contains(string(b), "ghp_secret") || strings.Contains(messages(issues), "ghp_secret") {
		t.Errorf("credential leaked:\n%s\n%s", b, messages(issues))
	}
	if !strings.Contains(messages(issues), "namespace s3://bucket: user information (possibly a credential) removed") {
		t.Errorf("no warning: %v", issues)
	}
	// The caller's events are not modified.
	if events[0].Inputs[0].Namespace != "s3://ghp_secret@bucket" || events[0].Job.Namespace != "airflow://admin:ghp_secret@scheduler" {
		t.Error("ToGraph modified its input")
	}
}
