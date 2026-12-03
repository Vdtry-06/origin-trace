package lineage

import (
	"errors"
	"strings"
	"testing"
)

// TestPostgresTable is the Postgres connector's table: what joins, in which
// canonical form, and what is refused.
func TestPostgresTable(t *testing.T) {
	for _, c := range []struct {
		raw, want string // want "" means an error
		errHas    string
	}{
		// The convention exactly.
		{raw: "postgres://db.example.com:5432/app.public.photo_uploads", want: "postgres://db.example.com:5432/app.public.photo_uploads"},
		{raw: "postgres://postgres:5432/postgres.public.raw_customers", want: "postgres://postgres:5432/postgres.public.raw_customers"},
		{raw: "postgres://10.0.0.7:6543/db.s.t", want: "postgres://10.0.0.7:6543/db.s.t"},
		{raw: "postgres://[::1]:5432/db.s.t", want: "postgres://[::1]:5432/db.s.t"},
		// Scheme and host in lowercase (RFC 3986 §6.2.2.1, in-toto ResourceURI).
		{raw: "POSTGRES://DB.Example.COM:5432/app.public.t", want: "postgres://db.example.com:5432/app.public.t"},
		// Names keep their case: a quoted Postgres identifier is case-sensitive.
		{raw: "postgres://h:5432/App.Public.Photo_Uploads", want: "postgres://h:5432/App.Public.Photo_Uploads"},
		{raw: "postgres://h:5432/d.s.t$1-x", want: "postgres://h:5432/d.s.t$1-x"},

		// The port is required, and kept even when it is the default.
		{raw: "postgres://h/d.s.t", errHas: "no port"},
		{raw: "postgres://h:/d.s.t", errHas: "no port"},
		{raw: "postgres://h:05432/d.s.t", errHas: "port"},
		{raw: "postgres://h:65536/d.s.t", errHas: "port"},
		{raw: "postgres://h:0/d.s.t", errHas: "port"},
		{raw: "postgres://:5432/d.s.t", errHas: "no host"},
		{raw: "postgres://hé:5432/d.s.t", errHas: ""},
		{raw: "POSTGRES://:1/0.0.0", errHas: ""}, // found by FuzzWarehouseTableIdempotent
		// Exactly three parts, one segment.
		{raw: "postgres://postgres:5432/postgres.source_event", errHas: "three parts"}, // the Flink test events
		{raw: "postgres://h:5432/a.b.c.d", errHas: "three parts"},
		{raw: "postgres://h:5432/d..t", errHas: "empty"},
		{raw: "postgres://h:5432/d.s.", errHas: "empty"},
		{raw: "postgres://h:5432/d/s.t.x", errHas: "one segment"},
		{raw: "postgres://h:5432/d.s.t/", errHas: "one segment"},
		{raw: "postgres://h:5432", errHas: "one segment"},
		{raw: "postgres://h:5432/", errHas: "one segment"},
		// Escapes and other characters: never joined.
		{raw: "postgres://h:5432/d.s.t%20x", errHas: "character"},
		{raw: "postgres://h:5432/d.s.%74", errHas: "character"},
		{raw: "postgres://h:5432/d.s.tablé", errHas: "character"},
		{raw: "postgres://h:5432/d.s.t x", errHas: ""},
		// No credential, query or fragment.
		{raw: "postgres://user:secret@h:5432/d.s.t", errHas: "user information"},
		{raw: "postgres://user@h:5432/d.s.t", errHas: "user information"},
		{raw: "postgres://h:5432/d.s.t?sslmode=require", errHas: "query"},
		{raw: "postgres://h:5432/d.s.t#x", errHas: "fragment"},
	} {
		got, err := WarehouseTable(c.raw)
		if c.want != "" {
			if err != nil || got != c.want {
				t.Errorf("WarehouseTable(%q) = %q, %v; want %q", c.raw, got, err, c.want)
			}
			if !IsWarehouseTable(c.want) {
				t.Errorf("IsWarehouseTable(%q) = false", c.want)
			}
			continue
		}
		if err == nil {
			t.Errorf("WarehouseTable(%q) = %q; want an error", c.raw, got)
			continue
		}
		if !strings.Contains(err.Error(), c.errHas) {
			t.Errorf("WarehouseTable(%q): %v; want an error containing %q", c.raw, err, c.errHas)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), c.raw) {
			t.Errorf("WarehouseTable(%q): the error repeats the URI: %v", c.raw, err)
		}
	}
	if IsWarehouseTable("POSTGRES://h:5432/d.s.t") {
		t.Error("IsWarehouseTable accepts a name that is not canonical")
	}
}

func TestWarehouseTableOtherSchemes(t *testing.T) {
	for _, raw := range []string{
		"s3://bucket/key", "mysql://h:3306/db.t", "snowflake://org-acct/d.s.t", "bigquery/p.d.t",
		"redshift://c.us-east-1:5439/d.s.t", "postgresql://h:5432/d.s.t", "", "postgres:d.s.t",
	} {
		if _, err := WarehouseTable(raw); !errors.Is(err, ErrNotWarehouse) && raw != "postgres:d.s.t" {
			t.Errorf("WarehouseTable(%q): %v; want ErrNotWarehouse", raw, err)
		}
	}
	// "postgres:" without "//" names no host: refused either way.
	if _, err := WarehouseTable("postgres:d.s.t"); err == nil {
		t.Error("postgres:d.s.t accepted")
	}
}

func FuzzWarehouseTableIdempotent(f *testing.F) {
	for _, s := range []string{
		"postgres://h:5432/d.s.t", "POSTGRES://H:5432/D.S.T", "postgres://[::1]:5432/a.b.c",
		"postgres://u:p@h:5432/d.s.t", "postgres://h:5432/d.s.t%2e", "postgres://h:5432/a.b.c.d", "s3://b/k",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		c, err := WarehouseTable(raw)
		if err != nil {
			return
		}
		again, err := WarehouseTable(c)
		if err != nil || again != c {
			t.Fatalf("not idempotent: %q -> %q -> %q, %v", raw, c, again, err)
		}
		// A canonical table name is also a normal URI, so the two
		// normalizations never disagree about one.
		if n, err := NormalizeURI(c); err != nil || n != c {
			t.Fatalf("NormalizeURI(%q) = %q, %v", c, n, err)
		}
	})
}
