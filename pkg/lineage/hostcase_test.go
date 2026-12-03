package lineage

import "testing"

// TestPostgresHostLower: scheme and host are lowered, nothing else (#54).
func TestPostgresHostLower(t *testing.T) {
	for _, c := range []struct {
		in, want string
		changed  bool
	}{
		{"postgres://DB.E2E.Internal:5432", "postgres://db.e2e.internal:5432", true},
		{"POSTGRES://db.example.com:5432", "postgres://db.example.com:5432", true},
		{"Postgres://Db.Example.COM:5433/shop.public.orders", "postgres://db.example.com:5433/shop.public.orders", true},
		// Database, schema, table and version keep their case: quoted
		// Postgres identifiers are case-sensitive.
		{"postgres://DB:5432/Shop.Public.Orders@V1", "postgres://db:5432/Shop.Public.Orders@V1", true},
		{"postgres://db.example.com:5432/Shop.Public.Orders", "postgres://db.example.com:5432/Shop.Public.Orders", false},
		{"postgres://[FE80::1]:5432", "postgres://[fe80::1]:5432", true},
		{"postgres://DB.example.com", "postgres://db.example.com", true}, // no port: lowered, still not a joinable table
		{"postgres://db.example.com:5432", "postgres://db.example.com:5432", false},
		// Not touched: user information, other schemes, no scheme,
		// non-ASCII letters.
		{"postgres://User@DB:5432", "postgres://User@DB:5432", false},
		{"mysql://DB.example.com:3306", "mysql://DB.example.com:3306", false},
		{"postgresql://DB.example.com:5432", "postgresql://DB.example.com:5432", false},
		{"DB.example.com", "DB.example.com", false},
		{"postgres://ÄB.example.com:5432", "postgres://Äb.example.com:5432", true},
	} {
		got, changed := PostgresHostLower(c.in)
		if got != c.want || changed != c.changed {
			t.Errorf("%s: got %q, %v; want %q, %v", c.in, got, changed, c.want, c.changed)
		}
		if again, ch := PostgresHostLower(got); again != got || ch {
			t.Errorf("%s: not idempotent: %q", c.in, again)
		}
	}
}

func TestPostgresTableName(t *testing.T) {
	for _, c := range []struct {
		in, ns, name string
		ok           bool
	}{
		{"postgres://db:5432/shop.public.orders", "postgres://db:5432", "shop.public.orders", true},
		{"postgres://DB:5433/Shop.Public.Orders", "postgres://DB:5433", "Shop.Public.Orders", true},
		{"postgres://db:5432", "", "", false},
		{"postgres://db:5432/", "", "", false},
		{"postgres:///shop.public.orders", "", "", false},
		{"s3://bucket/key", "", "", false},
		{"sha256:abc", "", "", false},
	} {
		ns, name, ok := PostgresTableName(c.in)
		if ns != c.ns || name != c.name || ok != c.ok {
			t.Errorf("%s: got %q %q %v", c.in, ns, name, ok)
		}
	}
}
