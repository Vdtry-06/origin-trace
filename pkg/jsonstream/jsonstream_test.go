package jsonstream

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

type item struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
	hole string
}

func (i item) MarshalJSON() ([]byte, error) {
	if i.hole != "" {
		return json.Marshal(i.hole)
	}
	type plain item
	return json.Marshal(plain(i))
}

type doc struct {
	Title  string   `json:"title"`
	Groups [][]item `json:"groups"`
	Empty  []item   `json:"empty"`
	None   []item   `json:"none"`
	After  string   `json:"after"`
}

// TestWriteMatchesEncoder: replacing each item by a placeholder and writing
// the items one by one gives json.Encoder's bytes, at every depth, with
// characters that encoding/json escapes.
func TestWriteMatchesEncoder(t *testing.T) {
	d := doc{Title: "<t> & \"q\"", Groups: [][]item{
		{{Name: "a", Tags: []string{"x", "<y>"}}, {Name: "b"}},
		{},
		{{Name: "c ", Tags: []string{}}},
	}, Empty: []item{}, After: "end"}
	var want bytes.Buffer
	enc := json.NewEncoder(&want)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		t.Fatal(err)
	}

	sp, err := New()
	if err != nil {
		t.Fatal(err)
	}
	skel := d
	skel.Groups = make([][]item, len(d.Groups))
	var all []item
	for g, items := range d.Groups {
		skel.Groups[g] = make([]item, len(items))
		for i := range items {
			skel.Groups[g][i].hole = sp.Token(len(all))
			all = append(all, items[i])
		}
	}
	b, err := json.MarshalIndent(skel, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	err = sp.Write(&got, append(b, '\n'), len(all), func(w io.Writer, i int, indent string) error {
		b, err := json.MarshalIndent(all[i], indent, "  ")
		if err == nil {
			_, err = w.Write(b)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != want.String() {
		t.Errorf("got\n%s\nwant\n%s", got.String(), want.String())
	}
}

func TestWriteErrors(t *testing.T) {
	sp, _ := New()
	tok, _ := json.Marshal(sp.Token(0))
	fill := func(w io.Writer, i int, indent string) error { _, err := io.WriteString(w, "1"); return err }
	for name, c := range map[string]struct {
		skel string
		want int
	}{
		"count":         {"[\n  " + string(tok) + "\n]", 2},
		"not on a line": {`{"k": ` + string(tok) + `}`, 1},
		"unterminated":  {"[\n  " + strings.TrimSuffix(string(tok), `"`), 1},
		"bad index":     {"[\n  " + strings.Replace(string(tok), "-0\"", "-x\"", 1) + "\n]", 1},
	} {
		if err := sp.Write(io.Discard, []byte(c.skel), c.want, fill); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	other, _ := New()
	if other.Token(0) == sp.Token(0) {
		t.Error("two splicers share a nonce")
	}
}
