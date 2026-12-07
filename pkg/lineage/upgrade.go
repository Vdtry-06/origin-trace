package lineage

import (
	"fmt"
	"strings"
)

// NewerHint ends a message about a field or a value this release does not
// know. Files are read strictly: a release that ignored a field it does not
// know could give a wrong result (an unknown by_name, for example, would
// let an edge count as bound by digest). So the file is refused, and the
// message says why.
const NewerHint = "a newer release of origin-trace may have written it: upgrade origin-trace to read it"

// UnknownField returns err, from a JSON decoder that rejects unknown
// fields, as an error that names the field and says to upgrade. Any other
// error is returned as it is.
func UnknownField(err error) error {
	if err == nil {
		return nil
	}
	name, ok := strings.CutPrefix(err.Error(), "json: unknown field ")
	if !ok {
		return err
	}
	return fmt.Errorf("field %s is not known to this release; %s", name, NewerHint)
}

// unknownValue is the message for a value of field that this release does
// not know.
func unknownValue(field string, v any) string {
	return fmt.Sprintf("unknown %s %q; %s", field, v, NewerHint)
}
