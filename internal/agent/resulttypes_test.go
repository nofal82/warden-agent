package agent_test

// Go reviewer round 6, item 13 ("canary alternative", result path only):
// the M2 typed result types carry no string or []byte field at any depth,
// so no free text from a server can travel in a typed result. This is a
// deliberate tightening beyond redaction R5/R7 (which would force a class
// on a new string field) and lives in this repository, not in the
// descriptor walk: adding such a field fails here, naming the type.

import (
	"reflect"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// m2ResultTypes are the typed results of the M2 primitives (decision 0014:
// P11 service.restart, whose result embeds P3's ServiceStatusResult).
var m2ResultTypes = []any{
	wardenv1.ServiceStatusResult{},
	wardenv1.ServiceRestartResult{},
}

// textFields walks the exported fields of a generated message struct and
// its nested messages, and returns "Type.Field" for every string or
// []byte field (also inside slices, maps and oneof wrappers).
func textFields(t reflect.Type, seen map[reflect.Type]bool) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
			return []string{"[]byte"}
		}
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		return []string{"string"}
	case reflect.Map:
		return append(textFields(t.Key(), seen), textFields(t.Elem(), seen)...)
	case reflect.Interface:
		return []string{"interface (oneof): check its wrappers"}
	case reflect.Struct:
	default:
		return nil
	}
	if seen[t] {
		return nil
	}
	seen[t] = true
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue // protoimpl state, size cache, unknown fields
		}
		for _, bad := range textFields(f.Type, seen) {
			out = append(out, t.Name()+"."+f.Name+" ("+bad+")")
		}
	}
	return out
}

func TestM2ResultTypesHaveNoTextFields(t *testing.T) {
	t.Parallel()
	for _, v := range m2ResultTypes {
		typ := reflect.TypeOf(v)
		if typ.NumField() < 4 {
			t.Fatalf("%s: only %d fields seen; the walk would prove nothing", typ.Name(), typ.NumField())
		}
		if bad := textFields(typ, map[reflect.Type]bool{}); len(bad) > 0 {
			t.Errorf("%s gained a string or []byte field (round 6 item 13): %v", typ.Name(), bad)
		}
	}
}

// TestTextFieldsWalkCatches: the walk itself finds a string, a []byte, a
// nested message's string and a repeated string, so a pass above means
// something.
func TestTextFieldsWalkCatches(t *testing.T) {
	t.Parallel()
	type inner struct{ Name string }
	type probe struct {
		A     uint32
		Text  string
		Raw   []byte
		Inner *inner
		List  []string
		state int //nolint:unused // stands for protoimpl's unexported state
	}
	got := textFields(reflect.TypeOf(probe{}), map[reflect.Type]bool{})
	want := []string{"probe.Text (string)", "probe.Raw ([]byte)", "probe.Inner (inner.Name (string))", "probe.List (string)"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("walk found %q, want %q", got, want)
	}
	// A real generated message with a string field is caught, naming it.
	if bad := textFields(reflect.TypeOf(wardenv1.FrozenPlaybook{}), map[reflect.Type]bool{}); len(bad) == 0 {
		t.Fatal("FrozenPlaybook (playbook_id is a string) not caught")
	}
}
