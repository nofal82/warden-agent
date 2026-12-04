package redact_test

// Attack and failure tests for typed-result redaction (issue #80):
// redaction R7 (every string field of a typed result redacted by its
// sub-class), R31 (span replacement, not whole-field drop), R38 and
// agent-api R35 (a result the redactor cannot finish is refused, so the
// caller omits it), R39 (a T-* field over its contract limit is dropped)
// and R42 (rules unavailable: typed results are omitted).
//
// ServiceRestartResult, the only enabled variant, has no string field, so
// exit gate 1's canary runs on a test-only message built at run time from
// a FileDescriptorProto (no protoc, no generated code). Every
// secret-shaped value is assembled from fragments at run time.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/redact"
	pubredact "github.com/nofal82/warden-agent/redact"
)

// resCanary is an AWS access key ID shape that the default rule set's
// aws-access-key-id detector replaces in every class (its own positive
// self-test sample). Built from fragments, never a literal.
func resCanary() string { return "AKIA" + strings.Repeat("Q", 16) }

const (
	clsX     = wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_X
	clsU     = wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_U
	clsTName = wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_T_NAME
	clsTPath = wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_T_PATH
	clsTText = wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_T_TEXT
	noClass  = wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_UNSPECIFIED
)

// fieldSpec describes one field of a test-only message. class
// UNSPECIFIED means no redact_class option; maxBytes 0 means no max_bytes.
type fieldSpec struct {
	name     string
	num      int32
	typ      descriptorpb.FieldDescriptorProto_Type
	typeName string // message or enum type, fully qualified with a leading "."
	repeated bool
	class    wardenv1.RedactFieldClass
	maxBytes uint32
}

func (s fieldSpec) proto() *descriptorpb.FieldDescriptorProto {
	label := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL
	if s.repeated {
		label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED
	}
	fd := &descriptorpb.FieldDescriptorProto{
		Name:     proto.String(s.name),
		Number:   proto.Int32(s.num),
		Label:    label.Enum(),
		Type:     s.typ.Enum(),
		JsonName: proto.String(s.name),
	}
	if s.typeName != "" {
		fd.TypeName = proto.String(s.typeName)
	}
	if s.class != noClass || s.maxBytes != 0 {
		opts := &descriptorpb.FieldOptions{}
		if s.class != noClass {
			proto.SetExtension(opts, wardenv1.E_RedactClass, s.class)
		}
		if s.maxBytes != 0 {
			proto.SetExtension(opts, wardenv1.E_MaxBytes, s.maxBytes)
		}
		fd.Options = opts
	}
	return fd
}

func msgProto(name string, fields ...fieldSpec) *descriptorpb.DescriptorProto {
	m := &descriptorpb.DescriptorProto{Name: proto.String(name)}
	for _, f := range fields {
		m.Field = append(m.Field, f.proto())
	}
	return m
}

const testPkg = "wardentest.redactresult.v1"

// buildFile compiles a proto3 file of msgs (and one enum, Color) that
// imports warden/v1/options.proto, resolved from the generated registry.
func buildFile(t testing.TB, file string, msgs ...*descriptorpb.DescriptorProto) protoreflect.FileDescriptor {
	t.Helper()
	fdp := &descriptorpb.FileDescriptorProto{
		Name:        proto.String(file),
		Package:     proto.String(testPkg),
		Syntax:      proto.String("proto3"),
		Dependency:  []string{wardenv1.File_warden_v1_options_proto.Path()},
		MessageType: msgs,
		EnumType: []*descriptorpb.EnumDescriptorProto{{
			Name: proto.String("Color"),
			Value: []*descriptorpb.EnumValueDescriptorProto{
				{Name: proto.String("COLOR_UNSPECIFIED"), Number: proto.Int32(0)},
				{Name: proto.String("COLOR_RED"), Number: proto.Int32(1)},
			},
		}},
	}
	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatalf("build test descriptor: %v", err)
	}
	return fd
}

const (
	tString  = descriptorpb.FieldDescriptorProto_TYPE_STRING
	tBytes   = descriptorpb.FieldDescriptorProto_TYPE_BYTES
	tMessage = descriptorpb.FieldDescriptorProto_TYPE_MESSAGE
	tEnum    = descriptorpb.FieldDescriptorProto_TYPE_ENUM
	tUint64  = descriptorpb.FieldDescriptorProto_TYPE_UINT64
	tBool    = descriptorpb.FieldDescriptorProto_TYPE_BOOL
)

// gateDesc is the gate-1 message:
//
//	message Inner { string path = 1 [T_PATH, max 4095]; }
//	message Gate {
//	  string name = 1 [T_NAME, max 32];
//	  string path = 2 [T_PATH, max 4095];
//	  repeated string text = 3 [T_TEXT, max 512];
//	  Inner inner = 4;
//	  Color color = 5;
//	  uint64 count = 6;
//	  bool flag = 7;
//	}
func gateDesc(t testing.TB) protoreflect.MessageDescriptor {
	t.Helper()
	fd := buildFile(t, "wardentest/gate.proto",
		msgProto("Inner", fieldSpec{name: "path", num: 1, typ: tString, class: clsTPath, maxBytes: 4095}),
		msgProto("Gate",
			fieldSpec{name: "name", num: 1, typ: tString, class: clsTName, maxBytes: 32},
			fieldSpec{name: "path", num: 2, typ: tString, class: clsTPath, maxBytes: 4095},
			fieldSpec{name: "text", num: 3, typ: tString, repeated: true, class: clsTText, maxBytes: 512},
			fieldSpec{name: "inner", num: 4, typ: tMessage, typeName: "." + testPkg + ".Inner"},
			fieldSpec{name: "color", num: 5, typ: tEnum, typeName: "." + testPkg + ".Color"},
			fieldSpec{name: "count", num: 6, typ: tUint64},
			fieldSpec{name: "flag", num: 7, typ: tBool},
		),
	)
	return fd.Messages().ByName("Gate")
}

type gateValues struct {
	name, path, inner string
	text              []string
}

func newGate(md protoreflect.MessageDescriptor, v gateValues) *dynamicpb.Message {
	m := dynamicpb.NewMessage(md)
	fs := md.Fields()
	m.Set(fs.ByName("name"), protoreflect.ValueOfString(v.name))
	m.Set(fs.ByName("path"), protoreflect.ValueOfString(v.path))
	l := m.Mutable(fs.ByName("text")).List()
	for _, s := range v.text {
		l.Append(protoreflect.ValueOfString(s))
	}
	innerFD := fs.ByName("inner")
	in := m.Mutable(innerFD).Message()
	in.Set(innerFD.Message().Fields().ByName("path"), protoreflect.ValueOfString(v.inner))
	m.Set(fs.ByName("color"), protoreflect.ValueOfEnum(1))
	m.Set(fs.ByName("count"), protoreflect.ValueOfUint64(1<<40))
	m.Set(fs.ByName("flag"), protoreflect.ValueOfBool(true))
	return m
}

// Surrounding text of each planted canary: it must survive (R31).
const (
	namePre, nameSuf   = "a ", " b"
	pathPre, pathSuf   = "/srv/", "/app.conf"
	textPre, textSuf   = "login failed key=", " for user"
	text2Pre, text2Suf = "second ", " line"
	innerPre, innerSuf = "/etc/", "/x.pem"
)

func plantedGate(md protoreflect.MessageDescriptor) *dynamicpb.Message {
	c := resCanary()
	return newGate(md, gateValues{
		name:  namePre + c + nameSuf,
		path:  pathPre + c + pathSuf,
		text:  []string{textPre + c + textSuf, text2Pre + c + text2Suf},
		inner: innerPre + c + innerSuf,
	})
}

func resultPipeline() *redact.Pipeline { return redact.New(redact.NewRedactor(), nil) }

// rulesUnavailablePipeline: a deadline outside the allowed range makes the
// Redactor fail closed with ErrRulesUnavailable (redact.WithDeadline), the
// same state as a failed rule self-test (R42).
func rulesUnavailablePipeline(t testing.TB) *redact.Pipeline {
	t.Helper()
	r := pubredact.New(pubredact.WithDeadline(time.Hour))
	if !errors.Is(r.Err(), pubredact.ErrRulesUnavailable) {
		t.Fatalf("seam broken: out-of-range deadline gave Err() = %v", r.Err())
	}
	p := redact.New(r, nil)
	if p.RulesAvailable() {
		t.Fatal("seam broken: pipeline reports rules available")
	}
	return p
}

// eachStringValue calls f with every string value of m at any depth.
func eachStringValue(m protoreflect.Message, f func(fd protoreflect.FieldDescriptor, s string)) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		one := func(v protoreflect.Value) {
			switch fd.Kind() {
			case protoreflect.StringKind:
				f(fd, v.String())
			case protoreflect.MessageKind:
				eachStringValue(v.Message(), f)
			}
		}
		if fd.IsList() {
			for i := 0; i < v.List().Len(); i++ {
				one(v.List().Get(i))
			}
		} else if !fd.IsMap() {
			one(v)
		}
		return true
	})
}

// TestGateCanaryFixtureControl proves the fixture: the default redactor
// itself replaces the canary in each planted value by span and keeps the
// surrounding text, so a gate failure below is the pipeline's, not the
// fixture's. It passes against the stub.
func TestGateCanaryFixtureControl(t *testing.T) {
	r := redact.NewRedactor()
	c := resCanary()
	for _, tc := range []struct {
		class    pubredact.Class
		max      int
		pre, suf string
	}{
		{pubredact.TName, 32, namePre, nameSuf},
		{pubredact.TPath, 4095, pathPre, pathSuf},
		{pubredact.TText, 512, textPre, textSuf},
		{pubredact.TPath, 4095, innerPre, innerSuf},
	} {
		out, _, err := r.Redact(context.Background(), pubredact.Field{Class: tc.class, MaxBytes: tc.max}, tc.pre+c+tc.suf, nil)
		if err != nil {
			t.Fatalf("class %d: Redact: %v", tc.class, err)
		}
		if strings.Contains(out, c) || !strings.HasPrefix(out, tc.pre) || !strings.HasSuffix(out, tc.suf) || !strings.Contains(out, "aws-access-key-id") {
			t.Fatalf("class %d: fixture not span-redacted: %q", tc.class, out)
		}
	}
}

// TestGateCanaryTypedResult is exit gate 1 on a typed result: a canary in
// every string field (singular, repeated, nested) is gone from every field
// and from the marshalled bytes, the surrounding text survives (span
// replacement, R31) and the structural fields are untouched (R7).
func TestGateCanaryTypedResult(t *testing.T) {
	md := gateDesc(t)
	m := plantedGate(md)
	c := resCanary()
	if err := resultPipeline().RedactMessage(context.Background(), m); err != nil {
		t.Fatalf("RedactMessage: %v (a fully classified message must be redacted, not refused)", err)
	}
	n := 0
	eachStringValue(m, func(fd protoreflect.FieldDescriptor, s string) {
		n++
		if strings.Contains(s, c) {
			t.Errorf("%s: canary kept: %q", fd.FullName(), s)
		}
	})
	if n != 5 {
		t.Errorf("saw %d string values after redaction, want 5 (a field was dropped)", n)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), c) {
		t.Fatal("canary present in the marshalled bytes")
	}
	fs := md.Fields()
	check := func(what, got, pre, suf string) {
		t.Helper()
		if !strings.HasPrefix(got, pre) || !strings.HasSuffix(got, suf) || !strings.Contains(got, "aws-access-key-id") {
			t.Errorf("%s = %q, want %q…marker…%q (span replacement)", what, got, pre, suf)
		}
	}
	check("name", m.Get(fs.ByName("name")).String(), namePre, nameSuf)
	check("path", m.Get(fs.ByName("path")).String(), pathPre, pathSuf)
	l := m.Get(fs.ByName("text")).List()
	if l.Len() != 2 {
		t.Fatalf("text has %d elements, want 2", l.Len())
	}
	check("text[0]", l.Get(0).String(), textPre, textSuf)
	check("text[1]", l.Get(1).String(), text2Pre, text2Suf)
	innerFD := fs.ByName("inner")
	check("inner.path", m.Get(innerFD).Message().Get(innerFD.Message().Fields().ByName("path")).String(), innerPre, innerSuf)
	if len(m.Get(fs.ByName("name")).String()) > 32 {
		t.Errorf("name over its max_bytes after redaction")
	}
	if m.Get(fs.ByName("color")).Enum() != 1 || m.Get(fs.ByName("count")).Uint() != 1<<40 || !m.Get(fs.ByName("flag")).Bool() {
		t.Error("structural fields changed")
	}
}

// refusalDesc builds a one-field message Bad { <spec> } (plus a map entry
// type when needed).
func refusalDesc(t testing.TB, file string, f fieldSpec, extra ...*descriptorpb.DescriptorProto) protoreflect.MessageDescriptor {
	t.Helper()
	bad := msgProto("Bad", f)
	bad.NestedType = extra
	return buildFile(t, file, bad).Messages().ByName("Bad")
}

func setFirst(m *dynamicpb.Message, v string) {
	fd := m.Descriptor().Fields().Get(0)
	switch {
	case fd.IsMap():
		m.Mutable(fd).Map().Set(protoreflect.ValueOfString("k").MapKey(), protoreflect.ValueOfString(v))
	case fd.Kind() == protoreflect.BytesKind:
		m.Set(fd, protoreflect.ValueOfBytes([]byte(v)))
	case fd.Kind() == protoreflect.MessageKind:
		in := m.Mutable(fd).Message()
		in.Set(fd.Message().Fields().Get(0), protoreflect.ValueOfString(v))
	default:
		m.Set(fd, protoreflect.ValueOfString(v))
	}
}

// TestRedactMessageResultRefusals: each field the redactor cannot redact
// safely, and each state in which it cannot finish, is refused with
// ErrResultNotRedactable (R7, R38, R39, R42; agent-api R35). The refused
// value carries the canary, so a refusal is the only safe answer, and the
// error must not echo it (R4).
func TestRedactMessageResultRefusals(t *testing.T) {
	c := resCanary()
	mapEntry := &descriptorpb.DescriptorProto{
		Name: proto.String("LabelsEntry"),
		Field: []*descriptorpb.FieldDescriptorProto{
			fieldSpec{name: "key", num: 1, typ: tString, class: clsTName, maxBytes: 32}.proto(),
			fieldSpec{name: "value", num: 2, typ: tString, class: clsTName, maxBytes: 32}.proto(),
		},
		Options: &descriptorpb.MessageOptions{MapEntry: proto.Bool(true)},
	}
	innerNoClass := msgProto("Leaf", fieldSpec{name: "s", num: 1, typ: tString, maxBytes: 64})
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	type tc struct {
		name string
		ctx  context.Context
		p    *redact.Pipeline
		m    func(t *testing.T) proto.Message
	}
	one := func(file string, f fieldSpec, val string, extra ...*descriptorpb.DescriptorProto) func(t *testing.T) proto.Message {
		return func(t *testing.T) proto.Message {
			m := dynamicpb.NewMessage(refusalDesc(t, file, f, extra...))
			setFirst(m, val)
			return m
		}
	}
	str := func(class wardenv1.RedactFieldClass, max uint32) fieldSpec {
		return fieldSpec{name: "s", num: 1, typ: tString, class: class, maxBytes: max}
	}
	bg := context.Background()
	cases := []tc{
		{"string without redact_class", bg, nil, one("r/noclass.proto", str(noClass, 64), "x "+c)},
		{"string of class X", bg, nil, one("r/x.proto", str(clsX, 64), "x "+c)},
		{"string of class U", bg, nil, one("r/u.proto", str(clsU, 64), "x "+c)},
		{"string without max_bytes", bg, nil, one("r/nomax.proto", str(clsTName, 0), "x "+c)},
		{"map field", bg, nil, one("r/map.proto",
			fieldSpec{name: "labels", num: 1, typ: tMessage, repeated: true, typeName: "." + testPkg + ".Bad.LabelsEntry", class: clsTName, maxBytes: 32},
			"x "+c, mapEntry)},
		{"bytes field not class X", bg, nil, one("r/bytes.proto",
			fieldSpec{name: "b", num: 1, typ: tBytes, class: clsTName, maxBytes: 64}, "x "+c)},
		{"nested string without redact_class", bg, nil, one("r/nested.proto",
			fieldSpec{name: "leaf", num: 1, typ: tMessage, typeName: "." + testPkg + ".Bad.Leaf"}, "x "+c, innerNoClass)},
		{"input over max_bytes (R39 INPUT_TOO_LARGE)", bg, nil, one("r/over.proto", str(clsTName, 32), strings.Repeat("n", 33-len(c))+c)},
		{"cancelled context", cancelled, nil, func(t *testing.T) proto.Message { return plantedGate(gateDesc(t)) }},
		{"rules unavailable (R42)", bg, rulesUnavailablePipeline(t), func(t *testing.T) proto.Message { return plantedGate(gateDesc(t)) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.p
			if p == nil {
				p = resultPipeline()
			}
			err := p.RedactMessage(tc.ctx, tc.m(t))
			if !errors.Is(err, redact.ErrResultNotRedactable) {
				t.Fatalf("RedactMessage = %v, want ErrResultNotRedactable", err)
			}
			if strings.Contains(err.Error(), c) {
				t.Fatal("error text carries input content (R4)")
			}
		})
	}
}

// --- RedactResult ------------------------------------------------------------

func status() *wardenv1.ServiceStatusResult {
	return &wardenv1.ServiceStatusResult{
		LoadState:   wardenv1.UnitLoadState_UNIT_LOAD_STATE_LOADED,
		ActiveState: wardenv1.UnitActiveState_UNIT_ACTIVE_STATE_ACTIVE,
		SubState:    wardenv1.ServiceSubState_SERVICE_SUB_STATE_RUNNING,
		Result:      wardenv1.ServiceRunResult_SERVICE_RUN_RESULT_SUCCESS,
		NRestarts:   3,
		ExecMainPid: 4242,
		CanReload:   true,
	}
}

func primitive(tr *wardenv1.TypedResult) *wardenv1.PrimitiveResult {
	return &wardenv1.PrimitiveResult{
		Status:     wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED,
		StartedAt:  1_700_000_000_000,
		FinishedAt: 1_700_000_000_500,
		Result:     tr,
	}
}

func restartResult() *wardenv1.PrimitiveResult {
	return primitive(&wardenv1.TypedResult{Result: &wardenv1.TypedResult_ServiceRestart{
		ServiceRestart: &wardenv1.ServiceRestartResult{Before: status(), After: status()},
	}})
}

// TestRedactResultServiceRestartForwarded: the one enabled variant comes
// back equal to its input, as a copy, and the input is untouched.
func TestRedactResultServiceRestartForwarded(t *testing.T) {
	in := restartResult()
	before := proto.Clone(in)
	out, err := resultPipeline().RedactResult(context.Background(), in)
	if err != nil {
		t.Fatalf("RedactResult: %v", err)
	}
	if !proto.Equal(out, before) {
		t.Fatalf("output %v differs from input %v", out, before)
	}
	if !proto.Equal(in, before) {
		t.Fatal("input mutated")
	}
	if out == in || out.GetResult() == in.GetResult() {
		t.Fatal("output aliases the input; want a copy")
	}
}

// TestRedactResultRefused: every variant not enabled, an empty oneof, nil,
// and any variant while the rules are unavailable (R42) is refused, and
// the input is never changed.
func TestRedactResultRefused(t *testing.T) {
	c := resCanary()
	cases := []struct {
		name string
		p    func(t testing.TB) *redact.Pipeline
		in   *wardenv1.PrimitiveResult
	}{
		{"fs_usage", nil, primitive(&wardenv1.TypedResult{Result: &wardenv1.TypedResult_FsUsage{
			FsUsage: &wardenv1.FsUsageResult{FsType: "ext4", TotalBytes: 10}}})},
		{"web_config_test with canary", nil, primitive(&wardenv1.TypedResult{Result: &wardenv1.TypedResult_WebConfigTest{
			WebConfigTest: &wardenv1.WebConfigTestResult{Messages: []string{"nginx: key " + c}}}})},
		{"service_status (no strings, not enabled)", nil, primitive(&wardenv1.TypedResult{Result: &wardenv1.TypedResult_ServiceStatus{
			ServiceStatus: status()}})},
		{"cert_inspect", nil, primitive(&wardenv1.TypedResult{Result: &wardenv1.TypedResult_CertInspect{
			CertInspect: &wardenv1.CertInspectResult{Certificates: []*wardenv1.CertificateInfo{{SubjectCn: "cn " + c, SerialHex: "0a"}}}}})},
		{"empty oneof", nil, primitive(&wardenv1.TypedResult{})},
		{"nil", nil, nil},
		{"service_restart while rules unavailable (R42)", rulesUnavailablePipeline, restartResult()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := resultPipeline()
			if tc.p != nil {
				p = tc.p(t)
			}
			var before proto.Message
			if tc.in != nil {
				before = proto.Clone(tc.in)
			}
			out, err := p.RedactResult(context.Background(), tc.in)
			if !errors.Is(err, redact.ErrResultNotRedactable) {
				t.Fatalf("RedactResult = %v, %v; want ErrResultNotRedactable", out, err)
			}
			if out != nil {
				t.Error("a result returned with the refusal")
			}
			if strings.Contains(err.Error(), c) {
				t.Error("error text carries input content (R4)")
			}
			if tc.in != nil && !proto.Equal(tc.in, before) {
				t.Error("input mutated")
			}
		})
	}
}

// TestServiceRestartResultHasNoStrings pins why service_restart may be
// forwarded field for field: neither it nor ServiceStatusResult has a
// string, bytes or map field at any depth. A contract change that adds one
// fails here and must enable real redaction first (R7).
func TestServiceRestartResultHasNoStrings(t *testing.T) {
	seen := map[protoreflect.FullName]bool{}
	var walk func(md protoreflect.MessageDescriptor)
	walk = func(md protoreflect.MessageDescriptor) {
		if seen[md.FullName()] {
			return
		}
		seen[md.FullName()] = true
		fs := md.Fields()
		for i := range fs.Len() {
			fd := fs.Get(i)
			switch {
			case fd.IsMap():
				t.Errorf("%s is a map", fd.FullName())
			case fd.Kind() == protoreflect.StringKind, fd.Kind() == protoreflect.BytesKind:
				t.Errorf("%s is %v", fd.FullName(), fd.Kind())
			case fd.Kind() == protoreflect.MessageKind, fd.Kind() == protoreflect.GroupKind:
				walk(fd.Message())
			}
		}
	}
	walk((&wardenv1.ServiceRestartResult{}).ProtoReflect().Descriptor())
	if !seen["warden.v1.ServiceStatusResult"] {
		t.Fatal("walk did not reach ServiceStatusResult")
	}
}

// --- fuzz ----------------------------------------------------------------------

// FuzzRedactMessage: arbitrary strings into every string field of the gate
// message. RedactMessage never panics; on success every string is valid
// UTF-8 and within its max_bytes; on an error the
// message is discarded, so nothing about it is checked.
func FuzzRedactMessage(f *testing.F) {
	c := resCanary()
	f.Add("svc", "/srv/a", "ok", "", "/etc/b")
	f.Add(namePre+c+nameSuf, pathPre+c+pathSuf, textPre+c+textSuf, text2Pre+c, innerPre+c+innerSuf)
	f.Add(strings.Repeat("n", 33), "/"+strings.Repeat("p", 4095), strings.Repeat("t", 513), "", "")
	f.Add(c+c, "../../etc/shadow", "a\x00b\xff\xfe", "\u202e"+c, "/home/u/"+c)
	f.Add(strings.Repeat("é", 16), "%2e%2e%2f"+c, "Authorization: Bearer FAKE-SECRET-123", "x;$(id)`id`", "\n"+c+"\n")
	p := resultPipeline()
	md := gateDesc(f)
	limits := map[protoreflect.Name]int{"name": 32, "path": 4095, "text": 512}
	f.Fuzz(func(t *testing.T, name, path, text1, text2, inner string) {
		m := newGate(md, gateValues{name: name, path: path, text: []string{text1, text2}, inner: inner})
		if err := p.RedactMessage(context.Background(), m); err != nil {
			if !errors.Is(err, redact.ErrResultNotRedactable) {
				t.Fatalf("error %v does not wrap ErrResultNotRedactable", err)
			}
			return // discarded by the caller
		}
		eachStringValue(m, func(fd protoreflect.FieldDescriptor, s string) {
			limit, ok := limits[fd.Name()]
			if fd.ContainingMessage().Name() == "Inner" {
				limit, ok = 4095, true
			}
			if !ok {
				t.Fatalf("unexpected string field %s", fd.FullName())
			}
			if len(s) > limit {
				t.Errorf("%s: %d bytes, over max_bytes %d", fd.FullName(), len(s), limit)
			}
			if !utf8.ValidString(s) {
				t.Errorf("%s: invalid UTF-8 after redaction", fd.FullName())
			}
		})
	})
}

// Redaction R41 (spec check): a typed result refused before any scan is
// still counted, as an ERROR drop of class TText.
func TestRedactResultRefusalCounted(t *testing.T) {
	t.Parallel()
	p := redact.New(redact.NewRedactor(), nil)
	before := p.Dropped(pubredact.TText, "ERROR")
	if _, err := p.RedactResult(context.Background(), &wardenv1.PrimitiveResult{}); !errors.Is(err, redact.ErrResultNotRedactable) {
		t.Fatalf("RedactResult(no variant) = %v, want ErrResultNotRedactable", err)
	}
	if got := p.Dropped(pubredact.TText, "ERROR"); got != before+1 {
		t.Fatalf("TText ERROR drops %d, want %d", got, before+1)
	}
}

// Security review: the redactor's own unknown-field check, independent of
// the strict decode before it. A canary in unknown bytes of the nested
// ServiceStatusResult never comes back.
func TestRedactResultUnknownFieldsRefused(t *testing.T) {
	t.Parallel()
	in := restartResult()
	before := in.GetResult().GetServiceRestart().GetBefore()
	before.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 99, protowire.BytesType), resCanary()))
	out, err := resultPipeline().RedactResult(context.Background(), in)
	if !errors.Is(err, redact.ErrResultNotRedactable) || out != nil {
		t.Fatalf("RedactResult(unknown fields) = %v, %v; want refused", out, err)
	}
}

// Security review L2: variants whose paths or users need the R12a
// pseudonyms stay refused until those are wired.
func TestRedactResultPseudonymVariantsRefused(t *testing.T) {
	t.Parallel()
	for name, tr := range map[string]*wardenv1.TypedResult{
		"fs_largest_entries": {Result: &wardenv1.TypedResult_FsLargestEntries{FsLargestEntries: &wardenv1.FsLargestEntriesResult{}}},
	} {
		if _, err := resultPipeline().RedactResult(context.Background(), primitive(tr)); !errors.Is(err, redact.ErrResultNotRedactable) {
			t.Errorf("%s: RedactResult = %v, want refused", name, err)
		}
	}
	if err := resultPipeline().RedactMessage(context.Background(), nil); !errors.Is(err, redact.ErrResultNotRedactable) {
		t.Errorf("RedactMessage(nil) = %v, want refused", err)
	}
}
