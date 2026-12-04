package redact

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	pubredact "github.com/nofal82/warden-agent/redact"
)

// ErrResultNotRedactable: a typed result the redactor cannot finish
// (redaction R7, R38). The caller omits it (agent-api R35).
var ErrResultNotRedactable = errors.New("redact: typed result not redactable")

// resultEnabled lists the PrimitiveResult variants whose redaction is
// enabled (issue #80: service.restart, P11). A variant is added only with
// its own attack and canary tests, so the user-name pseudonyms R7 asks
// for in P2 paths and P9 users are never skipped by accident.
var resultEnabled = map[protoreflect.Name]bool{"service_restart": true}

// RedactResult returns a redacted copy of r (redaction R7). Only the
// variants whose redaction is enabled are redacted; every other variant
// is refused with ErrResultNotRedactable, so the caller omits it.
// It never changes r.
func (p *Pipeline) RedactResult(ctx context.Context, r *wardenv1.PrimitiveResult) (*wardenv1.PrimitiveResult, error) {
	if r == nil || r.GetResult() == nil {
		return nil, fmt.Errorf("%w: no result", ErrResultNotRedactable)
	}
	m := r.GetResult().ProtoReflect()
	od := m.Descriptor().Oneofs().ByName("result")
	if od == nil {
		return nil, fmt.Errorf("%w: no result oneof", ErrResultNotRedactable)
	}
	f := m.WhichOneof(od)
	if f == nil || !resultEnabled[f.Name()] {
		return nil, fmt.Errorf("%w: variant not enabled", ErrResultNotRedactable)
	}
	out := proto.Clone(r).(*wardenv1.PrimitiveResult)
	if err := p.RedactMessage(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// RedactMessage redacts m in place by the redact_class of each string
// field (redaction R7, R31): T_NAME, T_PATH and T_TEXT by span
// replacement within the field's max_bytes. Enums, numbers and booleans
// are structural; a bytes field is structural only when its class is X
// (a fixed-size digest). Any other field kind or class is refused with
// ErrResultNotRedactable, and m must then be discarded.
func (p *Pipeline) RedactMessage(ctx context.Context, m proto.Message) (err error) {
	defer func() {
		if recover() != nil { // R35: a panic is recovered per item
			err = p.resultDrop(pubredact.TText, "ERROR")
		}
	}()
	if !p.RulesAvailable() {
		return p.resultDrop(pubredact.TText, "RULES_UNAVAILABLE")
	}
	if m == nil {
		return fmt.Errorf("%w: no message", ErrResultNotRedactable)
	}
	return p.redactFields(ctx, m.ProtoReflect(), 0)
}

// maxResultDepth bounds the nesting walked; the contract's results are at
// most three levels deep.
const maxResultDepth = 8

func (p *Pipeline) redactFields(ctx context.Context, m protoreflect.Message, depth int) error {
	if depth > maxResultDepth {
		return fmt.Errorf("%w: nested too deep", ErrResultNotRedactable)
	}
	// Unknown fields are never scanned, so a message carrying any is
	// refused rather than forwarded with unread bytes.
	if len(m.GetUnknown()) > 0 {
		return fmt.Errorf("%w: unknown fields", ErrResultNotRedactable)
	}
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		if err := p.redactField(ctx, m, fd, depth); err != nil {
			return err
		}
	}
	return nil
}

func (p *Pipeline) redactField(ctx context.Context, m protoreflect.Message, fd protoreflect.FieldDescriptor, depth int) error {
	if fd.IsMap() {
		return fmt.Errorf("%w: map field %s", ErrResultNotRedactable, fd.Name())
	}
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		if !m.Has(fd) {
			return nil
		}
		if fd.IsList() {
			l := m.Get(fd).List()
			for j := range l.Len() {
				if err := p.redactFields(ctx, l.Get(j).Message(), depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		return p.redactFields(ctx, m.Mutable(fd).Message(), depth+1)
	case protoreflect.BytesKind:
		if classOf(fd) != wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_X {
			return fmt.Errorf("%w: bytes field %s is not class X", ErrResultNotRedactable, fd.Name())
		}
		return nil
	case protoreflect.StringKind:
		f, ok := stringField(fd)
		if !ok {
			return fmt.Errorf("%w: string field %s has no T class and limit", ErrResultNotRedactable, fd.Name())
		}
		return p.redactStrings(ctx, m, fd, f)
	default: // enums, numbers, booleans: structural (R7)
		return nil
	}
}

func (p *Pipeline) redactStrings(ctx context.Context, m protoreflect.Message, fd protoreflect.FieldDescriptor, f pubredact.Field) error {
	one := func(s string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", p.resultDrop(f.Class, "TIMEOUT")
		}
		out, rep, err := p.r.Redact(ctx, f, s, p.p)
		if err != nil {
			return "", p.resultDrop(f.Class, pubredact.DropReason(err))
		}
		p.count(f.Class, rep)
		return out, nil
	}
	if fd.IsList() {
		if !m.Has(fd) {
			return nil
		}
		l := m.Mutable(fd).List()
		for j := range l.Len() {
			out, err := one(l.Get(j).String())
			if err != nil {
				return err
			}
			l.Set(j, protoreflect.ValueOfString(out))
		}
		return nil
	}
	if !m.Has(fd) {
		return nil
	}
	out, err := one(m.Get(fd).String())
	if err != nil {
		return err
	}
	m.Set(fd, protoreflect.ValueOfString(out))
	return nil
}

// resultDrop counts the drop (R41) and returns it as ErrResultNotRedactable.
func (p *Pipeline) resultDrop(c pubredact.Class, reason string) error {
	return fmt.Errorf("%w: %w", ErrResultNotRedactable, p.drop(c, reason))
}

func classOf(fd protoreflect.FieldDescriptor) wardenv1.RedactFieldClass {
	o, ok := fd.Options().(*descriptorpb.FieldOptions)
	if !ok || o == nil || !proto.HasExtension(o, wardenv1.E_RedactClass) {
		return wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_UNSPECIFIED
	}
	c, _ := proto.GetExtension(o, wardenv1.E_RedactClass).(wardenv1.RedactFieldClass)
	return c
}

// stringField is the pubredact.Field of a typed-result string: its T
// sub-class and its contract max_bytes, both required.
func stringField(fd protoreflect.FieldDescriptor) (pubredact.Field, bool) {
	var c pubredact.Class
	switch classOf(fd) {
	case wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_T_NAME:
		c = pubredact.TName
	case wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_T_PATH:
		c = pubredact.TPath
	case wardenv1.RedactFieldClass_REDACT_FIELD_CLASS_T_TEXT:
		c = pubredact.TText
	default:
		return pubredact.Field{}, false
	}
	o, _ := fd.Options().(*descriptorpb.FieldOptions)
	if o == nil || !proto.HasExtension(o, wardenv1.E_MaxBytes) {
		return pubredact.Field{}, false
	}
	n, _ := proto.GetExtension(o, wardenv1.E_MaxBytes).(uint32)
	if n == 0 {
		return pubredact.Field{}, false
	}
	return pubredact.Field{Class: c, MaxBytes: int(n)}, true
}
