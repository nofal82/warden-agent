package primitives

import (
	"context"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// Primitive is one typed action: its class (typed-action-catalog R2), its
// timeout, its validator and its fixed implementation.
type Primitive interface {
	Class() wardenv1.PrimitiveClass
	Timeout() time.Duration
	// Validate is check 20: nil only for a request the primitive accepts.
	Validate(ctx context.Context, r *wardenv1.TypedRequest) error
	// Run executes the validated request and always returns a result.
	Run(ctx context.Context, r *wardenv1.TypedRequest) *wardenv1.PrimitiveResult
}

// Set maps each registered primitive by its catalog enum. An empty Set
// refuses every request.
type Set map[wardenv1.Primitive]Primitive

// Of is the primitive a typed request names: the catalog enum numbers
// equal the TypedRequest oneof field numbers. It is UNSPECIFIED when no
// member is set.
func Of(r *wardenv1.TypedRequest) wardenv1.Primitive {
	m := r.ProtoReflect()
	fd := m.WhichOneof(m.Descriptor().Oneofs().ByName("request"))
	if fd == nil {
		return wardenv1.Primitive_PRIMITIVE_UNSPECIFIED
	}
	return wardenv1.Primitive(fd.Number())
}
