//go:build wardentest

package primitives

// Of must return the catalog enum whose number equals the TypedRequest
// oneof field number (typed-action-catalog §4.8; issue #77). The test walks
// the descriptor, so a member added to the contract is covered without
// editing this table.

import (
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

func TestOf(t *testing.T) {
	t.Run("nil and empty", func(t *testing.T) {
		if p := Of(nil); p != wardenv1.Primitive_PRIMITIVE_UNSPECIFIED {
			t.Fatalf("Of(nil) = %v", p)
		}
		if p := Of(&wardenv1.TypedRequest{}); p != wardenv1.Primitive_PRIMITIVE_UNSPECIFIED {
			t.Fatalf("Of(empty) = %v", p)
		}
	})
	t.Run("service_restart", func(t *testing.T) {
		r := &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceRestart{ServiceRestart: &wardenv1.ServiceRestartRequest{Unit: "nginx.service"}}}
		if p := Of(r); p != wardenv1.Primitive_PRIMITIVE_SERVICE_RESTART {
			t.Fatalf("Of(service_restart) = %v", p)
		}
	})
	t.Run("member set to an empty message", func(t *testing.T) {
		// A present but empty member is still that primitive (its
		// validator, not Of, refuses the empty values).
		r := &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_PkgCacheClean{PkgCacheClean: &wardenv1.PkgCacheCleanRequest{}}}
		if p := Of(r); p != wardenv1.Primitive_PRIMITIVE_PKG_CACHE_CLEAN {
			t.Fatalf("Of(pkg_cache_clean) = %v", p)
		}
	})

	oneof := (&wardenv1.TypedRequest{}).ProtoReflect().Descriptor().Oneofs().ByName("request")
	if oneof == nil || oneof.Fields().Len() == 0 {
		t.Fatal("TypedRequest has no request oneof")
	}
	enum := wardenv1.Primitive(0).Descriptor()
	seen := map[wardenv1.Primitive]bool{}
	for i := range oneof.Fields().Len() {
		fd := oneof.Fields().Get(i)
		t.Run(string(fd.Name()), func(t *testing.T) {
			m := (&wardenv1.TypedRequest{}).ProtoReflect()
			m.Set(fd, protoreflect.ValueOfMessage(m.NewField(fd).Message()))
			got := Of(m.Interface().(*wardenv1.TypedRequest))
			want := wardenv1.Primitive(fd.Number())
			if enum.Values().ByNumber(protoreflect.EnumNumber(fd.Number())) == nil {
				t.Fatalf("oneof member %s (%d) has no Primitive enum value", fd.Name(), fd.Number())
			}
			if got != want {
				t.Fatalf("Of(%s) = %v, want %v", fd.Name(), got, want)
			}
			if seen[got] {
				t.Fatalf("Of returned %v for two members", got)
			}
			seen[got] = true
		})
	}
	t.Run("reserved number 20 is not a primitive", func(t *testing.T) {
		if enum.Values().ByNumber(20) != nil {
			t.Fatal("Primitive 20 (cert_renew, removed) is declared")
		}
	})
}
