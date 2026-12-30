package cli

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/scanner"
)

func TestDependencyFailureDetail(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  string
	}{
		{context.DeadlineExceeded, "timed out"}, {context.Canceled, "cancelled"}, {&net.DNSError{Name: "private.invalid"}, "DNS"}, {&net.OpError{Op: "dial", Err: errors.New("private")}, "connection"}, {errors.New("private"), "query failed"},
	} {
		got := dependencyFailureDetail(errors.Join(scanner.ErrOSV, tc.cause))
		if !strings.Contains(got, tc.want) || strings.Contains(got, "private") || !strings.Contains(got, "unknown") {
			t.Fatalf("unexpected diagnostic %q", got)
		}
	}
	if dependencyFailureDetail(context.DeadlineExceeded) != "" {
		t.Fatal("attributed unrelated timeout to OSV")
	}
}
