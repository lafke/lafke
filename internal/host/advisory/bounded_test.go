package advisory

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestOversizedFeedFails(t *testing.T) {
	for _, limit := range []int64{0, 3, 4} {
		got, err := io.ReadAll(bounded(strings.NewReader("abcd"), limit))
		if short := limit < 4; errors.Is(err, errTooLarge) != short || int64(len(got)) != limit {
			t.Errorf("limit %d: %q, %v", limit, got, err)
		}
	}
}
