package api

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrors(t *testing.T) {
	e := Errorf(CodeNotFound, "unit %q", "x")
	if e.Error() != `not_found: unit "x"` {
		t.Fatalf("unexpected %q", e.Error())
	}
	wrapped := fmt.Errorf("context: %w", e)
	if AsError(wrapped) != e {
		t.Fatal("AsError must unwrap")
	}
	if AsError(errors.New("boom")).Code != CodeInternal {
		t.Fatal("plain errors map to internal")
	}
	for _, code := range []string{CodeInvalidArgument, CodeForbidden, CodeNotFound, CodeUnauthenticated, CodeExecFailed, CodeConflict, CodeUnavailable} {
		if got := CodeFromHTTPStatus(HTTPStatus(code)); got != code {
			t.Errorf("round trip %s -> %d -> %s", code, HTTPStatus(code), got)
		}
	}
	if HTTPStatus(CodeRateLimited) != 429 || HTTPStatus("weird") != 500 || CodeFromHTTPStatus(418) != CodeInternal {
		t.Fatal("unexpected status mapping")
	}
}
