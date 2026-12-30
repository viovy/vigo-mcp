package clamp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClampJSONWithinBudget(t *testing.T) {
	payload := []byte(`{"ok":true,"items":[1,2,3]}`)
	res := ClampJSON(payload, 1024)
	if res.Truncated || res.OmittedBytes != 0 || string(res.Body) != string(payload) {
		t.Fatalf("expected unclamped response, got %+v", res)
	}
}

func TestClampJSONOversizedProducesValidEnvelope(t *testing.T) {
	huge := `{"data":"` + strings.Repeat("α", 4000) + `"}`
	res := ClampJSON([]byte(huge), 700)
	if !res.Truncated {
		t.Fatal("expected Truncated=true")
	}
	if len(res.Body) > 700 {
		t.Fatalf("expected clamped body <= 700 bytes, got %d", len(res.Body))
	}
	if res.OmittedBytes <= 0 {
		t.Fatalf("expected omitted bytes > 0, got %d", res.OmittedBytes)
	}
	var env clampedEnvelope
	if err := json.Unmarshal(res.Body, &env); err != nil {
		t.Fatalf("clamped body is not valid JSON: %v (body=%s)", err, string(res.Body))
	}
	if !env.Truncated || env.OriginalBytes != len(huge) || env.Hint == "" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestClampJSONFloor(t *testing.T) {
	huge := strings.Repeat("x", 2000)
	res := ClampJSON([]byte(huge), 64)
	if !res.Truncated || len(res.Body) > minFloor {
		t.Fatalf("expected clamped body <= %d, got %d (truncated=%v)", minFloor, len(res.Body), res.Truncated)
	}
}
