package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactToolInput(t *testing.T) {
	raw := json.RawMessage(`{"value":"SuperSecret123","kind":"password","label":"x"}`)
	got := redactToolInput("store_secret", raw)
	if strings.Contains(got, "SuperSecret123") {
		t.Fatalf("store_secret value leaked into activity input: %s", got)
	}
	if !strings.Contains(got, "****") || !strings.Contains(got, `"kind":"password"`) {
		t.Fatalf("unexpected masked input: %s", got)
	}
	// 其它工具入参保持原样
	other := `{"cmd":"curl -u a:b"}`
	if got := redactToolInput("Bash", json.RawMessage(other)); got != other {
		t.Fatalf("non-store_secret input changed: %s", got)
	}
}
