package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Xtar7/ARTEX-xtar/agent"
	"github.com/Xtar7/ARTEX-xtar/db"
)

func TestSecretsAPI(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SECRET_KEY", base64.StdEncoding.EncodeToString(key))

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var r *httptest.ResponseRecorder
		if body != nil {
			b, _ := json.Marshal(body)
			req := httptest.NewRequest(method, path, bytes.NewReader(b))
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			r = rec
		} else {
			req := httptest.NewRequest(method, path, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			r = rec
		}
		var out map[string]any
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		return r.Code, out
	}

	// 建两个任务
	code, out := do("POST", "/api/tasks", map[string]string{"description": "secrets api", "goal": "test"})
	if code != 201 {
		t.Fatalf("create task: %d %v", code, out)
	}
	taskID, _ := out["id"].(string)
	code, out = do("POST", "/api/tasks", map[string]string{"description": "secrets other", "goal": "test"})
	if code != 201 {
		t.Fatalf("create task2: %d %v", code, out)
	}
	otherTaskID, _ := out["id"].(string)
	if taskID == "" || otherTaskID == "" {
		t.Fatalf("bad task ids: %v", out)
	}

	const plain = "TopSecret-Value-9988"
	code, out = do("POST", "/api/tasks/"+taskID+"/secrets", map[string]any{
		"kind": "password", "label": "测试口令", "value": plain, "source_ref": "config 第 1 行",
	})
	if code != 200 {
		t.Fatalf("create secret: %d %v", code, out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), plain) {
		t.Fatalf("create response leaked plaintext: %s", raw)
	}
	secretID, _ := out["id"].(string)
	if secretID == "" || out["preview"] == "" {
		t.Fatalf("bad secret payload: %v", out)
	}

	// 列表响应不含明文、不含密文
	code, out = do("GET", "/api/tasks/"+taskID+"/secrets", nil)
	if code != 200 {
		t.Fatalf("list secrets: %d %v", code, out)
	}
	raw, _ = json.Marshal(out)
	if strings.Contains(string(raw), plain) || strings.Contains(string(raw), "value_enc") {
		t.Fatalf("list leaked plaintext/cipher: %s", raw)
	}
	list, _ := out["secrets"].([]any)
	if len(list) != 1 {
		t.Fatalf("secrets list: %v", out)
	}

	// reveal：返回明文并写审计
	code, out = do("POST", "/api/secrets/"+secretID+"/reveal?task_id="+taskID, nil)
	if code != 200 || out["value"] != plain {
		t.Fatalf("reveal: %d %v", code, out)
	}
	code, out = do("GET", "/api/tasks/"+taskID+"/secrets/reveals", nil)
	if code != 200 {
		t.Fatalf("reveals: %d %v", code, out)
	}
	reveals, _ := out["reveals"].([]any)
	if len(reveals) != 1 {
		t.Fatalf("reveals audit: %v", out)
	}
	// 跨任务 reveal → 404
	code, _ = do("POST", "/api/secrets/"+secretID+"/reveal?task_id="+otherTaskID, nil)
	if code != 404 {
		t.Fatalf("cross-task reveal should 404, got %d", code)
	}
	// PATCH 改 label/verify_status
	code, out = do("PATCH", "/api/secrets/"+secretID, map[string]any{"label": "改名", "verify_status": "used_ok"})
	if code != 200 || out["label"] != "改名" || out["verify_status"] != "used_ok" {
		t.Fatalf("patch secret: %d %v", code, out)
	}
	// 非法 verify_status → 400
	code, _ = do("PATCH", "/api/secrets/"+secretID, map[string]any{"verify_status": "bogus"})
	if code != 400 {
		t.Fatalf("bad verify_status should 400, got %d", code)
	}
	// DELETE
	code, _ = do("DELETE", "/api/secrets/"+secretID+"?task_id="+taskID, nil)
	if code != 200 {
		t.Fatalf("delete secret: %d", code)
	}
	code, _ = do("POST", "/api/secrets/"+secretID+"/reveal", nil)
	if code != 404 {
		t.Fatalf("deleted secret reveal should 404, got %d", code)
	}
}

func TestSecretsAPIKeyMissing(t *testing.T) {
	t.Setenv("ARTEX_SECRET_KEY", "")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/tasks/1/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 503 {
		t.Fatalf("missing key should 503, got %d: %s", rec.Code, rec.Body.String())
	}
	// 其他功能不受影响
	req = httptest.NewRequest("GET", "/api/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("other endpoints should still work, got %d", rec.Code)
	}
}

func TestSecretServiceUseStrict(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	const plain = "UseMe-Real-Secret-77"
	var sawAuth, sawBody bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization") == "Bearer "+plain
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		sawBody = strings.Contains(buf.String(), plain)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"echo":"` + plain + `"}`))
	}))
	defer target.Close()

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.pg.CreateTask("use_secret 测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(task.ID)
	sec, _, err := m.pg.CreateSecret(context.Background(), key, db.SecretInput{TaskID: task.ID, Kind: "token", Label: "测试 token", Value: plain})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SECRET_KEY", base64.StdEncoding.EncodeToString(key))

	sv := &secretService{pg: m.pg}
	res, err := sv.Use(context.Background(), task.ID, sec.ID, agent.SecretUseRequest{
		Method:  "POST",
		URL:     target.URL + "/api/check",
		Headers: map[string]string{"Authorization": "Bearer {{secret}}"},
		Body:    `{"pw":"{{secret}}"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawAuth || !sawBody {
		t.Fatalf("server did not receive injected secret: auth=%v body=%v", sawAuth, sawBody)
	}
	if res.Status != 200 || res.VerifyStatus != "used_ok" {
		t.Fatalf("unexpected receipt: %+v", res)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), plain) {
		t.Fatalf("receipt leaked plaintext: %s", raw)
	}
	if !strings.Contains(res.RequestHeaders["Authorization"], "secret_ref:#") {
		t.Fatalf("request header not masked: %+v", res.RequestHeaders)
	}
	if !strings.Contains(res.ResponseSnippet, "****") {
		t.Fatalf("response snippet not redacted: %q", res.ResponseSnippet)
	}
	// 未使用占位符 → 拒绝
	if _, err := sv.Use(context.Background(), task.ID, sec.ID, agent.SecretUseRequest{URL: target.URL}); err == nil {
		t.Fatal("use_secret without placeholder should fail")
	}
	// 跨任务 → 拒绝
	other, err := m.pg.CreateTask("其他任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(other.ID)
	if _, err := sv.Use(context.Background(), other.ID, sec.ID, agent.SecretUseRequest{URL: target.URL, Body: "{{secret}}"}); err == nil {
		t.Fatal("cross-task use_secret should fail")
	}
}
