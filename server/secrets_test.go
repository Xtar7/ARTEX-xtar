package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Xtar7/ARTEX-xtar/agent"
	"github.com/Xtar7/ARTEX-xtar/db"
)

// setTestSecretKey 直接写入/清空 settings.secret_key（凭据库密钥不再读取环境变量），
// 并在测试结束时恢复原值，避免污染共享测试库。
func setTestSecretKey(t *testing.T, pg *db.DB, raw string) {
	t.Helper()
	old, had, _ := pg.GetSetting(db.SecretKeySettingKey)
	if raw == "" {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SecretKeySettingKey)
	} else if err := pg.SetSetting(db.SecretKeySettingKey, raw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = pg.SetSetting(db.SecretKeySettingKey, old)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SecretKeySettingKey)
		}
	})
}

func TestSecretsAPI(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	setTestSecretKey(t, m.pg, base64.StdEncoding.EncodeToString(key))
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
		"kind": "password", "label": "测试口令", "username": "alice@corp.example", "value": plain, "source_ref": "config 第 1 行",
	})
	if code != 200 {
		t.Fatalf("create secret: %d %v", code, out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), plain) {
		t.Fatalf("create response leaked plaintext: %s", raw)
	}
	secretID, _ := out["id"].(string)
	if secretID == "" || out["preview"] == "" || out["username"] != "alice@corp.example" {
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
	// PATCH 改账号
	code, out = do("PATCH", "/api/secrets/"+secretID, map[string]any{"username": "alice-new@corp.example"})
	if code != 200 || out["username"] != "alice-new@corp.example" {
		t.Fatalf("patch username: %d %v", code, out)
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
	// 删除凭据后审计保留；显式清理接口删除审计记录
	code, out = do("GET", "/api/tasks/"+taskID+"/secrets/reveals", nil)
	if code != 200 {
		t.Fatalf("reveals after delete: %d %v", code, out)
	}
	if rs, _ := out["reveals"].([]any); len(rs) != 1 {
		t.Fatalf("audit should be retained after secret delete: %v", out)
	}
	code, out = do("DELETE", "/api/tasks/"+taskID+"/secrets/reveals", nil)
	if code != 200 || out["deleted"] != float64(1) {
		t.Fatalf("clear reveals: %d %v", code, out)
	}
	code, out = do("GET", "/api/tasks/"+taskID+"/secrets/reveals", nil)
	if rs, _ := out["reveals"].([]any); code != 200 || len(rs) != 0 {
		t.Fatalf("reveals should be empty after clear: %d %v", code, out)
	}
	// 任务删除：凭据与审计一并清理
	code, out = do("POST", "/api/tasks/"+taskID+"/secrets", map[string]any{
		"kind": "password", "label": "随任务删除", "username": "bob", "value": "Another-Secret-5566",
	})
	if code != 200 {
		t.Fatalf("create second secret: %d %v", code, out)
	}
	secondID, _ := out["id"].(string)
	if code, _ = do("POST", "/api/secrets/"+secondID+"/reveal?task_id="+taskID, nil); code != 200 {
		t.Fatalf("reveal second secret: %d", code)
	}
	tid, _ := strconv.ParseInt(taskID, 10, 64)
	if err := m.pg.DeleteTask(tid); err != nil {
		t.Fatal(err)
	}
	var secCount, revCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM secrets WHERE task_id=$1`, tid).Scan(&secCount); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM secret_reveals WHERE task_id=$1`, tid).Scan(&revCount); err != nil {
		t.Fatal(err)
	}
	if secCount != 0 || revCount != 0 {
		t.Fatalf("task deletion should remove secrets and reveals: secrets=%d reveals=%d", secCount, revCount)
	}
}

func TestSecretsAPIKeyMissing(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	setTestSecretKey(t, m.pg, "")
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
	// use_secret 只允许请求本任务已登记资产 host：127.0.0.1 测试服务器需登记为 IP 资产。
	if _, err := m.pg.Exec(`INSERT INTO assets(type, ip, task_ids) VALUES('ip','127.0.0.1', ARRAY[$1::bigint])`, task.ID); err != nil {
		t.Fatal(err)
	}
	sec, _, err := m.pg.CreateSecret(context.Background(), key, db.SecretInput{TaskID: task.ID, Kind: "token", Label: "测试 token", Value: plain})
	if err != nil {
		t.Fatal(err)
	}
	setTestSecretKey(t, m.pg, base64.StdEncoding.EncodeToString(key))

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

	// 目标 host 不在本任务资产范围内 → 拒绝
	scoped, err := m.pg.CreateTask("范围校验任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(scoped.ID)
	scopedSec, _, err := m.pg.CreateSecret(context.Background(), key, db.SecretInput{TaskID: scoped.ID, Kind: "token", Value: plain})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sv.Use(context.Background(), scoped.ID, scopedSec.ID, agent.SecretUseRequest{URL: target.URL, Body: "{{secret}}"}); err == nil ||
		!strings.Contains(err.Error(), "未登记测试资产") {
		t.Fatalf("task without assets should reject use_secret, got %v", err)
	}
	if _, err := m.pg.Exec(`INSERT INTO assets(type, domain, task_ids) VALUES('root_domain','example.com', ARRAY[$1::bigint])`, scoped.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := sv.Use(context.Background(), scoped.ID, scopedSec.ID, agent.SecretUseRequest{URL: target.URL, Body: "{{secret}}"}); err == nil ||
		!strings.Contains(err.Error(), "不在本任务测试资产范围内") {
		t.Fatalf("out-of-scope host should be rejected, got %v", err)
	}

	// 使用审计：action=use，detail 为脱敏摘要，不含明文
	revs, err := m.pg.ListSecretReveals(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundUse := false
	for _, rv := range revs {
		if rv.Action == "use" {
			foundUse = true
			if strings.Contains(rv.Detail, plain) {
				t.Fatalf("use audit leaked plaintext: %q", rv.Detail)
			}
		}
	}
	if !foundUse {
		t.Fatalf("expected a use audit row, got %+v", revs)
	}

	// 不跟随重定向：凭据请求收到 302 就停，不把请求（及自定义头）带到重定向目标
	var redirectedHits int
	redirectTo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedHits++
		_, _ = w.Write([]byte("redirected"))
	}))
	defer redirectTo.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTo.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()
	rres, err := sv.Use(context.Background(), task.ID, sec.ID, agent.SecretUseRequest{
		URL:     redirector.URL + "/go",
		Headers: map[string]string{"X-API-Key": "{{secret}}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if redirectedHits != 0 || rres.Status != http.StatusFound {
		t.Fatalf("use_secret must not follow redirects: hits=%d status=%d", redirectedHits, rres.Status)
	}
	if rres.VerifyStatus != "used_failed" || !strings.Contains(rres.Error, "重定向") {
		t.Fatalf("3xx must not be counted as used_ok: %+v", rres)
	}
	if got, err := m.pg.GetSecret(context.Background(), task.ID, sec.ID); err != nil || got.VerifyStatus != "used_failed" {
		t.Fatalf("verify_status after redirect: %+v %v", got, err)
	}

	// 账号 + 密码（username 明文，value 加密）：{{username}} 与 {{secret}} 同时替换
	var sawUser, sawUserBody bool
	const userPass = "LoginPass-88"
	userTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		sawUser = r.Header.Get("X-User") == "alice"
		sawUserBody = strings.Contains(buf.String(), `"username":"alice"`) && strings.Contains(buf.String(), userPass)
		_, _ = w.Write([]byte("ok"))
	}))
	defer userTarget.Close()
	userSec, _, err := m.pg.CreateSecret(context.Background(), key, db.SecretInput{
		TaskID: task.ID, Kind: "password", Label: "登录账密", Username: "alice", Value: userPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	ures, err := sv.Use(context.Background(), task.ID, userSec.ID, agent.SecretUseRequest{
		Method:  "POST",
		URL:     userTarget.URL + "/login",
		Headers: map[string]string{"X-User": "{{username}}"},
		Body:    `{"username":"{{username}}","password":"{{secret}}"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawUser || !sawUserBody || ures.VerifyStatus != "used_ok" {
		t.Fatalf("username placeholder not injected: user=%v body=%v receipt=%+v", sawUser, sawUserBody, ures)
	}
	rawUser, _ := json.Marshal(ures)
	if strings.Contains(string(rawUser), userPass) {
		t.Fatalf("username use receipt leaked password: %s", rawUser)
	}
	// 未填账号却用 {{username}} → 拒绝
	noUserSec, _, err := m.pg.CreateSecret(context.Background(), key, db.SecretInput{
		TaskID: task.ID, Kind: "password", Label: "无账号", Value: "NoUserPass-99",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sv.Use(context.Background(), task.ID, noUserSec.ID, agent.SecretUseRequest{
		URL: target.URL, Body: `{"username":"{{username}}","password":"{{secret}}"}`,
	}); err == nil || !strings.Contains(err.Error(), "username") {
		t.Fatalf("username placeholder without username should fail, got %v", err)
	}

	// HTTP Basic：{{basic_auth}} = base64(账号:密码)，回执不泄露密码与 base64 串
	const basicPass = "BasicPass-66"
	var sawBasic bool
	basicTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+basicPass))
		sawBasic = r.Header.Get("Authorization") == want
		_, _ = w.Write([]byte("ok"))
	}))
	defer basicTarget.Close()
	basicSec, _, err := m.pg.CreateSecret(context.Background(), key, db.SecretInput{
		TaskID: task.ID, Kind: "password", Label: "Basic 账密", Username: "alice", Value: basicPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	bres, err := sv.Use(context.Background(), task.ID, basicSec.ID, agent.SecretUseRequest{
		URL:     basicTarget.URL + "/basic",
		Headers: map[string]string{"Authorization": "Basic {{basic_auth}}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawBasic || bres.VerifyStatus != "used_ok" {
		t.Fatalf("basic_auth placeholder not injected: saw=%v receipt=%+v", sawBasic, bres)
	}
	rawBasic, _ := json.Marshal(bres)
	encoded := base64.StdEncoding.EncodeToString([]byte("alice:" + basicPass))
	if strings.Contains(string(rawBasic), basicPass) || strings.Contains(string(rawBasic), encoded) {
		t.Fatalf("basic_auth receipt leaked credential: %s", rawBasic)
	}
	if !strings.Contains(bres.RequestHeaders["Authorization"], "secret_ref:#") {
		t.Fatalf("basic auth header not masked: %+v", bres.RequestHeaders)
	}
	// 未填账号用 {{basic_auth}} → 拒绝
	if _, err := sv.Use(context.Background(), task.ID, noUserSec.ID, agent.SecretUseRequest{
		URL: target.URL, Headers: map[string]string{"Authorization": "Basic {{basic_auth}}"},
	}); err == nil || !strings.Contains(err.Error(), "basic_auth") {
		t.Fatalf("basic_auth placeholder without username should fail, got %v", err)
	}
}

// TestSecretKeySettingsAPI 验证系统设置页的密钥管理：页面生成/重置密钥、轮换时迁移已有凭据、
// 无旧密钥时粘贴可解密存量数据的密钥可被采纳。
func TestSecretKeySettingsAPI(t *testing.T) {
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
		var req *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			req = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// 记录并恢复 settings.secret_key，避免污染共享测试库
	oldKey, hadOld, _ := m.pg.GetSetting(db.SecretKeySettingKey)
	defer func() {
		if hadOld {
			_ = m.pg.SetSetting(db.SecretKeySettingKey, oldKey)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SecretKeySettingKey)
		}
	}()
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SecretKeySettingKey)

	// 1) 未配置：可编辑
	code, out := do("GET", "/api/settings/secret-key", nil)
	if code != 200 || out["configured"] != false || out["editable"] != true {
		t.Fatalf("initial status: code=%d out=%v", code, out)
	}

	// 2) 页面生成密钥
	code, out = do("PUT", "/api/settings/secret-key", map[string]any{"generate": true})
	if code != 200 || out["configured"] != true || out["source"] != "settings" || out["editable"] != true {
		t.Fatalf("generate: code=%d out=%v", code, out)
	}
	key1Raw, _ := out["key"].(string)
	key1, err := db.ParseSecretKey(key1Raw)
	if err != nil {
		t.Fatalf("generated key invalid: %q %v", key1Raw, err)
	}
	if out["migrated"].(float64) != 0 {
		t.Fatalf("expected migrated=0, got %v", out["migrated"])
	}

	// 3) 用该密钥写入一条凭据
	task, err := m.pg.CreateTask("密钥设置测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(task.ID)
	const plain = "RotateMe-Secret-123"
	sec, _, err := m.pg.CreateSecret(context.Background(), key1, db.SecretInput{TaskID: task.ID, Kind: "password", Value: plain})
	if err != nil {
		t.Fatal(err)
	}

	// 4) 再次随机生成：已有凭据被迁移，旧明文仍可 reveal
	code, out = do("PUT", "/api/settings/secret-key", map[string]any{"generate": true})
	if code != 200 || out["source"] != "settings" || out["migrated"].(float64) < 1 {
		t.Fatalf("rotate: code=%d out=%v", code, out)
	}
	key2Raw, _ := out["key"].(string)
	if key2Raw == key1Raw {
		t.Fatal("rotated key should differ")
	}
	code, out = do("POST", "/api/secrets/"+strconv.FormatInt(sec.ID, 10)+"/reveal?task_id="+strconv.FormatInt(task.ID, 10), nil)
	if code != 200 || out["value"] != plain {
		t.Fatalf("reveal after rotate: code=%d out=%v", code, out)
	}

	// 5) 自定义密钥：非法格式拒绝，合法 base64 接受
	code, _ = do("PUT", "/api/settings/secret-key", map[string]any{"key": "too-short"})
	if code != 400 {
		t.Fatalf("bad key should 400, got %d", code)
	}
	custom := make([]byte, 32)
	if _, err := rand.Read(custom); err != nil {
		t.Fatal(err)
	}
	customRaw := base64.StdEncoding.EncodeToString(custom)
	code, out = do("PUT", "/api/settings/secret-key", map[string]any{"key": customRaw})
	if code != 200 || out["key"] != customRaw || out["migrated"].(float64) < 1 {
		t.Fatalf("custom key: code=%d out=%v", code, out)
	}
	code, out = do("POST", "/api/secrets/"+strconv.FormatInt(sec.ID, 10)+"/reveal?task_id="+strconv.FormatInt(task.ID, 10), nil)
	if code != 200 || out["value"] != plain {
		t.Fatalf("reveal after custom key: code=%d out=%v", code, out)
	}

	// 6) settings 里没有旧密钥（例如被手动清掉）但有存量凭据时：
	//    粘贴能解开存量数据的密钥应被采纳；解不开的密钥拒绝。
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SecretKeySettingKey)
	code, _ = do("PUT", "/api/settings/secret-key", map[string]any{"key": key1Raw})
	if code != 409 {
		t.Fatalf("wrong key with existing secrets should 409, got %d", code)
	}
	code, out = do("PUT", "/api/settings/secret-key", map[string]any{"key": customRaw})
	if code != 200 || out["source"] != "settings" || out["migrated"].(float64) < 1 {
		t.Fatalf("adopt existing key: code=%d out=%v", code, out)
	}
	code, out = do("POST", "/api/secrets/"+strconv.FormatInt(sec.ID, 10)+"/reveal?task_id="+strconv.FormatInt(task.ID, 10), nil)
	if code != 200 || out["value"] != plain {
		t.Fatalf("reveal after adopt: code=%d out=%v", code, out)
	}
}
