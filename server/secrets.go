package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Xtar7/ARTEX-xtar/agent"
	"github.com/Xtar7/ARTEX-xtar/db"
)

// 秘密库 HTTP 接口与工具层实现（docs/spec-dedupe-family-secrets.md §3）。
// 未配置密钥（系统设置 → 凭据库密钥 未生成）时所有 /api/secrets* 接口返回 503，
// 其余功能不受影响。

const secretPlaceholder = "{{secret}}"

// secretUsernamePlaceholder 是账号占位符（账号按明文展示，与密码/密钥成对使用）。
const secretUsernamePlaceholder = "{{username}}"

// secretBasicAuthPlaceholder 是 HTTP Basic 凭据占位符：base64(账号:密码)，凭据需填写账号。
const secretBasicAuthPlaceholder = "{{basic_auth}}"

func (s *Server) registerSecrets(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/secrets", s.listTaskSecrets)
	mux.HandleFunc("POST /api/tasks/{id}/secrets", s.createTaskSecret)
	mux.HandleFunc("GET /api/tasks/{id}/secrets/reveals", s.listTaskSecretReveals)
	mux.HandleFunc("DELETE /api/tasks/{id}/secrets/reveals", s.clearTaskSecretReveals)
	// 任务级明文导出开关：仅控制漏洞详情页复制/下载是否展开 secret_ref:#id。
	mux.HandleFunc("PUT /api/tasks/{id}/plaintext-export", s.setTaskPlaintextExport)
	mux.HandleFunc("POST /api/exploration/findings/{id}/export-text", s.findingExportText)
	mux.HandleFunc("POST /api/secrets/{id}/reveal", s.revealSecret)
	mux.HandleFunc("PATCH /api/secrets/{id}", s.patchSecret)
	mux.HandleFunc("DELETE /api/secrets/{id}", s.deleteSecret)
}

// lockSecretKey 在读锁内解析当前生效的密钥（env 优先，其次 settings.secret_key）。
// 持有读锁期间密钥轮换（写锁）会等待，避免「旧密钥读到一半、库里已换新密钥」的竞态。
// 失败时写 503 并返回 ok=false；成功时必须调用 unlock。
func (s *Server) lockSecretKey(w http.ResponseWriter) (key []byte, unlock func(), ok bool) {
	s.secretKeyMu.RLock()
	key, _, err := s.m.pg.ResolveSecretKey()
	if err != nil {
		s.secretKeyMu.RUnlock()
		writeErr(w, 503, err.Error())
		return nil, nil, false
	}
	return key, s.secretKeyMu.RUnlock, true
}

// requireSecretKey 只校验密钥是否可用（列表/删除等不需要密钥本身的操作）。
func (s *Server) requireSecretKey(w http.ResponseWriter) bool {
	_, unlock, ok := s.lockSecretKey(w)
	if !ok {
		return false
	}
	unlock()
	return true
}

func (s *Server) taskIDFromPath(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return 0, false
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad task id")
		return 0, false
	}
	return id, true
}

// resolveSecretTask 解析 secret 归属任务：query/body 传了 task_id 时以它为准（跨任务 → 404），
// 未传则回退 secret 自身的 task_id（管理员全局视角）。
func (s *Server) resolveSecretTask(r *http.Request, secretID int64, hint string) (int64, bool) {
	if raw := strings.TrimSpace(hint); raw != "" {
		tid, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || tid <= 0 {
			return 0, false
		}
		if _, err := s.m.pg.GetSecret(r.Context(), tid, secretID); err != nil {
			return 0, false
		}
		return tid, true
	}
	tid, err := s.m.pg.GetSecretTaskID(r.Context(), secretID)
	if err != nil {
		return 0, false
	}
	return tid, true
}

func (s *Server) listTaskSecrets(w http.ResponseWriter, r *http.Request) {
	if !s.requireSecretKey(w) {
		return
	}
	taskID, ok := s.taskIDFromPath(w, r)
	if !ok {
		return
	}
	list, err := s.m.pg.ListSecrets(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"secrets": list})
}

func (s *Server) createTaskSecret(w http.ResponseWriter, r *http.Request) {
	key, unlock, ok := s.lockSecretKey(w)
	if !ok {
		return
	}
	defer unlock()
	taskID, ok := s.taskIDFromPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Kind      string `json:"kind"`
		Label     string `json:"label"`
		Username  string `json:"username"`
		Value     string `json:"value"`
		AssetID   int64  `json:"asset_id"`
		FindingID int64  `json:"finding_id"`
		SourceRef string `json:"source_ref"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.Value == "" {
		writeErr(w, 400, "value 不能为空")
		return
	}
	sec, _, err := s.m.pg.CreateSecret(r.Context(), key, db.SecretInput{
		TaskID: taskID, FindingID: body.FindingID, AssetID: body.AssetID,
		Kind: body.Kind, Label: body.Label, Username: body.Username, Value: body.Value, SourceRef: body.SourceRef,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, sec)
}

func (s *Server) listTaskSecretReveals(w http.ResponseWriter, r *http.Request) {
	if !s.requireSecretKey(w) {
		return
	}
	taskID, ok := s.taskIDFromPath(w, r)
	if !ok {
		return
	}
	reveals, err := s.m.pg.ListSecretReveals(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"reveals": reveals})
}

// clearTaskSecretReveals: DELETE /api/tasks/{id}/secrets/reveals
// 显式清理本任务的查看/代发明细审计；凭据本身保留。
func (s *Server) clearTaskSecretReveals(w http.ResponseWriter, r *http.Request) {
	if !s.requireSecretKey(w) {
		return
	}
	taskID, ok := s.taskIDFromPath(w, r)
	if !ok {
		return
	}
	deleted, err := s.m.pg.ClearSecretReveals(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted})
}

// setTaskPlaintextExport: PUT /api/tasks/{id}/plaintext-export body {"enabled": bool}
// 持久化任务级「漏洞详情复制/下载包含明文凭据」开关；默认关闭，不写审计。
func (s *Server) setTaskPlaintextExport(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.Enabled == nil {
		writeErr(w, 400, "enabled 必填")
		return
	}
	if err := s.m.SetTaskExportPlaintext(task.ID, *body.Enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "task not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enabled": *body.Enabled})
}

// findingExportText: POST /api/exploration/findings/{id}/export-text body {"field":"summary|evidence|report"}
// 仅在所属任务开启明文导出开关时，把字段里的 secret_ref:#N 展开为凭据明文返回。
// 页面展示接口不调用它，因此显示层仍是脱敏/占位；导出不写审计。
func (s *Server) findingExportText(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Field string `json:"field"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if f.TaskID == nil {
		writeErr(w, 403, "该漏洞没有所属任务，无法使用任务级明文导出开关")
		return
	}
	enabled, err := s.m.pg.TaskExportPlaintext(*f.TaskID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "task not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if !enabled {
		writeErr(w, 403, "该任务未开启「漏洞详情复制/下载包含明文凭据」开关")
		return
	}
	var text string
	switch body.Field {
	case "summary":
		text = f.Summary
	case "evidence":
		text = f.Evidence
	case "report":
		text = f.Report
	default:
		writeErr(w, 400, "field 必须是 summary / evidence / report")
		return
	}
	s.secretKeyMu.RLock()
	defer s.secretKeyMu.RUnlock()
	key, _, kerr := s.m.pg.ResolveSecretKey()
	if kerr != nil {
		if errors.Is(kerr, db.ErrSecretKeyMissing) {
			// 没有配置密钥就没有凭据可展开，原样返回（文本里本来也只有占位/掩码）。
			writeJSON(w, 200, map[string]any{"text": text, "expanded": 0})
			return
		}
		writeErr(w, 503, kerr.Error())
		return
	}
	values, err := s.m.pg.SecretValuesForTask(r.Context(), key, *f.TaskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	expanded, n := db.ExpandSecretRefs(text, values)
	writeJSON(w, 200, map[string]any{"text": expanded, "expanded": n})
}

func (s *Server) revealSecret(w http.ResponseWriter, r *http.Request) {
	key, unlock, ok := s.lockSecretKey(w)
	if !ok {
		return
	}
	defer unlock()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad secret id")
		return
	}
	taskID, ok := s.resolveSecretTask(r, id, r.URL.Query().Get("task_id"))
	if !ok {
		writeErr(w, 404, "secret not found")
		return
	}
	value, err := s.m.pg.RevealSecret(r.Context(), key, taskID, id, "admin")
	if err != nil {
		if errors.Is(err, db.ErrSecretNotFound) {
			writeErr(w, 404, "secret not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"value": value})
}

func (s *Server) patchSecret(w http.ResponseWriter, r *http.Request) {
	if !s.requireSecretKey(w) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad secret id")
		return
	}
	var body struct {
		Label        *string `json:"label"`
		Kind         *string `json:"kind"`
		Username     *string `json:"username"`
		VerifyStatus *string `json:"verify_status"`
		TaskID       string  `json:"task_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.Label == nil && body.Kind == nil && body.Username == nil && body.VerifyStatus == nil {
		writeErr(w, 400, "nothing to update: provide label/kind/username/verify_status")
		return
	}
	hint := r.URL.Query().Get("task_id")
	if hint == "" {
		hint = body.TaskID
	}
	taskID, ok := s.resolveSecretTask(r, id, hint)
	if !ok {
		writeErr(w, 404, "secret not found")
		return
	}
	sec, err := s.m.pg.UpdateSecret(r.Context(), taskID, id, body.Label, body.Kind, body.Username, body.VerifyStatus)
	if err != nil {
		if errors.Is(err, db.ErrSecretNotFound) {
			writeErr(w, 404, "secret not found")
			return
		}
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, sec)
}

func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	if !s.requireSecretKey(w) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad secret id")
		return
	}
	taskID, ok := s.resolveSecretTask(r, id, r.URL.Query().Get("task_id"))
	if !ok {
		writeErr(w, 404, "secret not found")
		return
	}
	deleted, err := s.m.pg.DeleteSecret(r.Context(), taskID, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "secret not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

// --- agent.SecretService 实现（工具层：list_secrets / store_secret / use_secret） ---

type secretService struct {
	pg      *db.DB
	traffic trafficProxy
	keyMu   *sync.RWMutex // 与 Server.secretKeyMu 共享；测试直接构造时可为 nil
}

func (sv *secretService) lockKey() func() {
	if sv.keyMu != nil {
		sv.keyMu.RLock()
		return sv.keyMu.RUnlock
	}
	return func() {}
}

// trafficProxy 只暴露用 secretService 需要的代理地址（*traffic.Traffic 满足）。
type trafficProxy interface {
	ProxyAddr() string
}

func (s *Server) secretService() *secretService {
	var tr trafficProxy
	if s.m.traffic != nil {
		tr = s.m.traffic
	}
	return &secretService{pg: s.m.pg, traffic: tr, keyMu: &s.secretKeyMu}
}

func (sv *secretService) List(ctx context.Context, taskID int64) ([]*db.Secret, error) {
	return sv.pg.ListSecrets(ctx, taskID)
}

func (sv *secretService) Store(ctx context.Context, taskID int64, in db.SecretInput) (*db.Secret, bool, error) {
	unlock := sv.lockKey()
	defer unlock()
	key, _, err := sv.pg.ResolveSecretKey()
	if err != nil {
		return nil, false, err
	}
	in.TaskID = taskID
	return sv.pg.CreateSecret(ctx, key, in)
}

// secretValue 在密钥读锁内解析当前密钥并解密取明文；锁只覆盖「取密钥 + 解密」，
// 后续代发 HTTP 请求不占锁，避免密钥轮换被慢请求阻塞。
func (sv *secretService) secretValue(ctx context.Context, taskID, secretID int64) (string, *db.Secret, error) {
	unlock := sv.lockKey()
	defer unlock()
	key, _, err := sv.pg.ResolveSecretKey()
	if err != nil {
		return "", nil, err
	}
	return sv.pg.GetSecretValue(ctx, key, taskID, secretID)
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}

func redactToRef(s, value string, secretID int64) string {
	if value == "" {
		return s
	}
	return strings.ReplaceAll(s, value, fmt.Sprintf("secret_ref:#%d", secretID))
}

func (sv *secretService) Use(ctx context.Context, taskID, secretID int64, req agent.SecretUseRequest) (*agent.SecretUseResult, error) {
	value, sec, err := sv.secretValue(ctx, taskID, secretID)
	if err != nil {
		if errors.Is(err, db.ErrSecretNotFound) {
			return nil, fmt.Errorf("secret #%d 不存在或不属于本任务", secretID)
		}
		return nil, err
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	rawURL := strings.TrimSpace(req.URL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url 必须是 http/https 完整地址")
	}
	// 目标 host 必须是本任务已登记资产（域名含子域 / IP / CIDR），防止凭据被外带到任意地址。
	allow, err := sv.pg.TaskHostAllowlist(ctx, taskID)
	if err != nil {
		return nil, fmt.Errorf("校验目标 host 失败：%w", err)
	}
	if allow.Empty() {
		return nil, fmt.Errorf("本任务未登记测试资产，无法校验目标 host %q；请先用 insert_assets 登记目标域名/IP，再调用 use_secret", u.Hostname())
	}
	if !allow.Allows(u.Hostname()) {
		return nil, fmt.Errorf("目标 host %q 不在本任务测试资产范围内，拒绝用凭据请求；请先登记资产，或改用其它方式验证", u.Hostname())
	}
	username := strings.TrimSpace(sec.Username)
	basicAuth := ""
	if username != "" {
		basicAuth = base64.StdEncoding.EncodeToString([]byte(username + ":" + value))
	}
	substituted, usedUsername, usedBasicAuth := false, false, false
	subst := func(v string) string {
		if strings.Contains(v, secretBasicAuthPlaceholder) {
			usedBasicAuth = true
			v = strings.ReplaceAll(v, secretBasicAuthPlaceholder, basicAuth)
		}
		if strings.Contains(v, secretUsernamePlaceholder) {
			usedUsername = true
			v = strings.ReplaceAll(v, secretUsernamePlaceholder, username)
		}
		if strings.Contains(v, secretPlaceholder) {
			substituted = true
			v = strings.ReplaceAll(v, secretPlaceholder, value)
		}
		return v
	}
	headers := make(map[string]string, len(req.Headers))
	for k, v := range req.Headers {
		headers[k] = subst(v)
	}
	body := subst(req.Body)
	if (usedUsername || usedBasicAuth) && username == "" {
		return nil, errors.New("该凭据未填写账号（username），无法替换 {{username}} / {{basic_auth}}；请先在凭据里补充账号，或改用 {{secret}}")
	}
	if !substituted && !usedBasicAuth {
		return nil, errors.New("headers 或 body 中需包含 {{secret}} / {{basic_auth}} 占位符（服务端会替换为明文后发出；账号可用 {{username}}）")
	}

	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, method, rawURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}

	tr := &http.Transport{}
	// 每次调用新建 Transport，请求结束后关闭空闲连接，避免长期运行累积空闲连接/goroutine。
	defer tr.CloseIdleConnections()
	if sv.traffic != nil && sv.traffic.ProxyAddr() != "" {
		if pu, perr := url.Parse(sv.traffic.ProxyAddr()); perr == nil {
			tr.Proxy = http.ProxyURL(pu)
			// 记录代理使用自签 CA 做 MITM；工具层代发走代理时需要跳过校验才能被捕获。
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
		}
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		// 不跟随重定向：避免凭据随自定义头被带到范围外的 host。
		return http.ErrUseLastResponse
	}}

	// 回执里的请求摘要：凭据处替换为 secret_ref:#id（绝不回传明文）。
	// Basic Auth 的 base64(账号:密码) 同样视为凭据，一并脱敏。
	redact := func(s string) string {
		if basicAuth != "" {
			s = strings.ReplaceAll(s, basicAuth, fmt.Sprintf("secret_ref:#%d", sec.ID))
		}
		return redactToRef(s, value, sec.ID)
	}
	redactValues := []string{value}
	if basicAuth != "" {
		redactValues = append(redactValues, basicAuth)
	}
	maskedURL := redact(rawURL)
	maskedHeaders := make(map[string]string, len(req.Headers))
	for k, v := range req.Headers {
		maskedHeaders[k] = truncateRunes(redact(v), 300)
	}
	res := &agent.SecretUseResult{
		SecretRef:          fmt.Sprintf("secret_ref:#%d", sec.ID),
		Method:             method,
		URL:                maskedURL,
		RequestHeaders:     maskedHeaders,
		RequestBodyLen:     len(body),
		RequestBodyPreview: truncateRunes(redact(req.Body), 500),
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		_ = sv.pg.MarkSecretUsed(ctx, taskID, secretID, false)
		res.VerifyStatus = "used_failed"
		res.Error = db.RedactSecrets(err.Error(), redactValues)
		_ = sv.pg.RecordSecretUse(ctx, taskID, secretID, "worker",
			fmt.Sprintf("%s %s → 请求失败：%s", method, maskedURL, res.Error))
		return res, nil
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	res.Status = resp.StatusCode
	res.ResponseContentType = resp.Header.Get("Content-Type")
	res.ResponseLen = len(data)
	snippet := strings.ToValidUTF8(string(data), "")
	snippet = db.RedactSecrets(snippet, redactValues)
	res.ResponseSnippet = truncateRunes(snippet, 2000)
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	redirected := resp.StatusCode >= 300 && resp.StatusCode < 400
	auditDetail := fmt.Sprintf("%s %s → %d", method, maskedURL, resp.StatusCode)
	if redirected {
		auditDetail += "（重定向未跟随）"
	}
	_ = sv.pg.RecordSecretUse(ctx, taskID, secretID, "worker", auditDetail)
	if err := sv.pg.MarkSecretUsed(ctx, taskID, secretID, ok); err != nil {
		res.Error = "回执已生成，但更新 verify_status 失败：" + err.Error()
	}
	if ok {
		res.VerifyStatus = "used_ok"
	} else {
		res.VerifyStatus = "used_failed"
		if redirected {
			// 3xx 不算验证成功：为避免凭据随自定义头被带到范围外的 host，重定向不会被跟随。
			msg := fmt.Sprintf("收到 %d 重定向，为避免凭据被带到范围外 host 未跟随", resp.StatusCode)
			if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
				msg += "（Location: " + db.RedactSecrets(loc, redactValues) + "）；如目标确需跳转，请直接请求最终地址"
			}
			res.Error = msg
		}
	}
	return res, nil
}
