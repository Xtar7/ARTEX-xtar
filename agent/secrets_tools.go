package agent

import (
	"context"
	"encoding/json"
	"fmt"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Xtar7/ARTEX-xtar/db"
)

// SecretService 是秘密库在工具层的抽象，由 host（server）实现：
//   - List/Store 只接触元信息/掩码，明文永远不经过模型上下文；
//   - Use 在服务端内存中取明文、代发 HTTP 请求并返回脱敏回执（严格方案，见规格 §3.6）。
type SecretService interface {
	List(ctx context.Context, taskID int64) ([]*db.Secret, error)
	Store(ctx context.Context, taskID int64, in db.SecretInput) (*db.Secret, bool, error)
	Use(ctx context.Context, taskID, secretID int64, req SecretUseRequest) (*SecretUseResult, error)
}

// SecretUseRequest 是 use_secret 的入参：headers/body 中用 {{secret}} 占位，
// 由服务端替换为明文后再发出，模型永远看不到原值。
type SecretUseRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Note    string            `json:"note"`
}

// SecretUseResult 是 use_secret 返回给模型的脱敏回执。
type SecretUseResult struct {
	SecretRef           string            `json:"secret_ref"`
	Method              string            `json:"method"`
	URL                 string            `json:"url"`
	RequestHeaders      map[string]string `json:"request_headers,omitempty"`
	RequestBodyLen      int               `json:"request_body_len"`
	RequestBodyPreview  string            `json:"request_body_preview,omitempty"`
	Status              int               `json:"status,omitempty"`
	ResponseContentType string            `json:"response_content_type,omitempty"`
	ResponseLen         int               `json:"response_len,omitempty"`
	ResponseSnippet     string            `json:"response_snippet,omitempty"`
	VerifyStatus        string            `json:"verify_status,omitempty"`
	Error               string            `json:"error,omitempty"`
}

func (t *ToolSet) SetSecretService(s SecretService) { t.secrets = s }
func (w *Worker) SetSecretService(s SecretService)  { w.secrets = s }

func (t *ToolSet) secretsTaskID() int64 {
	id := t.taskID
	if id <= 0 && t.ts != nil {
		id, _ = t.ts.TaskID()
	}
	return id
}

func (t *ToolSet) listSecrets() actool.CoreTool {
	return readTool("list_secrets",
		"列出本任务 secrets 表里的凭据元信息（id/label/kind/username/preview/verify_status/source_ref）。账号 username 为明文展示，密码/密钥永远只返回掩码；验证时用 use_secret(secret_id,...) 由服务端代发请求。",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.secrets == nil {
				return actool.Errorf("秘密库未启用（未配置密钥：请在「系统设置 → 凭据库密钥」生成）"), nil
			}
			taskID := t.secretsTaskID()
			if taskID <= 0 {
				return actool.Errorf("list_secrets 需要任务上下文"), nil
			}
			list, err := t.secrets.List(ctx, taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(list))
			for _, s := range list {
				out = append(out, map[string]any{
					"id": s.ID, "label": s.Label, "kind": s.Kind, "username": s.Username, "preview": s.Preview,
					"verify_status": s.VerifyStatus, "source_ref": s.SourceRef,
					"finding_id": s.FindingID, "asset_id": s.AssetID,
				})
			}
			return jsonResult(map[string]any{"secrets": out})
		})
}

func (t *ToolSet) storeSecret() actool.CoreTool {
	return writeTool("store_secret",
		"把发现的凭据（口令/JWT 密钥/API key/DB DSN/token 等）写入本任务 secrets 表（加密存储，仅返回掩码）。凭据只可写入本工具，不得写入 record_fact 的 detail/evidence、report_finding 的 evidence、报告或截图；引用时写 secret_ref:#<id>。",
		obj(map[string]any{
			"value":      str("凭据明文（必填；密码/密钥/token 等，只进 secrets 表，不会再返回）"),
			"kind":       str("类型：password | jwt_secret | api_key | db_dsn | token | other"),
			"label":      str("人读名，如「srmwebapi 管理员账号」"),
			"username":   str("可选：账号（明文展示，与密码对应；use_secret 可用 {{username}} 占位符引用）"),
			"asset_id":   idp("关联资产 id（可选）"),
			"source_ref": str("来源引用（可选），如 finding #12 | config 第 42 行"),
		}, "value"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.secrets == nil {
				return actool.Errorf("秘密库未启用（未配置密钥：请在「系统设置 → 凭据库密钥」生成）"), nil
			}
			taskID := t.secretsTaskID()
			if taskID <= 0 {
				return actool.Errorf("store_secret 需要任务上下文"), nil
			}
			var a struct {
				Value     string          `json:"value"`
				Kind      string          `json:"kind"`
				Label     string          `json:"label"`
				Username  string          `json:"username"`
				AssetID   json.RawMessage `json:"asset_id"`
				SourceRef string          `json:"source_ref"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s, created, err := t.secrets.Store(ctx, taskID, db.SecretInput{
				TaskID: taskID, Kind: a.Kind, Label: a.Label, Username: a.Username, Value: a.Value,
				AssetID: pid(a.AssetID), SourceRef: a.SourceRef,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": s.ID, "label": s.Label, "kind": s.Kind, "username": s.Username, "preview": s.Preview,
				"verify_status": s.VerifyStatus, "created": created,
				"secret_ref": fmt.Sprintf("secret_ref:#%d", s.ID),
			})
		})
}

func (t *ToolSet) useSecret() actool.CoreTool {
	return writeTool("use_secret",
		"由服务端取凭据明文并代发一次 HTTP 请求（明文不返回给模型）。headers 的值与 body 中用 {{secret}} 表示密码/密钥位置、{{username}} 表示账号位置、{{basic_auth}} 表示 HTTP Basic 凭据（base64(账号:密码)，需凭据录了账号），服务端替换后发出；返回脱敏回执：请求摘要（凭据处为 secret_ref:#id）、状态码、响应长度与脱敏片段。验证结果用 record_fact/report_finding 写回，引用凭据写 secret_ref:#<id>，绝不写原值。",
		obj(map[string]any{
			"secret_id": idp("list_secrets 返回的凭据 id"),
			"method":    str("HTTP 方法，默认 GET"),
			"url":       str("完整 URL（http/https）"),
			"headers":   map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "请求头（值可含 {{secret}} / {{username}} / {{basic_auth}} 占位符），如 {\"Authorization\":\"Bearer {{secret}}\"} 或 {\"Authorization\":\"Basic {{basic_auth}}\"}"},
			"body":      str("请求体（可含 {{secret}} / {{username}} / {{basic_auth}} 占位符），如 {\"username\":\"{{username}}\",\"password\":\"{{secret}}\"}"),
			"note":      str("可选：本次使用的说明"),
		}, "secret_id", "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.secrets == nil {
				return actool.Errorf("秘密库未启用（未配置密钥：请在「系统设置 → 凭据库密钥」生成）"), nil
			}
			taskID := t.secretsTaskID()
			if taskID <= 0 {
				return actool.Errorf("use_secret 需要任务上下文"), nil
			}
			var a struct {
				SecretID json.RawMessage   `json:"secret_id"`
				Method   string            `json:"method"`
				URL      string            `json:"url"`
				Headers  map[string]string `json:"headers"`
				Body     string            `json:"body"`
				Note     string            `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := pid(a.SecretID)
			if id <= 0 {
				return actool.Errorf("secret_id 必填"), nil
			}
			res, err := t.secrets.Use(ctx, taskID, id, SecretUseRequest{Method: a.Method, URL: a.URL, Headers: a.Headers, Body: a.Body, Note: a.Note})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}
