package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Xtar7/ARTEX-xtar/db"
)

// 凭据库密钥管理（系统设置页）。
//
// 密钥只保存在 settings.secret_key（页面维护，不读取环境变量）。页面可以随机生成新密钥
// 或粘贴自定义密钥；更换时会把已有凭据用旧密钥解密、新密钥重加密并重算 HMAC 指纹
// （同一事务），旧密钥不可用且已有凭据时拒绝更换，避免把存量凭据变成废文。
// 密钥不进入扁平 /api/settings 的回显，只通过本文件的两个接口返回。

func (s *Server) registerSecretKey(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/settings/secret-key", s.getSecretKey)
	mux.HandleFunc("PUT /api/settings/secret-key", s.putSecretKey)
}

type secretKeyStatus struct {
	Configured  bool   `json:"configured"`
	Source      string `json:"source"` // settings | ""
	Editable    bool   `json:"editable"`
	Key         string `json:"key"` // 仅密钥可用时返回完整密钥（供备份/复制）
	Preview     string `json:"preview"`
	SecretCount int    `json:"secret_count"`
	// Corrupted 表示 settings 里保存的密钥格式非法，或格式合法但无法解密已有凭据。
	// 此时不返回 500：页面展示错误原因，允许粘贴备份密钥恢复或丢弃旧凭据后重置。
	Corrupted bool   `json:"corrupted,omitempty"`
	Error     string `json:"error,omitempty"`
}

type secretKeyUpdateResult struct {
	secretKeyStatus
	Migrated  int `json:"migrated"`
	Discarded int `json:"discarded,omitempty"`
}

func maskKeyString(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

// buildSecretKeyStatus 汇总当前密钥状态（调用方需持有 secretKeyMu 读锁或写锁）。
// 密钥损坏/无法解密已有凭据时返回 Corrupted=true 而不是错误，让设置页能展示并给出恢复入口。
func (s *Server) buildSecretKeyStatus(ctx context.Context) (secretKeyStatus, error) {
	var st secretKeyStatus
	key, _, err := s.m.pg.ResolveSecretKey()
	switch {
	case err == nil:
		st.Configured = true
		st.Source = "settings"
		st.Editable = true
		if raw, ok, gerr := s.m.pg.GetSetting(db.SecretKeySettingKey); gerr == nil && ok {
			st.Key = strings.TrimSpace(raw)
		}
		st.Preview = maskKeyString(base64.StdEncoding.EncodeToString(key))
	case errors.Is(err, db.ErrSecretKeyMissing):
		st.Editable = true
	default:
		// 格式错误（settings 里保存的值不合法）：页面展示为「密钥损坏」，不返回 500。
		st.Editable = true
		st.Corrupted = true
		st.Error = err.Error()
	}
	n, cerr := s.m.pg.CountSecrets(ctx)
	if cerr != nil {
		return st, cerr
	}
	st.SecretCount = n
	if err == nil && n > 0 {
		// 密钥格式合法但解不开存量凭据（例如被改成别的密钥）：同样标记损坏。
		if verr := s.m.pg.VerifySecretKey(ctx, key); verr != nil {
			st.Configured = false
			st.Corrupted = true
			st.Error = "当前保存的密钥无法解密已有凭据：" + verr.Error()
			st.Key = ""
			st.Preview = ""
		}
	}
	return st, nil
}

func (s *Server) getSecretKey(w http.ResponseWriter, r *http.Request) {
	s.secretKeyMu.RLock()
	defer s.secretKeyMu.RUnlock()
	st, err := s.buildSecretKeyStatus(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) putSecretKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key      string `json:"key"`
		Generate bool   `json:"generate"`
		// Discard=true 时丢弃全部现有凭据并启用新密钥（当前密钥损坏且无备份时的强制重置）。
		Discard bool `json:"discard"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}

	// 写锁：与加解密/写入凭据的读锁互斥，避免轮换中途有旧密钥写入的新记录。
	s.secretKeyMu.Lock()
	defer s.secretKeyMu.Unlock()

	var newRaw string
	var newKey []byte
	if body.Generate {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			writeErr(w, 500, "生成随机密钥失败："+err.Error())
			return
		}
		newKey = buf
		newRaw = base64.StdEncoding.EncodeToString(buf)
	} else {
		raw := strings.TrimSpace(body.Key)
		if raw == "" {
			writeErr(w, 400, "请填写密钥，或使用随机生成")
			return
		}
		k, err := db.ParseSecretKey(raw)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		newKey = k
		// 统一按标准 base64 存储，回显/复制格式一致（hex 或无填充 base64 会被规范化）。
		newRaw = base64.StdEncoding.EncodeToString(k)
	}

	ctx := r.Context()
	if body.Discard {
		// 强制重置：旧凭据无法解密，只能与旧密钥一起丢弃；删除凭据与写入新密钥在同一事务内完成。
		discarded, derr := s.m.pg.DiscardSecretsAndSetKey(ctx, newRaw)
		if derr != nil {
			writeErr(w, 500, derr.Error())
			return
		}
		st, serr := s.buildSecretKeyStatus(ctx)
		if serr != nil {
			writeErr(w, 500, serr.Error())
			return
		}
		writeJSON(w, 200, secretKeyUpdateResult{secretKeyStatus: st, Discarded: discarded})
		return
	}

	oldKey, _, oldErr := s.m.pg.ResolveSecretKey()
	oldOK := oldErr == nil

	migrated := 0
	if oldOK && bytes.Equal(oldKey, newKey) {
		// 密钥未变：只规范化 settings 里的文本表示（单条语句，不涉及凭据重加密）。
		if err := s.m.pg.SetSetting(db.SecretKeySettingKey, newRaw); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	} else if oldOK {
		// 重加密全部凭据与更新 settings.secret_key 在同一事务内完成：
		// 任一步失败整体回滚，不会留下「凭据已换新密钥、settings 还是旧密钥」的状态。
		n, rerr := s.m.pg.RotateSecretKey(ctx, oldKey, newKey, newRaw)
		if rerr != nil {
			// 恢复路径：settings 里的旧密钥格式合法但实际错误时，若新填密钥能解开全部凭据，
			// 视为用户粘贴了备份的原始密钥，直接采纳它（按同一密钥重加密并更新 settings）。
			if m, rerr2 := s.m.pg.RotateSecretKey(ctx, newKey, newKey, newRaw); rerr2 == nil {
				migrated = m
			} else {
				writeErr(w, 409, "已有凭据无法用当前密钥完成迁移，已取消更换："+rerr.Error())
				return
			}
		} else {
			migrated = n
		}
	} else {
		n, cerr := s.m.pg.CountSecrets(ctx)
		if cerr != nil {
			writeErr(w, 500, cerr.Error())
			return
		}
		// 当前没有可用旧密钥（未配置、或 settings 里的密钥已损坏）：
		// 若所填密钥能解开全部存量凭据（即粘贴了备份的原始密钥）就采纳并写入 settings，否则拒绝。
		m, rerr := s.m.pg.RotateSecretKey(ctx, newKey, newKey, newRaw)
		if rerr != nil {
			if n > 0 {
				writeErr(w, 409, fmt.Sprintf("已有 %d 条凭据无法用新填密钥解密：请粘贴备份的原始密钥恢复，或选择「丢弃现有凭据并重置」。%s", n, rerr.Error()))
			} else {
				writeErr(w, 500, rerr.Error())
			}
			return
		}
		migrated = m
	}
	st, err := s.buildSecretKeyStatus(ctx)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, secretKeyUpdateResult{secretKeyStatus: st, Migrated: migrated})
}
