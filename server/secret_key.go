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
	"os"
	"strings"

	"github.com/Xtar7/ARTEX-xtar/db"
)

// 凭据库密钥管理（系统设置页）。
//
// 生效顺序：环境变量 ARTEX_SECRET_KEY（只读，页面不可改）> settings.secret_key（页面维护）。
// 页面可以随机生成新密钥或粘贴自定义密钥；更换时会把已有凭据用旧密钥解密、新密钥重加密
// 并重算 HMAC 指纹（同一事务），旧密钥不可用且已有凭据时拒绝更换，避免把存量凭据变成废文。
// 密钥不进入扁平 /api/settings 的回显，只通过本文件的两个接口返回。

func (s *Server) registerSecretKey(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/settings/secret-key", s.getSecretKey)
	mux.HandleFunc("PUT /api/settings/secret-key", s.putSecretKey)
}

type secretKeyStatus struct {
	Configured  bool   `json:"configured"`
	Source      string `json:"source"` // env | settings | ""
	Editable    bool   `json:"editable"`
	Key         string `json:"key"` // 仅 source=settings 时返回完整密钥（供备份/复制）
	Preview     string `json:"preview"`
	SecretCount int    `json:"secret_count"`
}

type secretKeyUpdateResult struct {
	secretKeyStatus
	Migrated int `json:"migrated"`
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
func (s *Server) buildSecretKeyStatus(ctx context.Context) (secretKeyStatus, error) {
	var st secretKeyStatus
	key, source, err := s.m.pg.ResolveSecretKey()
	switch {
	case err == nil:
		st.Configured = true
		st.Source = source
		st.Editable = source != "env"
		if source == "settings" {
			if raw, ok, gerr := s.m.pg.GetSetting(db.SecretKeySettingKey); gerr == nil && ok {
				st.Key = strings.TrimSpace(raw)
			}
		}
		st.Preview = maskKeyString(base64.StdEncoding.EncodeToString(key))
	case errors.Is(err, db.ErrSecretKeyMissing):
		st.Editable = true
	default:
		// 格式错误（env 或 settings 里的值不合法）：页面展示错误，不当作已配置。
		st.Editable = source != "env"
		st.Source = source
		return st, err
	}
	n, cerr := s.m.pg.CountSecrets(ctx)
	if cerr != nil {
		return st, cerr
	}
	st.SecretCount = n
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
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}

	// 写锁：与加解密/写入凭据的读锁互斥，避免轮换中途有旧密钥写入的新记录。
	s.secretKeyMu.Lock()
	defer s.secretKeyMu.Unlock()

	if strings.TrimSpace(os.Getenv("ARTEX_SECRET_KEY")) != "" {
		writeErr(w, 409, "当前密钥由环境变量 ARTEX_SECRET_KEY 提供，页面不可修改；如需在页面管理，请移除该环境变量后重启")
		return
	}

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
	oldKey, _, oldErr := s.m.pg.ResolveSecretKey()
	oldOK := oldErr == nil
	if oldErr != nil && !errors.Is(oldErr, db.ErrSecretKeyMissing) {
		// 存量密钥损坏：没有凭据时允许直接覆盖；有凭据则拒绝（无法迁移）。
		n, cerr := s.m.pg.CountSecrets(ctx)
		if cerr != nil {
			writeErr(w, 500, cerr.Error())
			return
		}
		if n > 0 {
			writeErr(w, 409, fmt.Sprintf("当前保存的密钥格式无效，且已有 %d 条凭据无法自动迁移；请先恢复原密钥或删除凭据后再重置", n))
			return
		}
		oldOK = false
	}

	migrated := 0
	if oldOK {
		if !bytes.Equal(oldKey, newKey) {
			n, rerr := s.m.pg.RotateSecretKey(ctx, oldKey, newKey)
			if rerr != nil {
				writeErr(w, 409, "已有凭据无法用当前密钥完成迁移，已取消更换："+rerr.Error())
				return
			}
			migrated = n
		}
	} else {
		n, cerr := s.m.pg.CountSecrets(ctx)
		if cerr != nil {
			writeErr(w, 500, cerr.Error())
			return
		}
		if n > 0 {
			// 当前没有可用旧密钥（例如刚从环境变量切到页面管理，settings 里还没存过密钥）：
			// 若所填密钥能解开全部存量凭据就采纳（按同一密钥重加密一次），否则拒绝。
			m, rerr := s.m.pg.RotateSecretKey(ctx, newKey, newKey)
			if rerr != nil {
				writeErr(w, 409, fmt.Sprintf("已有 %d 条凭据，且所填密钥无法解密其中数据，无法迁移：%s", n, rerr.Error()))
				return
			}
			migrated = m
		}
	}

	if err := s.m.pg.SetSetting(db.SecretKeySettingKey, newRaw); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	st, err := s.buildSecretKeyStatus(ctx)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, secretKeyUpdateResult{secretKeyStatus: st, Migrated: migrated})
}
