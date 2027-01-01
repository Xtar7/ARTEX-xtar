package db

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 秘密库（docs/spec-dedupe-family-secrets.md §3）：
//   - AES-256-GCM 加密存储（value_enc = nonce || ciphertext），密钥保存在 settings.secret_key，
//     由「系统设置 → 凭据库密钥」页面生成/管理；
//   - value_fp = hmac-sha256(key, value) 前 16 hex，用于同任务去重；
//   - 列表永远只返回掩码/指纹/元信息；明文唯一出口是 RevealSecret（写 secret_reveals 审计）。
var (
	ErrSecretKeyMissing = errors.New("秘密库未启用：未配置密钥（请在「系统设置 → 凭据库密钥」生成）")
	ErrSecretKeyBad     = errors.New("凭据库密钥格式错误：需为 32 字节的 base64（或 64 位 hex）")
	ErrSecretNotFound   = errors.New("secret not found")
	ErrSecretDecrypt    = errors.New("secret 密文校验失败（密钥不匹配或数据被篡改）")
)

// SecretKeySettingKey 是 settings 表里保存凭据库密钥（标准 base64）的键。
// 密钥只在系统设置页维护，不读取环境变量。
const SecretKeySettingKey = "secret_key"

// ParseSecretKey 解析密钥字符串：32 字节 base64（标准或无填充）或 64 位 hex。
func ParseSecretKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, ErrSecretKeyMissing
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, ErrSecretKeyBad
}

// ResolveSecretKey 解析当前生效的凭据库密钥（settings.secret_key，系统设置页维护）。
// source 为 "settings"（已配置）或 ""（未配置）；保留该返回值以兼容调用方与接口字段。
func (d *DB) ResolveSecretKey() (key []byte, source string, err error) {
	raw, ok, gerr := d.GetSetting(SecretKeySettingKey)
	if gerr != nil {
		return nil, "", gerr
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, "", ErrSecretKeyMissing
	}
	k, perr := ParseSecretKey(raw)
	if perr != nil {
		return nil, "settings", perr
	}
	return k, "settings", nil
}

// CountSecrets 返回全部任务的凭据总数（密钥轮换前判断与设置页展示用）。
func (d *DB) CountSecrets(ctx context.Context) (int, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM secrets`).Scan(&n)
	return n, err
}

// RotateSecretKey 用新密钥重新加密全部凭据并重算 HMAC 指纹，并在**同一事务**内把
// settings.secret_key 更新为 settingRaw。任一记录无法用旧密钥解密则整体回滚，
// settings 也不会变，避免出现「凭据已换新密钥、settings 仍是旧密钥」的不可恢复状态。
// 已有凭据但 oldKey 为空/长度不对时返回 ErrSecretKeyMissing。
func (d *DB) RotateSecretKey(ctx context.Context, oldKey, newKey []byte, settingRaw string) (int, error) {
	if len(newKey) != 32 {
		return 0, ErrSecretKeyBad
	}
	if strings.TrimSpace(settingRaw) == "" {
		return 0, errors.New("settingRaw 不能为空")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT id, value_enc FROM secrets ORDER BY id FOR UPDATE`)
	if err != nil {
		return 0, err
	}
	type rec struct {
		id  int64
		enc []byte
	}
	var recs []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.id, &r.enc); err != nil {
			_ = rows.Close()
			return 0, err
		}
		recs = append(recs, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	if len(recs) > 0 && len(oldKey) != 32 {
		return 0, ErrSecretKeyMissing
	}
	for _, r := range recs {
		plain, derr := DecryptSecret(oldKey, r.enc)
		if derr != nil {
			return 0, fmt.Errorf("secret #%d 无法用旧密钥解密：%w", r.id, derr)
		}
		enc, eerr := EncryptSecret(newKey, plain)
		if eerr != nil {
			return 0, eerr
		}
		fp := SecretFingerprint(newKey, plain)
		if _, uerr := tx.ExecContext(ctx, `UPDATE secrets SET value_enc=$1, value_fp=$2 WHERE id=$3`, enc, fp, r.id); uerr != nil {
			return 0, uerr
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, SecretKeySettingKey, settingRaw); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(recs), nil
}

// EncryptSecret 用 AES-256-GCM 加密明文，返回 nonce||ciphertext。
func EncryptSecret(key []byte, value string) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrSecretKeyBad
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(value), nil), nil
}

// DecryptSecret 解密 value_enc；篡改密文时 GCM 校验失败返回 ErrSecretDecrypt。
func DecryptSecret(key, enc []byte) (string, error) {
	if len(key) != 32 {
		return "", ErrSecretKeyBad
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(enc) < gcm.NonceSize()+gcm.Overhead() {
		return "", ErrSecretDecrypt
	}
	nonce, ct := enc[:gcm.NonceSize()], enc[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrSecretDecrypt, err)
	}
	return string(plain), nil
}

// SecretFingerprint 返回 hmac-sha256(key, value) 的前 16 hex。
func SecretFingerprint(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// MaskSecretValue 把明文掩码化：长值保留前缀 2 位与尾 4 位，短值全掩码，
// 避免 5–7 位凭据几乎原样暴露。
func MaskSecretValue(value string) string {
	r := []rune(value)
	n := len(r)
	if n == 0 {
		return ""
	}
	if n <= 7 {
		return "****"
	}
	if n < 10 {
		return string(r[:1]) + "****" + string(r[n-1:])
	}
	return string(r[:2]) + "****" + string(r[n-4:])
}

// MaskSecret 是统一掩码入口（导出/报告生成处调用）。
func MaskSecret(value string) string { return MaskSecretValue(value) }

// secretRefRe 匹配报告/证据里的凭据引用：secret_ref:#12 或 secret_ref:12。
var secretRefRe = regexp.MustCompile(`secret_ref:#?(\d+)`)

// SecretValuesForTask 在服务端内存中解密任务全部凭据（供漏洞详情导出明文时展开
// secret_ref:#id 使用；不返回给模型、不写审计、不改变列表展示）。
func (d *DB) SecretValuesForTask(ctx context.Context, key []byte, taskID int64) (map[int64]string, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, value_enc FROM secrets WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var enc []byte
		if err := rows.Scan(&id, &enc); err != nil {
			return nil, err
		}
		v, derr := DecryptSecret(key, enc)
		if derr != nil {
			return nil, fmt.Errorf("secret #%d 无法解密：%w", id, derr)
		}
		out[id] = v
	}
	return out, rows.Err()
}

// ExpandSecretRefs 把文本中的 secret_ref:#N / secret_ref:N 替换为对应凭据明文。
// 未匹配到的引用原样保留；返回替换后的文本与替换次数。
func ExpandSecretRefs(text string, values map[int64]string) (string, int) {
	if text == "" || len(values) == 0 {
		return text, 0
	}
	expanded := 0
	out := secretRefRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := secretRefRe.FindStringSubmatch(m)
		if len(sub) != 2 {
			return m
		}
		id, err := strconv.ParseInt(sub[1], 10, 64)
		if err != nil {
			return m
		}
		v, ok := values[id]
		if !ok {
			return m
		}
		expanded++
		return v
	})
	return out, expanded
}

// VerifySecretKey 校验密钥能否解密全部已有凭据（系统设置页状态检查/恢复用）。
func (d *DB) VerifySecretKey(ctx context.Context, key []byte) error {
	if len(key) != 32 {
		return ErrSecretKeyBad
	}
	rows, err := d.QueryContext(ctx, `SELECT id, value_enc FROM secrets ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var enc []byte
		if err := rows.Scan(&id, &enc); err != nil {
			return err
		}
		if _, derr := DecryptSecret(key, enc); derr != nil {
			return fmt.Errorf("secret #%d 无法解密：%w", id, derr)
		}
	}
	return rows.Err()
}

// DiscardSecretsAndSetKey 在单一事务内删除全部凭据并写入新密钥 settings.secret_key。
// 用于当前密钥损坏且没有旧密钥备份时的强制重置：旧凭据本就无法解密，只能丢弃。
func (d *DB) DiscardSecretsAndSetKey(ctx context.Context, settingRaw string) (int, error) {
	if strings.TrimSpace(settingRaw) == "" {
		return 0, errors.New("settingRaw 不能为空")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, SecretKeySettingKey, settingRaw); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), nil
}

// RedactSecrets 把文本中出现的 secret 原值替换为掩码。
func RedactSecrets(text string, values []string) string {
	out := text
	for _, v := range values {
		if v == "" {
			continue
		}
		out = strings.ReplaceAll(out, v, MaskSecretValue(v))
	}
	return out
}

// Secret 是 secrets 表的对外视图（永不包含密文与明文）。
type Secret struct {
	ID           int64      `json:"id,string"`
	TaskID       int64      `json:"task_id,string"`
	FindingID    int64      `json:"finding_id,string,omitempty"`
	AssetID      int64      `json:"asset_id,string,omitempty"`
	Kind         string     `json:"kind"`
	Label        string     `json:"label"`
	Username     string     `json:"username,omitempty"`
	ValueFP      string     `json:"value_fp"`
	Preview      string     `json:"preview"`
	SourceRef    string     `json:"source_ref"`
	VerifyStatus string     `json:"verify_status"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// SecretInput 是写入一条 secret 的入参。
type SecretInput struct {
	TaskID    int64
	FindingID int64
	AssetID   int64
	Kind      string
	Label     string
	Username  string
	Value     string
	SourceRef string
}

// SecretReveal 是一条敏感操作审计记录（action: reveal 查看明文 | use 代发请求）。
// 审计独立于凭据生命周期：删除凭据后记录仍保留（SecretDeleted=true，Label 为删除前快照）。
type SecretReveal struct {
	ID            int64     `json:"id,string"`
	SecretID      int64     `json:"secret_id,string"`
	Label         string    `json:"label,omitempty"`
	Action        string    `json:"action"`
	Detail        string    `json:"detail,omitempty"`
	Actor         string    `json:"actor"`
	SecretDeleted bool      `json:"secret_deleted,omitempty"`
	At            time.Time `json:"at"`
}

const secretCols = `id, task_id, finding_id, asset_id, kind, label, username, value_fp, preview, source_ref, verify_status, last_used_at, created_at`

type rowScanner interface {
	Scan(...any) error
}

func scanSecret(sc rowScanner) (*Secret, error) {
	s := &Secret{}
	var fid, aid sql.NullInt64
	var last sql.NullTime
	if err := sc.Scan(&s.ID, &s.TaskID, &fid, &aid, &s.Kind, &s.Label, &s.Username, &s.ValueFP, &s.Preview, &s.SourceRef, &s.VerifyStatus, &last, &s.CreatedAt); err != nil {
		return nil, err
	}
	if fid.Valid {
		s.FindingID = fid.Int64
	}
	if aid.Valid {
		s.AssetID = aid.Int64
	}
	if last.Valid {
		t := last.Time
		s.LastUsedAt = &t
	}
	return s, nil
}

// CreateSecret 加密并写入一条 secret。同任务同值（value_fp 冲突）命中去重，
// 返回已存在的一条且 created=false；跨任务同值各自一行。
func (d *DB) CreateSecret(ctx context.Context, key []byte, in SecretInput) (*Secret, bool, error) {
	if in.TaskID <= 0 {
		return nil, false, errors.New("task_id 必填")
	}
	if in.Value == "" {
		return nil, false, errors.New("value 不能为空")
	}
	enc, err := EncryptSecret(key, in.Value)
	if err != nil {
		return nil, false, err
	}
	fp := SecretFingerprint(key, in.Value)
	preview := MaskSecretValue(in.Value)
	var fid, aid any
	if in.FindingID > 0 {
		fid = in.FindingID
	}
	if in.AssetID > 0 {
		aid = in.AssetID
	}
	kind := strings.TrimSpace(in.Kind)
	label := strings.TrimSpace(in.Label)
	username := strings.TrimSpace(in.Username)
	sourceRef := strings.TrimSpace(in.SourceRef)
	s := &Secret{TaskID: in.TaskID, FindingID: in.FindingID, AssetID: in.AssetID, Kind: kind, Label: label,
		Username: username, ValueFP: fp, Preview: preview, SourceRef: sourceRef, VerifyStatus: "unused"}
	err = d.QueryRowContext(ctx, `INSERT INTO secrets(task_id,finding_id,asset_id,kind,label,username,value_enc,value_fp,preview,source_ref,verify_status)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'unused')
ON CONFLICT (task_id, value_fp) DO NOTHING
RETURNING id, created_at`, in.TaskID, fid, aid, kind, label, username, enc, fp, preview, sourceRef).Scan(&s.ID, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		existing, err := scanSecret(d.QueryRowContext(ctx, `SELECT `+secretCols+` FROM secrets WHERE task_id=$1 AND value_fp=$2`, in.TaskID, fp))
		if err != nil {
			return nil, false, err
		}
		// 同值去重命中时，如果旧记录还没填账号而本次带了账号，顺手补上，便于和密码对应。
		if existing.Username == "" && username != "" {
			if _, uerr := d.ExecContext(ctx, `UPDATE secrets SET username=$3 WHERE id=$1 AND task_id=$2`, existing.ID, in.TaskID, username); uerr == nil {
				existing.Username = username
			}
		}
		return existing, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return s, true, nil
}

// ListSecrets 列出任务的全部 secret（只含掩码/元信息，无密文无明文）。
func (d *DB) ListSecrets(ctx context.Context, taskID int64) ([]*Secret, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+secretCols+` FROM secrets WHERE task_id=$1 ORDER BY created_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Secret{}
	for rows.Next() {
		s, err := scanSecret(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetSecret 按任务归属取一条 secret 摘要；跨任务/不存在返回 ErrSecretNotFound。
func (d *DB) GetSecret(ctx context.Context, taskID, id int64) (*Secret, error) {
	s, err := scanSecret(d.QueryRowContext(ctx, `SELECT `+secretCols+` FROM secrets WHERE id=$1 AND task_id=$2`, id, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecretNotFound
	}
	return s, err
}

// GetSecretTaskID 返回 secret 所属任务 id（供仅有 secret id 的路由做归属解析）。
func (d *DB) GetSecretTaskID(ctx context.Context, id int64) (int64, error) {
	var taskID int64
	err := d.QueryRowContext(ctx, `SELECT task_id FROM secrets WHERE id=$1`, id).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrSecretNotFound
	}
	return taskID, err
}

// RevealSecret 是明文唯一出口：解密 + 写 secret_reveals 审计记录。
func (d *DB) RevealSecret(ctx context.Context, key []byte, taskID, id int64, actor string) (string, error) {
	var enc []byte
	var label string
	err := d.QueryRowContext(ctx, `SELECT value_enc, label FROM secrets WHERE id=$1 AND task_id=$2`, id, taskID).Scan(&enc, &label)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrSecretNotFound
	}
	if err != nil {
		return "", err
	}
	value, err := DecryptSecret(key, enc)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(actor) == "" {
		actor = "admin"
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO secret_reveals(secret_id, task_id, label, actor, action) VALUES($1,$2,$3,$4,'reveal')`,
		id, taskID, label, actor); err != nil {
		return "", err
	}
	return value, nil
}

// RecordSecretUse 写一条 use_secret 使用审计（action='use'）。detail 必须是脱敏摘要，
// 调用方负责确保不含明文；actor 为空时记为 "worker"。
func (d *DB) RecordSecretUse(ctx context.Context, taskID, id int64, actor, detail string) error {
	if strings.TrimSpace(actor) == "" {
		actor = "worker"
	}
	_, err := d.ExecContext(ctx, `INSERT INTO secret_reveals(secret_id, task_id, label, actor, action, detail)
SELECT id, task_id, label, $2, 'use', $3 FROM secrets WHERE id=$1 AND task_id=$4`,
		id, actor, clipSecretDetail(detail, 500), taskID)
	return err
}

func clipSecretDetail(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// GetSecretValue 在服务端内存中解密取明文（供 use_secret 工具层代发请求，不返回给模型、不写审计）。
func (d *DB) GetSecretValue(ctx context.Context, key []byte, taskID, id int64) (string, *Secret, error) {
	var enc []byte
	var s Secret
	var fid, aid sql.NullInt64
	var last sql.NullTime
	err := d.QueryRowContext(ctx, `SELECT `+secretCols+`, value_enc FROM secrets WHERE id=$1 AND task_id=$2`, id, taskID).
		Scan(&s.ID, &s.TaskID, &fid, &aid, &s.Kind, &s.Label, &s.Username, &s.ValueFP, &s.Preview, &s.SourceRef, &s.VerifyStatus, &last, &s.CreatedAt, &enc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrSecretNotFound
	}
	if err != nil {
		return "", nil, err
	}
	if fid.Valid {
		s.FindingID = fid.Int64
	}
	if aid.Valid {
		s.AssetID = aid.Int64
	}
	if last.Valid {
		t := last.Time
		s.LastUsedAt = &t
	}
	value, err := DecryptSecret(key, enc)
	if err != nil {
		return "", nil, err
	}
	return value, &s, nil
}

// UpdateSecret 只改 label/kind/username/verify_status（不改 value）。
func (d *DB) UpdateSecret(ctx context.Context, taskID, id int64, label, kind, username, verifyStatus *string) (*Secret, error) {
	if verifyStatus != nil {
		switch *verifyStatus {
		case "unused", "used_ok", "used_failed":
		default:
			return nil, fmt.Errorf("无效的 verify_status: %q", *verifyStatus)
		}
	}
	var l, k, u, v any
	if label != nil {
		l = strings.TrimSpace(*label)
	}
	if kind != nil {
		k = strings.TrimSpace(*kind)
	}
	if username != nil {
		u = strings.TrimSpace(*username)
	}
	if verifyStatus != nil {
		v = *verifyStatus
	}
	res, err := d.ExecContext(ctx, `UPDATE secrets SET label=COALESCE($3,label), kind=COALESCE($4,kind), username=COALESCE($5,username), verify_status=COALESCE($6,verify_status)
WHERE id=$1 AND task_id=$2`, id, taskID, l, k, u, v)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrSecretNotFound
	}
	return d.GetSecret(ctx, taskID, id)
}

// DeleteSecret 删除一条 secret。返回是否删除。
// 审计记录独立留存（secret_reveals 不做级联删除，label/task_id 已在写入时快照）。
func (d *DB) DeleteSecret(ctx context.Context, taskID, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM secrets WHERE id=$1 AND task_id=$2`, id, taskID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListSecretReveals 返回本任务全部敏感操作审计（谁、何时、查看还是代发）。
// LEFT JOIN 保证凭据删除后审计仍可列出；label 优先取凭据当前名称，缺失时用审计快照。
func (d *DB) ListSecretReveals(ctx context.Context, taskID int64) ([]SecretReveal, error) {
	rows, err := d.QueryContext(ctx, `SELECT r.id, r.secret_id, COALESCE(s.label, r.label, ''),
 r.action, r.detail, r.actor, (s.id IS NULL), r.at
FROM secret_reveals r LEFT JOIN secrets s ON s.id=r.secret_id
WHERE r.task_id=$1 OR (r.task_id IS NULL AND s.task_id=$1) ORDER BY r.id DESC LIMIT 500`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecretReveal{}
	for rows.Next() {
		var r SecretReveal
		if err := rows.Scan(&r.ID, &r.SecretID, &r.Label, &r.Action, &r.Detail, &r.Actor, &r.SecretDeleted, &r.At); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ClearSecretReveals 显式清理本任务的全部查看/代发明细审计，返回删除条数。
// 仅删除 secret_reveals；凭据本身与其它任务的数据不受影响。
func (d *DB) ClearSecretReveals(ctx context.Context, taskID int64) (int64, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM secret_reveals r
WHERE r.task_id=$1
   OR (r.task_id IS NULL AND EXISTS (SELECT 1 FROM secrets s WHERE s.id=r.secret_id AND s.task_id=$1))`, taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// MarkSecretUsed 记录 use_secret 使用结果（verify_status + last_used_at）。
func (d *DB) MarkSecretUsed(ctx context.Context, taskID, id int64, ok bool) error {
	status := "used_failed"
	if ok {
		status = "used_ok"
	}
	_, err := d.ExecContext(ctx, `UPDATE secrets SET verify_status=$3, last_used_at=now() WHERE id=$1 AND task_id=$2`, id, taskID, status)
	return err
}
