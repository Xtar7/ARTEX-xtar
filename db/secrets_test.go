package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func testSecretKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSecretCrypto(t *testing.T) {
	key := testSecretKey(t)
	enc, err := EncryptSecret(key, "SuperSecret123")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, []byte("SuperSecret123")) {
		t.Fatal("ciphertext contains plaintext")
	}
	plain, err := DecryptSecret(key, enc)
	if err != nil || plain != "SuperSecret123" {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	// 篡改密文 → GCM 校验失败，不返回脏数据
	tampered := append([]byte{}, enc...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptSecret(key, tampered); !errors.Is(err, ErrSecretDecrypt) {
		t.Fatalf("tampered ciphertext should fail GCM: %v", err)
	}
	// 错误密钥
	other := testSecretKey(t)
	if _, err := DecryptSecret(other, enc); !errors.Is(err, ErrSecretDecrypt) {
		t.Fatalf("wrong key should fail: %v", err)
	}
	// 掩码保留前缀/尾 4；短值全掩码或只露首尾各 1 位，不再暴露大部分字符
	if got := MaskSecretValue("SuperSecret123"); got != "Su****t123" {
		t.Fatalf("mask: %q", got)
	}
	for _, short := range []string{"a", "ab", "abc", "abcd", "12345", "123456", "1234567"} {
		if got := MaskSecretValue(short); got != "****" {
			t.Fatalf("short mask %q: %q", short, got)
		}
	}
	if got := MaskSecretValue("12345678"); got != "1****8" {
		t.Fatalf("8-char mask: %q", got)
	}
	if got := MaskSecretValue("123456789"); got != "1****9" {
		t.Fatalf("9-char mask: %q", got)
	}
	if got := RedactSecrets("token=SuperSecret123 end", []string{"SuperSecret123"}); strings.Contains(got, "SuperSecret123") || !strings.Contains(got, "Su****t123") {
		t.Fatalf("redact: %q", got)
	}
}

func TestExpandSecretRefs(t *testing.T) {
	vals := map[int64]string{7: "p@ssw0rd", 12: "tok-123"}
	text := "Authorization: Bearer secret_ref:#7\nCookie: token=secret_ref:12; unknown=secret_ref:#99"
	got, n := ExpandSecretRefs(text, vals)
	if n != 2 {
		t.Fatalf("expanded count = %d, want 2: %q", n, got)
	}
	if !strings.Contains(got, "Bearer p@ssw0rd") || !strings.Contains(got, "token=tok-123") || !strings.Contains(got, "secret_ref:#99") {
		t.Fatalf("expand result wrong: %q", got)
	}
	if same, n := ExpandSecretRefs("no refs", vals); n != 0 || same != "no refs" {
		t.Fatalf("no-op expand changed text: %q n=%d", same, n)
	}
}

func TestSecretsCRUD(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	key := testSecretKey(t)
	ctx := context.Background()

	tk, err := d.CreateTask("秘密库测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	tk2, err := d.CreateTask("秘密库测试2", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk2.ID)

	const value = "s3cr3t-Passw0rd!"
	sec, created, err := d.CreateSecret(ctx, key, SecretInput{TaskID: tk.ID, Kind: "password", Label: "srmwebapi 口令", Username: "alice@corp.example", Value: value, SourceRef: "config 第 42 行"})
	if err != nil || !created || sec.ID <= 0 {
		t.Fatalf("create secret: %+v %v %v", sec, created, err)
	}
	if sec.Preview == value || strings.Contains(sec.Preview, value) || sec.ValueFP == "" {
		t.Fatalf("preview/fp wrong: %+v", sec)
	}
	if sec.Username != "alice@corp.example" {
		t.Fatalf("username not stored: %+v", sec)
	}
	// 同任务同值重复写入 → 去重（created=false，同一行）
	dup, created, err := d.CreateSecret(ctx, key, SecretInput{TaskID: tk.ID, Kind: "password", Value: value})
	if err != nil || created || dup.ID != sec.ID {
		t.Fatalf("dedupe failed: %+v created=%v err=%v", dup, created, err)
	}
	// 跨任务同值 → 各自一行
	other, created, err := d.CreateSecret(ctx, key, SecretInput{TaskID: tk2.ID, Kind: "password", Value: value})
	if err != nil || !created || other.ID == sec.ID {
		t.Fatalf("cross-task secret should be independent: %+v created=%v err=%v", other, created, err)
	}
	// 列表不含明文
	list, err := d.ListSecrets(ctx, tk.ID)
	if err != nil || len(list) != 1 || list[0].ID != sec.ID {
		t.Fatalf("list: %+v %v", list, err)
	}
	if strings.Contains(list[0].Label+list[0].Preview+list[0].SourceRef, value) {
		t.Fatal("list leaked plaintext")
	}
	if list[0].Username != "alice@corp.example" {
		t.Fatalf("list should expose username in plaintext: %+v", list[0])
	}
	// 跨任务访问 → not found
	if _, err := d.RevealSecret(ctx, key, tk2.ID, sec.ID, "admin"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("cross-task reveal should fail: %v", err)
	}
	// reveal 返回明文并写审计
	got, err := d.RevealSecret(ctx, key, tk.ID, sec.ID, "admin")
	if err != nil || got != value {
		t.Fatalf("reveal: %q %v", got, err)
	}
	reveals, err := d.ListSecretReveals(ctx, tk.ID)
	if err != nil || len(reveals) != 1 || reveals[0].SecretID != sec.ID || reveals[0].Actor != "admin" {
		t.Fatalf("reveals: %+v %v", reveals, err)
	}
	// 工具层取值（不写审计）
	val, secView, err := d.GetSecretValue(ctx, key, tk.ID, sec.ID)
	if err != nil || val != value {
		t.Fatalf("get secret value: %q %v", val, err)
	}
	if secView == nil || secView.Username != "alice@corp.example" {
		t.Fatalf("get secret value should carry username: %+v", secView)
	}
	if err := d.MarkSecretUsed(ctx, tk.ID, sec.ID, true); err != nil {
		t.Fatal(err)
	}
	upd, err := d.UpdateSecret(ctx, tk.ID, sec.ID, nil, nil, nil, nil)
	if err != nil || upd.VerifyStatus != "used_ok" {
		t.Fatalf("verify_status not updated: %+v %v", upd, err)
	}
	newLabel := "新名称"
	if upd, err = d.UpdateSecret(ctx, tk.ID, sec.ID, &newLabel, nil, nil, nil); err != nil || upd.Label != newLabel {
		t.Fatalf("update label: %+v %v", upd, err)
	}
	newUsername := "alice2@corp.example"
	if upd, err = d.UpdateSecret(ctx, tk.ID, sec.ID, nil, nil, &newUsername, nil); err != nil || upd.Username != newUsername {
		t.Fatalf("update username: %+v %v", upd, err)
	}
	// 删除凭据：密文与掩码移除，但审计记录留存（可按任务列出、显示名称快照与已删除标记）
	ok, err := d.DeleteSecret(ctx, tk.ID, sec.ID)
	if err != nil || !ok {
		t.Fatalf("delete: %v %v", ok, err)
	}
	if _, err := d.GetSecret(ctx, tk.ID, sec.ID); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("deleted secret should be gone: %v", err)
	}
	reveals, err = d.ListSecretReveals(ctx, tk.ID)
	if err != nil || len(reveals) != 1 {
		t.Fatalf("reveals should be retained after delete: %+v %v", reveals, err)
	}
	if reveals[0].SecretID != sec.ID || !reveals[0].SecretDeleted || reveals[0].Label == "" {
		t.Fatalf("retained reveal metadata wrong: %+v", reveals[0])
	}
	// 显式清理历史审计：只删审计，不影响凭据
	if n, err := d.ClearSecretReveals(ctx, tk.ID); err != nil || n != 1 {
		t.Fatalf("clear reveals: n=%d err=%v", n, err)
	}
	if reveals, err = d.ListSecretReveals(ctx, tk.ID); err != nil || len(reveals) != 0 {
		t.Fatalf("reveals should be empty after clear: %+v %v", reveals, err)
	}
	// 任务删除：凭据与审计一并清理
	sec2, _, err := d.CreateSecret(ctx, key, SecretInput{TaskID: tk.ID, Kind: "password", Label: "随任务删除", Username: "bob", Value: "another-secret-123"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RevealSecret(ctx, key, tk.ID, sec2.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(tk.ID); err != nil {
		t.Fatal(err)
	}
	var secCount, revCount int
	if err := d.QueryRow(`SELECT count(*) FROM secrets WHERE task_id=$1`, tk.ID).Scan(&secCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM secret_reveals WHERE task_id=$1`, tk.ID).Scan(&revCount); err != nil {
		t.Fatal(err)
	}
	if secCount != 0 || revCount != 0 {
		t.Fatalf("task deletion should remove secrets and reveals: secrets=%d reveals=%d", secCount, revCount)
	}
}

// TestRotateSecretKeyAtomic 验证轮换与 settings.secret_key 更新在同一事务：
// 旧密钥解不开时整体回滚，settings 保持原值。
func TestRotateSecretKeyAtomic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	oldSetting, hadOld, _ := d.GetSetting(SecretKeySettingKey)
	defer func() {
		if hadOld {
			_ = d.SetSetting(SecretKeySettingKey, oldSetting)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SecretKeySettingKey)
		}
	}()
	key1, key2, wrong := testSecretKey(t), testSecretKey(t), testSecretKey(t)
	raw1 := base64.StdEncoding.EncodeToString(key1)
	raw2 := base64.StdEncoding.EncodeToString(key2)
	if err := d.SetSetting(SecretKeySettingKey, raw1); err != nil {
		t.Fatal(err)
	}
	tk, err := d.CreateTask("轮换原子性测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	sec, _, err := d.CreateSecret(ctx, key1, SecretInput{TaskID: tk.ID, Kind: "password", Value: "Atomic-Rotate-1"})
	if err != nil {
		t.Fatal(err)
	}
	// 旧密钥错误：必须报错且 settings 不被改写
	if _, err := d.RotateSecretKey(ctx, wrong, key2, raw2); err == nil {
		t.Fatal("rotate with wrong old key should fail")
	}
	if got, _, _ := d.ResolveSecretKey(); !bytes.Equal(got, key1) {
		t.Fatal("settings.secret_key changed despite failed rotation")
	}
	if got, _, err := d.GetSecretValue(ctx, key1, tk.ID, sec.ID); err != nil || got != "Atomic-Rotate-1" {
		t.Fatalf("secret should still decrypt with old key: %q %v", got, err)
	}
	// 正常轮换：settings 同步更新，新密钥可解密
	n, err := d.RotateSecretKey(ctx, key1, key2, raw2)
	if err != nil || n < 1 {
		t.Fatalf("rotate: n=%d err=%v", n, err)
	}
	if got, _, _ := d.ResolveSecretKey(); !bytes.Equal(got, key2) {
		t.Fatal("settings.secret_key not updated with rotation")
	}
	if got, _, err := d.GetSecretValue(ctx, key2, tk.ID, sec.ID); err != nil || got != "Atomic-Rotate-1" {
		t.Fatalf("secret should decrypt with new key: %q %v", got, err)
	}
}

func TestParseSecretKey(t *testing.T) {
	key := testSecretKey(t)
	// 标准 base64 / 无填充 base64 / hex 都接受
	for _, raw := range []string{
		base64.StdEncoding.EncodeToString(key),
		base64.RawStdEncoding.EncodeToString(key),
		hex.EncodeToString(key),
	} {
		got, err := ParseSecretKey(raw)
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("parse %q: %v", raw, err)
		}
	}
	for _, raw := range []string{"", "   ", "short", strings.Repeat("z", 64), "not-base64!!!"} {
		if _, err := ParseSecretKey(raw); err == nil {
			t.Fatalf("parse %q should fail", raw)
		}
	}
}
