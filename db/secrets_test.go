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
	// 掩码保留前缀/尾 4
	if got := MaskSecretValue("SuperSecret123"); got != "Su****t123" {
		t.Fatalf("mask: %q", got)
	}
	if got := MaskSecretValue("abc"); got != "****" {
		t.Fatalf("short mask: %q", got)
	}
	if got := RedactSecrets("token=SuperSecret123 end", []string{"SuperSecret123"}); strings.Contains(got, "SuperSecret123") || !strings.Contains(got, "Su****t123") {
		t.Fatalf("redact: %q", got)
	}
	// 密钥环境变量解析
	t.Setenv("ARTEX_SECRET_KEY", base64.StdEncoding.EncodeToString(key))
	if got, err := LoadSecretKey(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("load key: %v", err)
	}
	t.Setenv("ARTEX_SECRET_KEY", "")
	if _, err := LoadSecretKey(); !errors.Is(err, ErrSecretKeyMissing) {
		t.Fatalf("missing key should error: %v", err)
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
	sec, created, err := d.CreateSecret(ctx, key, SecretInput{TaskID: tk.ID, Kind: "password", Label: "srmwebapi 口令", Value: value, SourceRef: "config 第 42 行"})
	if err != nil || !created || sec.ID <= 0 {
		t.Fatalf("create secret: %+v %v %v", sec, created, err)
	}
	if sec.Preview == value || strings.Contains(sec.Preview, value) || sec.ValueFP == "" {
		t.Fatalf("preview/fp wrong: %+v", sec)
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
	val, _, err := d.GetSecretValue(ctx, key, tk.ID, sec.ID)
	if err != nil || val != value {
		t.Fatalf("get secret value: %q %v", val, err)
	}
	if err := d.MarkSecretUsed(ctx, tk.ID, sec.ID, true); err != nil {
		t.Fatal(err)
	}
	upd, err := d.UpdateSecret(ctx, tk.ID, sec.ID, nil, nil, nil)
	if err != nil || upd.VerifyStatus != "used_ok" {
		t.Fatalf("verify_status not updated: %+v %v", upd, err)
	}
	newLabel := "新名称"
	if upd, err = d.UpdateSecret(ctx, tk.ID, sec.ID, &newLabel, nil, nil); err != nil || upd.Label != newLabel {
		t.Fatalf("update label: %+v %v", upd, err)
	}
	// 删除并级联 reveals
	ok, err := d.DeleteSecret(ctx, tk.ID, sec.ID)
	if err != nil || !ok {
		t.Fatalf("delete: %v %v", ok, err)
	}
	if reveals, _ := d.ListSecretReveals(ctx, tk.ID); len(reveals) != 0 {
		t.Fatalf("reveals should cascade delete: %+v", reveals)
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
