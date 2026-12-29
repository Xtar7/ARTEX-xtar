package db

import (
	"context"
	"testing"
)

func TestNormalizeFindingSig(t *testing.T) {
	base := RecordFindingInput{
		VulnClass: "IDOR", RootCause: "idor-attachment", Param: "id",
		Endpoint: "GET https://api-passport-us.example.com/p/v5/user/pwd/findByEmail?x=1",
	}
	sig, norm := NormalizeFindingSig(base)
	if sig == "" || norm != "/v5/user/pwd/findbyemail" {
		t.Fatalf("unexpected sig/norm: %q %q", sig, norm)
	}
	// 区域不同（host 不同 + /v5 前缀）→ 归一后同指纹
	for _, ep := range []string{
		"GET https://api-passport-eu.example.com/v5/user/pwd/findByEmail",
		"/eu/v5/user/pwd/findByEmail",
		"POST /p/v5/user/pwd/findByEmail",
	} {
		in := base
		in.Endpoint = ep
		if s, n := NormalizeFindingSig(in); s != sig || n != norm {
			t.Fatalf("endpoint %q: want (%s,%s), got (%s,%s)", ep, sig, norm, s, n)
		}
	}
	// 路径参数归一化为 {id}
	in := base
	in.Endpoint = "/v5/attachment/123456/download"
	_, n := NormalizeFindingSig(in)
	if n != "/v5/attachment/{id}/download" {
		t.Fatalf("path param normalization: got %q", n)
	}
	in.Endpoint = "/v5/attachment/550e8400-e29b-41d4-a716-446655440000/download"
	if _, n2 := NormalizeFindingSig(in); n2 != n {
		t.Fatalf("uuid normalization: got %q want %q", n2, n)
	}
	// 不同 vulnclass 同接口 → 不同签名
	other := base
	other.VulnClass = "XSS"
	if s, _ := NormalizeFindingSig(other); s == sig {
		t.Fatal("different vulnclass must produce different sig")
	}
	// 无路由 → 空签名（旧调用不参与查重）
	legacy := RecordFindingInput{VulnClass: "TCP", Summary: "port open", Evidence: "command output proves it"}
	if s, n := NormalizeFindingSig(legacy); s != "" || n != "" {
		t.Fatalf("legacy input should have empty sig, got %q %q", s, n)
	}
	// 从 evidence 提取路由
	fromEvidence := RecordFindingInput{VulnClass: "IDOR", RootCause: "idor-attachment", Param: "id",
		Evidence: "curl 'https://api-passport-us.example.com/v5/user/pwd/findByEmail' -d a=1"}
	if s, n := NormalizeFindingSig(fromEvidence); s != sig || n != norm {
		t.Fatalf("evidence route extraction: got %q %q", s, n)
	}
}

func TestRecordFindingDedupe(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("查重测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	ctx := context.Background()

	first, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Name: "附件越权", Severity: "high",
		Summary: "attachment idor", Evidence: "poc", Worker: "w",
		RootCause: "idor-attachment", Endpoint: "GET https://api-passport-us.example.com/v5/user/pwd/findByEmail", Param: "id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Duplicate || first.FindingID <= 0 || first.RootCauseSig == "" {
		t.Fatalf("first record should create finding: %+v", first)
	}
	// 同签名第二次（不同区域 host）→ duplicate、不新增 finding、实例 +1
	second, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Name: "附件越权(欧区)", Severity: "high",
		Summary: "attachment idor eu", Evidence: "poc2", Worker: "w",
		RootCause: "idor-attachment", Endpoint: "GET https://api-passport-eu.example.com/v5/user/pwd/findByEmail", Param: "id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !second.Duplicate || second.FindingID != first.FindingID || second.ExistingFindingID != first.FindingID || second.InstanceID <= 0 {
		t.Fatalf("second record should be duplicate: %+v", second)
	}
	instances, err := d.ListFindingInstances(ctx, first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(instances) != 2 {
		t.Fatalf("instances: want 2, got %d", len(instances))
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND root_cause_sig=$2`, tk.ID, first.RootCauseSig).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("findings rows for sig: want 1, got %d", count)
	}
	// 不同 vulnclass 同接口 → 独立 finding
	other, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, VulnClass: "XSS", Severity: "medium", Summary: "xss", Evidence: "poc",
		Endpoint: "GET https://api-passport-us.example.com/v5/user/pwd/findByEmail",
	})
	if err != nil {
		t.Fatal(err)
	}
	if other.Duplicate || other.FindingID == first.FindingID {
		t.Fatalf("different vulnclass should create independent finding: %+v", other)
	}
	// force_new → 新建
	forced, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "high", Summary: "forced", Evidence: "poc",
		RootCause: "idor-attachment", Endpoint: "GET https://api-passport-us.example.com/v5/user/pwd/findByEmail", Param: "id",
		ForceNew: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if forced.Duplicate || forced.FindingID == first.FindingID {
		t.Fatalf("force_new should create new finding: %+v", forced)
	}
	// 旧调用（无路由）→ 行为与今天一致，不查重
	l1, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: tk.ID, VulnClass: "TCP", Severity: "low", Summary: "a", Evidence: "cmd"})
	if err != nil {
		t.Fatal(err)
	}
	l2, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: tk.ID, VulnClass: "TCP", Severity: "low", Summary: "b", Evidence: "cmd"})
	if err != nil {
		t.Fatal(err)
	}
	if l1.Duplicate || l2.Duplicate || l1.FindingID == l2.FindingID {
		t.Fatalf("legacy calls must not dedupe: %+v %+v", l1, l2)
	}
	// 追加实例（同任务校验）
	inst, err := d.AppendFindingInstance(ctx, tk.ID, first.FindingID, "api-passport-sg.example.com", "GET /v5/user/pwd/findByEmail", "id", 0, "sg 区")
	if err != nil {
		t.Fatal(err)
	}
	if inst.ID <= 0 {
		t.Fatalf("append instance failed: %+v", inst)
	}
	otherTask, err := d.CreateTask("其他任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(otherTask.ID)
	if _, err := d.AppendFindingInstance(ctx, otherTask.ID, first.FindingID, "", "", "", 0, "cross"); err == nil {
		t.Fatal("cross-task append instance should fail")
	}
}
