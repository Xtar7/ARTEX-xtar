package db

import (
	"context"
	"strconv"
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

func TestCleanFindingURL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"GET https://api.example.com/v5/user/pwd/findByEmail", "https://api.example.com/v5/user/pwd/findByEmail"},
		{"POST /v5/user/pwd/findByEmail", "/v5/user/pwd/findByEmail"},
		{"  get   https://a.example.com/x  ", "https://a.example.com/x"},
		{"PATCH:https://a.example.com/x", "https://a.example.com/x"},
		{"DELETE /api/items/1", "/api/items/1"},
		{"`https://a.example.com/x`", "https://a.example.com/x"},
		{"https://a.example.com/x", "https://a.example.com/x"},
		{"/v5/user/pwd/findByEmail", "/v5/user/pwd/findByEmail"},
		{"GET", "GET"},
		{"", ""},
	}
	for _, c := range cases {
		if got := CleanFindingURL(c.in); got != c.want {
			t.Fatalf("CleanFindingURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// 带方法前缀的完整 URL 也应能取到 host。
	if h := extractHostFromEndpoint("GET https://api.example.com/v5/x"); h != "api.example.com" {
		t.Fatalf("extractHostFromEndpoint: got %q", h)
	}
}

func TestNormalizeFindingURL(t *testing.T) {
	cases := []struct{ raw, base, want string }{
		// 完整 URL 原样保留（含去方法前缀）
		{"GET https://api.example.com/v5/x?a=1", "", "https://api.example.com/v5/x?a=1"},
		{"https://api.example.com/v5/x#frag", "http://other.example.com", "https://api.example.com/v5/x"},
		// 协议相对
		{"//cdn.example.com/a.js", "", "https://cdn.example.com/a.js"},
		{"//cdn.example.com/a.js", "http://site.example.com", "http://cdn.example.com/a.js"},
		// host/path 补 scheme
		{"api.example.com/v5/x", "", "https://api.example.com/v5/x"},
		{"10.0.0.1:8080/api", "", "https://10.0.0.1:8080/api"},
		{"localhost:3000/a", "", "https://localhost:3000/a"},
		// 纯路径用 base 补全：base 为 host / 完整 URL
		{"/v5/user/pwd/findByEmail", "api.example.com", "https://api.example.com/v5/user/pwd/findByEmail"},
		{"POST /v5/user/pwd/findByEmail", "https://api.example.com/base/path", "https://api.example.com/v5/user/pwd/findByEmail"},
		{"/v5/x", "http://10.0.0.1:8080", "http://10.0.0.1:8080/v5/x"},
		// 无 base 时保留路径，不编造
		{"/v5/x", "", "/v5/x"},
		{"GET /v5/x", "", "/v5/x"},
		// 无前导斜杠的相对路径
		{"v5/user/pwd", "api.example.com", "https://api.example.com/v5/user/pwd"},
		{"v5/user/pwd", "", "v5/user/pwd"},
		// 尾部标点清理
		{"/v5/x。", "api.example.com", "https://api.example.com/v5/x"},
		{"", "api.example.com", ""},
	}
	for _, c := range cases {
		if got := NormalizeFindingURL(c.raw, c.base); got != c.want {
			t.Fatalf("NormalizeFindingURL(%q, %q) = %q, want %q", c.raw, c.base, got, c.want)
		}
	}
}

func TestFindingURLCompletion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	tk, err := d.CreateTask("URL 补全测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	ctx := context.Background()

	// 关联资产作为补全基准
	assetID, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{URL: "https://api.example.com/v5/seed", Method: "GET", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	// 主实例：endpoint 只给相对路径 → 用关联资产 url 的 origin 补全
	rec, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "high", Summary: "s", Evidence: "poc",
		AssetIDs: []int64{assetID}, Endpoint: "POST /v5/attachment/1/download",
	})
	if err != nil {
		t.Fatal(err)
	}
	var ep, host string
	if err := d.QueryRow(`SELECT endpoint, host FROM finding_instances WHERE finding_id=$1 ORDER BY id LIMIT 1`, rec.FindingID).Scan(&ep, &host); err != nil {
		t.Fatal(err)
	}
	if ep != "https://api.example.com/v5/attachment/1/download" || host != "api.example.com" {
		t.Fatalf("primary instance not completed: endpoint=%q host=%q", ep, host)
	}
	// 追加实例：给 host → 补全并回填 host
	inst, err := d.AppendFindingInstance(ctx, tk.ID, rec.FindingID, "api-passport-sg.example.com", "POST /v5/attachment/2/download", "", 0, "sg")
	if err != nil {
		t.Fatal(err)
	}
	if inst.Endpoint != "https://api-passport-sg.example.com/v5/attachment/2/download" || inst.Host != "api-passport-sg.example.com" {
		t.Fatalf("appended instance not completed: %+v", inst)
	}
	// 历史数据：库里仍是带方法前缀的相对路径 + host → 读取时补全
	if _, err := d.Exec(`UPDATE finding_instances SET endpoint='GET /v5/legacy', host='legacy.example.com' WHERE id=$1`, inst.ID); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListFindingInstances(ctx, rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, it := range list {
		if it.ID == inst.ID {
			found = true
			if it.Endpoint != "https://legacy.example.com/v5/legacy" {
				t.Fatalf("legacy instance endpoint not completed: %q", it.Endpoint)
			}
		}
	}
	if !found {
		t.Fatal("appended instance missing from list")
	}
	// 详情/导出读取：主实例 endpoint 已补全
	f, err := d.GetFinding(rec.FindingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	if f.Endpoint != "https://api.example.com/v5/attachment/1/download" {
		t.Fatalf("GetFinding endpoint not completed: %q", f.Endpoint)
	}
	exported, err := d.ListFindingsForExport(FindingFilter{TaskID: strconv.FormatInt(tk.ID, 10)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ef := range exported {
		if ef.ID == rec.FindingID && ef.Endpoint != "https://api.example.com/v5/attachment/1/download" {
			t.Fatalf("export endpoint not completed: %q", ef.Endpoint)
		}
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
		Summary: "attachment idor", Evidence: "poc", Worker: "w", AssetIDs: []int64{22},
		RootCause: "idor-attachment", Endpoint: "GET https://api-passport-us.example.com/v5/user/pwd/findByEmail", Param: "id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Duplicate || first.FindingID <= 0 || first.RootCauseSig == "" {
		t.Fatalf("first record should create finding: %+v", first)
	}
	// 同签名第二次（不同区域 host）→ duplicate、不新增 finding、实例 +1，且新资产并入已有 finding
	second, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Name: "附件越权(欧区)", Severity: "high",
		Summary: "attachment idor eu", Evidence: "poc2", Worker: "w", AssetIDs: []int64{11},
		RootCause: "idor-attachment", Endpoint: "GET https://api-passport-eu.example.com/v5/user/pwd/findByEmail", Param: "id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !second.Duplicate || second.FindingID != first.FindingID || second.ExistingFindingID != first.FindingID || second.InstanceID <= 0 {
		t.Fatalf("second record should be duplicate: %+v", second)
	}
	if f, err := d.GetFinding(first.FindingID); err != nil {
		t.Fatal(err)
	} else {
		got := map[int64]bool{}
		for _, a := range f.AssetIDs {
			got[a] = true
		}
		if !got[22] || !got[11] {
			t.Fatalf("duplicate report should merge new assets into existing finding: %v", f.AssetIDs)
		}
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
	if inst.Endpoint != "/v5/user/pwd/findByEmail" {
		t.Fatalf("instance endpoint should strip HTTP method, got %q", inst.Endpoint)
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

// TestFindingMergeSplit 验证合并可回溯：拆分后实例迁回、合并记录实例移除、目标资产还原；
// 并拒绝重复合并与链式合并。
func TestFindingMergeSplit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	tk, err := d.CreateTask("合并拆分测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	ctx := context.Background()

	mk := func(endpoint string, assets []int64, rc string) *RecordedFinding {
		t.Helper()
		out, err := es.RecordFinding(ctx, RecordFindingInput{
			TaskID: tk.ID, VulnClass: "IDOR", Name: "合并测试", Severity: "high",
			Summary: "merge test", Evidence: "poc", Worker: "w", AssetIDs: assets,
			RootCause: rc, Endpoint: endpoint, ForceNew: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	f1 := mk("GET https://a.example.com/v5/alpha", []int64{101}, "rc-alpha")
	f2 := mk("GET https://b.example.com/v5/beta", []int64{202}, "rc-beta")
	f3 := mk("GET https://c.example.com/v5/gamma", []int64{303}, "rc-gamma")
	// f2 额外一条实例（带资产 202）
	if _, err := d.AppendFindingInstance(ctx, tk.ID, f2.FindingID, "b.example.com", "GET /v5/beta", "id", 202, "extra"); err != nil {
		t.Fatal(err)
	}

	// 合并 f2 -> f1
	target, err := d.MergeFinding(ctx, f2.FindingID, f1.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	hasAsset := func(f *DBFinding, id int64) bool {
		for _, a := range f.AssetIDs {
			if a == id {
				return true
			}
		}
		return false
	}
	if !hasAsset(target, 101) || !hasAsset(target, 202) {
		t.Fatalf("merged target assets: %v", target.AssetIDs)
	}
	intoInsts, err := d.ListFindingInstances(ctx, f1.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	// f1 原生 1 + f2 的 2 条 + 合并记录 1 = 4
	if len(intoInsts) != 4 {
		t.Fatalf("target instances after merge: want 4, got %d", len(intoInsts))
	}
	// 已合并的 child 不能再次合并
	if _, err := d.MergeFinding(ctx, f2.FindingID, f3.FindingID); err == nil {
		t.Fatal("merging an already-merged finding should fail")
	}
	// 不能把含已合并子项的 finding 作为 child 再合并（拒绝链式合并）
	if _, err := d.MergeFinding(ctx, f1.FindingID, f3.FindingID); err == nil {
		t.Fatal("chained merge should be rejected")
	}
	// 不能合并到已合并的 finding
	if _, err := d.MergeFinding(ctx, f3.FindingID, f2.FindingID); err == nil {
		t.Fatal("merging into a merged finding should fail")
	}

	// 拆分 f2：实例迁回、目标上的合并记录实例移除、目标资产还原
	restored, err := d.SplitFinding(ctx, f2.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.DupState != "" || restored.DupOf != nil {
		t.Fatalf("split flags not cleared: %+v", restored)
	}
	childInsts, err := d.ListFindingInstances(ctx, f2.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(childInsts) != 2 {
		t.Fatalf("child instances after split: want 2, got %d", len(childInsts))
	}
	intoInsts, err = d.ListFindingInstances(ctx, f1.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(intoInsts) != 1 {
		t.Fatalf("target instances after split: want 1, got %d", len(intoInsts))
	}
	f1After, err := d.GetFinding(f1.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(f1After.AssetIDs) != 1 || f1After.AssetIDs[0] != 101 {
		t.Fatalf("target assets not restored: %v", f1After.AssetIDs)
	}
	f2After, err := d.GetFinding(f2.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(f2After.AssetIDs) != 1 || f2After.AssetIDs[0] != 202 {
		t.Fatalf("child assets changed unexpectedly: %v", f2After.AssetIDs)
	}
	// 拆分后可重新合并
	if _, err := d.MergeFinding(ctx, f2.FindingID, f1.FindingID); err != nil {
		t.Fatalf("re-merge after split should work: %v", err)
	}
}
