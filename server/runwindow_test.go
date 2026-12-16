package server

import (
	"encoding/json"
	"testing"
	"time"
)

func mustRunWindow(t *testing.T, raw string) *RunWindow {
	t.Helper()
	w, err := ParseRunWindow(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("ParseRunWindow(%s) 失败: %v", raw, err)
	}
	if w == nil {
		t.Fatalf("ParseRunWindow(%s) 返回 nil", raw)
	}
	return w
}

func atLocal(t *testing.T, value string) time.Time {
	t.Helper()
	// 与被测逻辑同源（AppLocation），否则在非 +08:00 的机器上跑测试会平白差几个小时。
	parsed, err := time.ParseInLocation("2006-01-02 15:04", value, AppLocation())
	if err != nil {
		t.Fatalf("解析时间 %s 失败: %v", value, err)
	}
	return parsed
}

// 2026-12-07 是周一，以下用例都以它为基准。
func TestRunWindowDailyWeekday(t *testing.T) {
	w := mustRunWindow(t, `{"mode":"daily","days":[1,2,3,4,5],"start":"09:00","end":"18:00"}`)
	cases := []struct {
		at   string
		want bool
	}{
		{"2026-12-07 08:59", false}, // 周一，未开始
		{"2026-12-07 09:00", true},  // 左闭
		{"2026-12-07 17:59", true},
		{"2026-12-07 18:00", false}, // 右开
		{"2026-12-12 10:00", false}, // 周六不在 days 里
	}
	for _, c := range cases {
		if got := w.ActiveAt(atLocal(t, c.at)); got != c.want {
			t.Errorf("ActiveAt(%s) = %v, want %v", c.at, got, c.want)
		}
	}
}

func TestRunWindowDailyCrossMidnight(t *testing.T) {
	w := mustRunWindow(t, `{"mode":"daily","days":[1],"start":"22:00","end":"02:00"}`)
	cases := []struct {
		at   string
		want bool
	}{
		{"2026-12-07 23:30", true},  // 周一当晚
		{"2026-12-08 01:00", true},  // 周二凌晨，属于周一那次窗口
		{"2026-12-08 02:00", false}, // 右开
		{"2026-12-08 23:00", false}, // 周二不在 days 里
		{"2026-12-07 21:59", false},
	}
	for _, c := range cases {
		if got := w.ActiveAt(atLocal(t, c.at)); got != c.want {
			t.Errorf("ActiveAt(%s) = %v, want %v", c.at, got, c.want)
		}
	}
}

func TestRunWindowDailyDateBounds(t *testing.T) {
	w := mustRunWindow(t, `{"mode":"daily","days":[0,1,2,3,4,5,6],"start":"16:00","end":"20:00","from_date":"2026-12-07","to_date":"2026-12-09"}`)
	cases := []struct {
		at   string
		want bool
	}{
		{"2026-12-06 17:00", false}, // 早于生效日
		{"2026-12-07 17:00", true},
		{"2026-12-09 17:00", true},  // 截止日当天仍有效
		{"2026-12-10 17:00", false}, // 超过截止日
	}
	for _, c := range cases {
		if got := w.ActiveAt(atLocal(t, c.at)); got != c.want {
			t.Errorf("ActiveAt(%s) = %v, want %v", c.at, got, c.want)
		}
	}
}

func TestRunWindowRange(t *testing.T) {
	w := mustRunWindow(t, `{"mode":"range","start_at":"2026-12-07T16:00:00+08:00","end_at":"2026-12-09T14:00:00+08:00"}`)
	cases := []struct {
		at   string
		want bool
	}{
		{"2026-12-07 15:59", false},
		{"2026-12-07 16:00", true},
		{"2026-12-08 12:00", true},
		{"2026-12-09 13:59", true},
		{"2026-12-09 14:00", false},
	}
	for _, c := range cases {
		if got := w.ActiveAt(atLocal(t, c.at)); got != c.want {
			t.Errorf("ActiveAt(%s) = %v, want %v", c.at, got, c.want)
		}
	}
}

func TestRunWindowNextOpen(t *testing.T) {
	daily := mustRunWindow(t, `{"mode":"daily","days":[1,2,3,4,5],"start":"09:00","end":"18:00"}`)
	next, ok := daily.NextOpen(atLocal(t, "2026-12-07 19:00"))
	if !ok {
		t.Fatal("工作日时段应有下一次开始")
	}
	if want := atLocal(t, "2026-12-08 09:00"); !next.Equal(want) {
		t.Errorf("NextOpen = %v, want %v", next, want)
	}

	// 周五下班后应跳到下周一。
	next, ok = daily.NextOpen(atLocal(t, "2026-12-11 19:00"))
	if !ok || !next.Equal(atLocal(t, "2026-12-14 09:00")) {
		t.Errorf("跨周 NextOpen = %v (ok=%v), want 2026-12-14 09:00", next, ok)
	}

	rng := mustRunWindow(t, `{"mode":"range","start_at":"2026-12-07T16:00:00+08:00","end_at":"2026-12-09T14:00:00+08:00"}`)
	if next, ok := rng.NextOpen(atLocal(t, "2026-12-07 10:00")); !ok || !next.Equal(atLocal(t, "2026-12-07 16:00")) {
		t.Errorf("range 未开始 NextOpen = %v (ok=%v)", next, ok)
	}
	if _, ok := rng.NextOpen(atLocal(t, "2026-12-09 15:00")); ok {
		t.Error("range 结束后不应再有下一次开始")
	}
}

func TestRunWindowValidation(t *testing.T) {
	bad := []string{
		`{"mode":"daily","days":[],"start":"09:00","end":"18:00"}`,                                                  // 没选星期
		`{"mode":"daily","days":[1],"start":"09:00","end":"09:00"}`,                                                 // 起止相同
		`{"mode":"daily","days":[1],"start":"25:00","end":"18:00"}`,                                                 // 小时越界
		`{"mode":"daily","days":[7],"start":"09:00","end":"18:00"}`,                                                 // 星期越界
		`{"mode":"daily","days":[1],"start":"09:00","end":"18:00","from_date":"2026-12-10","to_date":"2026-12-01"}`, // 截止早于起始
		`{"mode":"range","start_at":"2026-12-09T14:00:00+08:00","end_at":"2026-12-07T16:00:00+08:00"}`,              // 结束早于开始
		`{"mode":"range","start_at":"2026-12-07T16:00:00+08:00","end_at":"2026-12-07T16:00:00+08:00"}`,              // 起止相同
		`{"mode":"weird"}`, // 未知模式
	}
	for _, raw := range bad {
		if _, err := ParseRunWindow(json.RawMessage(raw)); err == nil {
			t.Errorf("ParseRunWindow(%s) 应报错", raw)
		}
	}

	if w, err := ParseRunWindow(nil); err != nil || w != nil {
		t.Errorf("空时段应返回 (nil, nil)，实际 (%v, %v)", w, err)
	}
}

// 没有时段配置时任务应始终视为可运行，避免把「未配置」误判成「永不运行」。
func TestRunWindowNilAlwaysActive(t *testing.T) {
	var w *RunWindow
	if !w.ActiveAt(time.Now()) {
		t.Error("nil 时段应恒为可运行")
	}
}

// schedule_mode 只是前端呈现提示：必须能随配置往返，且不能影响调度判定。
func TestRunWindowScheduleModeRoundTrip(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{`{"mode":"daily","schedule_mode":"weekly","days":[1],"start":"09:00","end":"18:00"}`, scheduleModeWeekly},
		{`{"mode":"range","schedule_mode":"once","start_at":"2026-12-07T16:00:00+08:00","end_at":"2026-12-07T20:00:00+08:00"}`, scheduleModeOnce},
		{`{"mode":"range","schedule_mode":"interval","start_at":"2026-12-07T08:00:00+08:00","end_at":"2026-12-09T14:00:00+08:00"}`, scheduleModeInterval},
		{`{"mode":"range","start_at":"2026-12-07T08:00:00+08:00","end_at":"2026-12-09T14:00:00+08:00"}`, scheduleModeInterval},
		{`{"mode":"daily","schedule_mode":"nonsense","days":[1],"start":"09:00","end":"18:00"}`, scheduleModeWeekly},
	}
	for _, tc := range cases {
		w := mustRunWindow(t, tc.raw)
		if w.ScheduleMode != tc.want {
			t.Errorf("ParseRunWindow(%s).ScheduleMode = %q, want %q", tc.raw, w.ScheduleMode, tc.want)
		}
		raw, err := json.Marshal(w)
		if err != nil {
			t.Fatalf("序列化失败: %v", err)
		}
		again := mustRunWindow(t, string(raw))
		if again.ScheduleMode != tc.want {
			t.Errorf("往返后 ScheduleMode = %q, want %q", again.ScheduleMode, tc.want)
		}
	}
}

// 保存执行计划时只有「时段内 + 任务确实在跑」才算开新一轮执行（才会重开失败意图）。
// 暂停/排队/终态/引擎暂停/时段外都必须放过，避免把不该跑的任务拉起来。
func TestScheduledCycleStartable(t *testing.T) {
	now := atLocal(t, "2026-12-07 10:00") // 周一 10:00
	open := mustRunWindow(t, `{"mode":"daily","days":[1,2,3,4,5],"start":"09:00","end":"18:00"}`)
	closed := mustRunWindow(t, `{"mode":"daily","days":[1,2,3,4,5],"start":"20:00","end":"22:00"}`)

	cases := []struct {
		name         string
		lifecycle    taskLifecycleState
		enginePaused bool
		want         bool
	}{
		{"running in window", taskLifecycleState{Status: "running", RunWindow: open}, false, true},
		{"created in window", taskLifecycleState{Status: "created", RunWindow: open}, false, true},
		{"window closed", taskLifecycleState{Status: "running", RunWindow: closed}, false, false},
		{"no window", taskLifecycleState{Status: "running"}, false, false},
		{"paused", taskLifecycleState{Status: "paused", Paused: true, RunWindow: open}, false, false},
		{"queued", taskLifecycleState{Status: "running", Queued: true, RunWindow: open}, false, false},
		{"done", taskLifecycleState{Status: "done", RunWindow: open}, false, false},
		{"failed", taskLifecycleState{Status: "failed", RunWindow: open}, false, false},
		{"engine paused", taskLifecycleState{Status: "running", RunWindow: open}, true, false},
	}
	for _, tc := range cases {
		if got := scheduledCycleStartable(tc.lifecycle, now, tc.enginePaused); got != tc.want {
			t.Errorf("%s: scheduledCycleStartable=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// 建任务时用它决定「立刻开跑」还是「等到点」：没配时段恒可跑，时段内可跑，时段外不可跑。
func TestWindowAllowsRunNow(t *testing.T) {
	if !windowAllowsRunNow(&Task{}) {
		t.Error("没配时段应恒为可运行")
	}
	now := time.Now()
	active := &RunWindow{Mode: runWindowModeRange,
		StartAt: now.Add(-time.Hour).Format(time.RFC3339),
		EndAt:   now.Add(time.Hour).Format(time.RFC3339)}
	if err := active.normalize(); err != nil {
		t.Fatalf("构造时段内窗口失败: %v", err)
	}
	closed := &RunWindow{Mode: runWindowModeRange,
		StartAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
		EndAt:   now.Add(-time.Hour).Format(time.RFC3339)}
	if err := closed.normalize(); err != nil {
		t.Fatalf("构造时段外窗口失败: %v", err)
	}
	if !windowAllowsRunNow(&Task{RunWindow: active}) {
		t.Error("时段内应允许立刻运行")
	}
	if windowAllowsRunNow(&Task{RunWindow: closed}) {
		t.Error("时段外不应允许运行")
	}
}

func atZone(t *testing.T, value, zone string) time.Time {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatalf("加载时区 %s 失败: %v", zone, err)
	}
	parsed, err := time.ParseInLocation("2006-01-02 15:04", value, loc)
	if err != nil {
		t.Fatalf("解析时间 %s (%s) 失败: %v", value, zone, err)
	}
	return parsed
}

// 每个任务可单独指定时区；同一墙钟串在不同时区对应的绝对时刻不同。
func TestRunWindowPerTaskTimeZone(t *testing.T) {
	const allDays = `[0,1,2,3,4,5,6]`
	shanghai := mustRunWindow(t, `{"mode":"daily","days":`+allDays+`,"start":"09:00","end":"18:00","time_zone":"Asia/Shanghai"}`)
	if shanghai.TimeZone != "Asia/Shanghai" {
		t.Fatalf("time_zone 未保留: %q", shanghai.TimeZone)
	}
	raw, err := json.Marshal(shanghai)
	if err != nil {
		t.Fatalf("序列化带时区的窗口失败: %v", err)
	}
	again := mustRunWindow(t, string(raw))
	if again.TimeZone != "Asia/Shanghai" {
		t.Errorf("往返后 time_zone = %q, want Asia/Shanghai", again.TimeZone)
	}
	if !shanghai.ActiveAt(atZone(t, "2026-12-07 09:00", "Asia/Shanghai")) {
		t.Error("上海时区 09:00 应在窗口内")
	}
	if shanghai.ActiveAt(atZone(t, "2026-12-07 08:59", "Asia/Shanghai")) {
		t.Error("上海时区 08:59 不应在窗口内")
	}
	if !shanghai.ActiveAt(time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC)) {
		t.Error("上海 09:00 对应 UTC 01:00，应在窗口内")
	}
	if shanghai.ActiveAt(time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)) {
		t.Error("上海 20:00 对应 UTC 12:00，不应在窗口内")
	}

	utc := mustRunWindow(t, `{"mode":"daily","days":`+allDays+`,"start":"09:00","end":"18:00","time_zone":"UTC"}`)
	if !utc.ActiveAt(time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)) {
		t.Error("UTC 窗口 09:00 应在窗口内")
	}
	if utc.ActiveAt(time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC)) {
		t.Error("UTC 窗口不应在上海 09:00 时激活")
	}
}

func TestRunWindowRangeTimeZone(t *testing.T) {
	w := mustRunWindow(t, `{"mode":"range","start_at":"2026-12-20T09:00","end_at":"2026-12-20T12:00","time_zone":"America/New_York"}`)
	// 2026-12-20 纽约仍为 EST（UTC-5）。
	startUTC := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	if !w.startAt.Equal(startUTC) {
		t.Errorf("startAt = %v, want %v", w.startAt, startUTC)
	}
	if !w.ActiveAt(startUTC.Add(30 * time.Minute)) {
		t.Error("纽约 10:30 应在窗口内")
	}
	if w.ActiveAt(startUTC.Add(-time.Minute)) {
		t.Error("纽约 08:59 不应在窗口内")
	}
}

func TestRunWindowInvalidTimeZone(t *testing.T) {
	raw := `{"mode":"daily","days":[1],"start":"09:00","end":"18:00","time_zone":"Mars/Olympus"}`
	if _, err := ParseRunWindow(json.RawMessage(raw)); err == nil {
		t.Error("无效 IANA 时区应报错")
	}
}

// 老任务没有 time_zone 时继续沿用全局 AppLocation，避免升级后时段整体平移。
func TestRunWindowLegacyUsesAppLocation(t *testing.T) {
	w := mustRunWindow(t, `{"mode":"daily","days":[1],"start":"09:00","end":"18:00"}`)
	if w.TimeZone != "" {
		t.Errorf("老窗口 time_zone 应为空，实际 %q", w.TimeZone)
	}
	if w.windowLocation() != AppLocation() {
		t.Error("老窗口应按全局 AppLocation 解释")
	}
}
