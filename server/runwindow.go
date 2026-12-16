package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Xtar7/ARTEX-xtar/agent"
	"github.com/Xtar7/ARTEX-xtar/db"
)

// 运行时段（Run Window）：让任务只在指定时段内跑。
//
// 两种模式：
//   - daily：每天（或每周指定几天）的固定钟点区间，允许跨午夜（22:00 → 02:00）。
//     例：「每天 16:00–20:00」「工作日 09:00–18:00」「本周内每天 16:00–20:00」（配合 from/to）。
//   - range：一段绝对时间，可跨日期。
//     例：「周一 08:00 → 周三 14:00」。
//
// 时间按「本任务时区」解释：显式 time_zone 优先；老任务没有该字段时沿用
// 服务端全局 AppLocation（由 ARTEX_TZ/TZ 决定），与容器日志、报告时间保持一致。
// 全局时区不会被这里修改。窗口外由调度器自动暂停任务，窗口开始时自动恢复；
// 用户手动暂停的任务不会被自动拉起。
type RunWindow struct {
	Mode         string `json:"mode"`                    // daily | range
	ScheduleMode string `json:"schedule_mode,omitempty"` // UI 模式提示: once | weekly | interval；不参与调度判定
	Days         []int  `json:"days,omitempty"`
	Start        string `json:"start,omitempty"`     // daily: HH:MM
	End          string `json:"end,omitempty"`       // daily: HH:MM，小于 Start 表示跨午夜
	FromDate     string `json:"from_date,omitempty"` // daily: 生效起始日 YYYY-MM-DD（含），空=不限
	ToDate       string `json:"to_date,omitempty"`   // daily: 生效截止日 YYYY-MM-DD（含），空=不限
	StartAt      string `json:"start_at,omitempty"`  // range: 墙钟 YYYY-MM-DDTHH:mm 或 RFC3339
	EndAt        string `json:"end_at,omitempty"`    // range: 墙钟 YYYY-MM-DDTHH:mm 或 RFC3339
	TimeZone     string `json:"time_zone,omitempty"` // IANA 时区；空=沿用 AppLocation

	// 解析后的派生值，仅进程内使用（json 序列化时被忽略）。
	startMin int
	endMin   int
	startAt  time.Time
	endAt    time.Time
	fromDate *time.Time
	toDate   *time.Time
	loc      *time.Location
}

// windowLocation 返回解释本任务墙钟时间所用的时区。
// 未配置 time_zone 的历史窗口沿用全局 AppLocation（ARTEX_TZ → TZ → Asia/Shanghai）。
func (w *RunWindow) windowLocation() *time.Location {
	if w != nil && w.loc != nil {
		return w.loc
	}
	return AppLocation()
}

// normalizeTimeZone 校验并规范化任务的 time_zone。
// 空值不是错误：它表示"跟随全局时区"，用于兼容已存在的执行计划。
func (w *RunWindow) normalizeTimeZone() error {
	name := strings.TrimSpace(w.TimeZone)
	if name == "" || strings.EqualFold(name, "Local") {
		w.TimeZone, w.loc = "", AppLocation()
		return nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return fmt.Errorf("时区无效：%s（请使用 Asia/Shanghai 这类 IANA 时区）", name)
	}
	w.TimeZone, w.loc = name, loc
	return nil
}

const (
	runWindowModeDaily = "daily"
	runWindowModeRange = "range"
)

// 执行计划的前端模式提示：仅用于编辑时回显用户选择的呈现方式，
// 真正的调度行为仍由 Mode（daily/range）决定，避免重复实现调度能力。
const (
	scheduleModeOnce     = "once"
	scheduleModeWeekly   = "weekly"
	scheduleModeInterval = "interval"
)

// enforceRunWindows 在每个调度 tick 校正所有配了时段的任务。
func (sc *Scheduler) enforceRunWindows() {
	for _, t := range sc.s.m.List() {
		sc.s.enforceTaskRunWindow(t)
	}
}

// enforceTaskRunWindow 按任务当前时段校正运行状态：
//   - 窗口外 → 自动暂停，并标记 window_paused；
//   - 窗口内且这次暂停是时段触发的 → 自动恢复；用户手动暂停的任务不动。
func (s *Server) enforceTaskRunWindow(t *Task) {
	if t == nil {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.RunWindow == nil || isTerminalStatus(lifecycle.Status) || s.engine.IsDeleting(t.ID) {
		return
	}
	if lifecycle.RunWindow.ActiveAt(time.Now()) {
		if !lifecycle.Paused || !lifecycle.WindowPaused {
			// 时段内、任务在跑：仍可能出现「引擎探索中却无进行中意图」——本轮 worker
			// 把意图跑成 blocked/exhausted 后 frontier 被抽干，planner 只在心跳里空转。
			// 这里按任务兜底重开一次失败意图（带节流），不必等下一次时段边界。
			s.retryStalledIntents(t)
			return
		}
		// 一个运行时段开始 = 这一轮执行计划的新一轮运行。先把本任务上次没跑成的意图
		// 放回 frontier，再恢复引擎：否则 worker 恢复后无可领取的意图，界面上引擎
		// 明明在「探索中」，却一条进行中意图都没有，被拦/出错意图也永远不会自己重跑。
		// 只处理当前任务（t.Store 按 exploration_id 限定），不做全局扫描。
		s.retryFailedIntents(t, "运行时段开始")
		if _, err := s.applyTaskControlWithCause(t, "resume", agent.AbortPausedByUser); err != nil {
			log.Printf("[run-window] 任务 #%s 到点恢复失败: %v", t.ID, err)
		}
		return
	}
	// 已暂停（用户或时段）、排队中、终态都不重复处理。
	if lifecycle.Paused || lifecycle.Queued || s.engine.IsPaused(t.ID) {
		return
	}
	cause := agent.Causef("run_window_closed", "运行时段已结束",
		"当前时间不在任务的运行时段内，已自动暂停；下次时段开始会自动继续")
	if _, err := s.applyTaskControlWithCause(t, "pause", cause); err != nil {
		return // 任务刚被别处暂停/结束，下个 tick 再看
	}
	if err := s.m.SetTaskWindowPaused(t.ID, true); err != nil {
		log.Printf("[run-window] 任务 #%s 标记时段暂停失败: %v", t.ID, err)
	}
}

// windowAllowsRunNow 报告任务当前是否被自己的运行时段挡在外面（没配时段 = 不挡）。
// 建任务时用它决定「立刻开跑」还是「等到点再跑」。
func windowAllowsRunNow(t *Task) bool {
	if t == nil {
		return true
	}
	lifecycle := t.lifecycleSnapshot()
	return lifecycle.RunWindow == nil || lifecycle.RunWindow.ActiveAt(time.Now())
}

// retryFailedIntents 把本任务上一轮没跑成的意图（blocked 执行出错 / exhausted 预算耗尽）
// 置回 open，让 worker 在恢复后立刻有活可干。返回重开的条数。
// 作用域严格限定在传入的这一个任务上（SQL 带 exploration_id），绝不做全局遍历。
// 额度耗尽（llm_quota_exhausted）等已知外因的意图不在这里重开——它们由
// ReopenIntentsByBlockedReason 在额度恢复时精确重开；盲目重开既会清掉恢复路径
// 依赖的 blocked_reason，又会在额度没恢复时反复拉起、白烧资源。
// 只在「新一轮运行开始」这类边界调用，不要放进每个 tick，否则会把一直失败的意图
// 反复重开成 LLM 重试风暴。
func (s *Server) retryFailedIntents(t *Task, trigger string) int64 {
	if t == nil || t.Store == nil {
		return 0
	}
	ids, err := t.Store.ListStalledIntentIDs(db.IntentBlockedLLMQuota)
	if err != nil {
		log.Printf("[run-window] 任务 #%s 查询未完成意图失败: %v", t.ID, err)
		return 0
	}
	n := int64(0)
	for _, id := range ids {
		if ok, err := t.Store.ReopenIntent(id); err == nil && ok {
			n++
		}
	}
	if n <= 0 {
		return 0
	}
	log.Printf("[run-window] 任务 #%s %s：重开 %d 条 blocked/exhausted 意图重跑", t.ID, trigger, n)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("%s：重开 %d 条未完成意图重跑", trigger, n)})
	return n
}

// stalledIntentRetryMinInterval 是「时段内无在跑意图」兜底重开的最小间隔。
// 调度器每 5 秒 tick 一次，短心跳任务还可能频繁唤醒 planner，没有节流就会把
// 一个持续失败的意图反复拉起，变成 LLM 重试风暴。
const stalledIntentRetryMinInterval = 2 * time.Minute

// retryStalledIntents 处理时段内持续运行时被抽干的 frontier：任务没有暂停/排队、
// 也没有任何 open/running 意图，却还挂着 blocked/exhausted 时，按任务重开这些失败
// 意图并唤醒 planner。四重保护，避免"兜底太多"：
//   1. 只在 frontier 真的抽干时动手；
//   2. 每个任务至少隔 stalledIntentRetryMinInterval 才检查一次；
//   3. 每条意图一生只兜底一次（stalledRetried 记住已给过机会的 id），
//      再次失败就留在原地等人处理，不会每 tick 反复烧 LLM；
//   4. 额度耗尽（llm_quota_exhausted）等已知外因的意图完全不碰——它们由
//      ReopenIntentsByBlockedReason 在额度恢复时精确重开，兜底重开会连
//      blocked_reason 一起清掉，等于把那条恢复路径的钥匙扔了。
// 只在当前任务的 Store 上操作，绝不跨任务扫描；stopped/done 也不碰。
func (s *Server) retryStalledIntents(t *Task) {
	if t == nil || t.Store == nil || s.engine.IsPaused(t.ID) || s.engine.IsDeleting(t.ID) {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.RunWindow == nil || isTerminalStatus(lifecycle.Status) ||
		lifecycle.Paused || lifecycle.Queued || !lifecycle.RunWindow.ActiveAt(time.Now()) {
		return
	}
	// 先过节流再查库：调度器每 5 秒对所有任务 tick 一遍，无脑先查 HasActiveIntent
	// 会让每张任务卡片每 tick 都打一次数据库。
	s.stalledRetryMu.Lock()
	last, seen := s.stalledRetryAt[t.ID]
	if seen && time.Since(last) < stalledIntentRetryMinInterval {
		s.stalledRetryMu.Unlock()
		return
	}
	s.stalledRetryAt[t.ID] = time.Now()
	s.stalledRetryMu.Unlock()

	// 还有 open/running 意图说明 worker 有活干，不是"抽干"状态。
	if active, err := t.Store.HasActiveIntent(); err != nil || active {
		return
	}
	// 只挑「纯执行出错/预算耗尽」的意图，额度耗尽等已知外因交给原恢复路径。
	ids, err := t.Store.ListStalledIntentIDs(db.IntentBlockedLLMQuota)
	if err != nil || len(ids) == 0 {
		return
	}
	s.stalledRetryMu.Lock()
	var todo []int64
	for _, id := range ids {
		if !s.stalledRetried[id] {
			s.stalledRetried[id] = true
			todo = append(todo, id)
		}
	}
	s.stalledRetryMu.Unlock()

	reopened := 0
	for _, id := range todo {
		if ok, err := t.Store.ReopenIntent(id); err == nil && ok {
			reopened++
		}
	}
	if reopened == 0 {
		return
	}
	log.Printf("[run-window] 任务 #%s 时段内无在跑意图：兜底重开 %d 条执行出错意图（每条仅一次）", t.ID, reopened)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("时段内无在跑意图：重开 %d 条执行出错意图（每条仅一次）", reopened)})
	t.Notify()
}

// scheduledCycleStartable 判断「此刻保存执行计划」是否等同开了一轮新的执行：
// 时段内、任务在跑（非终态/非暂停/非排队）、引擎未暂停。纯函数，便于测试。
func scheduledCycleStartable(lifecycle taskLifecycleState, now time.Time, enginePaused bool) bool {
	if lifecycle.RunWindow == nil || lifecycle.Queued || lifecycle.Paused ||
		enginePaused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	return lifecycle.RunWindow.ActiveAt(now)
}

// startScheduledRunCycle 处理「执行计划被保存/开启」这一刻：
//   - 时段内且任务正在跑 → 重开本任务未完成意图并唤醒一轮规划（用户开启定时任务
//     就是让这个任务继续干活，失败意图理应再给一次机会）；
//   - 其余情况（时段外、已暂停、终态、排队）交给 enforceTaskRunWindow 做暂停/恢复校正。
//
// 与时段自动恢复一样，只作用于当前任务。
func (s *Server) startScheduledRunCycle(t *Task) {
	if t == nil {
		return
	}
	if scheduledCycleStartable(t.lifecycleSnapshot(), time.Now(), s.engine.IsPaused(t.ID)) &&
		!s.engine.IsDeleting(t.ID) {
		if s.retryFailedIntents(t, "执行计划开启") > 0 {
			t.Notify() // 唤醒一轮规划，与重开的意图一起推进
		}
	}
	s.enforceTaskRunWindow(t)
}

// encodeRunWindow 校验并序列化前端传来的运行时段。nil = 不限时段（返回 nil）。
func encodeRunWindow(w *RunWindow) (json.RawMessage, error) {
	if w == nil {
		return nil, nil
	}
	if err := w.normalize(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return nil, fmt.Errorf("运行时段序列化失败：%v", err)
	}
	return raw, nil
}

// updateTaskRunWindow 设置或清除任务运行时段。
// 请求体 {"run_window": {...}} 表示设置，{"run_window": null} 或 {} 表示清除。
func (s *Server) updateTaskRunWindow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var req struct {
		RunWindow *RunWindow `json:"run_window"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	raw, err := encodeRunWindow(req.RunWindow)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	updated, err := s.m.SetTaskRunWindow(id, raw)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if updated == nil {
		writeErr(w, 404, "task not found")
		return
	}
	// 改完立刻按新时段校正一次，不用等下一个调度 tick；时段内且任务在跑时，
	// 这次保存同时算作新一轮执行的开始（重开本任务未完成意图）。
	go s.startScheduledRunCycle(updated)
	writeJSON(w, 200, taskDTO(updated, s.resolvedTaskStatus(updated)))
}

// ParseRunWindow 解析并校验存储的 run_window JSON。空/ null 返回 (nil, nil)。
func ParseRunWindow(raw json.RawMessage) (*RunWindow, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var w RunWindow
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("运行时段格式无效：%v", err)
	}
	if err := w.normalize(); err != nil {
		return nil, err
	}
	return &w, nil
}

// normalize 校验字段并填充派生值。校验失败返回可直接展示给用户的中文错误。
func (w *RunWindow) normalize() error {
	if err := w.normalizeTimeZone(); err != nil {
		return err
	}
	w.Mode = strings.ToLower(strings.TrimSpace(w.Mode))
	switch w.Mode {
	case runWindowModeDaily:
		w.ScheduleMode = scheduleModeWeekly
		return w.normalizeDaily()
	case runWindowModeRange:
		if w.ScheduleMode != scheduleModeOnce {
			w.ScheduleMode = scheduleModeInterval
		}
		return w.normalizeRange()
	case "":
		return fmt.Errorf("运行时段缺少 mode")
	default:
		return fmt.Errorf("运行时段 mode 只能是 daily 或 range")
	}
}

func (w *RunWindow) normalizeDaily() error {
	if len(w.Days) == 0 {
		return fmt.Errorf("请至少选择一天")
	}
	seen := map[int]bool{}
	days := make([]int, 0, len(w.Days))
	for _, d := range w.Days {
		if d < 0 || d > 6 {
			return fmt.Errorf("星期取值无效：%d", d)
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		days = append(days, d)
	}
	w.Days = days

	start, err := parseClock(w.Start)
	if err != nil {
		return fmt.Errorf("开始时间无效：%v", err)
	}
	end, err := parseClock(w.End)
	if err != nil {
		return fmt.Errorf("结束时间无效：%v", err)
	}
	if start == end {
		return fmt.Errorf("开始时间与结束时间不能相同")
	}
	w.startMin, w.endMin = start, end
	w.Start = formatClock(start)
	w.End = formatClock(end)

	if w.FromDate != "" {
		d, err := parseDate(w.FromDate, w.windowLocation())
		if err != nil {
			return fmt.Errorf("生效起始日无效：%v", err)
		}
		w.fromDate = &d
		w.FromDate = d.Format("2006-01-02")
	}
	if w.ToDate != "" {
		d, err := parseDate(w.ToDate, w.windowLocation())
		if err != nil {
			return fmt.Errorf("生效截止日无效：%v", err)
		}
		w.toDate = &d
		w.ToDate = d.Format("2006-01-02")
	}
	if w.fromDate != nil && w.toDate != nil && w.toDate.Before(*w.fromDate) {
		return fmt.Errorf("生效截止日不能早于起始日")
	}
	w.StartAt, w.EndAt = "", ""
	return nil
}

func (w *RunWindow) normalizeRange() error {
	loc := w.windowLocation()
	start, err := parseDateTime(w.StartAt, loc)
	if err != nil {
		return fmt.Errorf("开始时间无效：%v", err)
	}
	end, err := parseDateTime(w.EndAt, loc)
	if err != nil {
		return fmt.Errorf("结束时间无效：%v", err)
	}
	if !end.After(start) {
		return fmt.Errorf("结束时间必须晚于开始时间")
	}
	w.startAt, w.endAt = start, end
	w.StartAt = start.Format(time.RFC3339)
	w.EndAt = end.Format(time.RFC3339)
	w.Days, w.Start, w.End, w.FromDate, w.ToDate = nil, "", "", "", ""
	return nil
}

func parseClock(value string) (int, error) {
	parts := strings.Split(strings.TrimSpace(value), ":")
	// 某些浏览器的 <input type="time"> 会带秒（HH:MM:SS），忽略秒。
	if len(parts) != 2 && len(parts) != 3 {
		return 0, fmt.Errorf("应为 HH:MM")
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 23 {
		return 0, fmt.Errorf("小时应在 0-23")
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil || m < 0 || m > 59 {
		return 0, fmt.Errorf("分钟应在 0-59")
	}
	return h*60 + m, nil
}

func formatClock(minutes int) string {
	return fmt.Sprintf("%02d:%02d", minutes/60, minutes%60)
}

func parseDate(value string, loc *time.Location) (time.Time, error) {
	d, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(value), loc)
	if err != nil {
		return time.Time{}, fmt.Errorf("应为 YYYY-MM-DD")
	}
	return d, nil
}

func parseDateTime(value string, loc *time.Location) (time.Time, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return time.Time{}, fmt.Errorf("不能为空")
	}
	// 前端传墙钟字符串（2026-12-07T16:00）时按本任务时区解释；兼容旧数据的 RFC3339。
	if t, err := time.ParseInLocation("2006-01-02T15:04", v, loc); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("应为 YYYY-MM-DDTHH:mm 或 RFC3339")
	}
	return t.In(loc), nil
}

// ActiveAt 报告 now 是否落在窗口内。
func (w *RunWindow) ActiveAt(now time.Time) bool {
	if w == nil {
		return true
	}
	// 钟点与星期都按本任务时区判断：调用方传 UTC 的 time.Now() 也不会差 8 小时。
	now = now.In(w.windowLocation())
	if w.Mode == runWindowModeRange {
		return !now.Before(w.startAt) && now.Before(w.endAt)
	}
	hm := now.Hour()*60 + now.Minute()
	if w.startMin < w.endMin {
		return w.dayAllowed(now) && hm >= w.startMin && hm < w.endMin
	}
	// 跨午夜：今天 start 之后属于今天这次窗口；今天 end 之前属于昨天那次窗口。
	if w.dayAllowed(now) && hm >= w.startMin {
		return true
	}
	return w.dayAllowed(now.AddDate(0, 0, -1)) && hm < w.endMin
}

// dayAllowed 判断某个自然日是否在「星期 + 生效日期」范围内（不含钟点判断）。
func (w *RunWindow) dayAllowed(t time.Time) bool {
	if !w.hasDay(int(t.Weekday())) {
		return false
	}
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
	if w.fromDate != nil && day.Before(*w.fromDate) {
		return false
	}
	if w.toDate != nil && day.After(*w.toDate) {
		return false
	}
	return true
}

func (w *RunWindow) hasDay(weekday int) bool {
	for _, d := range w.Days {
		if d == weekday {
			return true
		}
	}
	return false
}

// NextOpen 返回 now 之后（不含已激活的当下）最近一次窗口开始时刻。
// 找不到（例如 range 已结束、daily 已过截止日）时返回 ok=false。
func (w *RunWindow) NextOpen(now time.Time) (time.Time, bool) {
	if w == nil {
		return time.Time{}, false
	}
	// candidate 用 now.Location() 构造，先归到本任务时区，返回值才不会偏。
	now = now.In(w.windowLocation())
	if w.Mode == runWindowModeRange {
		if now.Before(w.startAt) {
			return w.startAt, true
		}
		return time.Time{}, false
	}
	// daily 最多向前找一年：覆盖「每周某天」这类稀疏规则。
	for i := 0; i < 366; i++ {
		day := now.AddDate(0, 0, i)
		if !w.dayAllowed(day) {
			continue
		}
		candidate := time.Date(day.Year(), day.Month(), day.Day(), w.startMin/60, w.startMin%60, 0, 0, now.Location())
		if candidate.After(now) {
			return candidate, true
		}
		// 今天的开始时刻已过，交给下一天；跨午夜的尾段由 ActiveAt 判断，这里只找下一次「开始」。
	}
	return time.Time{}, false
}
