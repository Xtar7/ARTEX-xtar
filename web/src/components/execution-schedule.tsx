"use client";

import * as React from "react";

import { CalendarClockIcon, ClockIcon, PauseIcon, PencilIcon, PlayIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { DatePicker, DateTimePicker, TimePicker } from "@/components/schedule-pickers";
import { TimezoneInput } from "@/components/timezone-input";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { formatDateTimeInZone, isValidTimeZone, localTimeZone } from "@/lib/timezone";
import type { Task, TaskRunWindow } from "@/lib/types";
import { cn } from "@/lib/utils";

// 执行计划（ExecutionSchedule）。
//
// 后端已有「运行时段」调度能力：daily = 每周指定几天的钟点区间（可跨午夜），
// range = 一段绝对时间（可跨日期）。本组件只做配置呈现与交互适配，不重复实现调度：
//   单次执行 / 自定义时间段 → range（靠 schedule_mode 区分回显，不影响调度判定）
//   每周重复               → daily
// 未配置计划时保持任务原有运行逻辑。

type ScheduleMode = NonNullable<TaskRunWindow["schedule_mode"]>;

interface ScheduleDraft {
  mode: ScheduleMode;
  // 每周重复
  days: number[];
  fromDate: string;
  toDate: string;
  startTime: string;
  endTime: string;
  // 单次执行 / 自定义时间段（所选时区的墙钟时间）
  startAt: string;
  endAt: string;
  timeZone: string;
}

const MODE_LABELS: Record<ScheduleMode, string> = {
  once: "单次执行",
  weekly: "每周重复",
  interval: "自定义时间段",
};

const MODE_OPTIONS: { value: ScheduleMode; hint: string }[] = [
  { value: "once", hint: "一个指定时间段" },
  { value: "weekly", hint: "按星期周期重复" },
  { value: "interval", hint: "连续跨日期窗口" },
];

const WEEKDAY_LABELS = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];
const WEEKDAY_OPTIONS = [1, 2, 3, 4, 5, 6, 0];
const WORKDAYS = [1, 2, 3, 4, 5];

function pad2(n: number) {
  return String(n).padStart(2, "0");
}

// datetime-local 需要本地墙钟时间 "YYYY-MM-DDTHH:mm"。
function toWallInput(date: Date): string {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}T${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

// 后端按每个任务的 time_zone 返回 RFC3339；取其中的墙钟部分回填输入框，
// 时区单独由 time_zone 字段承担，避免浏览器时区把时间"平移"掉。
function wallFromRFC3339(value?: string): string {
  if (!value) return "";
  const matched = value.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/);
  return matched ? `${matched[1]}T${matched[2]}` : "";
}

function splitWall(value?: string): { date: string; time: string } {
  const wall = wallFromRFC3339(value);
  if (!wall) return { date: "—", time: "—" };
  const [date, time] = wall.split("T");
  return { date, time: time ?? "—" };
}

function scheduleModeOf(w: TaskRunWindow): ScheduleMode {
  if (w.mode === "daily") return "weekly";
  return w.schedule_mode === "once" ? "once" : "interval";
}

function isCrossMidnight(start?: string, end?: string): boolean {
  if (!start || !end) return false;
  return start.slice(0, 5) > end.slice(0, 5);
}

function defaultDraft(mode: ScheduleMode): ScheduleDraft {
  const now = new Date();
  const from = new Date(now.getTime() + 3600_000);
  from.setMinutes(0, 0, 0);
  const to = new Date(from.getTime() + (mode === "once" ? 4 : 48) * 3600_000);
  return {
    mode,
    days: [...WORKDAYS],
    fromDate: toWallInput(now).slice(0, 10),
    toDate: toWallInput(new Date(now.getTime() + 30 * 86_400_000)).slice(0, 10),
    startTime: "09:00",
    endTime: "18:00",
    startAt: toWallInput(from),
    endAt: toWallInput(to),
    timeZone: localTimeZone() || "Asia/Shanghai",
  };
}

function draftFromWindow(w: TaskRunWindow | null | undefined): ScheduleDraft {
  if (!w) return defaultDraft("weekly");
  const mode = scheduleModeOf(w);
  const base = defaultDraft(mode);
  if (w.mode === "daily") {
    return {
      ...base,
      days: [...(w.days ?? [])].sort((a, b) => a - b),
      fromDate: w.from_date ?? "",
      toDate: w.to_date ?? "",
      startTime: (w.start ?? "").slice(0, 5),
      endTime: (w.end ?? "").slice(0, 5),
      timeZone: w.time_zone || base.timeZone,
    };
  }
  return {
    ...base,
    startAt: wallFromRFC3339(w.start_at) || base.startAt,
    endAt: wallFromRFC3339(w.end_at) || base.endAt,
    timeZone: w.time_zone || base.timeZone,
  };
}

function draftToWindow(d: ScheduleDraft): TaskRunWindow {
  const timeZone = d.timeZone.trim() || undefined;
  if (d.mode === "weekly") {
    return {
      mode: "daily",
      schedule_mode: "weekly",
      days: d.days,
      start: d.startTime,
      end: d.endTime,
      from_date: d.fromDate || undefined,
      to_date: d.toDate || undefined,
      time_zone: timeZone,
    };
  }
  // 墙钟时间 + time_zone 一起提交，由后端按该任务的时区解释。
  return {
    mode: "range",
    schedule_mode: d.mode,
    start_at: d.startAt,
    end_at: d.endAt,
    time_zone: timeZone,
  };
}

function validateDraft(d: ScheduleDraft): string {
  if (!d.timeZone.trim()) return "请选择或填写时区";
  if (!isValidTimeZone(d.timeZone)) return "时区无效，请使用 Asia/Shanghai 这类 IANA 时区";
  if (d.mode === "weekly") {
    if (d.days.length === 0) return "请至少选择一个重复日期";
    if (!d.startTime || !d.endTime) return "请填写每日开始与结束时间";
    if (d.startTime === d.endTime) return "开始时间与结束时间不能相同";
    if (d.fromDate && d.toDate && d.toDate < d.fromDate) return "有效结束日期不能早于开始日期";
    return "";
  }
  if (!d.startAt || !d.endAt) return "请填写开始与结束时间";
  if (d.endAt <= d.startAt) return "结束时间必须晚于开始时间";
  return "";
}

type ScheduleStatus = "unconfigured" | "enabled" | "paused";

function statusOf(task: Task): ScheduleStatus {
  if (!task.run_window) return "unconfigured";
  return task.paused || task.window_paused ? "paused" : "enabled";
}

const STATUS_META: Record<ScheduleStatus, { label: string; className: string }> = {
  unconfigured: { label: "未配置", className: "text-muted-foreground" },
  enabled: { label: "已启用", className: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" },
  paused: { label: "已暂停", className: "bg-amber-500/15 text-amber-600 dark:text-amber-400" },
};

function InfoRow({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0", className)}>
      <div className="text-muted-foreground text-xs">{label}</div>
      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-sm">{children}</div>
    </div>
  );
}

function isTaskLike(value: unknown): value is Task {
  return !!value && typeof value === "object" && "id" in value && "status" in value;
}

// 弹窗里每个字段的「标题 + 控件 + 可选说明」，统一间距，避免各段自己写一套。
function FieldBlock({
  label,
  hint,
  children,
  className,
}: {
  label: string;
  hint?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <div className="font-medium text-muted-foreground text-xs">{label}</div>
      {children}
      {hint ? <div className="text-[11px] text-muted-foreground">{hint}</div> : null}
    </div>
  );
}

// 把当前草稿翻译成一句人话，放在弹窗底部做「保存前确认」——
// 时间区间、跨午夜/跨日期、有效期一次看全，不用回头核对四个输入框。
function draftSummary(d: ScheduleDraft): string {
  if (d.mode === "weekly") {
    const days = [...d.days]
      .sort((a, b) => a - b)
      .map((day) => WEEKDAY_LABELS[day])
      .join("、");
    const span = d.fromDate || d.toDate ? `${d.fromDate || "不限"} 至 ${d.toDate || "不限"}` : "长期有效";
    if (!days) return "尚未选择重复日期";
    if (!d.startTime || !d.endTime) return `${days} · 尚未填写时间`;
    const cross = d.startTime > d.endTime ? "（次日）" : "";
    return `${days} ${d.startTime} — ${d.endTime}${cross} · ${span} · ${d.timeZone || "服务端时区"}`;
  }
  if (!d.startAt || !d.endAt) return "尚未填写开始与结束时间";
  const start = d.startAt.replace("T", " ");
  const end = d.endAt.replace("T", " ");
  const from = new Date(d.startAt).getTime();
  const to = new Date(d.endAt).getTime();
  let extra = "";
  if (Number.isFinite(from) && Number.isFinite(to) && to > from) {
    const hours = Math.round(((to - from) / 3600_000) * 10) / 10;
    extra = hours >= 48 ? ` · 共 ${Math.round((hours / 24) * 10) / 10} 天` : ` · 共 ${hours} 小时`;
  }
  return `${start} → ${end}${extra} · ${d.timeZone || "服务端时区"}`;
}

function nextExecutionText(task: Task | null): string {
  if (!task) return "—";
  if (task.window_next_at) return formatDateTimeInZone(task.window_next_at, task.run_window?.time_zone);
  return task.window_active ? "当前处于时段内" : "—";
}

export function ExecutionScheduleCard({
  task,
  taskId,
  onUpdated,
}: {
  task: Task | null;
  taskId: string;
  onUpdated: (next: Task) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [draft, setDraft] = React.useState<ScheduleDraft>(() => defaultDraft("weekly"));
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");

  const status = task ? statusOf(task) : "unconfigured";
  const window = task?.run_window ?? null;
  const mode = window ? scheduleModeOf(window) : null;

  const openEditor = () => {
    setDraft(draftFromWindow(window));
    setError("");
    setOpen(true);
  };

  const closeEditor = () => {
    if (saving) return;
    setOpen(false);
    setError("");
  };

  const patch = (part: Partial<ScheduleDraft>) => setDraft((prev) => ({ ...prev, ...part }));

  const toggleDay = (day: number) =>
    setDraft((prev) => {
      const days = new Set(prev.days);
      if (days.has(day)) days.delete(day);
      else days.add(day);
      return { ...prev, days: [...days].sort((a, b) => a - b) };
    });

  const save = async () => {
    const validationError = validateDraft(draft);
    if (validationError) {
      setError(validationError);
      return;
    }
    setError("");
    setSaving(true);
    try {
      const payload = draftToWindow(draft);
      const updated = await api.setTaskRunWindow(taskId, payload);
      if (isTaskLike(updated)) {
        onUpdated(updated);
      } else if (task) {
        // 演示模式：后端不落库，本地乐观更新以便继续预览交互。
        onUpdated({
          ...task,
          run_window: payload,
          window_paused: false,
          window_active: true,
          window_next_at: "",
        });
      }
      setOpen(false);
      toast.success("执行计划已保存");
    } catch (e) {
      // 保存失败时保留用户当前输入与弹窗，方便直接改完重试。
      setError(e instanceof Error ? e.message : "保存失败");
      toast.error("保存失败");
    } finally {
      setSaving(false);
    }
  };

  const remove = async () => {
    if (!task) return;
    setSaving(true);
    try {
      const updated = await api.setTaskRunWindow(taskId, null);
      if (isTaskLike(updated)) {
        onUpdated(updated);
      } else {
        onUpdated({
          ...task,
          run_window: null,
          window_paused: false,
          window_active: true,
          window_next_at: "",
        });
      }
      toast.success("执行计划已删除，任务恢复原有运行逻辑");
    } catch (e) {
      toast.error(`删除失败：${e instanceof Error ? e.message : "未知错误"}`);
    } finally {
      setSaving(false);
    }
  };

  const togglePause = async () => {
    if (!task) return;
    const action = status === "paused" ? "resume" : "pause";
    setSaving(true);
    try {
      await api.controlTask(taskId, action);
      onUpdated(await api.task(taskId));
      toast.success(action === "pause" ? "执行计划已暂停（配置保留）" : "执行计划已恢复");
    } catch (e) {
      toast.error(`操作失败：${e instanceof Error ? e.message : "未知错误"}`);
    } finally {
      setSaving(false);
    }
  };

  const detail = React.useMemo(() => {
    if (!window || !mode) return null;
    if (mode === "weekly") {
      const days = [...(window.days ?? [])].sort((a, b) => a - b);
      return {
        mode,
        days,
        dateText:
          window.from_date || window.to_date
            ? `${window.from_date || "不限"} 至 ${window.to_date || "不限"}`
            : "长期有效",
        timeText: `${(window.start ?? "—").slice(0, 5)} — ${(window.end ?? "—").slice(0, 5)}${
          isCrossMidnight(window.start, window.end) ? "（次日）" : ""
        }`,
      };
    }
    const start = splitWall(window.start_at);
    const end = splitWall(window.end_at);
    return {
      mode,
      days: [] as number[],
      dateText: `${start.date} 至 ${end.date}`,
      timeText: `${start.time} — ${end.time}${start.date !== end.date ? "（跨日期）" : ""}`,
    };
  }, [window, mode]);

  return (
    <>
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 space-y-0">
          <CardTitle className="flex items-center gap-2 text-base">
            <CalendarClockIcon className="size-4 text-violet-500" /> 执行计划
            <Badge variant="secondary" className={STATUS_META[status].className}>
              {STATUS_META[status].label}
            </Badge>
          </CardTitle>
          {status !== "unconfigured" && (
            <div className="flex flex-wrap items-center gap-1">
              <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" onClick={openEditor} disabled={saving}>
                <PencilIcon className="size-3.5" /> 编辑计划
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="h-7 px-2 text-xs"
                onClick={() => void togglePause()}
                disabled={saving || (status === "paused" && task?.window_active === false)}
                title={
                  status === "paused" && task?.window_active === false ? "当前不在时段内，到点会自动恢复" : undefined
                }
              >
                {status === "paused" ? <PlayIcon className="size-3.5" /> : <PauseIcon className="size-3.5" />}
                {status === "paused" ? "恢复" : "暂停"}
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="h-7 px-2 text-xs"
                onClick={() => void remove()}
                disabled={saving}
              >
                <Trash2Icon className="size-3.5 text-red-500" /> 删除
              </Button>
            </div>
          )}
        </CardHeader>
        <CardContent>
          {(() => {
            if (!task) return <p className="text-muted-foreground text-sm">加载中…</p>;
            if (!window || !detail)
              return (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-muted-foreground text-sm">尚未设置执行计划，任务将按照原有运行逻辑执行。</p>
                  <Button size="sm" variant="outline" onClick={openEditor}>
                    <CalendarClockIcon className="size-3.5 text-violet-500" /> 设置执行计划
                  </Button>
                </div>
              );
            return (
              <div className="grid grid-cols-1 gap-x-6 gap-y-2.5 sm:grid-cols-2">
                <InfoRow label="执行模式">
                  <span className="font-medium">{MODE_LABELS[detail.mode]}</span>
                </InfoRow>
                <InfoRow label="有效日期">
                  <span className="tabular-nums">{detail.dateText}</span>
                </InfoRow>
                {detail.mode === "weekly" && (
                  <InfoRow label="重复日期" className="sm:col-span-2">
                    {detail.days.length > 0 ? (
                      detail.days.map((day) => (
                        <Badge key={day} variant="secondary" className="bg-primary/10 text-primary">
                          {WEEKDAY_LABELS[day]}
                        </Badge>
                      ))
                    ) : (
                      <span className="text-muted-foreground">未选择</span>
                    )}
                  </InfoRow>
                )}
                <InfoRow label="执行时间">
                  <span className="tabular-nums">{detail.timeText}</span>
                </InfoRow>
                <InfoRow label="下次执行">
                  <span className="tabular-nums">{nextExecutionText(task)}</span>
                </InfoRow>
                <InfoRow label="时区" className="sm:col-span-2">
                  <span className="text-muted-foreground text-xs">
                    <ClockIcon className="mr-1 inline size-3" />
                    {window.time_zone || "服务端时区（未单独指定）"}
                  </span>
                </InfoRow>
                {task.window_paused && (
                  <p className="text-muted-foreground text-xs sm:col-span-2">
                    时段结束已自动暂停，到点会自行继续；手动暂停的任务不会被自动拉起。
                  </p>
                )}
              </div>
            );
          })()}
        </CardContent>
      </Card>

      <Dialog open={open} onOpenChange={(next) => (next ? setOpen(true) : closeEditor())}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{window ? "编辑执行计划" : "设置执行计划"}</DialogTitle>
            <DialogDescription>
              执行计划由后端调度器执行：时段外自动暂停，到点自动继续。不设置时任务按原有逻辑运行。
            </DialogDescription>
          </DialogHeader>

          <div className="flex flex-col gap-4">
            {/* 执行模式：分段控件 + 一行说明，比三张说明卡片更紧凑。 */}
            <FieldBlock label="执行模式" hint={MODE_OPTIONS.find((option) => option.value === draft.mode)?.hint}>
              <div className="grid grid-cols-3 gap-1 rounded-lg bg-muted/60 p-1">
                {MODE_OPTIONS.map((option) => {
                  const selected = draft.mode === option.value;
                  return (
                    <button
                      key={option.value}
                      type="button"
                      aria-pressed={selected}
                      disabled={saving}
                      onClick={() => patch({ mode: option.value })}
                      className={cn(
                        "rounded-md px-2 py-1.5 text-xs font-medium transition-all",
                        selected
                          ? "bg-background text-foreground shadow-sm ring-1 ring-foreground/5"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {MODE_LABELS[option.value]}
                    </button>
                  );
                })}
              </div>
            </FieldBlock>

            <div className="flex flex-col gap-4 rounded-xl border bg-muted/20 p-4">
              {draft.mode === "weekly" ? (
                <>
                  <FieldBlock label="重复日期">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {WEEKDAY_OPTIONS.map((day) => {
                        const selected = draft.days.includes(day);
                        return (
                          <button
                            key={day}
                            type="button"
                            aria-pressed={selected}
                            disabled={saving}
                            onClick={() => toggleDay(day)}
                            className={cn(
                              "h-7 min-w-10 rounded-full border px-2.5 text-xs transition-colors",
                              selected
                                ? "border-primary bg-primary text-primary-foreground shadow-sm"
                                : "border-transparent bg-background text-muted-foreground hover:bg-muted hover:text-foreground",
                            )}
                          >
                            {WEEKDAY_LABELS[day]}
                          </button>
                        );
                      })}
                      <span className="mx-1 h-4 w-px bg-border" />
                      <button
                        type="button"
                        disabled={saving}
                        className="text-muted-foreground text-xs underline underline-offset-2 hover:text-foreground"
                        onClick={() => patch({ days: [...WORKDAYS] })}
                      >
                        工作日
                      </button>
                      <button
                        type="button"
                        disabled={saving}
                        className="text-muted-foreground text-xs underline underline-offset-2 hover:text-foreground"
                        onClick={() => patch({ days: [0, 1, 2, 3, 4, 5, 6] })}
                      >
                        每天
                      </button>
                    </div>
                  </FieldBlock>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <FieldBlock label="有效开始日期" hint="留空表示不限">
                      <DatePicker
                        id="schedule-from"
                        value={draft.fromDate}
                        disabled={saving}
                        clearable
                        placeholder="不限（长期有效）"
                        onChange={(next) => patch({ fromDate: next })}
                      />
                    </FieldBlock>
                    <FieldBlock label="有效结束日期" hint="留空表示不限">
                      <DatePicker
                        id="schedule-to"
                        value={draft.toDate}
                        disabled={saving}
                        clearable
                        placeholder="不限（长期有效）"
                        onChange={(next) => patch({ toDate: next })}
                      />
                    </FieldBlock>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <FieldBlock label="每日开始时间">
                      <TimePicker
                        id="schedule-start-time"
                        value={draft.startTime}
                        disabled={saving}
                        onChange={(next) => patch({ startTime: next })}
                      />
                    </FieldBlock>
                    <FieldBlock label="每日结束时间" hint="早于开始时间即表示跨午夜">
                      <TimePicker
                        id="schedule-end-time"
                        value={draft.endTime}
                        disabled={saving}
                        onChange={(next) => patch({ endTime: next })}
                      />
                    </FieldBlock>
                  </div>
                </>
              ) : (
                <>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <FieldBlock label="开始日期时间">
                      <DateTimePicker
                        id="schedule-start-at"
                        value={draft.startAt}
                        disabled={saving}
                        onChange={(next) => patch({ startAt: next })}
                      />
                    </FieldBlock>
                    <FieldBlock label="结束日期时间" hint="必须晚于开始时间">
                      <DateTimePicker
                        id="schedule-end-at"
                        value={draft.endAt}
                        disabled={saving}
                        onChange={(next) => patch({ endAt: next })}
                      />
                    </FieldBlock>
                  </div>
                  <p className="text-muted-foreground text-xs">
                    {draft.mode === "once"
                      ? "单次执行窗口，可跨日期。"
                      : "连续时间窗口（如周一 08:00 → 周三 14:00），不是每天重复；当前支持单个区间。"}
                  </p>
                </>
              )}
            </div>

            <TimezoneInput
              id="schedule-timezone"
              value={draft.timeZone}
              disabled={saving}
              onChange={(next) => patch({ timeZone: next })}
            />

            {/* 保存前确认：一句话把区间/有效期说清。 */}
            <div className="flex items-start gap-2 rounded-lg border border-dashed bg-background px-3 py-2">
              <CalendarClockIcon className="mt-0.5 size-3.5 shrink-0 text-violet-500" />
              <div className="min-w-0">
                <div className="text-muted-foreground text-[11px]">计划预览</div>
                <div className="mt-0.5 text-xs tabular-nums">{draftSummary(draft)}</div>
              </div>
            </div>

            {error && (
              <p className="text-red-500 text-xs" role="alert">
                {error}
              </p>
            )}
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={closeEditor} disabled={saving}>
              取消
            </Button>
            <Button onClick={() => void save()} disabled={saving}>
              {saving ? <Spinner data-icon="inline-start" /> : null}
              保存计划
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
