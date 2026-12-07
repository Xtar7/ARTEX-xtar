"use client";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import type { TaskRunWindow } from "@/lib/types";
import { cn } from "@/lib/utils";

const WEEKDAY_LABELS = ["日", "一", "二", "三", "四", "五", "六"];
const WORKDAYS = [1, 2, 3, 4, 5];

function pad2(n: number) {
  return String(n).padStart(2, "0");
}

// datetime-local 需要 "YYYY-MM-DDTHH:mm"，且是本地时间。
export function toLocalInput(date: Date): string {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}T${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

// 把 datetime-local 的本地时间串转成带时区的 RFC3339，后端按本地时区解析。
export function localInputToRFC3339(value: string): string {
  if (!value) return "";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return "";
  return parsed.toISOString();
}

// RFC3339 → datetime-local（用于回填编辑框）。
export function rfc3339ToLocalInput(value?: string): string {
  if (!value) return "";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return "";
  return toLocalInput(parsed);
}

// 切换模式时给一份合理默认值，避免用户面对一堆空输入框。
export function defaultRunWindow(mode: "daily" | "range"): TaskRunWindow {
  if (mode === "daily") {
    return { mode: "daily", days: [...WORKDAYS], start: "09:00", end: "18:00" };
  }
  const start = new Date();
  start.setMinutes(0, 0, 0);
  start.setHours(start.getHours() + 1);
  const end = new Date(start.getTime() + 4 * 3600 * 1000);
  return {
    mode: "range",
    start_at: localInputToRFC3339(toLocalInput(start)),
    end_at: localInputToRFC3339(toLocalInput(end)),
  };
}

// 一句话描述时段，列表/卡片里用。
export function describeRunWindow(w: TaskRunWindow | null | undefined): string {
  if (!w) return "不限时段";
  if (w.mode === "range") {
    const start = w.start_at ? new Date(w.start_at) : null;
    const end = w.end_at ? new Date(w.end_at) : null;
    if (!start || !end) return "指定时间段";
    return `${start.toLocaleString("zh-CN", { hour12: false })} → ${end.toLocaleString("zh-CN", { hour12: false })}`;
  }
  const days = w.days ?? [];
  let dayText = days.map((d) => `周${WEEKDAY_LABELS[d] ?? d}`).join("、");
  if (days.length === 7) dayText = "每天";
  else if (days.length === 5 && WORKDAYS.every((d) => days.includes(d))) dayText = "工作日";
  let text = `${dayText} ${w.start ?? ""}–${w.end ?? ""}`;
  if (w.from_date || w.to_date) {
    text += `（${w.from_date || "不限"} ~ ${w.to_date || "不限"}）`;
  }
  return text;
}

// RunWindowEditor 是运行时段的共用编辑器：新建任务与任务详情页都用它，
// 保证两处字段、校验提示、默认值完全一致。
export function RunWindowEditor({
  value,
  onChange,
  idPrefix = "run-window",
  disabled = false,
}: {
  value: TaskRunWindow | null;
  onChange: (next: TaskRunWindow | null) => void;
  idPrefix?: string;
  disabled?: boolean;
}) {
  const mode = value?.mode ?? "off";

  const switchMode = (next: string) => {
    if (next === "off") {
      onChange(null);
      return;
    }
    onChange(defaultRunWindow(next as "daily" | "range"));
  };

  const patch = (part: Partial<TaskRunWindow>) => {
    if (!value) return;
    onChange({ ...value, ...part });
  };

  const toggleDay = (day: number) => {
    if (!value) return;
    const days = new Set(value.days ?? []);
    if (days.has(day)) days.delete(day);
    else days.add(day);
    patch({ days: [...days].sort((a, b) => a - b) });
  };

  return (
    <div className="flex flex-col gap-3">
      <NativeSelect
        size="sm"
        id={`${idPrefix}-mode`}
        value={mode}
        disabled={disabled}
        onChange={(e) => switchMode(e.target.value)}
      >
        <NativeSelectOption value="off">不限时段（随时运行）</NativeSelectOption>
        <NativeSelectOption value="daily">每天固定时段</NativeSelectOption>
        <NativeSelectOption value="range">指定时间段（可跨日期）</NativeSelectOption>
      </NativeSelect>

      {value?.mode === "daily" && (
        <div className="flex flex-col gap-3 rounded-md border p-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {WEEKDAY_LABELS.map((label, day) => {
              const selected = (value.days ?? []).includes(day);
              return (
                <button
                  key={label}
                  type="button"
                  disabled={disabled}
                  aria-pressed={selected}
                  onClick={() => toggleDay(day)}
                  className={cn(
                    "h-7 min-w-9 rounded-md border px-2 text-xs transition-colors",
                    selected
                      ? "border-primary bg-primary text-primary-foreground"
                      : "text-muted-foreground hover:bg-muted",
                  )}
                >
                  {label}
                </button>
              );
            })}
            <button
              type="button"
              disabled={disabled}
              className="text-muted-foreground hover:text-foreground ml-1 text-xs underline underline-offset-2"
              onClick={() => patch({ days: [...WORKDAYS] })}
            >
              工作日
            </button>
            <button
              type="button"
              disabled={disabled}
              className="text-muted-foreground hover:text-foreground text-xs underline underline-offset-2"
              onClick={() => patch({ days: [0, 1, 2, 3, 4, 5, 6] })}
            >
              每天
            </button>
          </div>

          <div className="flex flex-wrap items-end gap-2">
            <div className="grid gap-1">
              <Label htmlFor={`${idPrefix}-start`} className="text-muted-foreground text-xs">
                开始
              </Label>
              <Input
                id={`${idPrefix}-start`}
                type="time"
                className="h-8 w-32"
                disabled={disabled}
                value={value.start ?? ""}
                onChange={(e) => patch({ start: e.target.value })}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor={`${idPrefix}-end`} className="text-muted-foreground text-xs">
                结束
              </Label>
              <Input
                id={`${idPrefix}-end`}
                type="time"
                className="h-8 w-32"
                disabled={disabled}
                value={value.end ?? ""}
                onChange={(e) => patch({ end: e.target.value })}
              />
            </div>
            <p className="text-muted-foreground pb-1.5 text-xs">结束早于开始表示跨午夜（如 22:00–02:00）。</p>
          </div>

          <div className="flex flex-wrap items-end gap-2">
            <div className="grid gap-1">
              <Label htmlFor={`${idPrefix}-from`} className="text-muted-foreground text-xs">
                生效起（可选）
              </Label>
              <Input
                id={`${idPrefix}-from`}
                type="date"
                className="h-8 w-40"
                disabled={disabled}
                value={value.from_date ?? ""}
                onChange={(e) => patch({ from_date: e.target.value })}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor={`${idPrefix}-to`} className="text-muted-foreground text-xs">
                生效止（可选）
              </Label>
              <Input
                id={`${idPrefix}-to`}
                type="date"
                className="h-8 w-40"
                disabled={disabled}
                value={value.to_date ?? ""}
                onChange={(e) => patch({ to_date: e.target.value })}
              />
            </div>
            <p className="text-muted-foreground pb-1.5 text-xs">留空 = 长期生效；填上就是「本周内」这类限定。</p>
          </div>
        </div>
      )}

      {value?.mode === "range" && (
        <div className="flex flex-col gap-2 rounded-md border p-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="grid gap-1">
              <Label htmlFor={`${idPrefix}-start-at`} className="text-muted-foreground text-xs">
                开始
              </Label>
              <Input
                id={`${idPrefix}-start-at`}
                type="datetime-local"
                className="h-8 w-56"
                disabled={disabled}
                value={rfc3339ToLocalInput(value.start_at)}
                onChange={(e) => patch({ start_at: localInputToRFC3339(e.target.value) })}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor={`${idPrefix}-end-at`} className="text-muted-foreground text-xs">
                结束
              </Label>
              <Input
                id={`${idPrefix}-end-at`}
                type="datetime-local"
                className="h-8 w-56"
                disabled={disabled}
                value={rfc3339ToLocalInput(value.end_at)}
                onChange={(e) => patch({ end_at: localInputToRFC3339(e.target.value) })}
              />
            </div>
          </div>
          <p className="text-muted-foreground text-xs">
            可以跨日期，例如「周一 08:00 → 周三 14:00」。到点自动暂停，无需手动干预。
          </p>
        </div>
      )}

      {mode !== "off" && (
        <p className="text-muted-foreground text-xs">
          当前：{describeRunWindow(value)}。时段外任务会自动暂停，下次时段开始自动继续；手动暂停不受影响。
        </p>
      )}
    </div>
  );
}
