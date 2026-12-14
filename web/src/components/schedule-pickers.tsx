"use client";

import * as React from "react";

import { zhCN } from "date-fns/locale";
import { CalendarDaysIcon, ChevronDownIcon, ClockIcon } from "lucide-react";

import { Calendar } from "@/components/ui/calendar";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";

// 日期 / 时间选择器。
//
// 原生 <input type="date|time"> 的弹层由浏览器自己画（Windows 上是一张灰底小表格），
// 样式完全不可控，和整套 UI 割裂。这里改用 Popover + shadcn Calendar 自绘，
// 取值仍是纯墙钟字符串，不做任何时区换算：
//   DatePicker     → "YYYY-MM-DD"（空串 = 不限）
//   TimePicker     → "HH:mm"
//   DateTimePicker → "YYYY-MM-DDTHH:mm"
// 后端按服务端本地时区解释这些字符串，所以这里也只用本地墙钟时间。

const pad2 = (n: number) => String(n).padStart(2, "0");
const WEEKDAY_SHORT = ["日", "一", "二", "三", "四", "五", "六"];

function dateFromValue(value: string): Date | undefined {
  const matched = /^(\d{4})-(\d{2})-(\d{2})/.exec(value);
  if (!matched) return undefined;
  const date = new Date(Number(matched[1]), Number(matched[2]) - 1, Number(matched[3]));
  return Number.isNaN(date.getTime()) ? undefined : date;
}

function dateToValue(date: Date): string {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;
}

function timeFromValue(value: string): { hour: number; minute: number } {
  const matched = /^(\d{1,2}):(\d{2})/.exec(value);
  if (!matched) return { hour: 9, minute: 0 };
  return {
    hour: Math.min(23, Math.max(0, Number(matched[1]))),
    minute: Math.min(59, Math.max(0, Number(matched[2]))),
  };
}

function timeToValue(hour: number, minute: number): string {
  return `${pad2(hour)}:${pad2(minute)}`;
}

function displayDate(value: string): string {
  const date = dateFromValue(value);
  if (!date) return "";
  return `${dateToValue(date)} 周${WEEKDAY_SHORT[date.getDay()]}`;
}

const HOURS = Array.from({ length: 24 }, (_, i) => i);
const MINUTES = Array.from({ length: 60 }, (_, i) => i);
const MINUTE_PRESETS = [0, 15, 30, 45];

// 触发器外观：与 Input 同高同边框，值用等宽数字，未选择时显示占位文案。
// 刻意不封装成自定义组件 —— PopoverTrigger 的 asChild 要把 ref 挂到真实 DOM
// 节点上，直接把 <button> 写在 asChild 里最稳。
const TRIGGER_CLASS =
  "flex h-8 w-full min-w-0 items-center gap-2 rounded-lg border border-input bg-transparent px-2.5 text-left text-sm transition-colors outline-none hover:bg-muted/40 focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 aria-expanded:bg-muted/40 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-input/30";

function TriggerContent({
  icon,
  label,
  placeholder,
  open,
}: {
  icon: React.ReactNode;
  label: string;
  placeholder: string;
  open: boolean;
}) {
  return (
    <>
      <span className="text-muted-foreground [&_svg]:size-3.5">{icon}</span>
      <span className={cn("min-w-0 flex-1 truncate", label ? "tabular-nums" : "text-muted-foreground")}>
        {label || placeholder}
      </span>
      <ChevronDownIcon
        className={cn("size-3.5 shrink-0 text-muted-foreground/70 transition-transform", open && "rotate-180")}
      />
    </>
  );
}

// TimeColumns 是时/分两列滚动选择：比原生 time 弹层更好按（每行 28px），
// 打开时自动把当前值滚到中间，底部给 00/15/30/45 四个常用分钟快捷位。
function TimeColumns({
  hour,
  minute,
  onChange,
  disabled,
}: {
  hour: number;
  minute: number;
  onChange: (next: { hour: number; minute: number }) => void;
  disabled?: boolean;
}) {
  const hourBox = React.useRef<HTMLDivElement | null>(null);
  const minuteBox = React.useRef<HTMLDivElement | null>(null);
  const activeHour = React.useRef<HTMLButtonElement | null>(null);
  const activeMinute = React.useRef<HTMLButtonElement | null>(null);

  // 只滚容器自身，绝不 scrollIntoView（那会连带把弹窗/页面一起滚走）。
  React.useEffect(() => {
    const center = (box: HTMLDivElement | null, item: HTMLButtonElement | null) => {
      if (!box || !item) return;
      box.scrollTop = item.offsetTop - box.clientHeight / 2 + item.clientHeight / 2;
    };
    center(hourBox.current, activeHour.current);
    center(minuteBox.current, activeMinute.current);
  }, []);

  // Radix Dialog 的 RemoveScroll 会在 document 上拦截 wheel；Popover 是 portal 到 body 的，
  // 被判定成"外部滚动"，于是时/分列只能拖滚动条、滚轮无效。这里在滚动容器上原生
  // stopPropagation，让事件到不了 document 的拦截器，滚轮就能正常滚动这两列。
  React.useEffect(() => {
    const boxes = [hourBox.current, minuteBox.current].filter((el): el is HTMLDivElement => !!el);
    const stop = (event: WheelEvent) => event.stopPropagation();
    boxes.forEach((box) => {
      box.addEventListener("wheel", stop, { passive: true });
    });
    return () => {
      boxes.forEach((box) => {
        box.removeEventListener("wheel", stop);
      });
    };
  }, []);

  const cell = (selected: boolean) =>
    cn(
      "flex h-7 w-full items-center justify-center rounded-md text-sm tabular-nums transition-colors",
      selected
        ? "bg-primary font-medium text-primary-foreground"
        : "text-muted-foreground hover:bg-muted hover:text-foreground",
    );

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-stretch gap-1">
        <div className="relative min-w-0 flex-1">
          <div className="pb-1 text-center text-[10px] text-muted-foreground">时</div>
          <div
            ref={hourBox}
            className="relative max-h-48 overflow-y-auto overscroll-contain p-0.5 [scrollbar-width:thin]"
          >
            {HOURS.map((value) => (
              <button
                key={value}
                type="button"
                ref={value === hour ? activeHour : undefined}
                disabled={disabled}
                aria-pressed={value === hour}
                onClick={() => onChange({ hour: value, minute })}
                className={cell(value === hour)}
              >
                {pad2(value)}
              </button>
            ))}
          </div>
        </div>
        <div className="relative min-w-0 flex-1">
          <div className="pb-1 text-center text-[10px] text-muted-foreground">分</div>
          <div
            ref={minuteBox}
            className="relative max-h-48 overflow-y-auto overscroll-contain p-0.5 [scrollbar-width:thin]"
          >
            {MINUTES.map((value) => (
              <button
                key={value}
                type="button"
                ref={value === minute ? activeMinute : undefined}
                disabled={disabled}
                aria-pressed={value === minute}
                onClick={() => onChange({ hour, minute: value })}
                className={cell(value === minute)}
              >
                {pad2(value)}
              </button>
            ))}
          </div>
        </div>
      </div>
      <div className="flex items-center gap-1 border-t pt-2">
        {MINUTE_PRESETS.map((preset) => (
          <button
            key={preset}
            type="button"
            disabled={disabled}
            onClick={() => onChange({ hour, minute: preset })}
            className={cn(
              "h-6 flex-1 rounded-md text-[11px] tabular-nums transition-colors",
              minute === preset
                ? "bg-muted font-medium text-foreground"
                : "text-muted-foreground hover:bg-muted hover:text-foreground",
            )}
          >
            :{pad2(preset)}
          </button>
        ))}
      </div>
    </div>
  );
}

// DatePicker：日期选择；clearable 时给「清除」（空 = 不限）。
export function DatePicker({
  id,
  value,
  onChange,
  placeholder = "选择日期",
  disabled,
  clearable = false,
}: {
  id?: string;
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  disabled?: boolean;
  clearable?: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const selected = dateFromValue(value);
  const today = new Date();

  const pick = (next: Date | undefined) => {
    onChange(next ? dateToValue(next) : "");
    setOpen(false);
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button type="button" id={id} disabled={disabled} aria-haspopup="dialog" className={TRIGGER_CLASS}>
          <TriggerContent
            icon={<CalendarDaysIcon />}
            label={displayDate(value)}
            placeholder={placeholder}
            open={open}
          />
        </button>
      </PopoverTrigger>
      <PopoverContent className="w-auto gap-0 p-0" align="start">
        <Calendar
          mode="single"
          locale={zhCN}
          weekStartsOn={0}
          captionLayout="dropdown"
          startMonth={new Date(today.getFullYear() - 1, 0)}
          endMonth={new Date(today.getFullYear() + 5, 11)}
          selected={selected}
          defaultMonth={selected ?? today}
          onSelect={pick}
          autoFocus
        />
        <div className="flex items-center justify-between gap-1 border-t px-2 py-1.5">
          <div className="flex items-center gap-1">
            <button
              type="button"
              className="h-6 rounded-md px-2 text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              onClick={() => pick(today)}
            >
              今天
            </button>
            <button
              type="button"
              className="h-6 rounded-md px-2 text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              onClick={() => {
                const tomorrow = new Date(today);
                tomorrow.setDate(today.getDate() + 1);
                pick(tomorrow);
              }}
            >
              明天
            </button>
          </div>
          {clearable && (
            <button
              type="button"
              className="h-6 rounded-md px-2 text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              onClick={() => pick(undefined)}
            >
              清除
            </button>
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}

// TimePicker：时/分选择（HH:mm）。
export function TimePicker({
  id,
  value,
  onChange,
  disabled,
}: {
  id?: string;
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const { hour, minute } = timeFromValue(value);

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button type="button" id={id} disabled={disabled} aria-haspopup="dialog" className={TRIGGER_CLASS}>
          <TriggerContent icon={<ClockIcon />} label={value} placeholder="选择时间" open={open} />
        </button>
      </PopoverTrigger>
      <PopoverContent className="w-44 gap-2 p-2" align="start">
        <TimeColumns
          hour={hour}
          minute={minute}
          disabled={disabled}
          onChange={(next) => onChange(timeToValue(next.hour, next.minute))}
        />
        <div className="flex items-center justify-between border-t pt-2">
          <button
            type="button"
            className="h-6 rounded-md px-2 text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            onClick={() => {
              const now = new Date();
              onChange(timeToValue(now.getHours(), now.getMinutes()));
            }}
          >
            现在
          </button>
          <button
            type="button"
            className="h-6 rounded-md bg-primary px-2.5 font-medium text-primary-foreground text-xs transition-colors hover:bg-primary/80"
            onClick={() => setOpen(false)}
          >
            完成
          </button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

// DateTimePicker：日期 + 时间一起选（弹窗内左右布局，窄屏自动上下堆叠）。
export function DateTimePicker({
  id,
  value,
  onChange,
  placeholder = "选择日期时间",
  disabled,
}: {
  id?: string;
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  disabled?: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const [datePart, timePart] = (value || "").split("T");
  const selected = dateFromValue(datePart ?? "");
  const { hour, minute } = timeFromValue(timePart ?? "");
  const today = new Date();

  const emit = (nextDate: Date | undefined, nextHour: number, nextMinute: number) => {
    if (!nextDate) return;
    onChange(`${dateToValue(nextDate)}T${timeToValue(nextHour, nextMinute)}`);
  };

  const label = selected ? `${dateToValue(selected)} ${timeToValue(hour, minute)}` : "";

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button type="button" id={id} disabled={disabled} aria-haspopup="dialog" className={TRIGGER_CLASS}>
          <TriggerContent icon={<CalendarDaysIcon />} label={label} placeholder={placeholder} open={open} />
        </button>
      </PopoverTrigger>
      <PopoverContent className="w-auto max-w-[calc(100vw-2rem)] gap-0 p-0" align="start">
        <div className="flex flex-col sm:flex-row">
          <Calendar
            mode="single"
            locale={zhCN}
            weekStartsOn={0}
            captionLayout="dropdown"
            startMonth={new Date(today.getFullYear() - 1, 0)}
            endMonth={new Date(today.getFullYear() + 5, 11)}
            selected={selected}
            defaultMonth={selected ?? today}
            onSelect={(next) => emit(next, hour, minute)}
            autoFocus
          />
          <div className="w-full border-t p-2 sm:w-44 sm:border-t-0 sm:border-l">
            <TimeColumns
              hour={hour}
              minute={minute}
              disabled={disabled}
              onChange={(next) => emit(selected ?? today, next.hour, next.minute)}
            />
            <div className="mt-2 flex items-center justify-between border-t pt-2">
              <button
                type="button"
                className="h-6 rounded-md px-2 text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
                onClick={() => {
                  const now = new Date();
                  onChange(`${dateToValue(now)}T${timeToValue(now.getHours(), now.getMinutes())}`);
                }}
              >
                现在
              </button>
              <button
                type="button"
                className="h-6 rounded-md bg-primary px-2.5 font-medium text-primary-foreground text-xs transition-colors hover:bg-primary/80"
                onClick={() => setOpen(false)}
              >
                完成
              </button>
            </div>
          </div>
        </div>
      </PopoverContent>
    </Popover>
  );
}
