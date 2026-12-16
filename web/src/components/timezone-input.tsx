"use client";

import * as React from "react";

import { CircleAlertIcon, CircleCheckIcon, Clock3Icon, Globe2Icon, LocateFixedIcon } from "lucide-react";

import { Input } from "@/components/ui/input";
import { isValidTimeZone, localTimeZone, TIMEZONE_PRESETS, timezoneCandidates, zoneOffsetLabel } from "@/lib/timezone";
import { cn } from "@/lib/utils";

function clockInZone(timeZone: string, at: Date): string {
  try {
    return new Intl.DateTimeFormat("zh-CN", {
      timeZone,
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    }).format(at);
  } catch {
    return "--:--";
  }
}

export function TimezoneInput({
  id,
  value,
  onChange,
  disabled = false,
  hint = "墙钟时间按此时区解释；容器日志与报告时间仍跟随全局 TZ。",
}: {
  id: string;
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
  hint?: string;
}) {
  // 浏览器时区与当前时间只在挂载后读取，避免 SSR/CSR hydration 警告。
  const [local, setLocal] = React.useState("");
  const [now, setNow] = React.useState<Date | null>(null);
  React.useEffect(() => {
    setLocal(localTimeZone());
    setNow(new Date());
    const timer = window.setInterval(() => setNow(new Date()), 30_000);
    return () => window.clearInterval(timer);
  }, []);

  const candidates = React.useMemo(() => (local ? timezoneCandidates() : []), [local]);
  const zone = value.trim();
  const valid = isValidTimeZone(zone);
  const isLocal = Boolean(local && zone === local);

  let statusText = hint;
  if (!zone) {
    statusText = "留空将跟随服务端全局时区（容器 TZ）。建议明确指定，避免升级后时段含义变化。";
  } else if (!valid) {
    statusText = "时区无效，请填写 Asia/Shanghai、UTC 这类 IANA 时区。";
  }

  return (
    <div
      className={cn(
        "rounded-lg border bg-background/60 p-2.5 transition-colors focus-within:border-primary/40",
        !zone && "border-dashed",
        disabled && "opacity-60",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <Globe2Icon className="size-3.5 shrink-0 text-primary" />
          <span className="font-medium text-xs">执行时区</span>
          <span className="text-[10px] text-muted-foreground">每个任务独立</span>
        </div>
        {local ? (
          <button
            type="button"
            disabled={disabled}
            onClick={() => onChange(local)}
            className={cn(
              "flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground",
              isLocal && "bg-primary/10 text-primary hover:bg-primary/10",
            )}
            title={local}
          >
            <LocateFixedIcon className="size-3" />
            {isLocal ? "已用本机" : "使用本机"}
          </button>
        ) : null}
      </div>

      <div className="mt-2 flex flex-wrap gap-1">
        {TIMEZONE_PRESETS.map((preset) => {
          const selected = zone === preset.zone;
          return (
            <button
              key={preset.zone}
              type="button"
              aria-pressed={selected}
              disabled={disabled}
              title={preset.zone}
              onClick={() => onChange(preset.zone)}
              className={cn(
                "h-6 rounded-full border px-2 text-[11px] transition-colors",
                selected
                  ? "border-primary bg-primary text-primary-foreground shadow-sm"
                  : "border-transparent bg-background text-muted-foreground hover:bg-muted hover:text-foreground",
              )}
            >
              {preset.label}
            </button>
          );
        })}
      </div>

      <div className="mt-2 flex items-center gap-2">
        <div className="relative min-w-0 flex-1">
          <Input
            id={id}
            list={`${id}-options`}
            value={value}
            disabled={disabled}
            spellCheck={false}
            autoComplete="off"
            placeholder={local || "Asia/Shanghai"}
            aria-invalid={Boolean(zone) && !valid}
            onChange={(event) => onChange(event.target.value.trim())}
            className={cn("h-8 pr-8 font-mono text-xs", Boolean(zone) && !valid && "border-destructive")}
          />
          <Clock3Icon className="pointer-events-none absolute top-1/2 right-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
        </div>
        <div className="flex h-8 shrink-0 items-center gap-2 rounded-md border bg-muted/40 px-2">
          {valid && now ? (
            <>
              <span className="font-mono text-xs tabular-nums">{clockInZone(zone, now)}</span>
              <span className="text-[10px] text-muted-foreground">{zoneOffsetLabel(zone, now)}</span>
            </>
          ) : (
            <span className="text-[11px] text-muted-foreground">{valid ? "等待时间" : "—"}</span>
          )}
        </div>
      </div>
      <datalist id={`${id}-options`}>
        {local ? <option value={local}>本机时区</option> : null}
        {candidates.map((candidate) => (
          <option key={candidate} value={candidate} />
        ))}
      </datalist>

      <p
        className={cn(
          "mt-1.5 flex items-start gap-1 text-[11px] leading-tight",
          zone && !valid ? "text-destructive" : "text-muted-foreground",
        )}
      >
        {zone && !valid ? (
          <CircleAlertIcon className="mt-px size-3 shrink-0" />
        ) : (
          <CircleCheckIcon className="mt-px size-3 shrink-0 text-primary" />
        )}
        <span>{statusText}</span>
      </p>
    </div>
  );
}
