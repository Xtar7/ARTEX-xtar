// 执行计划的时区工具。后端按 IANA 时区解释墙钟时间；这里只负责默认值、候选值与展示。
// 全局 TZ（ARTEX_TZ → TZ → Asia/Shanghai）只影响服务端日志/报告，不在这里修改。

export const TIMEZONE_OPTIONS = [
  "Asia/Shanghai",
  "Asia/Hong_Kong",
  "Asia/Tokyo",
  "Asia/Singapore",
  "Asia/Dubai",
  "Europe/London",
  "Europe/Paris",
  "America/New_York",
  "America/Los_Angeles",
  "Australia/Sydney",
  "UTC",
] as const;

export const TIMEZONE_PRESETS = [
  { label: "北京", zone: "Asia/Shanghai" },
  { label: "东京", zone: "Asia/Tokyo" },
  { label: "UTC", zone: "UTC" },
  { label: "纽约", zone: "America/New_York" },
  { label: "伦敦", zone: "Europe/London" },
] as const;

export function localTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  } catch {
    return "";
  }
}

export function timezoneCandidates(): string[] {
  const local = localTimeZone();
  return local && !TIMEZONE_OPTIONS.includes(local as (typeof TIMEZONE_OPTIONS)[number])
    ? [local, ...TIMEZONE_OPTIONS]
    : [...TIMEZONE_OPTIONS];
}

// 后端会把旧数据/新保存的时间写成 RFC3339。取墙钟部分用于 datetime-local 回填；
// 时区由 time_zone 字段单独承担，所以这里不能转成本地时区。
export function wallInputFromStored(value?: string | null): string {
  if (!value) return "";
  const matched = value.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})/);
  return matched ? matched[1] : "";
}

export function isValidTimeZone(timeZone?: string | null): boolean {
  const zone = timeZone?.trim();
  if (!zone) return false;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

export function zoneOffsetLabel(timeZone?: string | null, at: Date = new Date()): string {
  const zone = timeZone?.trim();
  if (!zone) return "服务端时区";
  try {
    const parts = new Intl.DateTimeFormat("zh-CN", {
      timeZone: zone,
      timeZoneName: "shortOffset",
    }).formatToParts(at);
    return parts.find((part) => part.type === "timeZoneName")?.value || "UTC";
  } catch {
    return "无效时区";
  }
}

export function formatDateTimeInZone(value?: string | null, timeZone?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const trimmedZone = timeZone?.trim();
  const zone = trimmedZone ? trimmedZone : localTimeZone();
  try {
    const formatter = new Intl.DateTimeFormat("en-CA", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
      ...(zone ? { timeZone: zone } : {}),
    });
    const parts = formatter.formatToParts(date);
    const part = (type: Intl.DateTimeFormatPartTypes) => parts.find((item) => item.type === type)?.value ?? "";
    return `${part("year")}-${part("month")}-${part("day")} ${part("hour")}:${part("minute")}`;
  } catch {
    return value;
  }
}
