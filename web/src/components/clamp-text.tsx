"use client";

import * as React from "react";

import { ChevronDownIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

// 折叠区的统一开关：文案、图标、尺寸都固定，保证各处的「展开/收起」看起来是同一个东西。
// 只有真的被截断时才渲染，所以没超长的内容不会平白多一个按钮。
export function ExpandToggle({
  collapsed,
  onToggle,
  collapsedLabel = "展开",
  expandedLabel = "收起",
}: {
  collapsed: boolean;
  onToggle: () => void;
  collapsedLabel?: string;
  expandedLabel?: string;
}) {
  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      className="text-muted-foreground hover:text-foreground h-6 self-start px-1 text-xs"
      aria-expanded={!collapsed}
      onClick={onToggle}
    >
      <ChevronDownIcon className={cn("size-3.5 transition-transform", !collapsed && "rotate-180")} />
      {collapsed ? collapsedLabel : expandedLabel}
    </Button>
  );
}

// 折叠内容底部的一层渐隐，暗示「下面还有」。
export function ClampFade() {
  return (
    <div className="pointer-events-none absolute inset-x-0 bottom-0 h-8 bg-linear-to-t from-card to-transparent" />
  );
}

// 长文本折叠：内容高度超过 collapsedHeight 时默认收起，给出展开/收起按钮。
// 用 scrollHeight 量真实内容高度，避免按字符数猜断行（中英文混排差异很大）。
export function ClampText({
  text,
  collapsedHeight = 96,
  emptyText = "—",
  className,
}: {
  text?: string;
  collapsedHeight?: number;
  emptyText?: string;
  className?: string;
}) {
  const content = text?.trim() || emptyText;
  const bodyRef = React.useRef<HTMLDivElement>(null);
  const [overflows, setOverflows] = React.useState(false);
  const [expanded, setExpanded] = React.useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: a collapsed block keeps its clamped height, so ResizeObserver alone would miss text changes; re-measure on content change.
  React.useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    const measure = () => setOverflows(el.scrollHeight > collapsedHeight + 8);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [content, collapsedHeight]);

  const collapsed = overflows && !expanded;

  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <div className="relative min-w-0">
        <div
          ref={bodyRef}
          className={cn("overflow-hidden text-sm break-words whitespace-pre-wrap", className)}
          style={collapsed ? { maxHeight: collapsedHeight } : undefined}
        >
          {content}
        </div>
        {collapsed && <ClampFade />}
      </div>
      {overflows && <ExpandToggle collapsed={collapsed} onToggle={() => setExpanded((value) => !value)} />}
    </div>
  );
}
