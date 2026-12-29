"use client";

import * as React from "react";

import { MergeIcon, SplitIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { Finding } from "@/lib/types";

function fmtTime(ts: string) {
  if (!ts) return "—";
  return new Date(ts).toLocaleString("zh-CN");
}

// 同族实例区：列出 finding_instances；若为重复候选/已合并子项，提供「合并 / 拆开」。
export function FindingInstancesCard({
  finding,
  readOnly,
  onChanged,
}: {
  finding: Finding;
  readOnly?: boolean;
  onChanged: () => void;
}) {
  const [intoId, setIntoId] = React.useState(finding.dup_of ?? "");
  const [busy, setBusy] = React.useState(false);
  const instances = finding.instances ?? [];
  const dupState = finding.dup_state ?? "";

  const merge = async () => {
    const target = intoId.trim();
    if (!target) {
      toast.error("请填写要合并到的 finding id");
      return;
    }
    setBusy(true);
    try {
      await api.mergeFinding(finding.id, target);
      toast.success(`已合并到 #${target}`);
      onChanged();
    } catch (e) {
      toast.error("合并失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const split = async () => {
    setBusy(true);
    try {
      await api.splitFinding(finding.id);
      toast.success("已拆开为独立漏洞");
      onChanged();
    } catch (e) {
      toast.error("拆开失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="text-sm">
          同族实例
          <span className="ml-1.5 font-normal text-muted-foreground">（{instances.length}）</span>
        </CardTitle>
        {finding.root_cause_sig && (
          <code
            className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground"
            title={`root_cause_sig=${finding.root_cause_sig}\nnorm_path=${finding.norm_path ?? ""}`}
          >
            {finding.root_cause_sig}
          </code>
        )}
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {dupState === "candidate" || dupState === "merged" ? (
          <div className="flex flex-wrap items-center gap-2 rounded-md border border-dashed p-2 text-xs">
            <span className="text-muted-foreground">
              {dupState === "merged" ? `已合并到 #${finding.dup_of ?? "?"}` : "该条被标记为重复候选"}
            </span>
            {!readOnly && (
              <>
                <Input
                  value={intoId}
                  onChange={(e) => setIntoId(e.target.value)}
                  placeholder="目标 finding id"
                  className="h-7 w-36"
                />
                <Button size="sm" variant="outline" disabled={busy} onClick={merge}>
                  <MergeIcon /> 合并
                </Button>
                <Button size="sm" variant="outline" disabled={busy} onClick={split}>
                  <SplitIcon /> 拆开为独立漏洞
                </Button>
              </>
            )}
          </div>
        ) : null}
        {instances.length === 0 ? (
          <p className="text-sm text-muted-foreground">暂无其他实例。同根因的新出现位置会在上报时自动追加。</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-muted-foreground">
                <tr className="border-b">
                  <th className="py-1.5 pr-3 font-medium">#</th>
                  <th className="py-1.5 pr-3 font-medium">Host</th>
                  <th className="py-1.5 pr-3 font-medium">Endpoint</th>
                  <th className="py-1.5 pr-3 font-medium">参数</th>
                  <th className="py-1.5 pr-3 font-medium">说明</th>
                  <th className="py-1.5 font-medium">时间</th>
                </tr>
              </thead>
              <tbody>
                {instances.map((it) => (
                  <tr key={it.id} className="border-b last:border-0">
                    <td className="py-1.5 pr-3 font-mono text-muted-foreground">{it.id}</td>
                    <td className="max-w-[12rem] truncate py-1.5 pr-3 font-mono" title={it.host}>
                      {it.host || "—"}
                    </td>
                    <td className="max-w-[20rem] truncate py-1.5 pr-3 font-mono" title={it.endpoint}>
                      {it.endpoint || "—"}
                    </td>
                    <td className="py-1.5 pr-3 font-mono">{it.param || "—"}</td>
                    <td className="max-w-[14rem] truncate py-1.5 pr-3" title={it.note}>
                      {it.note || "—"}
                    </td>
                    <td className="py-1.5 whitespace-nowrap text-muted-foreground">{fmtTime(it.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
