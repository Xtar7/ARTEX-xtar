"use client";

import * as React from "react";

import { MergeIcon, SplitIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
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
  const [candidates, setCandidates] = React.useState<Finding[]>([]);
  const instances = finding.instances ?? [];
  const dupState = finding.dup_state ?? "";

  // 同任务同签名的其它 finding 作为合并目标候选（人工合并时不用手抄 id）。
  React.useEffect(() => {
    if (!finding.task_id || !finding.root_cause_sig) return;
    let alive = true;
    api
      .findingsPage({
        page: 1,
        pageSize: 50,
        task: String(finding.task_id),
        sig: finding.root_cause_sig,
        sort: "time",
      })
      .then((res) => {
        if (!alive) return;
        setCandidates(
          res.items.filter((it) => {
            const cid = it.finding_id || it.id;
            return Boolean(cid) && cid !== finding.id;
          }),
        );
      })
      .catch(() => {
        // 候选加载失败时退回手填 id
      });
    return () => {
      alive = false;
    };
  }, [finding.id, finding.root_cause_sig, finding.task_id]);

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
            className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-muted-foreground text-xs"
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
                {candidates.length > 0 ? (
                  <Select value={intoId} onValueChange={setIntoId}>
                    <SelectTrigger size="sm" className="h-7 w-64 text-xs">
                      <SelectValue placeholder="选择合并目标（同族 finding）" />
                    </SelectTrigger>
                    <SelectContent>
                      {candidates.map((c) => {
                        const cid = c.finding_id || c.id;
                        return (
                          <SelectItem key={cid} value={cid}>
                            #{cid} · {c.name || c.vulnclass || c.summary.slice(0, 24)}
                          </SelectItem>
                        );
                      })}
                      {intoId && !candidates.some((c) => (c.finding_id || c.id) === intoId) ? (
                        <SelectItem value={intoId}>#{intoId}</SelectItem>
                      ) : null}
                    </SelectContent>
                  </Select>
                ) : (
                  <Input
                    value={intoId}
                    onChange={(e) => setIntoId(e.target.value)}
                    placeholder="目标 finding id"
                    className="h-7 w-36 text-sm"
                  />
                )}
                <Button size="sm" variant="outline" disabled={busy} onClick={merge}>
                  <MergeIcon data-icon="inline-start" /> 合并
                </Button>
                <Button size="sm" variant="outline" disabled={busy} onClick={split}>
                  <SplitIcon data-icon="inline-start" /> 拆开为独立漏洞
                </Button>
              </>
            )}
          </div>
        ) : null}
        {instances.length === 0 ? (
          <Empty className="border-0 p-4">
            <EmptyHeader>
              <EmptyTitle>暂无其他实例</EmptyTitle>
              <EmptyDescription>同根因的新出现位置会在上报时自动追加。</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <div className="-mx-4 overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-12 pl-4">#</TableHead>
                  <TableHead>Host</TableHead>
                  <TableHead>Endpoint</TableHead>
                  <TableHead>参数</TableHead>
                  <TableHead>说明</TableHead>
                  <TableHead className="pr-4">时间</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {instances.map((it) => (
                  <TableRow key={it.id}>
                    <TableCell className="pl-4 font-mono text-muted-foreground text-xs">{it.id}</TableCell>
                    <TableCell className="max-w-[12rem] truncate font-mono text-xs" title={it.host}>
                      {it.host || "—"}
                    </TableCell>
                    <TableCell className="max-w-[20rem] truncate font-mono text-xs" title={it.endpoint}>
                      {it.endpoint || "—"}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{it.param || "—"}</TableCell>
                    <TableCell className="max-w-[14rem] truncate text-xs" title={it.note}>
                      {it.note || "—"}
                    </TableCell>
                    <TableCell className="whitespace-nowrap pr-4 text-muted-foreground text-xs">
                      {fmtTime(it.created_at)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
