"use client";

import * as React from "react";

import { EyeIcon, KeyRoundIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { SecretReveal, TaskSecret } from "@/lib/types";

function fmtTime(ts?: string) {
  if (!ts) return "—";
  return new Date(ts).toLocaleString("zh-CN");
}

const VERIFY_LABEL: Record<string, string> = {
  unused: "未使用",
  used_ok: "验证成功",
  used_failed: "验证失败",
};

// 任务详情「凭据」Tab：列表只展示掩码；查看明文走 reveal 接口（写审计）；
// 审计记录折叠展示；支持手动录入与删除。
export function SecretsTab({ taskId }: { taskId: string }) {
  const [secrets, setSecrets] = React.useState<TaskSecret[]>([]);
  const [reveals, setReveals] = React.useState<SecretReveal[]>([]);
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [showAudit, setShowAudit] = React.useState(false);
  const [revealed, setRevealed] = React.useState<{ label: string; value: string } | null>(null);

  const [kind, setKind] = React.useState("password");
  const [label, setLabel] = React.useState("");
  const [value, setValue] = React.useState("");
  const [sourceRef, setSourceRef] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const [list, audit] = await Promise.all([api.taskSecrets(taskId), api.taskSecretReveals(taskId)]);
      setSecrets(list);
      setReveals(audit);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const create = async () => {
    if (!value) {
      toast.error("请填写凭据明文");
      return;
    }
    setBusy(true);
    try {
      await api.createTaskSecret(taskId, {
        kind: kind.trim() || "other",
        label: label.trim(),
        value,
        source_ref: sourceRef.trim(),
      });
      toast.success("已写入凭据库");
      setValue("");
      setLabel("");
      setSourceRef("");
      await load();
    } catch (e) {
      toast.error("写入失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const reveal = async (sec: TaskSecret) => {
    setBusy(true);
    try {
      const r = await api.revealSecret(sec.id, taskId);
      setRevealed({ label: sec.label || `#${sec.id}`, value: r.value });
      await load();
    } catch (e) {
      toast.error("查看明文失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async (sec: TaskSecret) => {
    if (!window.confirm(`确认删除凭据「${sec.label || sec.id}」？`)) return;
    setBusy(true);
    try {
      await api.deleteSecret(sec.id, taskId);
      toast.success("已删除");
      await load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <div>
            <CardTitle className="flex items-center gap-1.5 text-sm">
              <KeyRoundIcon className="size-4" /> 凭据库
            </CardTitle>
            <CardDescription>
              加密存储，列表永远只显示掩码；明文只在查看时经审计接口返回。未配置 ARTEX_SECRET_KEY 时不可用。
            </CardDescription>
          </div>
          <Button size="sm" variant="outline" onClick={() => void load()} disabled={busy}>
            <RefreshCwIcon /> 刷新
          </Button>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {error ? (
            <p className="rounded-md border border-dashed p-3 text-sm text-muted-foreground">{error}</p>
          ) : loading ? (
            <p className="text-sm text-muted-foreground">加载中…</p>
          ) : secrets.length === 0 ? (
            <p className="text-sm text-muted-foreground">暂无凭据。可手动录入，或由 worker 通过 store_secret 写入。</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-muted-foreground">
                  <tr className="border-b">
                    <th className="py-1.5 pr-3 font-medium">#</th>
                    <th className="py-1.5 pr-3 font-medium">名称</th>
                    <th className="py-1.5 pr-3 font-medium">类型</th>
                    <th className="py-1.5 pr-3 font-medium">掩码</th>
                    <th className="py-1.5 pr-3 font-medium">状态</th>
                    <th className="py-1.5 pr-3 font-medium">来源</th>
                    <th className="py-1.5 pr-3 font-medium">创建时间</th>
                    <th className="py-1.5 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {secrets.map((s) => (
                    <tr key={s.id} className="border-b last:border-0">
                      <td className="py-1.5 pr-3 font-mono text-muted-foreground">{s.id}</td>
                      <td className="py-1.5 pr-3">{s.label || "—"}</td>
                      <td className="py-1.5 pr-3">
                        <Badge variant="outline">{s.kind || "other"}</Badge>
                      </td>
                      <td className="py-1.5 pr-3 font-mono">{s.preview || "****"}</td>
                      <td className="py-1.5 pr-3">{VERIFY_LABEL[s.verify_status] ?? s.verify_status}</td>
                      <td className="max-w-[14rem] truncate py-1.5 pr-3 text-muted-foreground" title={s.source_ref}>
                        {s.source_ref || "—"}
                      </td>
                      <td className="py-1.5 pr-3 whitespace-nowrap text-muted-foreground">{fmtTime(s.created_at)}</td>
                      <td className="py-1.5 whitespace-nowrap">
                        <div className="flex items-center gap-1">
                          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void reveal(s)}>
                            <EyeIcon /> 查看
                          </Button>
                          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void remove(s)}>
                            <Trash2Icon /> 删除
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* 手动新增 */}
          <div className="rounded-md border p-3">
            <p className="mb-2 text-xs font-medium text-muted-foreground">手动录入</p>
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
              <div className="flex flex-col gap-1">
                <Label htmlFor="secret-kind" className="text-xs">
                  类型
                </Label>
                <Input id="secret-kind" value={kind} onChange={(e) => setKind(e.target.value)} placeholder="password" />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="secret-label" className="text-xs">
                  名称
                </Label>
                <Input
                  id="secret-label"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="srmwebapi 口令"
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="secret-value" className="text-xs">
                  明文
                </Label>
                <Input
                  id="secret-value"
                  type="password"
                  autoComplete="off"
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  placeholder="仅写入后不再显示"
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="secret-source" className="text-xs">
                  来源
                </Label>
                <Input
                  id="secret-source"
                  value={sourceRef}
                  onChange={(e) => setSourceRef(e.target.value)}
                  placeholder="finding #12 | config 第 42 行"
                />
              </div>
              <div className="flex items-end">
                <Button size="sm" disabled={busy || !value} onClick={() => void create()}>
                  <PlusIcon /> 写入
                </Button>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* 审计折叠区 */}
      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <CardTitle className="text-sm">查看审计（{reveals.length}）</CardTitle>
          <Button size="sm" variant="outline" onClick={() => setShowAudit((v) => !v)}>
            {showAudit ? "收起" : "展开"}
          </Button>
        </CardHeader>
        {showAudit && (
          <CardContent>
            {reveals.length === 0 ? (
              <p className="text-sm text-muted-foreground">暂无明文查看记录。</p>
            ) : (
              <div className="max-h-64 overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-muted-foreground">
                    <tr className="border-b">
                      <th className="py-1.5 pr-3 font-medium">时间</th>
                      <th className="py-1.5 pr-3 font-medium">凭据</th>
                      <th className="py-1.5 pr-3 font-medium">操作者</th>
                    </tr>
                  </thead>
                  <tbody>
                    {reveals.map((r) => (
                      <tr key={r.id} className="border-b last:border-0">
                        <td className="py-1.5 pr-3 whitespace-nowrap text-muted-foreground">{fmtTime(r.at)}</td>
                        <td className="py-1.5 pr-3">
                          {r.label || "—"} <span className="font-mono text-muted-foreground">#{r.secret_id}</span>
                        </td>
                        <td className="py-1.5 pr-3">{r.actor}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        )}
      </Card>

      <Dialog open={!!revealed} onOpenChange={(open) => !open && setRevealed(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>凭据明文 · {revealed?.label}</DialogTitle>
            <DialogDescription>本次查看已写入审计记录。请勿把明文粘贴进 fact / 证据 / 报告。</DialogDescription>
          </DialogHeader>
          <pre className="max-h-60 overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs break-all whitespace-pre-wrap">
            {revealed?.value}
          </pre>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                if (revealed?.value) {
                  void navigator.clipboard?.writeText(revealed.value);
                  toast.success("已复制");
                }
              }}
            >
              复制
            </Button>
            <Button onClick={() => setRevealed(null)}>关闭</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
