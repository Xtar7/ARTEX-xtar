"use client";

import * as React from "react";

import {
  EyeIcon,
  EyeOffIcon,
  KeyRoundIcon,
  ListPlusIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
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
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { SecretReveal, TaskSecret } from "@/lib/types";
import { copyText } from "@/lib/utils";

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
  const [clearAuditOpen, setClearAuditOpen] = React.useState(false);
  const [confirmExportOpen, setConfirmExportOpen] = React.useState(false);
  const [editTarget, setEditTarget] = React.useState<TaskSecret | null>(null);
  const [editLabel, setEditLabel] = React.useState("");
  const [editKind, setEditKind] = React.useState("");
  const [editUsername, setEditUsername] = React.useState("");
  const [revealed, setRevealed] = React.useState<{ label: string; username?: string; value: string } | null>(null);
  const [removeTarget, setRemoveTarget] = React.useState<TaskSecret | null>(null);
  // 任务级「漏洞详情复制/下载包含明文凭据」开关（持久化在 tasks.export_plaintext）。
  const [exportPlaintext, setExportPlaintext] = React.useState(false);
  const [savingExportPlaintext, setSavingExportPlaintext] = React.useState(false);

  const [kind, setKind] = React.useState("password");
  const [label, setLabel] = React.useState("");
  const [username, setUsername] = React.useState("");
  const [value, setValue] = React.useState("");
  const [sourceRef, setSourceRef] = React.useState("");
  // 手动录入默认只展示常用字段（名称 / 账号 / 密码明文），类型、来源按需从「添加字段」加入。
  const [showKind, setShowKind] = React.useState(false);
  const [showSource, setShowSource] = React.useState(false);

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

  React.useEffect(() => {
    api
      .task(taskId)
      .then((t) => setExportPlaintext(!!t.export_plaintext))
      .catch(() => undefined);
  }, [taskId]);

  const applyExportPlaintext = async (next: boolean) => {
    setSavingExportPlaintext(true);
    try {
      await api.setTaskExportPlaintext(taskId, next);
      setExportPlaintext(next);
      toast.success(
        next ? "已开启：本任务漏洞详情复制/下载将包含明文凭据" : "已关闭：漏洞详情复制/下载仅保留占位/脱敏",
      );
    } catch (e) {
      toast.error("设置失败：" + (e as Error).message);
    } finally {
      setSavingExportPlaintext(false);
    }
  };

  const confirmEnableExport = async () => {
    setConfirmExportOpen(false);
    await applyExportPlaintext(true);
  };

  const openEdit = (sec: TaskSecret) => {
    setEditTarget(sec);
    setEditLabel(sec.label || "");
    setEditKind(sec.kind || "");
    setEditUsername(sec.username ?? "");
  };

  const saveEdit = async () => {
    if (!editTarget) return;
    setBusy(true);
    try {
      await api.updateSecret(editTarget.id, {
        label: editLabel.trim(),
        kind: editKind.trim(),
        username: editUsername.trim(),
        task_id: taskId,
      });
      toast.success("已保存");
      setEditTarget(null);
      await load();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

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
        username: username.trim(),
        value,
        source_ref: sourceRef.trim(),
      });
      toast.success("已写入凭据库");
      setValue("");
      setLabel("");
      setUsername("");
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
      setRevealed({ label: sec.label || `#${sec.id}`, username: sec.username, value: r.value });
      await load();
    } catch (e) {
      toast.error("查看明文失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!removeTarget) return;
    setBusy(true);
    try {
      await api.deleteSecret(removeTarget.id, taskId);
      toast.success("已删除");
      setRemoveTarget(null);
      await load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const clearAudit = async () => {
    setBusy(true);
    try {
      const r = await api.clearTaskSecretReveals(taskId);
      setClearAuditOpen(false);
      setShowAudit(false);
      toast.success(`已清理 ${r.deleted} 条审计记录`);
      await load();
    } catch (e) {
      toast.error("清理失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  let listContent: React.ReactNode;
  if (loading) {
    listContent = (
      <div className="flex flex-col gap-2 p-4">
        <Skeleton className="h-6 w-full" />
        <Skeleton className="h-6 w-full" />
        <Skeleton className="h-6 w-2/3" />
      </div>
    );
  } else if (secrets.length === 0) {
    listContent = (
      <Empty className="border-0">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <KeyRoundIcon />
          </EmptyMedia>
          <EmptyTitle>暂无凭据</EmptyTitle>
          <EmptyDescription>可手动录入，或由 worker 通过 store_secret 写入。</EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  } else {
    listContent = (
      <div className="overflow-x-auto">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-12">#</TableHead>
              <TableHead>名称</TableHead>
              <TableHead>类型</TableHead>
              <TableHead>账号</TableHead>
              <TableHead>掩码</TableHead>
              <TableHead>状态</TableHead>
              <TableHead>来源</TableHead>
              <TableHead>创建时间</TableHead>
              <TableHead className="text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {secrets.map((s) => (
              <TableRow key={s.id}>
                <TableCell className="font-mono text-muted-foreground text-xs">{s.id}</TableCell>
                <TableCell>{s.label || "—"}</TableCell>
                <TableCell>
                  <Badge variant="outline">{s.kind || "other"}</Badge>
                </TableCell>
                <TableCell className="max-w-[10rem] truncate font-mono text-xs" title={s.username}>
                  {s.username || "—"}
                </TableCell>
                <TableCell className="font-mono text-xs">{s.preview || "****"}</TableCell>
                <TableCell>{VERIFY_LABEL[s.verify_status] ?? s.verify_status}</TableCell>
                <TableCell className="max-w-[14rem] truncate text-muted-foreground text-xs" title={s.source_ref}>
                  {s.source_ref || "—"}
                </TableCell>
                <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                  {fmtTime(s.created_at)}
                </TableCell>
                <TableCell className="text-right">
                  <div className="flex items-center justify-end gap-1">
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={busy}
                      onClick={() => void reveal(s)}
                      aria-label={`查看凭据 ${s.label || s.id} 的明文`}
                    >
                      <EyeIcon data-icon="inline-start" /> 查看
                    </Button>
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      disabled={busy}
                      onClick={() => openEdit(s)}
                      aria-label={`编辑凭据 ${s.label || s.id}`}
                      title="编辑"
                    >
                      <PencilIcon />
                    </Button>
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      disabled={busy}
                      onClick={() => setRemoveTarget(s)}
                      aria-label={`删除凭据 ${s.label || s.id}`}
                      title="删除"
                    >
                      <Trash2Icon />
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    );
  }

  let auditContent: React.ReactNode = null;
  if (showAudit) {
    if (reveals.length === 0) {
      auditContent = <p className="px-4 py-8 text-center text-muted-foreground text-sm">暂无明文查看记录。</p>;
    } else {
      auditContent = (
        <div className="max-h-64 overflow-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>时间</TableHead>
                <TableHead>凭据</TableHead>
                <TableHead>动作</TableHead>
                <TableHead>详情</TableHead>
                <TableHead>操作者</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {reveals.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="whitespace-nowrap text-muted-foreground text-xs">{fmtTime(r.at)}</TableCell>
                  <TableCell>
                    {r.label || "—"} <span className="font-mono text-muted-foreground text-xs">#{r.secret_id}</span>
                    {r.secret_deleted ? (
                      <Badge variant="outline" className="ml-1.5">
                        已删除
                      </Badge>
                    ) : null}
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-xs">
                    {r.action === "use" ? "代发请求" : "查看明文"}
                  </TableCell>
                  <TableCell
                    className="max-w-[22rem] truncate font-mono text-muted-foreground text-xs"
                    title={r.detail}
                  >
                    {r.detail || "—"}
                  </TableCell>
                  <TableCell>{r.actor}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      );
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            加载凭据失败：{error}
            <Button variant="outline" size="sm" onClick={() => void load()}>
              重试
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="flex items-center gap-2 font-medium text-sm">
            <KeyRoundIcon className="size-4" /> 凭据库
          </h2>
          <p className="text-muted-foreground text-xs">
            密码/密钥加密存储，列表只显示掩码；账号按明文展示便于对应。明文只在查看时经审计接口返回。需先在「系统设置 →
            凭据库密钥」生成密钥后可用。
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={() => void load()} disabled={busy || loading}>
          <RefreshCwIcon data-icon="inline-start" /> 刷新
        </Button>
      </div>

      <Card className="overflow-hidden py-0">{listContent}</Card>

      {/* 任务级明文导出开关 */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            {exportPlaintext ? (
              <EyeIcon className="size-4 text-amber-600 dark:text-amber-400" />
            ) : (
              <EyeOffIcon className="size-4 text-muted-foreground" />
            )}
            漏洞详情复制/下载包含明文凭据
          </CardTitle>
          <CardDescription>
            开启后，本任务发现的漏洞在详情页复制摘要、证据、详细报告及下载报告时，会把{" "}
            <code className="font-mono">secret_ref:#id</code>{" "}
            展开为对应凭据明文（便于复测）；页面展示仍保持脱敏/占位。仅对本任务生效，默认关闭。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex items-center justify-between gap-4">
          <Label htmlFor="export-plaintext" className="text-sm font-normal text-muted-foreground">
            {exportPlaintext ? "已开启 · 复制/下载将包含明文凭据" : "已关闭 · 复制/下载仅保留占位/脱敏"}
          </Label>
          <Switch
            id="export-plaintext"
            checked={exportPlaintext}
            disabled={savingExportPlaintext}
            onCheckedChange={(v) => {
              if (v) setConfirmExportOpen(true);
              else void applyExportPlaintext(false);
            }}
          />
        </CardContent>
      </Card>

      {/* 手动录入 */}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm">手动录入</CardTitle>
          <CardDescription>
            默认显示常用字段，类型 / 来源等可从「添加字段」按需加入；账号明文展示，密码/明文写入后仅显示掩码。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap items-end gap-2">
            {showKind && (
              <div className="flex min-w-[8rem] flex-1 flex-col gap-1.5">
                <div className="flex items-center justify-between gap-1">
                  <Label htmlFor="secret-kind" className="text-xs">
                    类型
                  </Label>
                  <button
                    type="button"
                    className="text-muted-foreground hover:text-foreground"
                    aria-label="收起类型字段"
                    title="移除字段"
                    onClick={() => {
                      setShowKind(false);
                      setKind("password");
                    }}
                  >
                    <XIcon className="size-3" />
                  </button>
                </div>
                <Input
                  id="secret-kind"
                  className="h-8 text-sm"
                  value={kind}
                  onChange={(e) => setKind(e.target.value)}
                  placeholder="password"
                />
              </div>
            )}
            <div className="flex min-w-[10rem] flex-1 flex-col gap-1.5">
              <Label htmlFor="secret-label" className="text-xs">
                名称
              </Label>
              <Input
                id="secret-label"
                className="h-8 text-sm"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="srmwebapi 管理员账号"
              />
            </div>
            <div className="flex min-w-[10rem] flex-1 flex-col gap-1.5">
              <Label htmlFor="secret-username" className="text-xs">
                账号（明文展示）
              </Label>
              <Input
                id="secret-username"
                className="h-8 text-sm"
                autoComplete="off"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin@example.com"
              />
            </div>
            <div className="flex min-w-[10rem] flex-1 flex-col gap-1.5">
              <Label htmlFor="secret-value" className="text-xs">
                密码 / 明文
              </Label>
              <Input
                id="secret-value"
                type="password"
                autoComplete="off"
                className="h-8 text-sm"
                value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder="仅写入后不再显示"
              />
            </div>
            {showSource && (
              <div className="flex min-w-[10rem] flex-1 flex-col gap-1.5">
                <div className="flex items-center justify-between gap-1">
                  <Label htmlFor="secret-source" className="text-xs">
                    来源
                  </Label>
                  <button
                    type="button"
                    className="text-muted-foreground hover:text-foreground"
                    aria-label="收起来源字段"
                    title="移除字段"
                    onClick={() => {
                      setShowSource(false);
                      setSourceRef("");
                    }}
                  >
                    <XIcon className="size-3" />
                  </button>
                </div>
                <Input
                  id="secret-source"
                  className="h-8 text-sm"
                  value={sourceRef}
                  onChange={(e) => setSourceRef(e.target.value)}
                  placeholder="finding #12 | config 第 42 行"
                />
              </div>
            )}
            <Button size="sm" className="h-8 shrink-0" disabled={busy || !value} onClick={() => void create()}>
              {busy ? <Spinner data-icon="inline-start" /> : <PlusIcon data-icon="inline-start" />}
              写入
            </Button>
            {(!showKind || !showSource) && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="sm" variant="outline" className="h-8 shrink-0">
                    <ListPlusIcon data-icon="inline-start" /> 添加字段
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {!showKind && (
                    <DropdownMenuItem onSelect={() => setShowKind(true)}>
                      类型
                      <span className="text-muted-foreground text-xs">password / token / cookie</span>
                    </DropdownMenuItem>
                  )}
                  {!showSource && (
                    <DropdownMenuItem onSelect={() => setShowSource(true)}>
                      来源
                      <span className="text-muted-foreground text-xs">finding #12 | config 第 42 行</span>
                    </DropdownMenuItem>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            )}
          </div>
        </CardContent>
      </Card>

      {/* 审计折叠区 */}
      <Card className="overflow-hidden py-0">
        <div className="flex items-center justify-between gap-2 border-b px-4 py-3">
          <CardTitle className="text-sm">查看审计（{reveals.length}）</CardTitle>
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={busy || reveals.length === 0}
              onClick={() => setClearAuditOpen(true)}
            >
              <Trash2Icon data-icon="inline-start" /> 清理历史
            </Button>
            <Button size="sm" variant="outline" onClick={() => setShowAudit((v) => !v)}>
              {showAudit ? "收起" : "展开"}
            </Button>
          </div>
        </div>
        {auditContent}
      </Card>

      <AlertDialog open={confirmExportOpen} onOpenChange={(open) => !open && setConfirmExportOpen(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>开启「复制/下载包含明文凭据」？</AlertDialogTitle>
            <AlertDialogDescription>
              开启后，本任务漏洞详情页复制摘要、证据、详细报告及下载报告时会把 secret_ref
              展开为凭据明文，请确认仅用于授权复测。页面展示仍保持脱敏/占位，可随时关闭。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmEnableExport()} disabled={savingExportPlaintext}>
              {savingExportPlaintext ? <Spinner data-icon="inline-start" /> : null}
              确认开启
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog open={!!editTarget} onOpenChange={(open) => !open && setEditTarget(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>编辑凭据 · #{editTarget?.id}</DialogTitle>
            <DialogDescription>可修改名称、类型与账号；密码/密钥明文不支持修改。</DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="edit-secret-label">名称</Label>
              <Input
                id="edit-secret-label"
                className="h-8 text-sm"
                value={editLabel}
                onChange={(e) => setEditLabel(e.target.value)}
                disabled={busy}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="edit-secret-kind">类型</Label>
              <Input
                id="edit-secret-kind"
                className="h-8 text-sm"
                value={editKind}
                onChange={(e) => setEditKind(e.target.value)}
                disabled={busy}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="edit-secret-username">账号（明文展示）</Label>
              <Input
                id="edit-secret-username"
                className="h-8 text-sm"
                autoComplete="off"
                value={editUsername}
                onChange={(e) => setEditUsername(e.target.value)}
                disabled={busy}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditTarget(null)} disabled={busy}>
              取消
            </Button>
            <Button onClick={() => void saveEdit()} disabled={busy}>
              {busy ? <Spinner data-icon="inline-start" /> : null}
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={!!removeTarget} onOpenChange={(open) => !open && setRemoveTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除凭据「{removeTarget?.label || `#${removeTarget?.id ?? ""}`}」？</AlertDialogTitle>
            <AlertDialogDescription>
              删除后密文与掩码一并移除，已有审计记录保留（如需清除请在审计区点「清理历史」）。依赖该凭据的 use_secret
              调用将失败。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void remove()} disabled={busy}>
              {busy ? <Spinner data-icon="inline-start" /> : null}
              确认删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={clearAuditOpen} onOpenChange={(open) => !open && setClearAuditOpen(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>清理本任务的查看/代发审计记录？</AlertDialogTitle>
            <AlertDialogDescription>
              将永久删除本任务全部 {reveals.length}{" "}
              条审计记录（谁、何时查看明文或代发请求），无法恢复；凭据本身不受影响。删除凭据不会自动删除审计，如需清除历史请在此手动清理。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void clearAudit()} disabled={busy}>
              {busy ? <Spinner data-icon="inline-start" /> : null}
              确认清理
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog open={!!revealed} onOpenChange={(open) => !open && setRevealed(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>凭据明文 · {revealed?.label}</DialogTitle>
            <DialogDescription>本次查看已写入审计记录。请勿把明文粘贴进 fact / 证据 / 报告。</DialogDescription>
          </DialogHeader>
          {revealed?.username ? (
            <div className="text-sm">
              <span className="text-muted-foreground">账号：</span>
              <span className="font-mono">{revealed.username}</span>
            </div>
          ) : null}
          <pre className="max-h-60 overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs break-all whitespace-pre-wrap">
            {revealed?.value}
          </pre>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                if (!revealed?.value) return;
                void copyText(revealed.value).then((ok) => {
                  if (ok) toast.success("已复制");
                  else toast.error("复制失败，请手动选择复制");
                });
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
