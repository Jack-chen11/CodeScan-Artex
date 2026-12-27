"use client";

import * as React from "react";

import {
  AlertCircleIcon,
  CheckIcon,
  CopyIcon,
  KeyRoundIcon,
  PlugIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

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
import { Checkbox } from "@/components/ui/checkbox";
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
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { MCPAccessOverview, MCPAccessToken, MCPIssuedToken } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTime(ts?: string | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function FormError({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="border-destructive/40 bg-destructive/5 text-destructive flex items-start gap-1.5 rounded-md border px-2.5 py-1.5 text-xs"
    >
      <AlertCircleIcon className="mt-px size-3.5 shrink-0" />
      <span className="min-w-0 break-words">{message}</span>
    </div>
  );
}

function createButtonLabel(busy: boolean, write: boolean): string {
  if (busy) return "创建中…";
  return write ? "创建可写令牌" : "创建只读令牌";
}

function TokenStatusBadge({ status }: { status: MCPAccessToken["status"] }) {
  if (status === "active") return <Badge className="font-normal">有效</Badge>;
  if (status === "expired")
    return (
      <Badge variant="secondary" className="font-normal">
        已过期
      </Badge>
    );
  return (
    <Badge variant="outline" className="font-normal">
      已撤销
    </Badge>
  );
}

export default function MCPAccessPage() {
  const [overview, setOverview] = React.useState<MCPAccessOverview | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");
  const [viewAll, setViewAll] = React.useState(false);
  const [origin, setOrigin] = React.useState("");
  const [copied, setCopied] = React.useState<"token" | "url" | "">("");

  // 对外服务开关（管理员）
  const [savingEnabled, setSavingEnabled] = React.useState(false);
  const [enabledError, setEnabledError] = React.useState("");

  // 创建令牌
  const [name, setName] = React.useState("");
  const [expiryDays, setExpiryDays] = React.useState("");
  const [allowWrite, setAllowWrite] = React.useState(false);
  const [selectedProjects, setSelectedProjects] = React.useState<number[]>([]);
  const [createBusy, setCreateBusy] = React.useState(false);
  const [createError, setCreateError] = React.useState("");
  const [issued, setIssued] = React.useState<MCPIssuedToken | null>(null);

  // 撤销令牌
  const [pendingRevoke, setPendingRevoke] = React.useState<MCPAccessToken | null>(null);
  const [revokeBusy, setRevokeBusy] = React.useState(false);
  const [revokeError, setRevokeError] = React.useState("");

  const fetchOverview = React.useCallback(async (all: boolean) => {
    setLoading(true);
    setLoadError("");
    try {
      const data = await api.mcpAccess(all);
      setOverview(data);
      setViewAll(data.view_all);
    } catch (e) {
      setLoadError("加载失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void fetchOverview(false);
  }, [fetchOverview]);

  React.useEffect(() => {
    // dev 模式前端在 :5173，后端仍在 :7878；静态导出/单二进制模式同源。
    const dev = window.location.port === "5173";
    setOrigin(dev ? `${window.location.protocol}//${window.location.hostname}:7878` : window.location.origin);
  }, []);

  const endpointUrl = `${origin}${overview?.endpoint_path ?? "/mcp"}`;

  function projectLabel(id: number): string {
    const hit = overview?.projects.find((p) => p.id === id);
    return hit ? hit.display_name : `项目 #${id}`;
  }

  function toggleProject(id: number, on: boolean) {
    setSelectedProjects((prev) => {
      if (on) return prev.includes(id) ? prev : [...prev, id];
      return prev.filter((x) => x !== id);
    });
  }

  async function copyText(text: string, key: "token" | "url") {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(key);
      toast.success(key === "token" ? "令牌已复制" : "接入地址已复制");
      window.setTimeout(() => setCopied(""), 1500);
    } catch {
      toast.error("复制失败，请手动选择文本复制");
    }
  }

  async function toggleEnabled(enabled: boolean) {
    if (!overview) return;
    setSavingEnabled(true);
    setEnabledError("");
    try {
      await api.setMCPAccessEnabled(enabled);
      setOverview((prev) => (prev ? { ...prev, enabled } : prev));
      toast.success(enabled ? "已开启对外 MCP 服务" : "已关闭对外 MCP 服务");
    } catch (e) {
      setEnabledError("切换失败：" + (e as Error).message);
    } finally {
      setSavingEnabled(false);
    }
  }

  async function submitCreate() {
    if (!overview) return;
    const trimmed = name.trim();
    if (!trimmed) {
      setCreateError("请填写令牌名称。");
      return;
    }
    const rawDays = expiryDays.trim();
    const days = rawDays === "" ? overview.default_expiry_days : Number.parseInt(rawDays, 10);
    if (!Number.isFinite(days) || days < 1 || days > overview.max_expiry_days) {
      setCreateError(`有效期必须是 1–${overview.max_expiry_days} 之间的整数天数。`);
      return;
    }
    setCreateBusy(true);
    setCreateError("");
    try {
      const res = await api.createMCPAccessToken({
        name: trimmed,
        expires_in_days: days,
        project_ids: selectedProjects,
        allow_write: allowWrite,
      });
      setIssued(res);
      setName("");
      setExpiryDays("");
      setAllowWrite(false);
      setSelectedProjects([]);
      toast.success(`已创建令牌：${trimmed}`);
      await fetchOverview(viewAll);
    } catch (e) {
      setCreateError("创建失败：" + (e as Error).message);
    } finally {
      setCreateBusy(false);
    }
  }

  function openRevoke(t: MCPAccessToken) {
    setRevokeError("");
    setPendingRevoke(t);
  }

  async function submitRevoke() {
    const t = pendingRevoke;
    if (!t) return;
    setRevokeBusy(true);
    setRevokeError("");
    try {
      await api.revokeMCPAccessToken(t.id);
      toast.success(`已撤销令牌：${t.name}`);
      setPendingRevoke(null);
      await fetchOverview(viewAll);
    } catch (e) {
      setRevokeError("撤销失败：" + (e as Error).message);
    } finally {
      setRevokeBusy(false);
    }
  }

  function changeViewAll(next: boolean) {
    setViewAll(next);
    void fetchOverview(next);
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">MCP 接入</h1>
          <p className="text-muted-foreground text-sm">
            通过 MCP（Streamable HTTP）向 AI 客户端开放已入库的代码审计结果与任务控制能力；令牌明文只在创建时显示一次。
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-3">
          {overview?.is_admin && (
            <label htmlFor="mcp-view-all" className="flex cursor-pointer items-center gap-2 text-sm">
              <Checkbox
                id="mcp-view-all"
                checked={viewAll}
                onCheckedChange={(v) => changeViewAll(v === true)}
                aria-label="查看全部账号的令牌与调用记录"
              />
              查看全部账号
            </label>
          )}
          <Button variant="outline" size="sm" onClick={() => void fetchOverview(viewAll)} disabled={loading}>
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
            刷新
          </Button>
        </div>
      </div>

      <FormError message={loadError} />

      {!overview && loading && <p className="text-muted-foreground text-sm">加载中…</p>}

      {overview && (
        <>
          <Card>
            <CardHeader className="flex flex-row items-start justify-between gap-3">
              <div className="min-w-0">
                <CardTitle className="flex items-center gap-2 text-base">
                  <PlugIcon className="size-4" /> 对外服务
                  <Badge variant={overview.enabled ? "default" : "secondary"}>
                    {overview.enabled ? "已开启" : "已关闭"}
                  </Badge>
                </CardTitle>
                <CardDescription>
                  {overview.enabled
                    ? "客户端可使用有效个人访问令牌调用 /mcp；关闭开关会立即对所有令牌生效（/mcp 返回 404）。"
                    : "默认关闭：此时 /mcp 对所有请求返回 404，已签发的令牌也无法调用。"}
                </CardDescription>
              </div>
              {overview.is_admin && (
                <div className="flex shrink-0 items-center gap-2">
                  <Label htmlFor="mcp-enabled" className="text-muted-foreground text-xs">
                    允许对外访问
                  </Label>
                  <Switch
                    id="mcp-enabled"
                    checked={overview.enabled}
                    disabled={savingEnabled}
                    onCheckedChange={(v) => void toggleEnabled(v === true)}
                    aria-label="对外服务开关"
                  />
                </div>
              )}
            </CardHeader>
            <CardContent className="space-y-3">
              {!overview.is_admin && <p className="text-muted-foreground text-xs">仅管理员可切换对外服务开关。</p>}
              <FormError message={enabledError} />
              <div className="grid gap-2 text-sm md:grid-cols-[7rem_1fr] md:items-start">
                <span className="text-muted-foreground">接入地址</span>
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs break-all">{endpointUrl}</code>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="size-6"
                    onClick={() => void copyText(endpointUrl, "url")}
                    aria-label="复制接入地址"
                  >
                    {copied === "url" ? <CheckIcon className="size-3.5" /> : <CopyIcon className="size-3.5" />}
                  </Button>
                </div>
                <span className="text-muted-foreground">传输 / 鉴权</span>
                <span className="text-sm">
                  Streamable HTTP（POST）；请求头{" "}
                  <code className="bg-muted rounded px-1 font-mono text-xs">
                    Authorization: Bearer &lt;个人访问令牌&gt;
                  </code>
                </span>
                <span className="text-muted-foreground">令牌说明</span>
                <span className="text-muted-foreground text-xs leading-5">
                  只读令牌只能调用查询工具；创建时勾选「允许写操作（allow_write）」的令牌额外获得 6
                  个控制/协作工具。令牌不是权限授予凭证：每次调用都会按账号当前部门角色与任务可见性重新判定。浏览器登录
                  JWT / Cookie / 查询参数不能用于 <code>/mcp</code>。
                </span>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">可用工具（{overview.tools.length}）</CardTitle>
              <CardDescription>
                只读令牌只能看到「只读」工具；可写令牌额外可见「可写」工具。所有调用（含失败）都会写入审计日志。
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-56">工具</TableHead>
                    <TableHead>说明</TableHead>
                    <TableHead className="w-40">权限</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {overview.tools.map((t) => (
                    <TableRow key={t.name}>
                      <TableCell>
                        <code className="font-mono text-xs">{t.name}</code>
                      </TableCell>
                      <TableCell className="text-sm">{t.title}</TableCell>
                      <TableCell>
                        {t.requires_write ? (
                          <Badge variant="destructive" className="font-normal">
                            可写 · allow_write
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="font-normal">
                            只读
                          </Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <KeyRoundIcon className="size-4" /> 创建个人访问令牌
              </CardTitle>
              <CardDescription>
                令牌属于当前登录账号；明文只在创建成功后显示一次，平台只保存 SHA-256 摘要，无法找回。
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="mcp-token-name">名称</Label>
                  <Input
                    id="mcp-token-name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="例如 claude-code / 本地脚本"
                    maxLength={80}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="mcp-token-days">有效期（天）</Label>
                  <Input
                    id="mcp-token-days"
                    type="number"
                    min={1}
                    max={overview.max_expiry_days}
                    value={expiryDays}
                    onChange={(e) => setExpiryDays(e.target.value)}
                    placeholder={`留空用默认 ${overview.default_expiry_days} 天，最多 ${overview.max_expiry_days} 天`}
                  />
                </div>
              </div>

              <div className="border-destructive/30 bg-destructive/5 rounded-md border p-3">
                <label htmlFor="mcp-allow-write" className="flex cursor-pointer items-start gap-2 text-sm">
                  <Checkbox
                    id="mcp-allow-write"
                    checked={allowWrite}
                    onCheckedChange={(v) => setAllowWrite(v === true)}
                    aria-label="允许写操作 allow_write"
                    className="mt-0.5"
                  />
                  <span className="min-w-0">
                    <span className="flex items-center gap-1.5 font-medium">
                      <ShieldAlertIcon className="text-destructive size-3.5" />
                      允许写操作（allow_write）
                    </span>
                    <span className="text-muted-foreground block text-xs leading-5">
                      额外开放
                      create_task（创建代码审计任务）、control_task（启动/暂停/继续）、add_task_hint（注入战略提示）、add_task_goal（新增审计目标）、send_task_message（给主
                      Agent
                      发消息）、update_finding（更新漏洞处置）。能力位不授予权限：每次调用仍按账号当前部门角色与任务可见性判定；纯部门访客无法创建可写令牌。不勾选则为只读令牌。
                    </span>
                  </span>
                </label>
              </div>

              <div className="grid gap-2">
                <Label>项目范围（可选，不选表示不限定）</Label>
                {overview.projects.length === 0 ? (
                  <p className="text-muted-foreground text-xs">
                    当前账号没有可选项目；不选项目即为不限定（仍受账号当前可见范围约束）。
                  </p>
                ) : (
                  <div className="max-h-44 space-y-1 overflow-y-auto rounded-md border p-2">
                    {overview.projects.map((p) => {
                      const checked = selectedProjects.includes(p.id);
                      return (
                        <label
                          key={p.id}
                          htmlFor={`mcp-project-${p.id}`}
                          className={cn(
                            "flex items-center gap-2 rounded px-1.5 py-1 text-sm",
                            p.archived ? "cursor-not-allowed opacity-60" : "hover:bg-muted/60 cursor-pointer",
                          )}
                        >
                          <Checkbox
                            id={`mcp-project-${p.id}`}
                            checked={checked}
                            disabled={p.archived}
                            onCheckedChange={(on) => toggleProject(p.id, on === true)}
                            aria-label={`限定到项目「${p.display_name}」`}
                          />
                          <span className="min-w-0 flex-1 truncate" title={p.display_name}>
                            {p.display_name}
                          </span>
                          <span className="text-muted-foreground text-xs">#{p.id}</span>
                          {p.archived && (
                            <Badge variant="outline" className="font-normal">
                              已归档
                            </Badge>
                          )}
                        </label>
                      );
                    })}
                  </div>
                )}
                <p className="text-muted-foreground text-xs">
                  选择后该令牌只能访问所选项目（范围外按不存在处理），且不能创建新项目；已归档项目不可选。
                  {overview.projects_truncated ? " 可选项目超过 100 个，此处只列出前 100 个。" : ""}
                </p>
              </div>

              <FormError message={createError} />
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" onClick={() => void submitCreate()} disabled={createBusy}>
                  <PlusIcon className="size-3.5" />
                  {createButtonLabel(createBusy, allowWrite)}
                </Button>
                <span className="text-muted-foreground text-xs">每个账号有效令牌上限：{overview.token_limit} 个</span>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">访问令牌{viewAll ? "（全部账号）" : ""}</CardTitle>
              <CardDescription>
                共 {overview.tokens.length} 个 · 明文与哈希不会在此展示；撤销在下一次调用立即生效。
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              {overview.tokens.length === 0 ? (
                <p className="text-muted-foreground p-6 text-sm">还没有令牌。在上方创建第一个个人访问令牌。</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      {viewAll && <TableHead>账号</TableHead>}
                      <TableHead>名称</TableHead>
                      <TableHead>前缀</TableHead>
                      <TableHead>权限</TableHead>
                      <TableHead>项目范围</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead>有效期至</TableHead>
                      <TableHead>最近使用</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {overview.tokens.map((t) => (
                      <TableRow key={t.id}>
                        {viewAll && <TableCell className="text-sm">{t.owner_name || t.owner || "—"}</TableCell>}
                        <TableCell className="font-medium">{t.name}</TableCell>
                        <TableCell>
                          <code className="font-mono text-xs">{t.prefix}</code>
                        </TableCell>
                        <TableCell>
                          {t.allow_write ? (
                            <Badge variant="destructive" className="font-normal">
                              可写
                            </Badge>
                          ) : (
                            <Badge variant="outline" className="font-normal">
                              只读
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          {t.project_ids.length === 0 ? (
                            <span className="text-muted-foreground text-xs">不限定</span>
                          ) : (
                            <div className="flex max-w-[18rem] flex-wrap gap-1">
                              {t.project_ids.map((pid) => (
                                <Badge key={pid} variant="outline" className="font-normal">
                                  {projectLabel(pid)}
                                </Badge>
                              ))}
                            </div>
                          )}
                        </TableCell>
                        <TableCell>
                          <TokenStatusBadge status={t.status} />
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs whitespace-nowrap">
                          {fmtTime(t.expires_at)}
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs whitespace-nowrap">
                          {t.last_used_at ? fmtTime(t.last_used_at) : "从未使用"}
                        </TableCell>
                        <TableCell className="text-right">
                          {t.status !== "revoked" ? (
                            <Button variant="outline" size="sm" onClick={() => openRevoke(t)}>
                              <Trash2Icon className="size-3.5" />
                              撤销
                            </Button>
                          ) : (
                            <span className="text-muted-foreground text-xs whitespace-nowrap">
                              {t.revoked_at ? fmtTime(t.revoked_at) : "已撤销"}
                            </span>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">最近调用审计</CardTitle>
              <CardDescription>
                {viewAll ? "全部账号" : "当前账号"}最近 30 次 tools/call 元数据（不记录令牌、检索词、报告或证据正文）。
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              {overview.audit.length === 0 ? (
                <p className="text-muted-foreground p-6 text-sm">暂无调用记录。</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>时间</TableHead>
                      {viewAll && <TableHead>账号</TableHead>}
                      <TableHead>工具</TableHead>
                      <TableHead>项目</TableHead>
                      <TableHead>结果</TableHead>
                      <TableHead className="text-right">耗时</TableHead>
                      <TableHead className="text-right">条数</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {overview.audit.map((a) => (
                      <TableRow key={a.id}>
                        <TableCell className="text-muted-foreground text-xs whitespace-nowrap">
                          {fmtTime(a.created_at)}
                        </TableCell>
                        {viewAll && <TableCell className="text-sm">{a.username || "—"}</TableCell>}
                        <TableCell>
                          <code className="font-mono text-xs">{a.tool}</code>
                        </TableCell>
                        <TableCell className="text-sm">{a.project_id ? `#${a.project_id}` : "—"}</TableCell>
                        <TableCell>
                          {a.success ? (
                            <Badge variant="secondary" className="font-normal">
                              成功
                            </Badge>
                          ) : (
                            <Badge variant="destructive" className="font-normal">
                              失败{a.error_code ? ` · ${a.error_code}` : ""}
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell className="text-muted-foreground text-right text-xs tabular-nums">
                          {a.duration_ms} ms
                        </TableCell>
                        <TableCell className="text-muted-foreground text-right text-xs tabular-nums">
                          {a.result_count}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </>
      )}

      <Dialog
        open={!!issued}
        onOpenChange={(o) => {
          if (!o) setIssued(null);
        }}
      >
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>令牌已创建</DialogTitle>
            <DialogDescription>
              {issued?.notice ?? "令牌仅在本次响应中显示一次，请立即复制保存；关闭后将无法再次查看明文。"}
            </DialogDescription>
          </DialogHeader>
          {issued && (
            <div className="space-y-3">
              <div className="bg-muted/40 rounded-md border p-2.5">
                <code className="font-mono text-xs break-all select-all">{issued.token}</code>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="outline" onClick={() => void copyText(issued.token, "token")}>
                  {copied === "token" ? <CheckIcon className="size-3.5" /> : <CopyIcon className="size-3.5" />}
                  {copied === "token" ? "已复制" : "复制令牌"}
                </Button>
                <Badge variant="outline" className="font-normal">
                  {issued.item.allow_write ? "可写令牌" : "只读令牌"}
                </Badge>
                <span className="text-muted-foreground text-xs">前缀 {issued.item.prefix}</span>
              </div>
              <p className="text-muted-foreground text-xs leading-5">
                客户端配置：地址 <code>{endpointUrl}</code>，传输 Streamable HTTP，请求头{" "}
                <code>Authorization: Bearer &lt;上方的令牌&gt;</code>。
              </p>
            </div>
          )}
          <DialogFooter>
            <Button onClick={() => setIssued(null)}>我已保存，关闭</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={!!pendingRevoke}
        onOpenChange={(o) => {
          if (!o && !revokeBusy) setPendingRevoke(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>撤销令牌{pendingRevoke ? `「${pendingRevoke.name}」` : ""}？</AlertDialogTitle>
            <AlertDialogDescription>
              撤销后使用该令牌的 MCP 客户端在下一次调用会立即收到 401，且无法恢复。此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <FormError message={revokeError} />
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revokeBusy}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={revokeBusy}
              onClick={(e) => {
                e.preventDefault();
                void submitRevoke();
              }}
            >
              {revokeBusy ? "撤销中…" : "撤销"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
