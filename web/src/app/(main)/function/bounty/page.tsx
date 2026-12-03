"use client";

import * as React from "react";

import { RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import {
  BOUNTY_PROVIDERS,
  type BountyCatalog,
  type BountyCatalogView,
  type BountyProgramFilters,
  type BountySyncSummary,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  BountyEmpty,
  BountyError,
  BountyHeading,
  BountySearch,
  BountySelect,
  bountyError,
  bountyID,
  bountyLabel,
  SyncResults,
  useBountyFormats,
} from "./_components/bounty-ui";
import { ProgramDetail } from "./_components/program-detail";

const views = ["all", "accepting", "issues"] as const;
const sorts = ["default", "payout_desc", "synced_desc", "updated_desc"] as const;
const programStatuses = [
  "draft",
  "launching",
  "launch_paused",
  "active",
  "paused",
  "finalizing",
  "ended",
  "canceling",
  "canceled",
  "unknown",
] as const;
const submissionStatuses = ["not_open", "accepting", "paused", "closed", "unknown"] as const;
const syncStatuses = ["synced", "error", "unavailable"] as const;
const visibility = ["public", "registered", "private", "unknown"] as const;
const participation = ["open", "application", "invitation", "unknown"] as const;
const programKinds = ["bounty", "vdp", "other", "unknown"] as const;
const columns = ["name", "status", "payout", "scope", "last_synced_at"] as const;
const emptyCounts: BountyCatalog["counts"] = { all: 0, accepting: 0, issues: 0 };

export default function BountyCatalogPage() {
  const { ui, liveUI } = useUITranslation();
  const { formatDate, formatReward } = useBountyFormats();
  const [filters, setFilters] = React.useState<BountyProgramFilters>({});
  const [view, setView] = React.useState<BountyCatalogView>("all");
  const [search, setSearch] = React.useState("");
  const q = React.useDeferredValue(search);
  const [catalog, setCatalog] = React.useState<BountyCatalog | null>(null);
  const [error, setError] = React.useState<unknown>(null);
  const [loading, setLoading] = React.useState(true);
  const [syncing, setSyncing] = React.useState(false);
  const [results, setResults] = React.useState<BountySyncSummary[]>([]);
  const [selectedID, setSelectedID] = React.useState<number | null>(null);
  const [revision, reload] = React.useReducer((state: number) => state + 1, 0);
  const counts = catalog?.counts ?? emptyCounts;

  React.useEffect(() => {
    setSelectedID(bountyID(new URLSearchParams(window.location.search), "program"));
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: The revision refreshes the same request after a mutation or retry.
  React.useEffect(() => {
    let ignore = false;
    setLoading(true);
    setError(null);
    api
      .bountyPrograms({ ...filters, q, view })
      .then((value) => {
        if (!ignore) setCatalog(value);
      })
      .catch((e: unknown) => {
        if (!ignore) setError(e);
      })
      .finally(() => {
        if (!ignore) setLoading(false);
      });
    return () => {
      ignore = true;
    };
  }, [filters, q, view, revision]);

  function updateFilter<K extends keyof BountyProgramFilters>(name: K, value: BountyProgramFilters[K]) {
    setFilters((current) => ({ ...current, [name]: value }));
  }

  function clearFilters() {
    setFilters({});
    setSearch("");
    setView("all");
  }

  async function sync() {
    setSyncing(true);
    try {
      const result = await api.syncBounty();
      setResults(result.providers);
      if (result.providers.some((row) => row.state !== "connected" || row.errors > 0 || row.unavailable > 0)) {
        toast.warning(liveUI("bounty.syncWithIssues"));
      } else {
        toast.success(liveUI("bounty.syncFinished"));
      }
      if (result.auto_task?.created) {
        toast.success(liveUI("bounty.autoTaskCreated", { count: result.auto_task.created }));
      }
      reload();
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setSyncing(false);
    }
  }

  function filterLabel(name: string, value: string) {
    return bountyLabel(ui, name, value);
  }

  function filterAll(name: string) {
    return ui("bounty.filter", { label: ui(`bounty.field.${name}`), value: ui("common.all") });
  }

  return (
    <div className="space-y-4 p-4 md:p-6">
      <BountyHeading
        title={ui("bounty.catalogTitle")}
        description={ui("bounty.catalogDescription")}
        actions={
          <Button disabled={syncing} onClick={() => void sync()}>
            <RefreshCwIcon className={cn(syncing && "animate-spin")} />
            {ui(syncing ? "bounty.syncing" : "bounty.sync")}
          </Button>
        }
      />
      <SyncResults results={results} />
      <Tabs value={view} onValueChange={(value) => setView(views.find((item) => item === value) ?? "all")}>
        <TabsList className="h-auto max-w-full flex-wrap justify-start">
          {views.map((id) => (
            <TabsTrigger key={id} value={id}>
              {ui("bounty.viewCount", { label: bountyLabel(ui, "view", id), count: counts[id] })}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      <Card>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <BountySearch label={ui("bounty.searchPrograms")} value={search} onChange={setSearch} />
            <BountySelect
              label={ui("bounty.field.provider")}
              all={filterAll("provider")}
              values={BOUNTY_PROVIDERS}
              value={filters.provider ?? ""}
              toLabel={(v) => filterLabel("provider", v)}
              onChange={(v) => updateFilter("provider", v)}
            />
            <BountySelect
              label={ui("bounty.field.status")}
              all={filterAll("status")}
              values={programStatuses}
              value={filters.status ?? ""}
              toLabel={(v) => filterLabel("status", v)}
              onChange={(v) => updateFilter("status", v)}
            />
            <BountySelect
              label={ui("bounty.field.submission_status")}
              all={filterAll("submission_status")}
              values={submissionStatuses}
              value={filters.submission_status ?? ""}
              toLabel={(v) => filterLabel("submission_status", v)}
              onChange={(v) => updateFilter("submission_status", v)}
            />
            <Button variant="ghost" onClick={clearFilters}>
              {ui("bounty.clearFilters")}
            </Button>
          </div>
          <details className="text-sm">
            <summary className="w-fit cursor-pointer rounded-sm px-1 py-1 font-medium text-muted-foreground focus-visible:outline-ring">
              {ui("bounty.moreFilters")}
            </summary>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <BountySelect
                label={ui("bounty.field.visibility")}
                all={filterAll("visibility")}
                values={visibility}
                value={filters.visibility ?? ""}
                toLabel={(v) => filterLabel("visibility", v)}
                onChange={(v) => updateFilter("visibility", v)}
              />
              <BountySelect
                label={ui("bounty.field.participation")}
                all={filterAll("participation")}
                values={participation}
                value={filters.participation ?? ""}
                toLabel={(v) => filterLabel("participation", v)}
                onChange={(v) => updateFilter("participation", v)}
              />
              <BountySelect
                label={ui("bounty.field.sync_status")}
                all={filterAll("sync_status")}
                values={syncStatuses}
                value={filters.sync_status ?? ""}
                toLabel={(v) => filterLabel("sync_status", v)}
                onChange={(v) => updateFilter("sync_status", v)}
              />
              <BountySelect
                label={ui("bounty.field.kind")}
                all={filterAll("kind")}
                values={programKinds}
                value={filters.kind ?? ""}
                toLabel={(v) => filterLabel("kind", v)}
                onChange={(v) => updateFilter("kind", v)}
              />
              <Input
                className="w-32"
                aria-label={ui("bounty.field.payout_currency")}
                placeholder={ui("bounty.field.payout_currency")}
                value={filters.currency ?? ""}
                onChange={(e) => updateFilter("currency", e.target.value.toUpperCase())}
              />
            </div>
          </details>
        </CardContent>
      </Card>
      <div className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground text-sm">
        <p aria-live="polite">
          {loading ? ui("common.loading") : ui("bounty.result", { count: catalog?.programs.length ?? 0 })}
        </p>
        <BountySelect
          label={ui("bounty.sort")}
          values={sorts}
          value={filters.sort ?? "default"}
          toLabel={(v) => filterLabel("sort", v)}
          onChange={(v) => updateFilter("sort", v || "default")}
        />
      </div>
      {error ? (
        <BountyError message={bountyError(ui, error)} retry={reload} />
      ) : (
        <Card className="py-0" aria-busy={loading}>
          <Table>
            <TableHeader>
              <TableRow>
                {columns.map((key) => (
                  <TableHead key={key}>{ui(`bounty.field.${key}`)}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {catalog?.programs.map((row) => (
                <TableRow
                  className={cn(
                    "cursor-pointer",
                    (row.status === "ended" || row.status === "canceled") && "bg-muted/35 text-muted-foreground",
                  )}
                  key={row.id}
                  onClick={() => setSelectedID(row.id)}
                >
                  <TableCell className="min-w-44">
                    <Button
                      variant="link"
                      className="h-auto max-w-full whitespace-normal p-0 text-left font-medium text-foreground"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedID(row.id);
                      }}
                    >
                      {row.name}
                    </Button>
                    <p className="mt-1 text-muted-foreground text-xs">
                      {bountyLabel(ui, "provider", row.provider)}
                      {row.provider !== "chaos" && ` · ${row.external_id}`}
                    </p>
                    {row.task_id !== null && (
                      <Badge variant="outline" className="mt-1">
                        {ui("bounty.taskCreated")}
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell>
                    <Badge variant={row.status === "active" ? "secondary" : "outline"}>
                      {bountyLabel(ui, "status", row.status)}
                    </Badge>
                    <p className="mt-1 text-muted-foreground text-xs">
                      {bountyLabel(ui, "submission_status", row.submission_status)}
                    </p>
                  </TableCell>
                  <TableCell className="font-medium tabular-nums">{formatReward(row)}</TableCell>
                  <TableCell>
                    <p className="text-xs">
                      {row.provider === "chaos"
                        ? ui("bounty.unknown")
                        : ui("bounty.scopeCounts", {
                            in: row.scope_in,
                            out: row.scope_out,
                            unknown: row.scope_unknown,
                          })}
                    </p>
                    {row.scope_no_bounty > 0 && (
                      <Badge variant="destructive" className="mt-1">
                        {ui("bounty.containsUnpaid")}
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs">
                    <p>{formatDate(row.last_synced_at)}</p>
                    {row.sync_status !== "synced" && (
                      <Badge className="mt-1" variant="destructive">
                        {bountyLabel(ui, "sync_status", row.sync_status)}
                      </Badge>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!loading && !catalog?.programs.length && <BountyEmpty>{ui("bounty.emptyPrograms")}</BountyEmpty>}
        </Card>
      )}
      {selectedID !== null && (
        <ProgramDetail
          key={selectedID}
          id={selectedID}
          revision={revision}
          close={() => setSelectedID(null)}
          onRetry={reload}
        />
      )}
    </div>
  );
}
