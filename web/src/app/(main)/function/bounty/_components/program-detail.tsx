"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { AlertTriangleIcon, CopyIcon, ExternalLinkIcon, InfoIcon, PlayIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { BountyProgramDetail, BountyScope, BountyStance } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  BountyEmpty,
  BountyError,
  BountyFields,
  BountySearch,
  BountySelect,
  bountyError,
  bountyLabel,
  bountyMessage,
  externalBountyLink,
  useBountyFormats,
} from "./bounty-ui";

const tabs = ["overview", "scope"] as const;
const stances = ["in", "out", "unknown"] as const;

type ScopeFilter = { stance: BountyStance | ""; query: string };
const emptyScopeFilter: ScopeFilter = { stance: "", query: "" };

export function ProgramDetail({
  id,
  revision,
  close,
  onRetry,
}: {
  id: number;
  revision: number;
  close: () => void;
  onRetry: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const router = useRouter();
  const [detail, setDetail] = React.useState<BountyProgramDetail | null>(null);
  const [error, setError] = React.useState<unknown>(null);
  const [launching, setLaunching] = React.useState(false);
  const [tab, setTab] = React.useState("overview");
  const [scopeFilter, setScopeFilter] = React.useState(emptyScopeFilter);
  const isChaos = detail?.provider === "chaos";

  function showExcludedAssets() {
    setScopeFilter({ stance: "out", query: "" });
    setTab("scope");
  }

  async function launchTask() {
    if (!detail || launching) return;
    setLaunching(true);
    try {
      const task = await api.launchBountyTask(detail.id);
      toast.success(liveUI("bounty.taskLaunched"), {
        action: {
          label: liveUI("bounty.openTask"),
          onClick: () => router.push(`/function/tasks/detail?id=${task.id}`),
        },
      });
      onRetry();
      api
        .bountyProgram(detail.id)
        .then(setDetail)
        .catch(() => undefined);
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setLaunching(false);
    }
  }

  // biome-ignore lint/correctness/useExhaustiveDependencies: The revision refreshes the same request after a mutation or retry.
  React.useEffect(() => {
    let ignore = false;
    setError(null);
    api
      .bountyProgram(id)
      .then((value) => {
        if (!ignore) setDetail(value);
      })
      .catch((e: unknown) => {
        if (!ignore) setError(e);
      });
    return () => {
      ignore = true;
    };
  }, [id, revision]);

  return (
    <Sheet
      open
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      <SheetContent className="gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl">
        <SheetHeader className="shrink-0 border-b pr-14">
          <SheetTitle className="break-words">{detail?.name ?? ui("bounty.details")}</SheetTitle>
          <SheetDescription>
            {detail ? bountyLabel(ui, "provider", detail.provider) : ui("bounty.details")}
            {detail && !isChaos && ` · ${detail.external_id}`}
          </SheetDescription>
        </SheetHeader>
        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-4">
          {error ? <BountyError message={bountyError(ui, error)} retry={onRetry} /> : null}
          {!detail && !error && <BountyEmpty>{ui("common.loading")}</BountyEmpty>}
          {detail && (
            <>
              {detail.sync_status !== "synced" && (
                <Alert variant="destructive">
                  <AlertTriangleIcon />
                  <AlertTitle>{bountyLabel(ui, "sync_status", detail.sync_status)}</AlertTitle>
                  <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
                    <span>{bountyMessage(ui, detail.sync_error, "service_error")}</span>
                    <Button asChild variant="outline" size="sm">
                      <Link href={`/function/bounty/settings?provider=${detail.provider}`}>
                        {ui("bounty.goSettings")}
                      </Link>
                    </Button>
                  </AlertDescription>
                </Alert>
              )}
              <ProgramExclusions program={detail} onShowExcluded={showExcludedAssets} />
              {isChaos ? (
                <ProgramOverview program={detail} />
              ) : (
                <Tabs
                  value={tab}
                  onValueChange={(value) => {
                    setTab(value);
                    setScopeFilter(emptyScopeFilter);
                  }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <TabsList>
                      {tabs.map((entry) => (
                        <TabsTrigger key={entry} value={entry}>
                          {bountyLabel(ui, "tab", entry)}
                        </TabsTrigger>
                      ))}
                    </TabsList>
                    {detail.task_id !== null ? (
                      <Button size="sm" variant="outline" asChild>
                        <Link href={`/function/tasks/detail?id=${detail.task_id}`}>
                          <ExternalLinkIcon />
                          {ui("bounty.openTask")}
                        </Link>
                      </Button>
                    ) : (
                      <Button size="sm" disabled={launching} onClick={() => void launchTask()}>
                        <PlayIcon />
                        {ui(launching ? "bounty.launchingTask" : "bounty.launchTask")}
                      </Button>
                    )}
                  </div>
                  <TabsContent value="overview">
                    <ProgramOverview program={detail} />
                  </TabsContent>
                  <TabsContent value="scope">
                    <ProgramScopes scopes={detail.scopes} filter={scopeFilter} onFilterChange={setScopeFilter} />
                  </TabsContent>
                </Tabs>
              )}
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

export function ProgramExclusions({
  program,
  onShowExcluded,
}: {
  program: Pick<BountyProgramDetail, "provider" | "scopes" | "url">;
  onShowExcluded: () => void;
}) {
  const { ui } = useUITranslation();
  if (program.provider !== "intigriti") return null;

  const excluded = program.scopes.filter((scope) => scope.stance === "out").length;
  const sourceURL = externalBountyLink(program.url);
  return (
    <Alert role="note">
      <InfoIcon aria-hidden="true" />
      <AlertTitle>{ui("bounty.intigritiExclusions")}</AlertTitle>
      <AlertDescription className="space-y-2">
        <div className="font-medium text-foreground">
          {excluded ? ui("bounty.intigritiExcludedCount", { count: excluded }) : ui("bounty.intigritiNoExcludedAssets")}
        </div>
        <div>{ui("bounty.intigritiScopeNote")}</div>
        {(excluded > 0 || sourceURL) && (
          <div className="flex flex-wrap gap-2">
            {excluded > 0 && (
              <Button size="sm" variant="secondary" onClick={onShowExcluded}>
                {ui("bounty.showExcludedAssets")}
              </Button>
            )}
            {sourceURL && (
              <Button size="sm" variant="outline" asChild>
                <a href={sourceURL} target="_blank" rel="noreferrer">
                  {ui("bounty.openOriginal")} <ExternalLinkIcon aria-hidden="true" />
                </a>
              </Button>
            )}
          </div>
        )}
      </AlertDescription>
    </Alert>
  );
}

function ProgramOverview({ program }: { program: BountyProgramDetail }) {
  const { ui, liveUI } = useUITranslation();
  const { formatDate, formatReward } = useBountyFormats();
  const isChaos = program.provider === "chaos";
  const sourceURL = externalBountyLink(program.url, isChaos);
  const policy = program.policy_text;

  async function copyPolicy() {
    if (!policy) return;
    try {
      await navigator.clipboard.writeText(policy);
      toast.success(liveUI("bounty.copied"));
    } catch {
      toast.error(liveUI("bounty.copyFailed"));
    }
  }

  const summary = [
    { id: "payout", text: formatReward(program) },
    { id: "submission_status", text: bountyLabel(ui, "submission_status", program.submission_status) },
    {
      id: "scope",
      text: isChaos
        ? ui("bounty.unknown")
        : ui("bounty.scopeCounts", { in: program.scope_in, out: program.scope_out, unknown: program.scope_unknown }),
    },
  ];

  return (
    <div className="space-y-3">
      <div className="grid gap-2 sm:grid-cols-3">
        {summary.map(({ id, text }) => (
          <Card className="gap-2" size="sm" key={id}>
            <CardHeader>
              <CardTitle className="text-muted-foreground text-xs">{ui(`bounty.field.${id}`)}</CardTitle>
            </CardHeader>
            <CardContent className="font-semibold text-sm tabular-nums">
              {text}
              {id === "scope" && program.scope_no_bounty > 0 && (
                <Badge variant="destructive" className="mt-1">
                  {ui("bounty.containsUnpaid")}
                </Badge>
              )}
            </CardContent>
          </Card>
        ))}
      </div>
      <Card size="sm">
        <CardHeader>
          <CardTitle>{ui("bounty.stateAndAccess")}</CardTitle>
        </CardHeader>
        <CardContent>
          <BountyFields
            entries={[
              [ui("bounty.field.status"), bountyLabel(ui, "status", program.status)],
              [ui("bounty.field.submission_status"), bountyLabel(ui, "submission_status", program.submission_status)],
              [ui("bounty.field.visibility"), bountyLabel(ui, "visibility", program.visibility)],
              [ui("bounty.field.participation"), bountyLabel(ui, "participation", program.participation)],
              [ui("bounty.field.kind"), bountyLabel(ui, "kind", program.kind)],
            ]}
          />
        </CardContent>
      </Card>
      <Card size="sm">
        <CardHeader>
          <CardTitle>{ui("bounty.sourceAndSync")}</CardTitle>
        </CardHeader>
        <CardContent>
          <BountyFields
            entries={[
              [ui("bounty.field.provider"), bountyLabel(ui, "provider", program.provider)],
              [ui("bounty.field.external_id"), program.external_id],
              [ui("bounty.field.source_status"), program.source_status || ui("bounty.unknown")],
              [ui("bounty.field.sync_status"), bountyLabel(ui, "sync_status", program.sync_status)],
              [ui("bounty.field.last_synced_at"), formatDate(program.last_synced_at)],
              [ui("bounty.field.platform_updated_at"), formatDate(program.platform_updated_at)],
              [
                ui("bounty.field.url"),
                sourceURL ? (
                  <a
                    key="program-source"
                    className="inline-flex items-center gap-1 text-primary underline underline-offset-4"
                    href={sourceURL}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {ui("bounty.openOriginal")} <ExternalLinkIcon className="size-3" />
                  </a>
                ) : (
                  ui("bounty.unknown")
                ),
              ],
            ]}
          />
          {isChaos && <p className="mt-2 text-muted-foreground text-sm">{ui("bounty.chaosScopeNote")}</p>}
          <p className="mt-2 text-muted-foreground text-xs">{ui("bounty.timezone")}</p>
        </CardContent>
      </Card>
      {!isChaos && (
        <Card size="sm">
          <CardHeader className="flex flex-row items-center justify-between gap-2">
            <CardTitle>
              {ui(program.provider === "intigriti" ? "bounty.field.rules_of_engagement" : "bounty.field.policy_text")}
            </CardTitle>
            <Button onClick={() => void copyPolicy()} disabled={!policy} variant="outline" size="sm">
              <CopyIcon />
              {ui("bounty.copyPolicy")}
            </Button>
          </CardHeader>
          <CardContent>
            <p className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted/45 p-3 text-sm">
              {policy || ui("bounty.unknown")}
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function eligible(ui: UITranslate, value: boolean | null) {
  if (value === null) return ui("bounty.unknown");
  return ui(value ? "bounty.eligible" : "bounty.ineligible");
}

function ScopeInfo({ scope }: { scope: BountyScope }) {
  const { ui } = useUITranslation();
  return (
    <div className="space-y-2 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={scope.stance === "in" ? "secondary" : "outline"}>
          {bountyLabel(ui, "scope", scope.stance)}
        </Badge>
        {scope.stance === "in" && scope.bounty_eligible === false && (
          <Badge variant="destructive">{ui("bounty.unpaidScope")}</Badge>
        )}
      </div>
      <BountyFields
        entries={[
          [ui("bounty.field.asset_type"), scope.asset_type || ui("bounty.unknown")],
          [ui("bounty.field.submission_eligible"), eligible(ui, scope.submission_eligible)],
          [ui("bounty.field.bounty_eligible"), eligible(ui, scope.bounty_eligible)],
        ]}
      />
      {scope.note && <p className="whitespace-pre-wrap break-words text-muted-foreground">{scope.note}</p>}
    </div>
  );
}

export function ProgramScopes({
  scopes,
  filter,
  onFilterChange,
}: {
  scopes: BountyScope[];
  filter: ScopeFilter;
  onFilterChange: (filter: ScopeFilter) => void;
}) {
  const { ui } = useUITranslation();
  const search = filter.query.trim().toLowerCase();
  const filtered = scopes.filter(
    (scope) =>
      (!filter.stance || scope.stance === filter.stance) &&
      `${scope.item} ${scope.asset_type} ${scope.note}`.toLowerCase().includes(search),
  );
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        <BountySearch
          label={ui("bounty.searchScopes")}
          value={filter.query}
          onChange={(query) => onFilterChange({ ...filter, query })}
        />
        <BountySelect
          label={ui("bounty.field.scope")}
          all={ui("common.all")}
          values={stances}
          value={filter.stance}
          toLabel={(v) => bountyLabel(ui, "scope", v)}
          onChange={(stance) => onFilterChange({ ...filter, stance })}
        />
      </div>
      {filtered.length ? (
        <ul className="space-y-2">
          {filtered.map((scope) => (
            <li
              className={cn(
                "space-y-2 rounded-md border p-3",
                scope.stance === "in" && scope.bounty_eligible === false && "border-destructive/45 bg-destructive/5",
              )}
              key={scope.id ?? `${scope.stance}:${scope.asset_type}:${scope.item}`}
            >
              <h3 className="break-all font-medium font-mono text-sm">{scope.item}</h3>
              <ScopeInfo scope={scope} />
            </li>
          ))}
        </ul>
      ) : (
        <BountyEmpty>{ui("bounty.emptyScopes")}</BountyEmpty>
      )}
    </div>
  );
}
