"use client";

import * as React from "react";

import Link from "next/link";

import { AlertTriangleIcon, EyeIcon, EyeOffIcon, PlugIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import {
  BOUNTY_PROVIDERS,
  type BountyAutoTaskConfig,
  type BountyAutoTaskRun,
  type BountyAutoTaskState,
  type BountyProvider,
  type BountyProviderName,
  type BountySyncSummary,
  type LLMProfile,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  BountyEmpty,
  BountyError,
  BountyFields,
  BountyHeading,
  bountyError,
  bountyLabel,
  bountyMessage,
  SyncResults,
  useBountyFormats,
} from "../_components/bounty-ui";

const providerHelp = {
  intigriti: "bounty.intigritiHelp",
  hackerone: "bounty.hackeroneHelp",
  bugcrowd: "bounty.bugcrowdHelp",
  chaos: "bounty.chaosHelp",
} as const;
const dotColors = {
  connected: "bg-primary",
  permission: "bg-destructive",
  error: "bg-destructive",
  unchecked: "bg-muted-foreground",
} as const;

function emptyProvider(provider: BountyProviderName): BountyProvider {
  return {
    provider,
    configured: false,
    token_id: "",
    token_hint: "",
    connection_state: "unchecked",
    error_code: "",
    error_message: "",
    last_verified_at: null,
  };
}

export default function BountySettingsPage() {
  const { ui } = useUITranslation();
  const [active, setActive] = React.useState<BountyProviderName>("intigriti");
  const [providers, setProviders] = React.useState<BountyProvider[] | null>(null);
  const [error, setError] = React.useState<unknown>(null);
  const [revision, reload] = React.useReducer((state: number) => state + 1, 0);

  React.useEffect(() => {
    const query = new URLSearchParams(window.location.search).get("provider");
    const provider = BOUNTY_PROVIDERS.find((value) => value === query);
    if (provider) setActive(provider);
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: The revision refreshes the same request after a retry.
  React.useEffect(() => {
    let ignore = false;
    setError(null);
    api
      .bountyProviders()
      .then((value) => {
        if (!ignore) setProviders(value);
      })
      .catch((e: unknown) => {
        if (!ignore) setError(e);
      });
    return () => {
      ignore = true;
    };
  }, [revision]);

  function onUpdated(config: BountyProvider) {
    setProviders((current) => [...(current ?? []).filter((row) => row.provider !== config.provider), config]);
  }

  return (
    <div className="space-y-4 p-4 md:p-6">
      <BountyHeading
        title={ui("nav.bounty-settings")}
        description={ui("bounty.settingsDescription")}
        actions={
          <Button variant="outline" asChild>
            <Link href="/function/bounty">{ui("nav.bounty-catalog")}</Link>
          </Button>
        }
      />
      <AutoTaskCard revision={revision} />
      <Tabs
        value={active}
        onValueChange={(value) => setActive(BOUNTY_PROVIDERS.find((option) => option === value) ?? "intigriti")}
      >
        <TabsList className="h-auto max-w-full flex-wrap justify-start">
          {BOUNTY_PROVIDERS.map((provider) => {
            const state = providers?.find((row) => row.provider === provider)?.connection_state ?? "unchecked";
            return (
              <TabsTrigger key={provider} value={provider} title={bountyLabel(ui, "connection", state)}>
                <span aria-hidden="true" className={cn("size-2 rounded-full", dotColors[state])} />
                {bountyLabel(ui, "provider", provider)}
                <span className="sr-only">{bountyLabel(ui, "connection", state)}</span>
              </TabsTrigger>
            );
          })}
        </TabsList>
        {error ? <BountyError message={bountyError(ui, error)} retry={reload} /> : null}
        {BOUNTY_PROVIDERS.map((provider) => (
          <TabsContent key={provider} value={provider}>
            {providers ? (
              <ProviderForm
                config={providers.find((row) => row.provider === provider) ?? emptyProvider(provider)}
                onUpdated={onUpdated}
                onSynced={reload}
              />
            ) : (
              !error && <BountyEmpty>{ui("common.loading")}</BountyEmpty>
            )}
          </TabsContent>
        ))}
      </Tabs>
    </div>
  );
}

function AutoTaskCard({ revision }: { revision: number }) {
  const { ui, liveUI } = useUITranslation();
  const [state, setState] = React.useState<BountyAutoTaskState | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [error, setError] = React.useState<unknown>(null);
  const [busy, setBusy] = React.useState<"save" | "run" | null>(null);
  const [result, setResult] = React.useState<BountyAutoTaskRun | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: revision refreshes the pending count after a sync.
  React.useEffect(() => {
    let ignore = false;
    setError(null);
    api
      .bountyAutoTask()
      .then((value) => {
        if (!ignore) setState(value);
      })
      .catch((e: unknown) => {
        if (!ignore) setError(e);
      });
    api
      .llmProfiles()
      .then((value) => {
        if (!ignore) setProfiles(value);
      })
      .catch(() => {
        if (!ignore) setProfiles([]);
      });
    return () => {
      ignore = true;
    };
  }, [revision]);

  function patch(values: Partial<BountyAutoTaskConfig>) {
    setState((current) => (current ? { ...current, config: { ...current.config, ...values } } : current));
  }

  async function save() {
    if (!state) return;
    setBusy("save");
    try {
      setState(await api.saveBountyAutoTask(state.config));
      toast.success(liveUI("bounty.autoTaskSaved"));
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setBusy(null);
    }
  }

  async function run() {
    if (!state) return;
    setBusy("run");
    try {
      const value = await api.runBountyAutoTask();
      setResult(value);
      setState(await api.bountyAutoTask());
      if (value.created) toast.success(liveUI("bounty.autoTaskCreated", { count: value.created }));
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{ui("bounty.autoTask")}</CardTitle>
        <CardDescription>{ui("bounty.autoTaskDescription")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error ? <BountyError message={bountyError(ui, error)} retry={() => window.location.reload()} /> : null}
        {!state && !error && <BountyEmpty>{ui("common.loading")}</BountyEmpty>}
        {state && (
          <>
            <div className="flex items-start justify-between gap-4">
              <div className="space-y-1">
                <Label htmlFor="bounty-auto-task">{ui("bounty.autoTaskEnabled")}</Label>
                <p className="text-muted-foreground text-xs">{ui("bounty.autoTaskCriteria")}</p>
              </div>
              <Switch
                id="bounty-auto-task"
                checked={state.config.enabled}
                onCheckedChange={(checked) => patch({ enabled: checked })}
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="space-y-1">
                <Label htmlFor="bounty-auto-task-max">{ui("bounty.autoTaskMax")}</Label>
                <Input
                  id="bounty-auto-task-max"
                  type="number"
                  min={1}
                  max={20}
                  value={state.config.max_per_run}
                  onChange={(e) => patch({ max_per_run: Number(e.target.value) })}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="bounty-auto-task-workers">{ui("bounty.autoTaskWorkers")}</Label>
                <Input
                  id="bounty-auto-task-workers"
                  type="number"
                  min={0}
                  max={50}
                  value={state.config.worker_count}
                  onChange={(e) => patch({ worker_count: Number(e.target.value) })}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="bounty-auto-task-llm">{ui("bounty.autoTaskLLM")}</Label>
                <NativeSelect
                  id="bounty-auto-task-llm"
                  className="w-full"
                  value={state.config.llm_profile_id === null ? "" : String(state.config.llm_profile_id)}
                  onChange={(e) => patch({ llm_profile_id: e.target.value ? Number(e.target.value) : null })}
                >
                  <NativeSelectOption value="">{ui("bounty.autoTaskDefaultLLM")}</NativeSelectOption>
                  {profiles.map((profile) => (
                    <NativeSelectOption key={profile.id} value={profile.id}>
                      {profile.name || profile.model}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={() => void save()} disabled={busy !== null}>
                {ui(busy === "save" ? "bounty.autoTaskSaving" : "bounty.autoTaskSave")}
              </Button>
              <Button variant="outline" onClick={() => void run()} disabled={busy !== null || !state.config.enabled}>
                {ui(busy === "run" ? "bounty.autoTaskRunning" : "bounty.autoTaskRun")}
              </Button>
              <span className="text-muted-foreground text-xs">
                {ui("bounty.autoTaskStats", { pending: state.pending, created: state.created })}
              </span>
            </div>
            {result && <AutoTaskResult result={result} />}
          </>
        )}
      </CardContent>
    </Card>
  );
}

function AutoTaskResult({ result }: { result: BountyAutoTaskRun }) {
  const { ui } = useUITranslation();
  if (!result.enabled) return <p className="text-muted-foreground text-xs">{ui("bounty.autoTaskDisabled")}</p>;
  return (
    <div className="space-y-1 rounded-md border bg-muted/30 p-3 text-xs">
      <p>{ui("bounty.autoTaskRunSummary", { created: result.created, pending: result.pending })}</p>
      {result.tasks.map((task) => (
        <p key={task.task_id}>
          <Link
            className="text-primary underline underline-offset-4"
            href={`/function/tasks/detail?id=${task.task_id}`}
          >
            {task.program_name} · #{task.task_id}
          </Link>
        </p>
      ))}
      {result.errors.map((message) => (
        <p className="text-destructive" key={message}>
          {message}
        </p>
      ))}
      {!result.created && result.errors.length === 0 && (
        <p className="text-muted-foreground">{ui("bounty.autoTaskNothing")}</p>
      )}
    </div>
  );
}

function ProviderForm({
  config,
  onUpdated,
  onSynced,
}: {
  config: BountyProvider;
  onUpdated: (config: BountyProvider) => void;
  onSynced: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const { formatDate } = useBountyFormats();
  const [tokenID, setTokenID] = React.useState(config.token_id);
  const [secret, setSecret] = React.useState("");
  const [showSecret, setShowSecret] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [results, setResults] = React.useState<BountySyncSummary[]>([]);
  const formID = React.useId();
  const name = bountyLabel(ui, "provider", config.provider);
  const isChaos = config.provider === "chaos";
  const hasTokenID = config.provider === "hackerone" || config.provider === "bugcrowd";
  const readyToSave = (!hasTokenID || tokenID.trim()) && (config.configured || secret.trim());
  const stateKey = {
    unchecked: "outline",
    connected: "secondary",
    permission: "destructive",
    error: "destructive",
  } as const;

  async function save() {
    setBusy(true);
    try {
      const updated = await api.saveBountyProvider(config.provider, {
        token_id: tokenID.trim(),
        token_secret: secret.trim(),
      });
      onUpdated(updated);
      setTokenID(updated.token_id);
      setSecret("");
      setShowSecret(false);
      setResults([]);
      toast.success(liveUI("bounty.providerSaved"));
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setBusy(false);
    }
  }

  async function clear() {
    setBusy(true);
    try {
      await api.deleteBountyProvider(config.provider);
      onUpdated(emptyProvider(config.provider));
      setTokenID("");
      setSecret("");
      setShowSecret(false);
      setResults([]);
      toast.success(liveUI("bounty.providerCleared"));
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setBusy(false);
    }
  }

  async function testConnection() {
    setBusy(true);
    try {
      const updated = await api.testBountyProvider(config.provider);
      onUpdated(updated);
      if (updated.connection_state === "connected") toast.success(liveUI("bounty.connection.connected"));
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setBusy(false);
    }
  }

  async function syncProvider() {
    setBusy(true);
    try {
      const result = await api.syncBounty(config.provider);
      setResults(result.providers);
      if (result.auto_task?.created) {
        toast.success(liveUI("bounty.autoTaskCreated", { count: result.auto_task.created }));
      }
      const refreshed = (await api.bountyProviders()).find((row) => row.provider === config.provider);
      if (refreshed) onUpdated(refreshed);
      onSynced();
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setBusy(false);
    }
  }

  const testButton = (
    <Button type="button" variant="outline" disabled={busy || !config.configured} onClick={() => void testConnection()}>
      <PlugIcon />
      {ui("bounty.testConnection")}
    </Button>
  );

  return (
    <div className="max-w-3xl space-y-3 pt-2">
      {config.error_code && (
        <Alert variant="destructive">
          <AlertTriangleIcon />
          <AlertTitle>{bountyLabel(ui, "connection", config.connection_state)}</AlertTitle>
          <AlertDescription>{bountyMessage(ui, config.error_code, "service_error")}</AlertDescription>
        </Alert>
      )}
      <Card>
        <CardHeader>
          <CardTitle>{name}</CardTitle>
          <CardDescription>{ui(providerHelp[config.provider])}</CardDescription>
        </CardHeader>
        <CardContent>
          <BountyFields
            entries={[
              [ui("bounty.saveState"), ui(config.configured ? "bounty.configured" : "bounty.unconfigured")],
              [
                ui("bounty.connectionState"),
                <Badge key="connection-state" variant={stateKey[config.connection_state]}>
                  {bountyLabel(ui, "connection", config.connection_state)}
                </Badge>,
              ],
              [ui("bounty.verifiedAt"), formatDate(config.last_verified_at)],
            ]}
          />
        </CardContent>
      </Card>
      {!isChaos && (
        <Card>
          <CardHeader>
            <CardTitle>{ui("bounty.credentials")}</CardTitle>
          </CardHeader>
          <CardContent>
            {MOCK && config.provider === "bugcrowd" && (
              <p className="mb-4 text-muted-foreground text-sm">{ui("bounty.mockTokenHelp")}</p>
            )}
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                if (readyToSave && !busy) void save();
              }}
            >
              {hasTokenID && (
                <div className="space-y-2">
                  <Label htmlFor={`${formID}-id`}>
                    {ui(config.provider === "hackerone" ? "bounty.hackeroneTokenID" : "bounty.tokenID")}
                  </Label>
                  <Input
                    id={`${formID}-id`}
                    autoComplete="off"
                    maxLength={512}
                    value={tokenID}
                    onChange={(e) => setTokenID(e.target.value)}
                    disabled={busy}
                  />
                </div>
              )}
              <div className="space-y-2">
                <Label htmlFor={`${formID}-token`}>
                  {ui(hasTokenID ? "bounty.tokenSecret" : "bounty.intigritiToken")}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id={`${formID}-token`}
                    type={showSecret ? "text" : "password"}
                    autoComplete="new-password"
                    spellCheck={false}
                    maxLength={16384}
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    disabled={busy}
                    placeholder={
                      config.token_hint ? ui("bounty.savedToken", { hint: config.token_hint }) : ui("bounty.enterToken")
                    }
                  />
                  <Button
                    type="button"
                    size="icon"
                    variant="outline"
                    aria-pressed={showSecret}
                    aria-label={ui(showSecret ? "bounty.hideToken" : "bounty.showToken")}
                    onClick={() => setShowSecret((value) => !value)}
                  >
                    {showSecret ? <EyeOffIcon /> : <EyeIcon />}
                  </Button>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button type="submit" disabled={busy || !readyToSave}>
                  {ui("bounty.saveConfiguration")}
                </Button>
                {testButton}
                <AlertDialog>
                  <AlertDialogTrigger asChild>
                    <Button type="button" variant="ghost" disabled={busy || !config.configured}>
                      {ui("bounty.clearConfiguration")}
                    </Button>
                  </AlertDialogTrigger>
                  <AlertDialogContent>
                    <AlertDialogHeader>
                      <AlertDialogTitle>{ui("bounty.clearPrompt", { provider: name })}</AlertDialogTitle>
                      <AlertDialogDescription>{ui("bounty.clearDescription")}</AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                      <AlertDialogCancel>{ui("common.cancel")}</AlertDialogCancel>
                      <AlertDialogAction onClick={() => void clear()}>
                        {ui("bounty.clearConfiguration")}
                      </AlertDialogAction>
                    </AlertDialogFooter>
                  </AlertDialogContent>
                </AlertDialog>
              </div>
              {config.configured && <p className="text-muted-foreground text-xs">{ui("bounty.testSaved")}</p>}
            </form>
          </CardContent>
        </Card>
      )}
      <div className="flex flex-wrap gap-2">
        {isChaos && testButton}
        <Button
          type="button"
          variant="outline"
          disabled={busy || !config.configured}
          onClick={() => void syncProvider()}
        >
          <RefreshCwIcon />
          {ui("bounty.syncProvider")}
        </Button>
      </div>
      <SyncResults results={results} />
    </div>
  );
}
