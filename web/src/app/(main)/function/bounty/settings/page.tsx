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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import { BOUNTY_PROVIDERS, type BountyProvider, type BountyProviderName, type BountySyncSummary } from "@/lib/types";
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

function ProviderForm({ config, onUpdated }: { config: BountyProvider; onUpdated: (config: BountyProvider) => void }) {
  const { ui, liveUI } = useUITranslation();
  const { formatDate } = useBountyFormats();
  const [tokenID, setTokenID] = React.useState(config.token_id);
  const [secret, setSecret] = React.useState("");
  const [showSecret, setShowSecret] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [results, setResults] = React.useState<BountySyncSummary[]>([]);
  const formID = React.useId();
  const name = bountyLabel(ui, "provider", config.provider);
  const hasTokenID = config.provider !== "intigriti";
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
      setResults(await api.syncBounty(config.provider));
      const refreshed = (await api.bountyProviders()).find((row) => row.provider === config.provider);
      if (refreshed) onUpdated(refreshed);
    } catch (e) {
      toast.error(bountyError(liveUI, e));
    } finally {
      setBusy(false);
    }
  }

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
              <Button
                type="button"
                variant="outline"
                disabled={busy || !config.configured}
                onClick={() => void testConnection()}
              >
                <PlugIcon />
                {ui("bounty.testConnection")}
              </Button>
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
      <Button type="button" variant="outline" disabled={busy || !config.configured} onClick={() => void syncProvider()}>
        <RefreshCwIcon />
        {ui("bounty.syncProvider")}
      </Button>
      <SyncResults results={results} />
    </div>
  );
}
