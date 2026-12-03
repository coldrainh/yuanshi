"use client";

import type { ReactNode } from "react";

import { AlertCircleIcon, SearchIcon } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useDateLocale } from "@/i18n/use-date-locale";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { ApiError } from "@/lib/api";
import type { BountyProgram, BountySyncSummary } from "@/lib/types";

const allValue = "__all";

const requestFailureByStatus: Partial<Record<number, string>> = {
  403: "access_denied_http",
  404: "operation_unavailable_http",
  405: "operation_unavailable_http",
  502: "gateway_failed_http",
  503: "service_unavailable_http",
  504: "gateway_failed_http",
};

export function bountyLabel(ui: UITranslate, group: string, value: string) {
  return ui(value === "unknown" && group !== "scope" ? "bounty.unknown" : `bounty.${group}.${value}`);
}

export function bountyMessage(
  ui: UITranslate,
  code: string,
  fallback = "request_failed",
  values?: Record<string, unknown>,
) {
  const key = `bounty.error.${code}`;
  const message = ui(key);
  return message === key ? ui(`bounty.error.${fallback}`, values) : message;
}

export function bountyError(ui: UITranslate, error: unknown) {
  const code =
    typeof error === "object" && error && "code" in error && typeof error.code === "string" ? error.code : "";
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === undefined) return bountyMessage(ui, code);
  if (status === 401 && (!code || code === "unauthorized" || code === "token_expired")) {
    return ui("bounty.error.session_required_http", { status });
  }
  if (code === "bounty_storage") return ui("bounty.error.bounty_storage_http", { status });
  return bountyMessage(ui, code, requestFailureByStatus[status] ?? "request_failed_http", { status });
}

export function useBountyFormats() {
  const { ui } = useUITranslation();
  const { locale } = useDateLocale();
  const number = new Intl.NumberFormat(locale);
  const date = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short", timeZone: "Asia/Shanghai" });

  function formatDate(value?: string | null) {
    return value ? date.format(new Date(value)) : ui("bounty.unknown");
  }

  function formatReward({ payout_min: min, payout_max: max, payout_currency: currency }: BountyProgram) {
    if (min === null && max === null) return ui("bounty.missingAmount");
    let amount = number.format(min ?? max ?? 0);
    if (min === null) amount = ui("bounty.amountUpTo", { amount });
    else if (max === null) amount = ui("bounty.amountFrom", { amount });
    else if (min !== max) amount = ui("bounty.amountRange", { min: amount, max: number.format(max) });
    return currency ? `${currency} ${amount}` : ui("bounty.missingCurrency", { amount });
  }

  return { formatDate, formatReward };
}

export function bountyID(query: URLSearchParams, name: string) {
  const id = Number(query.get(name));
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

export function externalBountyLink(value: string, allowHttp = false) {
  try {
    const url = new URL(value);
    const isWebURL = url.protocol === "https:" || (allowHttp && url.protocol === "http:");
    return isWebURL && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

export function BountyHeading({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-4">
      <div className="space-y-1">
        <h1 className="font-semibold text-xl">{title}</h1>
        <p className="text-muted-foreground text-sm">{description}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

export function BountySearch({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <div className="relative w-full min-w-0 sm:max-w-sm">
      <SearchIcon
        aria-hidden="true"
        className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
      />
      <Input
        className="pl-9"
        type="search"
        aria-label={label}
        placeholder={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}

export function BountySelect<T extends string>({
  label,
  values,
  value,
  toLabel,
  onChange,
  all,
}: {
  label: string;
  values: readonly T[];
  value: T | "";
  toLabel: (value: T) => string;
  onChange: (value: T | "") => void;
  all?: string;
}) {
  return (
    <Select value={value || allValue} onValueChange={(selected) => onChange(values.find((v) => v === selected) ?? "")}>
      <SelectTrigger className="min-w-0 max-w-full" aria-label={label}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {all && <SelectItem value={allValue}>{all}</SelectItem>}
        {values.map((option) => (
          <SelectItem key={option} value={option}>
            {toLabel(option)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

export function BountyError({ message, retry }: { message: string; retry?: () => void }) {
  const { ui } = useUITranslation();
  return (
    <Alert variant="destructive" role="alert">
      <AlertCircleIcon />
      <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
        <span>{message}</span>
        {retry && (
          <Button variant="outline" size="sm" onClick={retry}>
            {ui("common.retry")}
          </Button>
        )}
      </AlertDescription>
    </Alert>
  );
}

export function BountyEmpty({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="p-8 text-center text-muted-foreground text-sm">
      {children}
    </p>
  );
}

export function SyncResults({ results }: { results: BountySyncSummary[] }) {
  const { ui } = useUITranslation();
  if (!results.length) return null;
  return (
    <ul aria-live="polite" className="space-y-2 rounded-md border bg-muted/30 p-3 text-sm">
      {results.map((row) => (
        <li key={row.provider} className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="font-medium">{bountyLabel(ui, "provider", row.provider)}</span>
          <span className="text-muted-foreground">{ui("bounty.syncResult", { ...row })}</span>
          {row.code && <span className="text-destructive">{bountyMessage(ui, row.code, "service_error")}</span>}
        </li>
      ))}
    </ul>
  );
}

export function BountyFields({ entries }: { entries: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-x-3 gap-y-2 text-sm">
      {entries.map(([label, value]) => (
        <div className="contents" key={label}>
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="min-w-0 break-words">{value}</dd>
        </div>
      ))}
    </dl>
  );
}
