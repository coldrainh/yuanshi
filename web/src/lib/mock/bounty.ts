import {
  BOUNTY_PROVIDERS,
  type BountyCatalog,
  type BountyProgram,
  type BountyProgramDetail,
  type BountyProvider,
  type BountyProviderName,
  type BountyScope,
  type BountySyncSummary,
} from "../types";

function fail(code: string): never {
  throw Object.assign(new Error(code), { code });
}

function providerName(value: unknown): BountyProviderName {
  return BOUNTY_PROVIDERS.find((name) => name === value) ?? fail("bounty_unknown_provider");
}

function emptyProvider(provider: BountyProviderName): BountyProvider {
  return {
    provider,
    configured: false,
    token_id: "",
    token_hint: "",
    connection_state: "unchecked",
    last_verified_at: null,
    error_code: "",
    error_message: "",
  };
}

const catalogFilters = [
  "provider",
  "status",
  "submission_status",
  "visibility",
  "participation",
  "kind",
  "sync_status",
] as const;
const accepting = (row: BountyProgram) => row.submission_status === "accepting";
const issues = (row: BountyProgram) => row.sync_status !== "synced";
const activeOrder = { active: 0, ended: 2, canceled: 2 } as const;
const lifecycleOrder = (status: BountyProgram["status"]) =>
  status in activeOrder ? activeOrder[status as keyof typeof activeOrder] : 1;

function sortPrograms(a: BountyProgram, b: BountyProgram, sort: string | null) {
  const latest = b.last_synced_at.localeCompare(a.last_synced_at) || b.id - a.id;
  switch (sort) {
    case "payout_desc": {
      const byCurrency = (a.payout_currency || "\uffff").localeCompare(b.payout_currency || "\uffff");
      return byCurrency || (b.payout_max ?? b.payout_min ?? -1) - (a.payout_max ?? a.payout_min ?? -1) || b.id - a.id;
    }
    case "synced_desc":
      return latest;
    case "updated_desc":
      return (b.platform_updated_at ?? "").localeCompare(a.platform_updated_at ?? "") || b.id - a.id;
    default:
      return lifecycleOrder(a.status) - lifecycleOrder(b.status) || latest;
  }
}

export function createMockBounty(seed: { bountyProviders: BountyProvider[]; bountyPrograms: BountyProgramDetail[] }) {
  const settings = new Map(structuredClone(seed.bountyProviders).map((row) => [row.provider, row]));
  const programs = structuredClone(seed.bountyPrograms);
  const blocked = new Set(
    seed.bountyProviders.filter((row) => row.connection_state === "permission").map((row) => row.provider),
  );

  function getSettings(provider: BountyProviderName) {
    return settings.get(provider) ?? emptyProvider(provider);
  }

  function requireSettings(provider: BountyProviderName) {
    const row = getSettings(provider);
    if (!row.configured) fail("bounty_not_configured");
    return row;
  }

  function verify(provider: BountyProviderName, now: string) {
    const row = requireSettings(provider);
    const permission = blocked.has(provider);
    const updated: BountyProvider = {
      ...row,
      last_verified_at: now,
      connection_state: permission ? "permission" : "connected",
      error_code: permission ? "insufficient_scope" : "",
      error_message: permission ? "The researcher token needs read:engagement_list." : "",
    };
    settings.set(provider, updated);
    return updated;
  }

  function programDetail(program: BountyProgramDetail): BountyProgramDetail {
    return {
      ...program,
      scope_in: program.scopes.filter((scope) => scope.stance === "in").length,
      scope_out: program.scopes.filter((scope) => scope.stance === "out").length,
      scope_unknown: program.scopes.filter((scope) => scope.stance === "unknown").length,
      scope_no_bounty: program.scopes.filter((scope) => scope.stance === "in" && scope.bounty_eligible === false)
        .length,
    };
  }

  function catalog(query: URLSearchParams): BountyCatalog {
    const all = programs.map(programDetail);
    const q = (query.get("q") ?? "").trim().toLowerCase();
    const view = query.get("view");
    const currency = query.get("currency")?.trim().toUpperCase();
    const filters = catalogFilters.flatMap((field) => {
      const value = query.get(field);
      return value ? [{ field, value }] : [];
    });
    const filtered = all.filter((row) => {
      if (currency && row.payout_currency !== currency) return false;
      if (!filters.every(({ field, value }) => row[field] === value)) return false;
      if (view === "accepting" && !accepting(row)) return false;
      if (view === "issues" && !issues(row)) return false;
      return [row.name, row.external_id, ...row.scopes.map((scope) => scope.item)].some((part) =>
        part.toLowerCase().includes(q),
      );
    });
    return {
      programs: filtered
        .sort((a, b) => sortPrograms(a, b, query.get("sort")))
        .map((row) => {
          const { scopes: _scopes, policy_text: _policy, ...summary } = row;
          return summary;
        }),
      counts: {
        all: all.length,
        accepting: all.filter(accepting).length,
        issues: all.filter(issues).length,
      },
    };
  }

  function sync(provider: BountyProviderName, now: string): BountySyncSummary {
    const config = verify(provider, now);
    const summary = {
      provider,
      state: config.connection_state,
      code: config.error_code,
      message: config.error_message,
      added: 0,
      changed: 0,
      unchanged: 0,
      unavailable: 0,
      errors: 0,
    };
    for (const program of programs.filter((row) => row.provider === provider)) {
      if (config.connection_state === "permission") {
        program.sync_status = "error";
        program.sync_error = config.error_code;
        summary.errors++;
        continue;
      }
      if (program.sync_error === "insufficient_scope") {
        const scope: BountyScope = {
          item: "support.northwind.example",
          asset_type: "website",
          stance: "in",
          submission_eligible: null,
          bounty_eligible: null,
          note: "",
        };
        program.scopes.push(scope);
        program.platform_updated_at = now;
        summary.changed++;
      } else {
        summary.unchanged++;
      }
      program.last_synced_at = now;
      program.updated_at = now;
      program.sync_status = "synced";
      program.sync_error = "";
    }
    return summary;
  }

  return function route(method: string, segments: string[], query: URLSearchParams, body: Record<string, unknown>) {
    const [resource, id, action] = segments;
    const now = new Date().toISOString();

    if (resource === "providers") {
      if (method === "GET" && !id) return { providers: BOUNTY_PROVIDERS.map(getSettings) };
      const provider = providerName(id);
      if (method === "POST" && action === "test") return verify(provider, now);
      if (method === "DELETE" && !action) {
        settings.delete(provider);
        return undefined;
      }
      if (method === "PUT" && !action) {
        const previous = getSettings(provider);
        const tokenID = provider === "intigriti" ? "" : String(body.token_id ?? "").trim();
        const secret = String(body.token_secret ?? "").trim();
        if (!tokenID && provider !== "intigriti") fail("bounty_identifier_required");
        if (!secret && !previous.configured) fail("bounty_token_required");
        if (secret) blocked.delete(provider);
        const tokenHint = secret ? `••••${secret.length > 4 ? ` ${secret.slice(-4)}` : ""}` : previous.token_hint;
        const updated = {
          ...emptyProvider(provider),
          configured: true,
          token_id: tokenID,
          token_hint: tokenHint,
          created_at: previous.created_at ?? now,
          updated_at: now,
        };
        settings.set(provider, updated);
        return updated;
      }
    }

    if (resource === "programs" && method === "GET" && !action) {
      if (!id) return catalog(query);
      const program = programs.find((row) => row.id === Number(id)) ?? fail("bounty_not_found");
      return programDetail(program);
    }

    if (resource === "programs" && method === "POST" && action === "launch-task") {
      const program = programs.find((row) => row.id === Number(id)) ?? fail("bounty_not_found");
      return {
        id: String(900 + program.id),
        name: String(body.name ?? `[Bounty] ${program.name}`),
        description: String(body.description ?? program.name),
        goal: String(body.goal ?? "围绕赏金项目授权范围开展漏洞挖掘与安全测试。"),
        status: "running",
        created_at: now,
        updated_at: now,
      };
    }

    if (resource === "sync" && method === "POST" && !id) {
      const selected = body.provider ? [providerName(body.provider)] : BOUNTY_PROVIDERS;
      const configured = selected.filter((row) => getSettings(row).configured);
      if (!configured.length) fail("bounty_not_configured");
      return { providers: configured.map((provider) => sync(provider, now)) };
    }

    return fail("bounty_not_found");
  };
}
