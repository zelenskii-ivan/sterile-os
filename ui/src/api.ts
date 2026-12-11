// Access token: delivered by the `sterile-control` launcher in the URL fragment
// (#token=…), which is never sent to any server. It is moved to sessionStorage
// and removed from the address bar immediately.
const KEY = "sterile.token";

export function initToken(): string | null {
  const m = location.hash.match(/token=([0-9a-f]{32,128})/);
  if (m) {
    sessionStorage.setItem(KEY, m[1]);
    history.replaceState(null, "", location.pathname);
  }
  return sessionStorage.getItem(KEY);
}

export function setToken(t: string) {
  sessionStorage.setItem(KEY, t.trim());
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = sessionStorage.getItem(KEY) ?? "";
  const res = await fetch(path, {
    ...init,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...(init.headers ?? {}),
    },
  });
  const text = await res.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  if (!res.ok) {
    const msg = (body && typeof body === "object" && "error" in body ? String((body as { error: unknown }).error) : text) || res.statusText;
    throw new ApiError(res.status, msg);
  }
  return body as T;
}

// ---- types mirrored from sterile-core ----
export type Verdict = "pass" | "fail" | "inconclusive" | "skipped";
export interface Check { name: string; target: string; expect: string; verdict: Verdict; detail: string }
export interface ProbeReport { ok: boolean; workspace_index: number; checks: Check[]; duration_ms: number }
export interface StaticReport {
  ok: boolean; table_present: boolean; expected_items: number; live_items: number;
  differences: string[]; ip_forward: boolean | null; drop_counters: [string, number][];
}
export interface EgressRule { dest: string; proto: "tcp" | "udp"; port_from: number; port_to: number; note?: string }
export interface Policy { egress: EgressRule[] }
export interface Workspace {
  name: string; index: number; vcpus: number; memory_mib: number; disk_gib: number; created_at: string;
  bridge: string; subnet: string; guest_ip: string; console: string;
  state: { domain: string; network_active: boolean };
  policy: Policy;
  last_probe: { at: string; report: ProbeReport } | null;
}
export interface Status {
  version: string; workspaces: number; running: number;
  network_static: { at: string; ok: boolean; differences: number } | null;
  probes: Record<string, { at: string; ok: boolean }>;
  audit_chain: { ok: boolean; records: number; first_bad_seq: number | null; head: string };
}
export type HwStatus = "ok" | "warn" | "fail" | "unknown";
export interface HwReport {
  arch: string; cpus: number; mem_total_mib: number; unavailable: string[];
  checks: { id: string; title: string; status: HwStatus; detail: string; protects: string }[];
}
export interface CryptoReport {
  openssl_version: string | null; meets_minimum: boolean; note: string;
  algorithms: { name: string; role: string; listed: boolean; self_test: boolean | null }[];
}
export interface AuditEvent { seq: number; ts: string; actor: string; kind: string; detail: unknown; hash: string }
