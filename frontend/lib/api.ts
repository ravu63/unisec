"use client";
import { useCallback, useEffect, useState } from "react";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export const STATUSES = ["open", "acknowledged", "accepted_risk", "false_positive", "fixed"] as const;
export const KINDS = ["web", "network", "code", "cloud"] as const;
export const label = (s: string) => s.replaceAll("_", " ");

export type Me = { username: string; role: "viewer" | "analyst" | "admin"; ai: boolean };
export type Asset = { id: number; name: string; kind: string; target: string; ports: string | null; authorized: boolean; authorized_by: string; authorization_note: string; authorized_at: string; schedule: string | null; next_scan_at: string | null; components_at: string | null };
export type Scan = { id: number; asset_id: number; asset: string; kind: string; status: string; requested_by: string; error: string | null; checks: Record<string, string>; finding_count: number; created_at: string; finished_at: string | null };
export type Finding = { id: number; title: string; severity: string; status: string; asset: string; kind: string; location: string; cve: string | null; cwe: string | null; cvss: number | null; exploited: boolean; epss: number | null; description: string; remediation: string; evidence: string; references: string[]; source: string; first_seen: string; last_seen: string };

export type Plan = { asset_id: number; asset: string; leaks: number; findings: number; steps: { title: string; text: string; severity: string | null; exploited: boolean; places: string[]; link: string | null; code: { name: string; content: string }[] }[] };

export type TrustFinding = { rule_id: string; title: string; severity: string; location: string; description: string; evidence: string; remediation: string };
export type TrustCheck = { id: number; target: string; status: string; requested_by: string; authorization_note: string; error: string | null; result: string | null; created_at: string; finished_at: string | null; details?: { checks: Record<string, string>; overviews: TrustFinding[]; findings: TrustFinding[]; more: number } | null };
export type Watched = { id: number; package: string; version: string | null; seen: string | null; alert: string | null; accept: boolean; error: string | null; check_id: number | null; requested_by: string; authorization_note: string; checked_at: string | null };

export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const r = await fetch(`/api${path}`, {
    method,
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (r.status === 401 && location.pathname !== "/login") location.assign("/login");
  const data = await r.json().catch(() => null);
  if (!r.ok) {
    const d = data?.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => `${x.loc?.at(-1)}: ${x.msg}`).join("; ") : `The server answered with an error (${r.status})`);
  }
  return data as T;
}

/** Load a path, and again when it changes or reload() is called. */
export function useApi<T>(path: string) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [turn, setTurn] = useState(0);
  const [answers, setAnswers] = useState(0); // for polling: the same error twice changes nothing else
  useEffect(() => {
    let current = true; // a slow old answer must not replace a newer one
    api<T>(path).then(
      (d) => { if (current) { setData(d); setError(""); } },
      (e: Error) => { if (current) setError(e.message); },
    ).then(() => { if (current) setAnswers((n) => n + 1); });
    return () => { current = false; };
  }, [path, turn]);
  return { data, error, answers, reload: useCallback(() => setTurn((t) => t + 1), []) };
}

export const when = (t: string | null) => (t ? new Date(t).toLocaleString() : "-");
