"use client";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState, type FormEvent } from "react";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { api, KINDS, label, SEVERITIES, STATUSES, useApi, when, type Asset, type Finding } from "@/lib/api";
import { useMe } from "../shell";
import { Failure, Input, options, PlainLink, Select, Soft, Tag } from "../ui";
import { Plans } from "./plans";

const SIZE = 50;
const FILTERS = ["q", "severity", "status", "kind", "asset_id", "scan_id"];

export default function Page() {
  return <Suspense><Findings /></Suspense>;
}

function Findings() {
  const me = useMe();
  const router = useRouter();
  const params = useSearchParams();
  const filters = new URLSearchParams(FILTERS.flatMap((k) => params.getAll(k).filter(Boolean).map((v) => [k, v])));
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  const { data, error, reload } = useApi<{ total: number; items: Finding[] }>(`/findings?${filters}&limit=${SIZE}&offset=${offset}`);
  const assets = useApi<Asset[]>("/assets");
  const [summary, setSummary] = useState("");
  const [busy, setBusy] = useState(false);

  function apply(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const chosen = [...new FormData(e.currentTarget)].filter(([, v]) => v) as string[][];
    router.push(`/findings?${new URLSearchParams(chosen)}`);
  }
  function go(page: number) {
    const next = new URLSearchParams(filters);
    next.set("offset", String((page - 1) * SIZE));
    router.push(`/findings?${next}`);
  }
  async function summarise() {
    setBusy(true);
    const { severity, status, ...rest } = Object.fromEntries(filters);
    const body = { ...rest, severity: severity ? [severity] : [], status: status ? [status] : [] };
    try { setSummary((await api<{ text: string }>("/ai/summary", "POST", body)).text); }
    catch (e) { setSummary((e as Error).message); }
    setBusy(false);
  }
  const pick = (name: string, title: string, list: { value: string; label: string }[]) =>
    <Select label={title} htmlName={name} initial={filters.get(name) ?? ""} options={[{ value: "", label: "Any" }, ...list]} />;
  return (
    <>
      <Heading level={1}>Findings</Heading>
      <Card>
        <form onSubmit={apply} key={`${filters}|${assets.data?.length}`}>
          <VStack gap={4}>
            <Input label="Search" htmlName="q" type="search" initial={filters.get("q") ?? ""} placeholder="Title, location, CVE or CWE" />
            <Grid columns={{ minWidth: 150 }} gap={4}>
              {pick("severity", "Severity", options(SEVERITIES))}
              {pick("status", "Status", options(STATUSES))}
              {pick("kind", "Type", options(KINDS))}
              {pick("asset_id", "Asset", (assets.data ?? []).map((a) => ({ value: String(a.id), label: a.name })))}
              {filters.has("scan_id") && <Input label="Scan number" htmlName="scan_id" inputMode="numeric" initial={filters.get("scan_id")!} />}
            </Grid>
            <HStack><Button type="submit" variant="primary" label="Apply" /></HStack>
          </VStack>
        </form>
      </Card>
      <HStack gap={2} wrap="wrap" align="center" hAlign="between">
        <Text weight="semibold">{data ? `${data.total} finding${data.total === 1 ? "" : "s"}` : "Loading…"}</Text>
        <HStack gap={2} wrap="wrap">
          {["pdf", "json", "csv"].map((f) => <Button key={f} as={PlainLink} href={`/api/report?${filters}&fmt=${f}`} label={`Export ${f.toUpperCase()}`} />)}
          {me.ai && me.role !== "viewer" && <Button label="Summarise with AI" onClick={summarise} isLoading={busy} isDisabled={!data?.total} />}
        </HStack>
      </HStack>
      <Failure text={error} />
      {summary && (
        <Card>
          <VStack gap={2}>
            <Heading level={2}>AI summary</Heading>
            <Text as="p" className="text">{summary}</Text>
            <Soft>Written by an AI from the findings on this list. Check it before you act on it.</Soft>
          </VStack>
        </Card>
      )}
      {data && <Plans query={String(filters)} items={data.items} />}
      <VStack gap={2}>{data?.items.map((f) => <Item key={f.id} f={f} me={me} reload={reload} />)}</VStack>
      {data && data.total > SIZE && <Pagination page={offset / SIZE + 1} pageSize={SIZE} totalItems={data.total} onChange={go} variant="count" />}
    </>
  );
}

function Item({ f, me, reload }: { f: Finding; me: ReturnType<typeof useMe>; reload: () => void }) {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const canEdit = me.role !== "viewer";
  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try { await action(); } catch (e) { setError((e as Error).message); }
    setBusy(false);
  }
  const ids = [f.cve, f.cwe, f.cvss !== null && `CVSS ${f.cvss}`].filter(Boolean).join(", ");
  return (
    <Card padding={3}>
      <Collapsible
        defaultIsOpen={false}
        trigger={
          <VStack gap={0.5}>
            <HStack gap={2} align="center"><Tag value={f.severity} />{f.exploited && <Tag value="used in attacks" />}<Text weight="semibold" className="wrap">{f.title}</Text></HStack>
            <Soft>{label(f.status)} in {f.asset}, {f.location}</Soft>
          </VStack>
        }
      >
        <VStack gap={4} paddingBlockStart={3}>
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Description"><Text className="text">{f.description}</Text></MetadataListItem>
            <MetadataListItem label="How to fix it"><Text className="text">{f.remediation}</Text></MetadataListItem>
            {f.evidence && <MetadataListItem label="Evidence"><Code className="wrap">{f.evidence}</Code></MetadataListItem>}
            {ids && <MetadataListItem label="Classification">{ids}</MetadataListItem>}
            {f.epss !== null && <MetadataListItem label="Risk of attack">{f.exploited ? "Attackers already use this. " : ""}Chance of an attack somewhere in the next 30 days: {f.epss < 0.01 ? "under 1" : Math.round(f.epss * 100)}%</MetadataListItem>}
            {f.references.length > 0 && (
              <MetadataListItem label="References">
                <VStack gap={1}>{f.references.map((r) => (/^https?:\/\//.test(r) ? <Link key={r} href={r} isExternalLink hasUnderline className="wrap">{r}</Link> : <Text key={r} className="wrap">{r}</Text>))}</VStack>
              </MetadataListItem>
            )}
            <MetadataListItem label="Seen">First {when(f.first_seen)}, last {when(f.last_seen)}, by the {f.source} check</MetadataListItem>
          </MetadataList>
          {canEdit && (
            <HStack gap={3} wrap="wrap" align="end">
              <Selector label="Status" width={180} options={options(STATUSES)} value={f.status} isDisabled={busy} onChange={(status: string | null) => run(async () => { await api(`/findings/${f.id}`, "PATCH", { status }); reload(); })} />
              {me.ai ? <Button label="Explain with AI" isLoading={busy} onClick={() => run(async () => setText((await api<{ text: string }>(`/findings/${f.id}/explain`, "POST")).text))} />
                : <Soft>AI explanations are off: no API key is configured.</Soft>}
            </HStack>
          )}
          <Failure text={error} />
          {text && <VStack gap={1}><Text as="p" className="text">{text}</Text><Soft>Written by an AI from this finding. Check it before you act on it.</Soft></VStack>}
        </VStack>
      </Collapsible>
    </Card>
  );
}
