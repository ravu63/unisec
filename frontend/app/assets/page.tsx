"use client";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Code } from "@astryxdesign/core/Code";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { api, KINDS, useApi, when, type Asset } from "@/lib/api";
import { useMe } from "../shell";
import { Failure, Input, options, PlainLink, Soft, Tag } from "../ui";

const HINT: Record<string, string> = {
  web: "https://example.com/",
  network: "host.example.com or 203.0.113.0/28",
  code: "https://github.com/you/repo or a server directory",
  cloud: "Git URL, server directory, aws:123456789012, or image:nginx:1.27",
};
const REPEAT = [{ value: "off", label: "No automatic scans" }, { value: "daily", label: "Scan every day" }, { value: "weekly", label: "Scan every week" }, { value: "monthly", label: "Scan every 30 days" }];
const WHO = "Who authorised this scan, and on what basis?";

export default function Assets() {
  const me = useMe();
  const router = useRouter();
  const { data, error, reload } = useApi<Asset[]>("/assets");
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [added, setAdded] = useState(0);
  const [asking, setAsking] = useState<Asset>();
  const canEdit = me.role !== "viewer";

  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    setProblem("");
    try { await action(); } catch (e) { setProblem((e as Error).message); } finally { setBusy(false); }
  }
  function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const { ports, confirm: _confirm, ...body } = Object.fromEntries(new FormData(e.currentTarget));
    run(async () => {
      await api("/assets", "POST", { ...body, ports: ports || null });
      setAdded((n) => n + 1);
      reload();
    });
  }
  const authorize = (a: Asset, note: string) =>
    run(async () => { await api(`/assets/${a.id}`, "PATCH", { authorized: !a.authorized, note }); reload(); });
  const repeat = (a: Asset, every: string | null) =>
    run(async () => { await api(`/assets/${a.id}/schedule`, "PUT", { every: every === "off" ? null : every }); reload(); });
  return (
    <>
      <Heading level={1}>Assets</Heading>
      {canEdit && <Card><Register key={added} onSubmit={add} busy={busy} /></Card>}
      <Failure text={problem || error} />
      <Heading level={2}>Registered</Heading>
      {data?.length === 0 && <Text>No assets yet.</Text>}
      {!!data?.length && (
        <Table data={data} idKey="id" verticalAlign="top" columns={[
          { key: "name", header: "Name", width: proportional(2, { minWidth: 110 }) },
          { key: "kind", header: "Type", width: pixel(96) },
          { key: "target", header: "Target", width: proportional(4, { minWidth: 220 }), renderCell: (a: Asset) => <><Code className="wrap">{a.target}</Code>{a.ports && <Soft>ports {a.ports}</Soft>}{a.components_at && <div><Link as={PlainLink} hasUnderline href={`/api/assets/${a.id}/components`} aria-label={`Download the package list of ${a.name}`}>Package list (SBOM)</Link></div>}</> },
          { key: "authorized", header: "Authorisation", width: proportional(3, { minWidth: 200 }), renderCell: (a: Asset) => <>{a.authorized ? a.authorization_note : <Tag value="revoked" />}<Soft>{a.authorized_by}, {when(a.authorized_at)}</Soft></> },
          ...(canEdit ? [{ key: "actions", header: "Actions", width: pixel(210), renderCell: (a: Asset) => (
            <VStack gap={2}>
            <HStack gap={2}>
              <Button size="sm" variant="primary" label="Scan" aria-label={`Scan ${a.name}`} isDisabled={busy || !a.authorized} onClick={() => run(async () => { await api("/scans", "POST", { asset_id: a.id }); router.push("/scans"); })} />
              <Button size="sm" label={a.authorized ? "Revoke" : "Authorise"} aria-label={`${a.authorized ? "Revoke" : "Authorise"} ${a.name}`} isDisabled={busy} onClick={() => (a.authorized ? authorize(a, "") : setAsking(a))} />
            </HStack>
            {a.authorized && <Selector size="sm" isLabelHidden label={`Automatic scans of ${a.name}`} options={REPEAT} value={a.schedule ?? "off"} isDisabled={busy} onChange={(v: string | null) => repeat(a, v)} />}
            {a.next_scan_at && <Soft>Next: {when(a.next_scan_at)}</Soft>}
            </VStack>
          ) }] : []),
        ]} />
      )}
      <Dialog isOpen={!!asking} onOpenChange={() => setAsking(undefined)} purpose="form" width={440}>
        {asking && (
          <form onSubmit={(e) => { e.preventDefault(); authorize(asking, String(new FormData(e.currentTarget).get("note"))); setAsking(undefined); }}>
            <VStack gap={4}>
              <DialogHeader title={`Authorise ${asking.name}`} onOpenChange={() => setAsking(undefined)} />
              <Input label="Authorisation" description={WHO} htmlName="note" isRequired minLength={10} />
              <Button type="submit" variant="primary" label="Authorise" />
            </VStack>
          </form>
        )}
      </Dialog>
    </>
  );
}

function Register({ onSubmit, busy }: { onSubmit: (e: FormEvent<HTMLFormElement>) => void; busy: boolean }) {
  const [kind, setKind] = useState("web");
  const [allowed, setAllowed] = useState(false);
  return (
    <form onSubmit={onSubmit}>
      <VStack gap={4}>
        <Grid columns={{ minWidth: 260 }} gap={4}>
          <Selector label="Type" htmlName="kind" options={options(KINDS)} value={kind} onChange={(v: string | null) => setKind(v ?? "web")} />
          <Input label="Name" htmlName="name" isOptional />
          <Input label="Target" htmlName="target" isRequired placeholder={HINT[kind]} />
          {kind === "network" && <Input label="Ports" htmlName="ports" isOptional placeholder="22,80,8000-8100" />}
          <Input label="Authorisation" description={WHO} htmlName="authorization" isRequired minLength={10} placeholder="Asset owner, contract or ticket number" />
        </Grid>
        <CheckboxInput label="I have permission to scan this target" htmlName="confirm" isRequired value={allowed} onChange={setAllowed} />
        <HStack><Button type="submit" variant="primary" label="Register asset" isDisabled={busy} /></HStack>
      </VStack>
    </form>
  );
}
