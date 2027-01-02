"use client";
import { useEffect, useState, type FormEvent } from "react";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { api, useApi, when, type Watched } from "@/lib/api";
import { Failure, Input, Soft } from "../ui";

/** Packages whose updates are looked at every day. show: opens a trust check on the page */
export function Watch({ canChange, show }: { canChange: boolean; show: (check: number) => void }) {
  const { data, error, answers, reload } = useApi<{ packages: Watched[]; messages: boolean }>("/watch");
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [added, setAdded] = useState(0);
  const packages = data?.packages ?? [];
  useEffect(() => {
    if (!data?.packages.some((p) => !p.checked_at && !p.alert)) return;
    const t = setTimeout(reload, 5000);
    return () => clearTimeout(t);
  }, [data, answers, reload]);

  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    setProblem("");
    try { await action(); } catch (e) { setProblem((e as Error).message); } finally { setBusy(false); reload(); }
  }
  function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(e.currentTarget));
    run(async () => { await api("/watch", "POST", body); setAdded((n) => n + 1); });
  }
  return (
    <VStack gap={4}>
      <Heading level={2}>Watched packages</Heading>
      <Text as="p">unisec looks for a new version every day, compares it with the one before, and writes to you if something bad may be new.</Text>
      {data && !data.messages && packages.length > 0 && <Banner status="warning" title="No messages are sent" description="Neither a chat nor a mail server is set up, so look here yourself. The settings are UNISEC_WEBHOOK_URL and UNISEC_SMTP_URL." />}
      {canChange && (
        <Card>
          <form key={added} onSubmit={add}>
            <VStack gap={4}>
              <Grid columns={{ minWidth: 260 }} gap={4}>
                <Input label="Packages" description="Separated by blanks, best with the version you use" htmlName="packages" isRequired placeholder="npm:axios@1.8.0 pypi:flask" />
                <Input label="Authorisation" description="Who allowed reading them, and why?" htmlName="authorization" isRequired minLength={10} placeholder="Public packages that we use" />
              </Grid>
              <HStack><Button type="submit" variant="primary" label="Watch" isDisabled={busy} /></HStack>
            </VStack>
          </form>
        </Card>
      )}
      <Failure text={problem || error} />
      {packages.length > 0 && (
        <Table data={packages} idKey="id" verticalAlign="top" columns={[
          { key: "package", header: "Package", width: proportional(3, { minWidth: 180 }), renderCell: (p: Watched) => <><Code className="wrap">{p.package}</Code><Soft>{p.requested_by}: {p.authorization_note}</Soft></> },
          { key: "state", header: "State", width: proportional(5, { minWidth: 240 }), renderCell: (p: Watched) => <State p={p} /> },
          { key: "actions", header: "Actions", width: pixel(290), renderCell: (p: Watched) => (
            <HStack gap={2}>
              {p.accept && p.check_id && <Button size="sm" label="Show" aria-label={`Show what is new in ${p.package} ${p.seen}`} onClick={() => show(p.check_id!)} />}
              {canChange && p.accept && <Button size="sm" label="Accept" aria-label={`Accept ${p.package} ${p.seen}: I looked at it`} isDisabled={busy} onClick={() => run(() => api(`/watch/${p.id}/accept`, "POST", { version: p.seen }))} />}
              {canChange && <Button size="sm" label="Remove" aria-label={`Stop watching ${p.package}`} isDisabled={busy} onClick={() => run(() => api(`/watch/${p.id}`, "DELETE"))} />}
            </HStack>
          ) },
        ]} />
      )}
    </VStack>
  );
}

function State({ p }: { p: Watched }) {
  if (!p.checked_at && !p.alert) return <Text>{p.error ? "The first check has not finished yet" : "Waiting for the first check, which starts within a minute"}</Text>;
  return (
    <>
      {p.alert ? <Text as="div" weight="bold" className="wrap">Look at this: {p.alert}</Text> : p.version && !p.error && <Text as="div" className="wrap">Nothing to look at. Later versions are compared with {p.version}</Text>}
      {p.error && <Text as="div" className="wrap">Last check: {p.error}</Text>}
      <Soft>{when(p.checked_at)}</Soft>
    </>
  );
}
