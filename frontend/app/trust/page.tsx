"use client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { api, useApi, when, type TrustCheck, type TrustFinding } from "@/lib/api";
import { useMe } from "../shell";
import { Checks, Failure, Input, Soft, Tag } from "../ui";
import { Watch } from "./watch";

const waiting = (c?: TrustCheck) => c?.status === "queued" || c?.status === "running";

export default function Trust() {
  const canCheck = useMe().role !== "viewer";
  const { data, error, answers, reload } = useApi<TrustCheck[]>("/trust");
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [added, setAdded] = useState(0);
  const [shown, setShown] = useState<number>();
  const before = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (!data?.some(waiting)) return;
    const t = setTimeout(reload, 2000);
    return () => clearTimeout(t);
  }, [data, answers, reload]);

  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    setProblem("");
    try { await action(); } catch (e) { setProblem((e as Error).message); } finally { setBusy(false); }
  }
  function start(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(e.currentTarget));
    run(async () => {
      const c = await api<TrustCheck>("/trust", "POST", body);
      setAdded((n) => n + 1);
      setShown(c.id);
      reload();
    });
  }
  const remove = (c: TrustCheck) => run(async () => {
    await api(`/trust/${c.id}`, "DELETE");
    if (shown === c.id) setShown(undefined);
    before.current?.focus(); // the button that had it goes away
    reload();
  });
  const open = data?.find((c) => c.id === shown);
  return (
    <>
      <Heading level={1}>Trust check</Heading>
      <Text as="p">Found a project, a plugin or a package? Look at it here before you install it. Nothing of it is run. To see what an update of a package newly does, write both versions: <Code>npm:name@1.0.0..1.1.0</Code></Text>
      {canCheck && (
        <Card>
          <form key={added} onSubmit={start}>
            <VStack gap={4}>
              <Grid columns={{ minWidth: 260 }} gap={4}>
                <Input label="Address or package" description="Git address, npm:name or pypi:name, also with a version" htmlName="target" isRequired placeholder="https://github.com/somebody/project" />
                <Input label="Authorisation" description="Who allowed reading it, and why?" htmlName="authorization" isRequired minLength={10} placeholder="Public package that I want to install" />
              </Grid>
              <HStack><Button type="submit" variant="primary" label="Check" isDisabled={busy} /></HStack>
            </VStack>
          </form>
        </Card>
      )}
      <Failure text={problem || error} />
      {open && <Result key={open.id} check={open} />}
      <Watch canChange={canCheck} show={(id) => { setShown(id); reload(); }} />
      <Heading level={2} ref={before} tabIndex={-1}>Checked before</Heading>
      {data?.length === 0 && <Text>Nothing yet.</Text>}
      {!!data?.length && (
        <Table data={data} idKey="id" verticalAlign="top" columns={[
          { key: "target", header: "Address or package", width: proportional(4, { minWidth: 220 }), renderCell: (c: TrustCheck) => <Code className="wrap">{c.target}</Code> },
          { key: "result", header: "Result", width: proportional(3, { minWidth: 180 }), renderCell: (c: TrustCheck) => c.result ?? <><Tag value={c.status} />{c.error && <Soft>{c.error}</Soft>}</> },
          { key: "requested_by", header: "Started by", width: proportional(3, { minWidth: 180 }), renderCell: (c: TrustCheck) => <>{c.requested_by}<Soft>{when(c.created_at)}</Soft><Soft>{c.authorization_note}</Soft></> },
          { key: "actions", header: "Actions", width: pixel(170), renderCell: (c: TrustCheck) => (
            <HStack gap={2}>
              <Button size="sm" label="Show" aria-label={`Show the result for ${c.target}`} isDisabled={c.id === shown} onClick={() => setShown(c.id)} />
              {canCheck && <Button size="sm" label="Delete" aria-label={`Delete the check of ${c.target}`} isDisabled={busy} onClick={() => remove(c)} />}
            </HStack>
          ) },
        ]} />
      )}
    </>
  );
}

/** Never green: no sign is not a promise. */
const status = (result: string) => (result.startsWith("strong") ? "error" : result.startsWith("no known") ? "info" : "warning");
const ADVICE: Record<string, string> = {
  error: "Do not install, open or run it before you have looked at the places below.",
  warning: "Look at the places below before you use it.",
  info: "That is no promise that it is safe. Clever malware hides. Try unknown projects without your keys.",
};

function Result({ check }: { check: TrustCheck }) {
  const top = useRef<HTMLDivElement>(null);
  useEffect(() => { top.current?.focus(); }, []); // this also scrolls to it
  const result = check.result ?? "";
  const kind = status(result);
  return (
    <VStack gap={4} ref={top} tabIndex={-1} role="group" aria-label={`Check of ${check.target}`}>
      {/* only the short answer: a screen reader reads all of a status at once */}
      <div role="status">
        {waiting(check) ? <Banner status="info" title={`Checking ${check.target}`} description="This takes from a few seconds to some minutes. You can leave this page." />
          : check.status === "failed" ? <Banner status="error" title={`${check.target} could not be checked`} description={check.error ?? ""} />
            : <Banner status={kind} title={`Result: ${result}`} description={result.startsWith("unknown") ? "A part could not be read. The lines below say why. Do not take this for a clean result." : ADVICE[kind]} />}
      </div>
      {check.status === "completed" && <Details id={check.id} />}
    </VStack>
  );
}

const GAPS: Record<string, string> = { update: "Comparison of the two versions", trust: "Signs of malicious code", source: "Comparison with the public source", "malicious-packages": "List of recorded malware" };

function Details({ id }: { id: number }) {
  const { data, error } = useApi<TrustCheck>(`/trust/${id}`);
  if (!data?.details || !data.result) return <Failure text={error} />;
  const { findings, overviews, checks, more } = data.details;
  const gaps = Object.keys(GAPS).filter((name) => checks[name] && checks[name] !== "ok");
  const main = findings.filter((f) => f.severity !== "info" && f.severity !== "low");
  const notes = findings.filter((f) => !main.includes(f));
  return (
    <Card>
      <VStack gap={5}>
        <Heading level={2} className="wrap">{data.target}</Heading>
        {gaps.length > 0 && (
          <VStack gap={1}>
            <Heading level={3}>Not checked completely</Heading>
            {gaps.map((name) => <Text key={name} as="div" className="wrap">{GAPS[name]}: {checks[name]}</Text>)}
          </VStack>
        )}
        {main.map((f, i) => <Sign key={i} f={f} />)}
        {overviews.map((f) => (
          <VStack key={f.rule_id} gap={1}>
            <Heading level={3} className="wrap">{f.title}</Heading>
            {f.evidence && <Text as="div" className="text">{f.evidence}</Text>}
            <Soft><span className="text">{f.description}</span></Soft>
          </VStack>
        ))}
        {notes.length > 0 && <Collapsible defaultIsOpen={false} trigger={<Text>{notes.length} smaller notes</Text>}><VStack gap={4}>{notes.map((f, i) => <Sign key={i} f={f} />)}</VStack></Collapsible>}
        {more > 0 && <Soft>{more} more are not shown here. The command unisec trust lists all of them.</Soft>}
        <Checks checks={Object.entries(checks)} />
      </VStack>
    </Card>
  );
}

const Sign = ({ f }: { f: TrustFinding }) => (
  <VStack gap={1}>
    <HStack gap={2} align="center"><Heading level={3} className="wrap">{f.title}</Heading><Tag value={f.severity} /></HStack>
    <Code className="wrap">{f.location}</Code>
    <Text as="p" className="text">{f.description}</Text>
    {f.evidence && <Code className="wrap">{f.evidence}</Code>}
    <Soft>{f.remediation}</Soft>
  </VStack>
);
