"use client";
import { useState, type FormEvent } from "react";
import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { proportional, Table } from "@astryxdesign/core/Table";
import { VStack } from "@astryxdesign/core/VStack";
import { api, useApi, when } from "@/lib/api";
import { useMe } from "../shell";
import { Failure, Input, options, Select } from "../ui";

type User = { username: string; role: string };
type Entry = { at: string; actor: string; action: string; subject: string; detail: Record<string, unknown> };

export default function Admin() {
  const me = useMe();
  const users = useApi<User[]>("/users");
  const log = useApi<Entry[]>("/audit");
  const [error, setError] = useState("");
  const [added, setAdded] = useState(0);
  const [removing, setRemoving] = useState<string>();
  async function run(action: () => Promise<unknown>) {
    setError("");
    try { await action(); users.reload(); log.reload(); } catch (e) { setError((e as Error).message); }
  }
  function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(e.currentTarget));
    run(async () => { await api("/users", "POST", body); setAdded((n) => n + 1); });
  }
  return (
    <>
      <Heading level={1}>Admin</Heading>
      <Failure text={error || users.error || log.error} />
      <Heading level={2}>Users</Heading>
      <Card>
        <form onSubmit={add} key={added}>
          <VStack gap={4}>
            <Grid columns={{ minWidth: 220 }} gap={4}>
              <Input label="User name" htmlName="username" isRequired autoComplete="off" />
              <Input label="Password" description="12 or more characters" htmlName="password" type="password" minLength={12} isRequired autoComplete="new-password" />
              <Select label="Role" htmlName="role" initial="viewer" options={options(["viewer", "analyst", "admin"])} />
            </Grid>
            <HStack><Button type="submit" variant="primary" label="Add user" /></HStack>
          </VStack>
        </form>
      </Card>
      <Table data={users.data ?? []} idKey="username" columns={[
        { key: "username", header: "Name" },
        { key: "role", header: "Role" },
        { key: "actions", header: "Actions", renderCell: (u: User) => u.username !== me.username && <Button size="sm" label="Remove" aria-label={`Remove ${u.username}`} onClick={() => setRemoving(u.username)} /> },
      ]} />
      <AlertDialog
        isOpen={!!removing}
        onOpenChange={() => setRemoving(undefined)}
        title={`Remove ${removing}?`}
        description="This person can no longer log in. Their past actions stay in the audit log."
        actionLabel="Remove"
        onAction={() => { run(() => api(`/users/${encodeURIComponent(removing!)}`, "DELETE")); setRemoving(undefined); }}
      />
      <Heading level={2}>Audit log</Heading>
      <Table data={log.data ?? []} density="compact" verticalAlign="top" columns={[
        { key: "at", header: "Time", width: proportional(2, { minWidth: 170 }), renderCell: (a: Entry) => when(a.at) },
        { key: "actor", header: "Who", width: proportional(1, { minWidth: 90 }) },
        { key: "action", header: "Action", width: proportional(2, { minWidth: 130 }) },
        { key: "subject", header: "Subject", width: proportional(2, { minWidth: 130 }) },
        { key: "detail", header: "Details", width: proportional(4, { minWidth: 240 }), renderCell: (a: Entry) => <Code className="wrap">{JSON.stringify(a.detail)}</Code> },
      ]} />
    </>
  );
}
