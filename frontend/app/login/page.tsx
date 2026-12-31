"use client";
import { useState, type FormEvent } from "react";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { VStack } from "@astryxdesign/core/VStack";
import { api } from "@/lib/api";
import { Failure, Input } from "../ui";

export default function Login() {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    try {
      await api("/login", "POST", Object.fromEntries(new FormData(e.currentTarget)));
      location.assign("/");
    } catch (x) {
      setError((x as Error).message);
      setBusy(false);
    }
  }
  return (
    <VStack align="center" padding={4} style={{ paddingBlockStart: "12vh" }}>
      <Card width="100%" maxWidth={380} padding={6}>
        <form method="post" onSubmit={submit}>
          <VStack gap={4}>
            <Heading level={1}>Log in to unisec</Heading>
            <Input label="User name" htmlName="username" autoComplete="username" isRequired hasAutoFocus />
            <Input label="Password" htmlName="password" type="password" autoComplete="current-password" isRequired />
            <Failure text={error} />
            <Button type="submit" variant="primary" label="Log in" isLoading={busy} />
          </VStack>
        </form>
      </Card>
    </VStack>
  );
}
