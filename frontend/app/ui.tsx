"use client";
import { useState, type AnchorHTMLAttributes, type ComponentProps, type ReactNode } from "react";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { label } from "@/lib/api";

/** Astryx fields are controlled; these keep their own value, so forms can be read with FormData. */
export function Input({ initial = "", minLength, ...p }: Omit<ComponentProps<typeof TextInput>, "value" | "onChange"> & { initial?: string; minLength?: number }) {
  const [value, setValue] = useState(initial);
  // isRequired only sets aria-required; the browser needs the native attributes to check the form
  const native = { required: p.isRequired, minLength };
  return <TextInput {...p} {...native} value={value} onChange={setValue} />;
}

export function Select({ initial, ...p }: Omit<ComponentProps<typeof Selector>, "value" | "onChange" | "hasClear"> & { initial: string }) {
  const [value, setValue] = useState(initial);
  return <Selector {...p} value={value} onChange={(v: string | null) => setValue(v ?? "")} />;
}

export const options = (list: readonly string[]) => list.map((value) => ({ value, label: label(value) }));

const COLOURS: Record<string, ComponentProps<typeof Badge>["variant"]> = {
  critical: "error", high: "orange", medium: "yellow", low: "blue",
  completed: "success", "used in attacks": "red", failed: "error", running: "info",
};
export const Tag = ({ value }: { value: string }) => <Badge label={label(value)} variant={COLOURS[value] ?? "neutral"} style={{ flexShrink: 0 }} />;

export const Failure = ({ text }: { text?: string }) => (text ? <div role="alert"><Banner status="error" title={text} /></div> : null);
export const Soft = ({ children }: { children: ReactNode }) => <Text type="supporting" color="secondary" as="div" display="block" className="wrap">{children}</Text>;

/** For downloads: next/link would load the address in advance, which creates reports nobody asked for. */
export const PlainLink = (p: AnchorHTMLAttributes<HTMLAnchorElement>) => <a {...p} />;

/** What ran, and why the rest did not. */
export function Checks({ checks }: { checks: [string, string][] }) {
  if (!checks.length) return null;
  const count = (start: string) => checks.filter(([, r]) => r.startsWith(start)).length;
  const failed = count("error");
  const skipped = count("skipped");
  const partial = count("partial");
  return (
    <Collapsible defaultIsOpen={false} trigger={<Text>{checks.length - failed - skipped} ran{partial > 0 && `, ${partial} of them partly`}, {skipped} skipped, {failed} failed</Text>}>
      <VStack gap={1}>{checks.map(([name, r]) => <Text key={name} as="div" className="wrap" weight={r.startsWith("error") ? "bold" : "normal"}>{name}: {r}</Text>)}</VStack>
    </Collapsible>
  );
}
