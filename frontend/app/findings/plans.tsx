"use client";
import { useEffect } from "react";
import { Banner } from "@astryxdesign/core/Banner";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useApi, type Finding, type Plan } from "@/lib/api";
import { Failure, Soft, Tag } from "../ui";

const SHOWN = 5;

/** What to do about the findings that match the filters. `items` changes whenever a status does. */
export function Plans({ query, items }: { query: string; items: Finding[] }) {
  const { data, error, reload } = useApi<Plan[]>(`/suggestions?${query}`);
  useEffect(reload, [items, reload]);
  return (
    <>
      <Failure text={error} />
      {data?.slice(0, SHOWN).map((p) => (
        <Banner
          key={p.asset_id}
          status={p.leaks ? "warning" : "info"}
          title={`What to do first in ${p.asset}`}
          description={p.leaks ? "Replace the leaked credentials first: changing the code does not help while the old ones still work." : "The most serious problems come first."}
          collapsible={{ defaultIsOpen: false }}
        >
          <VStack gap={5} as="ol" style={{ listStyle: "none", padding: 0, margin: 0 }}>
            {p.steps.map((s, i) => (
              <VStack key={s.title} gap={2} as="li">
                <HStack gap={2} align="center"><Heading level={3} className="wrap">{i + 1}. {s.title}</Heading>{s.severity && <Tag value={s.severity} />}{s.exploited && <Tag value="used in attacks" />}</HStack>
                <Text as="p" className="wrap">{s.text}</Text>
                {s.link && <Link href={s.link} isExternalLink hasUnderline className="wrap">{new URL(s.link).hostname}</Link>}
                {s.places.length > 0 && <ul className="places">{s.places.map((x) => <li key={x} className="wrap">{x}</li>)}</ul>}
                {s.code.map((c) => <CodeBlock key={c.name} title={c.name} code={c.content} hasLanguageLabel={false} width="100%" />)}
              </VStack>
            ))}
          </VStack>
        </Banner>
      ))}
      {!!data && data.length > SHOWN && <Soft>Plans for {data.length - SHOWN} more assets: choose an asset above.</Soft>}
    </>
  );
}
