"use client";
import { useEffect } from "react";
import { Banner } from "@astryxdesign/core/Banner";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useApi, type Finding, type Plan } from "@/lib/api";
import { Failure } from "../ui";

/** What to do about leaked credentials among the findings on the page. `items` changes whenever a status does. */
export function Plans({ query, items }: { query: string; items: Finding[] }) {
  const { data, error, reload } = useApi<Plan[]>(`/suggestions?${query}`);
  useEffect(reload, [items, reload]);
  return (
    <>
      <Failure text={error} />
      {data?.map((p) => (
        <Banner
          key={p.asset_id}
          status="warning"
          title={`${p.leaks} ${p.leaks === 1 ? "leak" : "leaks"} in ${p.asset}: what to do now`}
          description="Do the steps in this order. Changing the code does not help while the old credentials still work."
          collapsible={{ defaultIsOpen: false }}
        >
          <VStack gap={5} as="ol" style={{ listStyle: "none", padding: 0, margin: 0 }}>
            {p.steps.map((s, i) => (
              <VStack key={s.title} gap={2} as="li">
                <Heading level={3}>{i + 1}. {s.title}</Heading>
                <Text as="p" className="wrap">{s.text}</Text>
                {s.link && <Link href={s.link} isExternalLink hasUnderline className="wrap">{new URL(s.link).hostname}</Link>}
                {s.places.length > 0 && <ul className="places">{s.places.map((x) => <li key={x} className="wrap">{x}</li>)}</ul>}
                {s.code.map((c) => <CodeBlock key={c.name} title={c.name} code={c.content} hasLanguageLabel={false} width="100%" />)}
              </VStack>
            ))}
          </VStack>
        </Banner>
      ))}
    </>
  );
}
