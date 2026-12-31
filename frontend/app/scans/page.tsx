"use client";
import { useEffect } from "react";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useApi, when, type Scan } from "@/lib/api";
import { Failure, Soft, Tag } from "../ui";

export default function Scans() {
  const { data, error, reload } = useApi<Scan[]>("/scans");
  useEffect(() => {
    if (!data?.some((s) => s.status === "queued" || s.status === "running")) return;
    const t = setTimeout(reload, 2000);
    return () => clearTimeout(t);
  }, [data, error, reload]);
  return (
    <>
      <Heading level={1}>Scans</Heading>
      <Failure text={error} />
      {data?.length === 0 && <Text>No scans yet. Start one from <Link hasUnderline href="/assets">Assets</Link>.</Text>}
      {!!data?.length && (
        <Table data={data} idKey="id" verticalAlign="top" columns={[
          { key: "id", header: "#", width: pixel(56) },
          { key: "asset", header: "Asset", width: proportional(2, { minWidth: 120 }), renderCell: (s: Scan) => <>{s.asset}<Soft>{s.kind}</Soft></> },
          { key: "status", header: "Status", width: proportional(2, { minWidth: 120 }), renderCell: (s: Scan) => <><Tag value={s.status} />{s.error && <Soft>{s.error}</Soft>}</> },
          { key: "finding_count", header: "Findings", width: proportional(2, { minWidth: 110 }), renderCell: (s: Scan) => (s.status === "completed" ? <Link hasUnderline href={`/findings?scan_id=${s.id}`}>{s.finding_count} findings</Link> : "-") },
          { key: "requested_by", header: "Started by", width: proportional(2, { minWidth: 160 }), renderCell: (s: Scan) => <>{s.requested_by}<Soft>{when(s.created_at)}</Soft></> },
          { key: "checks", header: "Checks", width: proportional(4, { minWidth: 260 }), renderCell: (s: Scan) => <Checks checks={Object.entries(s.checks)} /> },
        ]} />
      )}
    </>
  );
}

function Checks({ checks }: { checks: [string, string][] }) {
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
