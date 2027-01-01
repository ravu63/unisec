"use client";
import { ClickableCard } from "@astryxdesign/core/ClickableCard";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { SEVERITIES, useApi, when, type Scan } from "@/lib/api";
import { Trend, wide } from "./trend";
import { Failure, Soft, Tag } from "./ui";

type Summary = { open: Record<string, number>; assets: number; scans: number };

export default function Overview() {
  const { data, error } = useApi<Summary>("/summary");
  const scans = useApi<Scan[]>("/scans?limit=5");
  return (
    <>
      <Heading level={1}>Overview</Heading>
      <Failure text={error || scans.error} />
      {data && (
        <VStack gap={2}>
          <Grid columns={{ minWidth: 150 }} gap={3}>
            {SEVERITIES.map((s) => (
              <ClickableCard key={s} href={`/findings?severity=${s}&status=open`} label={`${data.open[s]} open ${s} findings`}>
                <VStack gap={1} align="start">
                  <Text type="display-3" hasTabularNumbers>{data.open[s]}</Text>
                  <Tag value={s} />
                </VStack>
              </ClickableCard>
            ))}
          </Grid>
          <Soft>Unresolved findings across {data.assets} assets and {data.scans} scans.</Soft>
        </VStack>
      )}
      <Trend />
      <Heading level={2}>Latest scans</Heading>
      {scans.data?.length === 0 && <Text>No scans yet. <Link hasUnderline href="/assets">Register an asset</Link> to start one.</Text>}
      {!!scans.data?.length && (
        <Table data={scans.data} idKey="id" columns={[
          { key: "asset", header: "Asset", ...wide, renderCell: (s: Scan) => <Link hasUnderline href={`/findings?scan_id=${s.id}`}>{s.asset}</Link> },
          { key: "kind", header: "Type", ...wide },
          { key: "status", header: "Status", ...wide, renderCell: (s: Scan) => <Tag value={s.status} /> },
          { key: "finding_count", header: "Findings", ...wide },
          { key: "created_at", header: "Started", ...wide, renderCell: (s: Scan) => when(s.created_at) },
        ]} />
      )}
    </>
  );
}
