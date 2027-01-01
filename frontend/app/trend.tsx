"use client";
import { useState } from "react";
import { Card } from "@astryxdesign/core/Card";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useApi } from "@/lib/api";
import { Failure, Soft, Tag } from "./ui";

type Day = { date: string; critical: number; high: number; medium: number; low: number };
type Repair = { severity: string; repaired: number; typical_days: number | null; open: number; oldest_days: number | null };

const LINES = [
  { name: "All open problems", colour: "var(--chart-all)", of: (d: Day) => d.critical + d.high + d.medium + d.low },
  { name: "Critical and high", colour: "var(--chart-urgent)", of: (d: Day) => d.critical + d.high },
];
const [all] = LINES;
export const wide = { width: proportional(1, { minWidth: 104 }) }; // narrow screens scroll instead of cutting words
// the server counts in UTC days; without timeZone the label could show the day before
const day = (d: string) => new Date(d).toLocaleDateString(undefined, { day: "numeric", month: "short", timeZone: "UTC" });
const span = (n: number | null) => (n === null ? "-" : n < 1 ? "under a day" : Math.round(n) === 1 ? "1 day" : `${Math.round(n)} days`);

export function Trend() {
  const { data, error } = useApi<{ days: Day[]; repairs: Repair[] }>("/trend");
  if (!data) return <Failure text={error} />;
  const { days, repairs } = data;
  if (!days.length) return null;
  const change = all.of(days[days.length - 1]) - all.of(days[0]);
  return (
    <>
      <Heading level={2}>Progress</Heading>
      {days.length < 2 ? <Text>The chart starts tomorrow: it needs at least two days.</Text> : (
        <Card>
          <VStack gap={3}>
            <Text weight="bold">{change === 0 ? "As many" : `${Math.abs(change)} ${change < 0 ? "fewer" : "more"}`} open problems {change === 0 ? "as" : "than"} on {day(days[0].date)}</Text>
            <Chart days={days} />
            <Soft>Without findings of severity info and false positives. A new asset or a new kind of check also makes the number rise.</Soft>
            <Collapsible defaultIsOpen={false} trigger={<Text>Numbers by week</Text>}>
              <Table data={days.filter((_, i) => (days.length - 1 - i) % 7 === 0).reverse()} idKey="date" columns={[
                { key: "date", header: "Day", renderCell: (d: Day) => day(d.date) },
                ...LINES.map((l) => ({ key: l.name, header: l.name, renderCell: (d: Day) => l.of(d) })),
              ]} />
            </Collapsible>
          </VStack>
        </Card>
      )}
      <Heading level={2}>How long repairs take</Heading>
      <Table data={repairs} idKey="severity" columns={[
        { key: "severity", header: "Severity", ...wide, renderCell: (r: Repair) => <Tag value={r.severity} /> },
        { key: "repaired", header: "Repaired in 90 days", ...wide },
        { key: "typical_days", header: "Typical time", ...wide, renderCell: (r: Repair) => span(r.typical_days) },
        { key: "open", header: "Still open", ...wide },
        { key: "oldest_days", header: "Oldest open for", ...wide, renderCell: (r: Repair) => span(r.oldest_days) },
      ]} />
      <Soft>From the first scan that saw a problem to the first that did not, so it is only as exact as you scan often. Half of the repairs were quicker than the typical time.</Soft>
    </>
  );
}

function Chart({ days }: { days: Day[] }) {
  const [at, setAt] = useState<number>();
  const last = days.length - 1;
  const highest = Math.max(1, ...days.map(all.of));
  const step = [1, 2, 5].flatMap((n) => [n, n * 10, n * 100, n * 1000, n * 10000]).sort((a, b) => a - b).find((n) => n * 4 >= highest) ?? highest;
  const top = Math.ceil(highest / step) * step;
  const ticks = Array.from({ length: top / step + 1 }, (_, i) => i * step);
  const x = (i: number) => (i / last) * 100;
  const y = (v: number) => 100 - (v / top) * 100;
  const shown = days[at ?? last];
  const move = (e: React.KeyboardEvent) => {
    const to = { ArrowLeft: (at ?? last) - 1, ArrowRight: (at ?? last) + 1, Home: 0, End: last }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    setAt(Math.min(last, Math.max(0, to)));
  };
  return (
    <div className="chart">
      <div className="chart-legend" aria-live="polite">
        <Text type="supporting" color="secondary">{at === undefined ? "Today" : day(shown.date)}</Text>
        {LINES.map((l) => <span key={l.name}><i style={{ background: l.colour }} /><Text weight="bold" hasTabularNumbers>{l.of(shown)}</Text> <Text type="supporting" color="secondary">{l.name}</Text></span>)}
      </div>
      <div className="chart-plot" tabIndex={0} role="group" aria-label="Open problems by day. Use the arrow keys to read single days." onKeyDown={move} onBlur={() => setAt(undefined)}
        onPointerMove={(e) => { const box = e.currentTarget.getBoundingClientRect(); setAt(Math.min(last, Math.max(0, Math.round(((e.clientX - box.left) / box.width) * last)))); }}
        onPointerLeave={() => setAt(undefined)}>
        {ticks.map((t) => <div key={t} className="chart-grid" style={{ top: `${y(t)}%` }}><Text type="supporting" color="secondary" hasTabularNumbers>{t}</Text></div>)}
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
          {LINES.map((l) => <polyline key={l.name} points={days.map((d, i) => `${x(i)},${y(l.of(d))}`).join(" ")} style={{ stroke: l.colour }} />)}
        </svg>
        {at !== undefined && <div className="chart-cursor" style={{ left: `${x(at)}%` }} />}
        {LINES.map((l) => <b key={l.name} style={{ left: `${x(at ?? last)}%`, top: `${y(l.of(shown))}%`, background: l.colour }} />)}
      </div>
      <div className="chart-dates">{[0, Math.round(last / 2), last].filter((v, i, a) => a.indexOf(v) === i).map((i) => <Text key={i} type="supporting" color="secondary">{day(days[i].date)}</Text>)}</div>
    </div>
  );
}
