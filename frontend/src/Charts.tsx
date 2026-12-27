import type { Flow } from "./api";

function top(flows: Flow[], label: (f: Flow) => string, value: (f: Flow) => number) {
  const totals = new Map<string, number>();
  for (const f of flows) totals.set(label(f), (totals.get(label(f)) ?? 0) + value(f));
  return [...totals].sort((a, b) => b[1] - a[1]).slice(0, 8);
}

function Bars({ title, rows, unit }: { title: string; rows: Array<[string, number]>; unit: string }) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return (
    <article className="panel">
      <h2>{title}</h2>
      {rows.map(([name, count]) => (
        <div key={name}>
          <span>{name}: {count.toLocaleString()} {unit}</span>
          <div className="bar-track">
            <div className="bar-fill blue" style={{ width: `${(count / max) * 100}%` }} />
          </div>
        </div>
      ))}
    </article>
  );
}

export default function Charts({ flows }: { flows: Flow[] }) {
  return (
    <section className="content-grid">
      <Bars title="Top destinations" unit="bytes" rows={top(flows, (f) => f.dst_ip, (f) => f.captured_bytes)} />
      <Bars title="Top destination ports" unit="flows" rows={top(flows, (f) => `${f.transport} ${f.dst_port ?? "-"}`, () => 1)} />
    </section>
  );
}