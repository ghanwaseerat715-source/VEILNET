import { useEffect, useState } from "react";
import { API_BASE } from "./api";

type Item = { capture_id: string; filename: string; created_at: string };
type Diff = { packet_change: number; flow_change: number; new_destinations: string[]; new_ports: string[] };

export default function History({ currentId }: { currentId: string }) {
  const [items, setItems] = useState<Item[]>([]);
  const [diff, setDiff] = useState<Diff | null>(null);

  useEffect(() => {
    setDiff(null);
    fetch(`${API_BASE}/api/v1/captures`)
      .then((r) => r.json())
      .then((body) => setItems(body.items.filter((i: Item) => i.capture_id !== currentId)))
      .catch(() => setItems([]));
  }, [currentId]);

  async function compare(old: string) {
    if (!old) return setDiff(null);
    const response = await fetch(`${API_BASE}/api/v1/compare?old=${old}&new=${currentId}`);
    setDiff(response.ok ? await response.json() : null);
  }

  return (
    <section className="panel">
      <h2>Compare with an earlier capture</h2>
      <select key={currentId} onChange={(e) => compare(e.target.value)}>
        <option value="">Choose a capture</option>
        {items.map((i) => (
          <option key={i.capture_id} value={i.capture_id}>{i.filename} ({new Date(i.created_at).toLocaleString()})</option>
        ))}
      </select>
      {diff && (
        <p>
          Packets change: {diff.packet_change}. Flows change: {diff.flow_change}.
          New destinations: {diff.new_destinations.join(", ") || "none"}.
          New ports: {diff.new_ports.join(", ") || "none"}.
        </p>
      )}
    </section>
  );
}