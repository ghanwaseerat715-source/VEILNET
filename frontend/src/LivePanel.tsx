import { useEffect, useState } from "react";
import { API_BASE } from "./api";

type Status = {
  running: boolean;
  packets: number;
  flows: number;
  alerts: Array<{ type: string; source: string; target: string; reason: string }>;
};

async function call<T>(path: string, method = "GET"): Promise<T> {
  const response = await fetch(`${API_BASE}/api/v1/live/${path}`, {
    method,
    headers: { "X-Veilnet": "1" },
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.detail ?? "Request failed.");
  return body as T;
}

export default function LivePanel() {
  const [list, setList] = useState<Array<{ name: string; ip: string }>>([]);
  const [name, setName] = useState("");
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState("");
  const show = (e: unknown) => setError(e instanceof Error ? e.message : "Failed.");

  useEffect(() => {
    call<Array<{ name: string; ip: string }>>("interfaces")
      .then((items) => {
        setList(items);
        const real = items.find((i) => !/^(127\.|169\.254\.)/.test(i.ip));
        setName(real?.name ?? items[0]?.name ?? "");
      })
      .catch(show);
    call<Status>("status").then(setStatus).catch(show);
  }, []);

  useEffect(() => {
    if (!status?.running) return;
    const timer = setTimeout(() => call<Status>("status").then(setStatus).catch(show), 5000);
    return () => clearTimeout(timer);
  }, [status]);

  async function toggle() {
    setError("");
    try {
      await call(status?.running ? "stop" : `start?interface=${encodeURIComponent(name)}`, "POST");
      setStatus(await call<Status>("status"));
    } catch (e) {
      show(e);
    }
  }

  return (
    <section className="panel">
      <h2>Live monitoring</h2>
      <p className="muted">Capture only networks you are authorized to monitor.</p>
      <select value={name} disabled={status?.running} onChange={(e) => setName(e.target.value)}>
        {list.map((i) => (
          <option key={i.name} value={i.name}>{i.name} ({i.ip})</option>
        ))}
      </select>{" "}
      <button type="button" onClick={toggle} disabled={!name}>
        {status?.running ? "Stop capture" : "Start capture"}
      </button>
      {error && <div className="error-banner">{error}</div>}
      {status && <p>{status.packets} recent packets, {status.flows} flows, {status.alerts.length} alerts</p>}
      {status?.alerts.map((a, index) => (
        <div className="error-banner" key={index}>
          <strong>{a.type}</strong>: {a.source} to {a.target}. {a.reason}
        </div>
      ))}
    </section>
  );
}