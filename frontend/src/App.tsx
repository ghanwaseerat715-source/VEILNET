import { useMemo, useState } from "react";
import {
  getFlows,
  getTimeline,
  reportUrl,
  uploadCapture,
  type Flow,
  type TimelinePoint,
  type UploadResponse,
} from "./api";
import LivePanel from "./LivePanel";
import Charts from "./Charts";
import History from "./History";

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleString();
}

function tlsLabel(flow: Flow): string {
  if (flow.tls.observed) {
    const versions = [
      ...flow.tls.legacy_versions,
      ...flow.tls.supported_versions,
    ]
      .map((version) => version.code)
      .join(", ");

    const offered = flow.tls.client_cipher_suites.length;
    const selected = flow.tls.server_cipher_suites.length;

    return [
      "TLS metadata observed",
      versions ? `version field: ${versions}` : "",
      offered ? `${offered} client cipher(s) offered` : "",
      selected ? `${selected} server cipher selection(s)` : "",
    ]
      .filter(Boolean)
      .join(" · ");
  }

  if (flow.application_hints.includes("tls_port_candidate")) {
    return "Port candidate only; TLS handshake not observed";
  }

  if (
    flow.application_hints.includes(
      "udp_443_candidate_possibly_quic",
    )
  ) {
    return "UDP/443 candidate; protocol not confirmed";
  }

  return "No TLS metadata observed";
}

export default function App() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [capture, setCapture] = useState<UploadResponse | null>(null);
  const [flows, setFlows] = useState<Flow[]>([]);
  const [timeline, setTimeline] = useState<TimelinePoint[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");

  const visibleFlows = useMemo(
    () =>
      flows
        .filter((f) =>
          `${f.src_ip}:${f.src_port} ${f.dst_ip}:${f.dst_port} ${f.transport} ${f.risk.category}`
            .toLowerCase()
            .includes(query.trim().toLowerCase()),
        )
        .sort((left, right) => right.risk.score - left.risk.score)
        .slice(0, 100),
    [flows, query],
  );

  async function analyzeSelectedFile() {
    if (!selectedFile) {
      setError("Pehle PCAP ya PCAPNG file select karein.");
      return;
    }

    setBusy(true);
    setError("");
    setCapture(null);
    setFlows([]);
    setTimeline([]);

    try {
      const uploaded = await uploadCapture(selectedFile);

      const [flowPage, timelineResponse] = await Promise.all([
        getFlows(uploaded.id),
        getTimeline(uploaded.id),
      ]);

      setCapture(uploaded);
      setFlows(flowPage.items);
      setTimeline(timelineResponse.items);
    } catch (caught) {
      setError(
        caught instanceof Error
          ? caught.message
          : "Analysis request failed.",
      );
    } finally {
      setBusy(false);
    }
  }

  const summary = capture?.summary;
  const protocolDistribution =
    summary?.protocol_distribution_by_flow ?? {};
  const riskDistribution = summary?.risk_distribution ?? {};
  const maxProtocolCount = Math.max(
    1,
    ...Object.values(protocolDistribution),
  );
  const maxTimelinePackets = Math.max(
    1,
    ...timeline.map((point) => point.packet_count),
  );

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <p className="eyebrow">PRIVACY-PRESERVING NETWORK INTELLIGENCE</p>
          <h1>VEILNET</h1>
          <p className="subheading">
            Offline encrypted-traffic metadata analysis
          </p>
        </div>
        <span className="local-badge">LOCAL ANALYSIS</span>
      </header>

      <section className="panel upload-panel">
        <div>
          <h2>Analyze an authorized capture</h2>
          <p>
            Supported: PCAP and PCAPNG. Application traffic is not decrypted.
          </p>
        </div>

        <div className="upload-controls">
          <input
            type="file"
            accept=".pcap,.pcapng"
            onChange={(event) =>
              setSelectedFile(event.target.files?.[0] ?? null)
            }
          />
          <button
            type="button"
            onClick={analyzeSelectedFile}
            disabled={busy || !selectedFile}
          >
            {busy ? "Analyzing..." : "Analyze capture"}
          </button>
        </div>

        {selectedFile && (
          <p className="muted">
            Selected: {selectedFile.name} ({formatBytes(selectedFile.size)})
          </p>
        )}

        {error && <div className="error-banner">{error}</div>}
      </section>

      <LivePanel />

      {!capture && (
        <section className="panel empty-state">
          <h2>Dashboard ready</h2>
          <p>
            Select an authorized PCAP/PCAPNG capture to view flow metadata,
            visible TLS fields, anomaly ranking, and reports.
          </p>
          <p className="muted">
            The generated synthetic demo can be found under
            <code> data/captures/</code> after running its generator.
          </p>
        </section>
      )}

      {capture && summary && (
        <>
          <section className="kpi-grid">
            <article className="panel kpi">
              <span>Packets</span>
              <strong>{summary.packet_count.toLocaleString()}</strong>
            </article>
            <article className="panel kpi">
              <span>Flows</span>
              <strong>{summary.flow_count.toLocaleString()}</strong>
            </article>
            <article className="panel kpi">
              <span>TLS metadata observed</span>
              <strong>{summary.tls_metadata_observed_flows}</strong>
            </article>
            <article className="panel kpi">
              <span>TLS port candidates</span>
              <strong>{summary.tls_port_candidate_flows}</strong>
            </article>
          </section>

          <section className="panel capture-info">
            <div>
              <span className="muted">Capture</span>
              <strong>{capture.filename}</strong>
            </div>
            <div>
              <span className="muted">Format</span>
              <strong>{summary.capture_format.toUpperCase()}</strong>
            </div>
            <div>
              <span className="muted">Analyzed</span>
              <strong>{formatTime(capture.created_at)}</strong>
            </div>
            <div className="report-links">
              <a href={reportUrl(capture.id, "json")}>JSON report</a>
              <a href={reportUrl(capture.id, "csv")}>CSV report</a>
              <a href={reportUrl(capture.id, "json").replace(/report\?.*/, "report.pdf")}>PDF report</a>
            </div>
          </section>

          <section className="panel">
            <h2>Security alerts</h2>
            {!summary.alerts?.length && <p className="muted">No alerts.</p>}
            <ul>
              {summary.alerts?.map((alert, index) => (
                <li key={index}>
                  <strong>{alert.type}</strong>: {alert.source} to {alert.target}. {alert.reason}
                </li>
              ))}
            </ul>
          </section>

          <History currentId={capture.id} />

          <Charts flows={flows} />

          <section className="content-grid">
            <article className="panel">
              <h2>Protocol distribution</h2>
              <p className="muted">Flows grouped by transport protocol.</p>

              {Object.keys(protocolDistribution).length === 0 && (
                <p>No IP flows were found.</p>
              )}

              {Object.entries(protocolDistribution).map(
                ([protocol, count]) => (
                  <div className="bar-row" key={protocol}>
                    <span>{protocol}</span>
                    <div className="bar-track">
                      <div
                        className="bar-fill blue"
                        style={{
                          width: `${(count / maxProtocolCount) * 100}%`,
                        }}
                      />
                    </div>
                    <strong>{count}</strong>
                  </div>
                ),
              )}
            </article>

            <article className="panel">
              <h2>Risk categories</h2>
              <p className="muted">
                Explainable heuristic triage; not a malware verdict.
              </p>

              {Object.entries(riskDistribution).map(
                ([category, count]) => (
                  <div className="risk-row" key={category}>
                    <span className={`risk-pill ${category.toLowerCase()}`}>
                      {category}
                    </span>
                    <strong>{count}</strong>
                  </div>
                ),
              )}
            </article>
          </section>

          <section className="panel">
            <h2>Network activity timeline</h2>
            <p className="muted">
              Packet counts grouped into one-minute buckets.
            </p>

            {timeline.length === 0 && (
              <p>No timeline data is available.</p>
            )}

            <div className="timeline-list">
              {timeline.map((point) => (
                <div className="timeline-row" key={point.timestamp}>
                  <span>{formatTime(point.time_utc)}</span>
                  <div className="bar-track">
                    <div
                      className="bar-fill teal"
                      style={{
                        width: `${
                          (point.packet_count / maxTimelinePackets) * 100
                        }%`,
                      }}
                    />
                  </div>
                  <strong>
                    {point.packet_count} packets / {point.flow_count} flows
                  </strong>
                </div>
              ))}
            </div>
          </section>

          <section className="panel">
            <div className="section-heading">
              <div>
                <h2>Flows and findings</h2>
                <p className="muted">
                  Showing up to 100 highest heuristic-risk flows.
                </p>
              </div>
              <span className="muted">
                Total stored: {flows.length}
              </span>
            </div>

            <input
              type="search"
              placeholder="Search IP, port, TCP/UDP or risk"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />

            {flows.length === 0 ? (
              <p>No flows were extracted.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Endpoints</th>
                      <th>Transport</th>
                      <th>Packets / bytes</th>
                      <th>TLS observation</th>
                      <th>Anomaly</th>
                      <th>Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleFlows.map((flow) => (
                      <tr key={flow.flow_id}>
                        <td>
                          <code>
                            {flow.src_ip}:{flow.src_port ?? "—"}
                          </code>
                          <br />
                          <span className="muted">to</span>
                          <br />
                          <code>
                            {flow.dst_ip}:{flow.dst_port ?? "—"}
                          </code>
                        </td>
                        <td>{flow.transport}</td>
                        <td>
                          {flow.packet_count} packets
                          <br />
                          {formatBytes(flow.captured_bytes)}
                        </td>
                        <td className="tls-cell">{tlsLabel(flow)}</td>
                        <td>
                          <span
                            className={
                              flow.anomaly.is_anomaly
                                ? "anomaly-yes"
                                : "anomaly-no"
                            }
                          >
                            {flow.anomaly.is_anomaly
                              ? "Flagged"
                              : "Not flagged"}
                          </span>
                          <br />
                          <span className="muted">
                            {flow.anomaly.anomaly_score === null
                              ? flow.anomaly.method
                              : `${flow.anomaly.method}: ${flow.anomaly.anomaly_score}`}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`risk-pill ${flow.risk.category.toLowerCase()}`}
                          >
                            {flow.risk.category} · {flow.risk.score}
                          </span>
                          {flow.risk.reasons.length > 0 && (
                            <ul className="reason-list">
                              {flow.risk.reasons.map((reason) => (
                                <li key={reason}>{reason}</li>
                              ))}
                            </ul>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel note-panel">
            <h2>Interpretation and privacy</h2>
            <p>
              Address metadata is visible on this local dashboard. JSON and CSV
              report links redact IP addresses and certificate identity by
              default. TLS fields are shown only if visible in the capture.
              TLS 1.3 server certificates are ordinarily encrypted in passive
              captures. Anomaly scores are capture-relative triage signals,
              not probabilities.
            </p>
          </section>
        </>
      )}

      <footer className="footer">
        VEILNET MVP · Offline analysis · No payload decryption · Localhost only
      </footer>
    </main>
  );
}