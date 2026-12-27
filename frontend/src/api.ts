export const API_BASE =
  import.meta.env.VITE_API_BASE ?? "http://127.0.0.1:8000";

export interface RiskResult {
  score: number;
  category: string;
  reasons: string[];
  interpretation: string;
}

export interface AnomalyResult {
  method: string;
  anomaly_score: number | null;
  score_semantics: string;
  is_anomaly: boolean;
  sample_count: number;
  reasons: string[];
}

export interface CertificateMetadata {
  subject: string;
  issuer: string;
  not_valid_before: string;
  not_valid_after: string;
  sha256_fingerprint: string;
  public_key_type: string;
  signature_hash: string;
}

export interface TLSMetadata {
  observed: boolean;
  handshake_messages: string[];
  legacy_versions: Array<{
    code: string;
    interpretation: string;
  }>;
  supported_versions: Array<{
    code: string;
    interpretation: string;
  }>;
  client_cipher_suites: string[];
  server_cipher_suites: string[];
  certificate_messages_observed: number;
  certificate_metadata: CertificateMetadata[];
  visibility_note: string;
}

export interface Flow {
  flow_id: string;
  ip_version: number;
  transport: string;
  src_ip: string;
  src_port: number | null;
  dst_ip: string;
  dst_port: number | null;
  first_seen: number;
  last_seen: number;
  duration_seconds: number;
  packet_count: number;
  captured_bytes: number;
  forward_packets: number;
  reverse_packets: number;
  forward_captured_bytes: number;
  reverse_captured_bytes: number;
  mean_packet_size: number;
  stddev_packet_size: number;
  min_packet_size: number;
  max_packet_size: number;
  mean_interarrival_seconds: number | null;
  packet_rate: number | null;
  byte_rate: number | null;
  source_flow_count: number;
  application_hints: string[];
  tls: TLSMetadata;
  anomaly: AnomalyResult;
  risk: RiskResult;
}

export interface CaptureSummary {
  capture_format: string;
  packet_count: number;
  flow_count: number;
  packets_without_ip: number;
  total_frame_bytes: number;
  protocol_distribution_by_flow: Record<string, number>;
  tls_metadata_observed_flows: number;
  tls_port_candidate_flows: number;
  risk_distribution: Record<string, number>;
  alerts?: Array<{ type: string; source: string; target: string; reason: string }>;
  top_findings: Array<{
    flow_id: string;
    risk: RiskResult;
    anomaly: AnomalyResult;
  }>;
}

export interface UploadResponse {
  id: string;
  filename: string;
  sha256: string;
  created_at: string;
  summary: CaptureSummary;
}

export interface FlowPage {
  total: number;
  items: Flow[];
}

export interface TimelinePoint {
  timestamp: number;
  time_utc: string;
  flow_count: number;
  packet_count: number;
  captured_bytes: number;
}

async function request<T>(
  path: string,
  options?: RequestInit,
): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, options);

  if (!response.ok) {
    let message = `Request failed: HTTP ${response.status}`;

    try {
      const body = await response.json();
      if (typeof body.detail === "string") {
        message = body.detail;
      }
    } catch {
      // Keep the HTTP status message if the response is not JSON.
    }

    throw new Error(message);
  }

  return (await response.json()) as T;
}

export function uploadCapture(file: File): Promise<UploadResponse> {
  const form = new FormData();
  form.append("file", file);

  return request<UploadResponse>("/api/v1/captures", {
    method: "POST",
    body: form,
  });
}

export async function getFlows(captureId: string): Promise<FlowPage> {
  const items: Flow[] = [];
  let total = 0;

  do {
    const page = await request<FlowPage>(
      `/api/v1/captures/${captureId}/flows?limit=1000&offset=${items.length}`,
    );
    total = page.total;
    if (page.items.length === 0) break;
    items.push(...page.items);
  } while (items.length < total);

  return { total, items };
}

export function getTimeline(
  captureId: string,
): Promise<{ items: TimelinePoint[] }> {
  return request<{ items: TimelinePoint[] }>(
    `/api/v1/captures/${captureId}/timeline`,
  );
}

export function reportUrl(
  captureId: string,
  format: "json" | "csv",
): string {
  return (
    `${API_BASE}/api/v1/captures/${captureId}/report` +
    `?format=${format}&redact=true`
  );
}