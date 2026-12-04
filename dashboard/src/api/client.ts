import type { HealthReport, PlatformMetadataResponse } from './types';

export class RustoraApiClientError extends Error {
  public readonly status: number | null;

  constructor(message: string, status: number | null = null) {
    super(message);
    this.name = 'RustoraApiClientError';
    this.status = status;
  }
}

export interface ControlPlaneSnapshot {
  metadata: PlatformMetadataResponse;
  readiness: HealthReport;
}

export function resolveApiBaseUrl(): string {
  const configured = import.meta.env.VITE_RUSTORA_API_BASE_URL as string | undefined;
  if (configured && configured.trim().length > 0) {
    return configured.replace(/\/+$/, '');
  }
  return 'http://127.0.0.1:8080';
}

async function fetchJson<T>(url: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(url, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
    },
    signal,
  });

  if (!response.ok) {
    throw new RustoraApiClientError(
      `Control-plane request failed with HTTP ${response.status}`,
      response.status,
    );
  }

  return (await response.json()) as T;
}

export async function fetchControlPlaneSnapshot(
  baseUrl: string = resolveApiBaseUrl(),
  signal?: AbortSignal,
): Promise<ControlPlaneSnapshot> {
  const [metadata, readiness] = await Promise.all([
    fetchJson<PlatformMetadataResponse>(`${baseUrl}/api/v1alpha1/meta`, signal),
    fetchJson<HealthReport>(`${baseUrl}/readyz`, signal),
  ]);
  return { metadata, readiness };
}
