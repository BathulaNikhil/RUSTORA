/**
 * Canonical REST API contract types aligned with `api/openapi/v1alpha1/platform.openapi.yaml`.
 */

export type HealthState = 'healthy' | 'degraded' | 'unhealthy';

export interface ComponentHealth {
  name: string;
  status: HealthState;
  detail?: string | null;
}

export interface HealthReport {
  status: HealthState;
  components: ComponentHealth[];
}

export type CompatibilityStatus = 'unverified-foundation';

export interface PlatformMetadataResponse {
  product: string;
  version: string;
  apiGroup: string;
  apiVersion: string;
  compatibilityStatus: CompatibilityStatus;
  architecturePhase: string;
}

export interface ApiErrorDetail {
  field: string;
  reason: string;
}

export interface ApiErrorResponse {
  code: string;
  message: string;
  status: number;
  requestId?: string | null;
  details?: ApiErrorDetail[];
}
