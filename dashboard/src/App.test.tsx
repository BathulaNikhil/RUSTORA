import { ThemeProvider } from '@mui/material';
import { render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import App from './App';
import { rustoraTheme } from './theme/theme';

function renderApp() {
  return render(
    <ThemeProvider theme={rustoraTheme}>
      <App />
    </ThemeProvider>,
  );
}

describe('RUSTORA Dashboard Foundation', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders live control-plane metadata and honest compatibility status when API responds', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/v1alpha1/meta')) {
        return new Response(
          JSON.stringify({
            product: 'RUSTORA',
            version: '0.1.0',
            apiGroup: 'platform.rustora.io',
            apiVersion: 'v1alpha1',
            compatibilityStatus: 'unverified-foundation',
            architecturePhase: 'phase-1-repository-foundation',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          status: 'healthy',
          components: [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    renderApp();

    await waitFor(() => {
      expect(screen.getByText(/Connected to RUSTORA 0\.1\.0/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Compatibility: unverified-foundation/i)).toBeInTheDocument();
    expect(screen.getByText(/Readiness: healthy/i)).toBeInTheDocument();
  });

  it('reports disconnected state honestly when control-plane API is unreachable', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('network unreachable'));

    renderApp();

    await waitFor(() => {
      expect(screen.getByText(/Control-plane API is currently unreachable/i)).toBeInTheDocument();
    });
  });
});
