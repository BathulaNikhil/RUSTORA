import { useEffect, useState } from 'react';
import {
  Alert,
  AppBar,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Container,
  Divider,
  Grid,
  Stack,
  Toolbar,
  Typography,
} from '@mui/material';
import CheckCircleOutlinedIcon from '@mui/icons-material/CheckCircleOutlined';
import CloudOffIcon from '@mui/icons-material/CloudOff';
import RefreshIcon from '@mui/icons-material/Refresh';
import SecurityIcon from '@mui/icons-material/Security';
import StorageIcon from '@mui/icons-material/Storage';

import {
  fetchControlPlaneSnapshot,
  resolveApiBaseUrl,
  type ControlPlaneSnapshot,
} from './api/client';

type LoadState =
  | { status: 'loading' }
  | { status: 'connected'; snapshot: ControlPlaneSnapshot }
  | { status: 'disconnected'; message: string };

export function App() {
  const apiBaseUrl = resolveApiBaseUrl();
  const [reloadToken, setReloadToken] = useState(0);
  const [loadState, setLoadState] = useState<LoadState>({ status: 'loading' });

  useEffect(() => {
    const controller = new AbortController();

    fetchControlPlaneSnapshot(apiBaseUrl, controller.signal)
      .then((snapshot) => {
        setLoadState({ status: 'connected', snapshot });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          error instanceof Error ? error.message : 'Unable to reach RUSTORA control-plane endpoint';
        setLoadState({ status: 'disconnected', message });
      });

    return () => controller.abort();
  }, [apiBaseUrl, reloadToken]);

  return (
    <Box sx={{ minHeight: '100vh', bgcolor: 'background.default', color: 'text.primary' }}>
      <AppBar
        position="static"
        color="transparent"
        elevation={0}
        sx={{ borderBottom: 1, borderColor: 'divider' }}
      >
        <Toolbar>
          <Typography variant="h6" component="h1" sx={{ flexGrow: 1, letterSpacing: 1 }}>
            RUSTORA
          </Typography>
          <Chip label="Repository Foundation" color="warning" variant="outlined" size="small" />
        </Toolbar>
      </AppBar>

      <Container maxWidth="lg" sx={{ py: 5 }}>
        <Stack spacing={4}>
          <Box>
            <Typography variant="h4" component="h2" gutterBottom>
              Enterprise Container Orchestration Management Portal
            </Typography>
            <Typography variant="body1" color="text.secondary">
              Management-plane UI foundation built with React, strict TypeScript, and Material UI
              (ADR-017). Cluster orchestration state lives authoritatively in etcd; this portal
              never fabricates live cluster state when disconnected.
            </Typography>
          </Box>

          <Card variant="outlined">
            <CardContent>
              <Stack
                direction={{ xs: 'column', sm: 'row' }}
                spacing={2}
                sx={{
                  mb: 2,
                  justifyContent: 'space-between',
                  alignItems: { xs: 'flex-start', sm: 'center' },
                }}
              >
                <Box>
                  <Typography variant="h6">Control-Plane API Probe</Typography>
                  <Typography variant="body2" color="text.secondary">
                    Endpoint: <code>{apiBaseUrl}</code>
                  </Typography>
                </Box>
                <Button
                  variant="outlined"
                  startIcon={<RefreshIcon />}
                  onClick={() => {
                    setLoadState({ status: 'loading' });
                    setReloadToken((n) => n + 1);
                  }}
                >
                  Re-probe
                </Button>
              </Stack>

              <Divider sx={{ my: 2 }} />

              {loadState.status === 'loading' && (
                <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                  <CircularProgress size={20} />
                  <Typography variant="body2">Querying /api/v1alpha1/meta and /readyz…</Typography>
                </Stack>
              )}

              {loadState.status === 'connected' && (
                <Stack spacing={2}>
                  <Alert severity="success" icon={<CheckCircleOutlinedIcon />}>
                    Connected to {loadState.snapshot.metadata.product}{' '}
                    {loadState.snapshot.metadata.version} ({loadState.snapshot.metadata.apiGroup}/
                    {loadState.snapshot.metadata.apiVersion})
                  </Alert>
                  <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
                    <Chip
                      label={`Readiness: ${loadState.snapshot.readiness.status}`}
                      color={
                        loadState.snapshot.readiness.status === 'healthy' ? 'success' : 'error'
                      }
                    />
                    <Chip
                      label={`Compatibility: ${loadState.snapshot.metadata.compatibilityStatus}`}
                      variant="outlined"
                    />
                    <Chip
                      label={`Phase: ${loadState.snapshot.metadata.architecturePhase}`}
                      variant="outlined"
                    />
                  </Stack>
                </Stack>
              )}

              {loadState.status === 'disconnected' && (
                <Alert severity="info" icon={<CloudOffIcon />}>
                  Control-plane API is currently unreachable ({loadState.message}). Start{' '}
                  <code>rustora-control-plane</code> locally to inspect live foundation health and
                  metadata.
                </Alert>
              )}
            </CardContent>
          </Card>

          <Grid container spacing={3}>
            <Grid size={{ xs: 12, md: 6 }}>
              <Card variant="outlined" sx={{ height: '100%' }}>
                <CardContent>
                  <Stack direction="row" spacing={1} sx={{ mb: 1, alignItems: 'center' }}>
                    <StorageIcon color="primary" />
                    <Typography variant="h6">Authoritative State Boundaries</Typography>
                  </Stack>
                  <Typography variant="body2" color="text.secondary">
                    etcd is authoritative for cluster orchestration state (ADR-007). PostgreSQL is
                    reserved strictly for management-plane metadata, reporting, and cost projections
                    (ADR-008).
                  </Typography>
                </CardContent>
              </Card>
            </Grid>

            <Grid size={{ xs: 12, md: 6 }}>
              <Card variant="outlined" sx={{ height: '100%' }}>
                <CardContent>
                  <Stack direction="row" spacing={1} sx={{ mb: 1, alignItems: 'center' }}>
                    <SecurityIcon color="secondary" />
                    <Typography variant="h6">Security & Conformance Posture</Typography>
                  </Stack>
                  <Typography variant="body2" color="text.secondary">
                    OIDC login, RBAC authorization, mTLS, and Kubernetes API conformance views will
                    activate only after their backing control-plane contracts and acceptance suites
                    pass.
                  </Typography>
                </CardContent>
              </Card>
            </Grid>
          </Grid>
        </Stack>
      </Container>
    </Box>
  );
}

export default App;
