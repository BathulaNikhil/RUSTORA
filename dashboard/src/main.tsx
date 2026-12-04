import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { CssBaseline, ThemeProvider } from '@mui/material';

import App from './App';
import { rustoraTheme } from './theme/theme';

const rootElement = document.getElementById('root');
if (!rootElement) {
  throw new Error('Root mount element #root not found in document.');
}

createRoot(rootElement).render(
  <StrictMode>
    <ThemeProvider theme={rustoraTheme}>
      <CssBaseline />
      <App />
    </ThemeProvider>
  </StrictMode>,
);
