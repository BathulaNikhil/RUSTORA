import { createTheme } from '@mui/material/styles';

export const rustoraTheme = createTheme({
  palette: {
    mode: 'dark',
    primary: {
      main: '#f97316',
    },
    secondary: {
      main: '#38bdf8',
    },
    background: {
      default: '#0b1120',
      paper: '#111827',
    },
  },
  typography: {
    fontFamily: '"Inter", "Roboto", "Helvetica", "Arial", sans-serif',
    h4: {
      fontWeight: 700,
    },
    h6: {
      fontWeight: 600,
    },
  },
  shape: {
    borderRadius: 10,
  },
});
