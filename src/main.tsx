import { createRoot } from 'react-dom/client';
import { registerSW } from 'virtual:pwa-register';
import App from './App.tsx';
import './index.css';

if (window.isSecureContext && 'serviceWorker' in navigator) {
  registerSW({
    immediate: true,
    onRegisterError(err) {
      const name = err instanceof Error ? err.name : '';
      const message = err instanceof Error ? err.message : String(err ?? '');
      if (name === 'SecurityError' || /insecure|secure context|private/i.test(message)) {
        return;
      }
      console.warn('[FerroProxy PWA] Service-Worker-Registrierung fehlgeschlagen:', err);
    },
  });
}

createRoot(document.getElementById('root')!).render(<App />);
