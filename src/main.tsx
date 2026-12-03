import { createRoot } from 'react-dom/client';
import { registerSW } from 'virtual:pwa-register';
import App from './App.tsx';
import './index.css';

if ('serviceWorker' in navigator) {
  registerSW({
    immediate: true,
    onRegisterError(err) {
      console.warn('[FerroProxy PWA] Service-Worker-Registrierung übersprungen:', err);
    },
  });
}

createRoot(document.getElementById('root')!).render(<App />);
