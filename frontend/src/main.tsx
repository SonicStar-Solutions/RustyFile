import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import '../tailwind.css'

// Register the offline-shell service worker in production builds only.
if ('serviceWorker' in navigator && import.meta.env.PROD) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {
      // The app works fine without offline support.
    })
  })
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
)
