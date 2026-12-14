import { initOfflineDecryptor } from './decryptor.js';

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      initOfflineDecryptor();
    });
  } else {
    initOfflineDecryptor();
  }
}
