/// <reference types="vite/client" />

import type { KilitDocBridge } from '../shared/ipc-types';

declare global {
  interface Window {
    readonly kilitdoc?: KilitDocBridge;
  }
}

export {};
