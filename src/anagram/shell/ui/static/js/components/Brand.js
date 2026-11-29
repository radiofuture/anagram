// Radiofuture four-frames emblem (exact viewBox and coordinates of
// brand/assets/four-squares.svg). Always decorative (aria-hidden): the
// adjacent wordmark or page title carries the accessible name.
import { html } from '../core/html.js';

export function FourFrames({ class: cls = 'ag-mark', animated = false }) {
  const frameClass = animated ? 'ag-boot-frame' : undefined;
  return html`
    <svg class=${cls} viewBox="0 0 1232 90" aria-hidden="true" focusable="false">
      <path
        class=${frameClass}
        pathLength="1"
        d="M7 90V7H225V90"
        fill="none"
        stroke="currentColor"
        stroke-width="14"
        stroke-linejoin="miter"
      />
      <path
        class=${frameClass}
        pathLength="1"
        d="M263 0V83H481V0"
        fill="none"
        stroke="currentColor"
        stroke-width="14"
        stroke-linejoin="miter"
      />
      <path
        class=${frameClass}
        pathLength="1"
        d="M519 90V7H969V90"
        fill="none"
        stroke="currentColor"
        stroke-width="14"
        stroke-linejoin="miter"
      />
      <path
        class=${frameClass}
        pathLength="1"
        d="M1007 90V7H1225V90"
        fill="none"
        stroke="currentColor"
        stroke-width="14"
        stroke-linejoin="miter"
      />
    </svg>`;
}
