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

export function RadiofutureWordmark({ class: cls = 'ag-rf-wordmark' }) {
  return html`
    <svg class=${cls} viewBox="0 0 961 166" aria-hidden="true" focusable="false">
      <g fill="currentColor" fill-rule="evenodd">
        <path transform="translate(0 20)" d="M0 130V0H49Q82 0 82 31Q82 57 57 64L84 130H56L31 68H25V130Z M25 20V45H46Q57 45 57 32Q57 20 46 20Z" />
        <path transform="translate(94 20)" d="M0 130V32Q0 0 31 0H59Q90 0 90 32V130H63V81H27V130Z M27 58H63V30Q63 22 55 22H35Q27 22 27 30Z" />
        <path transform="translate(0 20)" d="M45 58H125V81H54Z" />
        <path transform="translate(193 12)" d="M0 0H38Q86 0 86 68Q86 138 38 138H0Z M27 23V115H36Q58 115 58 69Q58 23 36 23Z" />
        <path transform="translate(288 0)" d="M0 0H22V150H0Z" />
        <path transform="translate(193 12)" d="M52 114H117V138H39Z" />
        <path transform="translate(319 20)" d="M65 0C105 0 130 23 130 65C130 107 105 130 65 130C25 130 0 107 0 65C0 23 25 0 65 0Z M42 36V94H88V36Z" />
        <path transform="translate(458 5)" d="M0 145V0H105V25H26V59H64V82H26V145Z" />
        <path transform="translate(538 5)" d="M0 0H25V96Q25 119 40 119Q55 119 55 96V0H80V100Q80 145 40 145Q0 145 0 100Z" />
        <path transform="translate(627 20)" d="M0 0H105V24H51V146H25V24H0Z" />
        <path transform="translate(707 20)" d="M0 0H25V83Q25 106 40 106Q55 106 55 83V0H80V87Q80 130 40 130Q0 130 0 87Z" />
        <path transform="translate(796 5)" d="M0 145V0H47Q83 0 83 31Q83 59 56 68L85 145H55L28 73H26V145Z M26 22V49H45Q57 49 57 35Q57 22 45 22Z" />
        <path transform="translate(892 21)" d="M0 0H69V23H25V45H58V68H25V106H69V129H0Z" />
        <path transform="translate(796 5)" d="M45 61H121V84H52Z" />
      </g>
    </svg>`;
}
