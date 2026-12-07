// Original device glyphs, drawn in a 48x48 box centred on (0,0).
// Returned as SVG markup so they can be used both on the canvas and in the palette.
import { WIFI_ICONS } from './wireless-icons.js'; // [wifi]
const fork = (c) => `<g fill="none" stroke="${c}" stroke-width="2.4" stroke-linecap="round">
  <path d="M-8 0H8M3-5l5 5-5 5M-3-9v18"/></g>`;

const ports = (y, n, w) => Array.from({ length: n }, (_, i) =>
  `<rect x="${-w / 2 + 3 + i * ((w - 6) / n)}" y="${y}" width="${(w - 6) / n - 2}" height="4" rx="1" fill="#e9e2f8" opacity=".9"/>`).join('');

export const ICONS = {
  // diamond tile with a branching path = "routing decision"
  router: `<rect x="-15" y="-15" width="30" height="30" rx="6" transform="rotate(45)" class="ns-f-router"/>${fork('#fff')}`,
  // flat box with a row of ports
  switch: `<rect x="-21" y="-11" width="42" height="22" rx="5" class="ns-f-switch"/>${ports(2, 6, 42)}
    <path d="M-12-5h24" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/>`,
  // two stacked boxes (switching + routing layer)
  l3switch: `<rect x="-18" y="-17" width="36" height="14" rx="4" class="ns-f-l3"/>
    <rect x="-21" y="-6" width="42" height="18" rx="5" class="ns-f-switch"/>${ports(5, 6, 42)}
    <path d="M-6-10h12M2-13l4 3-4 3" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"/>`,
  // monitor on a stand
  pc: `<rect x="-17" y="-16" width="34" height="23" rx="3" class="ns-f-host"/>
    <rect x="-14" y="-13" width="28" height="17" rx="1.5" class="ns-f-screen"/>
    <path d="M-4 7h8l2 7H-6z" class="ns-f-host"/><rect x="-11" y="13" width="22" height="3" rx="1.5" class="ns-f-host"/>`,
  // tower with drive bays and status leds
  server: `<rect x="-12" y="-19" width="24" height="38" rx="3" class="ns-f-server"/>
    ${[-13, -5, 3].map((y) => `<rect x="-8" y="${y}" width="16" height="5" rx="1" fill="#fff" opacity=".85"/>`).join('')}
    <circle cx="-5" cy="13" r="1.8" fill="#4ce5e1"/><circle cx="1" cy="13" r="1.8" fill="#ffd36b"/>`,
  // [voip] desk phone: sloped base with a small screen and key rows, handset resting on the left
  phone: `<path d="M-19 16 L-15 -6 H17 L20 16 Z" class="ns-f-phone"/>
    <rect x="-5" y="-2" width="18" height="7" rx="1.2" class="ns-f-screen"/>
    ${[8, 12].map((y) => [-4, 1, 6, 11].map((x) => `<rect x="${x}" y="${y}" width="3.4" height="2.4" rx=".6" fill="#fff" opacity=".85"/>`).join('')).join('')}
    <path d="M-18 -10 c0 -5 3 -7 6 -7 h2 c2 0 3 1 3 3 v1 h-4 c-1 0 -2 1 -2 2 v14 c0 1 1 2 2 2 h4 v1 c0 2 -1 3 -3 3 h-2 c-3 0 -6 -2 -6 -7 z" class="ns-f-host"/>`,
};

Object.assign(ICONS, WIFI_ICONS); // [wifi] laptop, wireless router, AP, WLC, lightweight AP

// Small standalone <svg> string for palette buttons.
export const iconSvg = (type, size = 32) =>
  `<svg viewBox="-24 -24 48 48" width="${size}" height="${size}" aria-hidden="true">${ICONS[type] || ''}</svg>`;
