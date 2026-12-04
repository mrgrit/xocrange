// Original device glyphs, drawn in a 48x48 box centred on (0,0).
// Returned as SVG markup so they can be used both on the canvas and in the palette.
const fork = (c) => `<g fill="none" stroke="${c}" stroke-width="2.4" stroke-linecap="round">
  <path d="M-8 0H8M3-5l5 5-5 5M-3-9v18"/></g>`;

const ports = (y, n, w) => Array.from({ length: n }, (_, i) =>
  `<rect x="${-w / 2 + 3 + i * ((w - 6) / n)}" y="${y}" width="${(w - 6) / n - 2}" height="4" rx="1" fill="#fff" opacity=".85"/>`).join('');

export const ICONS = {
  // diamond tile with a branching path = "routing decision"
  router: `<rect x="-15" y="-15" width="30" height="30" rx="6" transform="rotate(45)" fill="#5b4fc4"/>${fork('#fff')}`,
  // flat box with a row of ports
  switch: `<rect x="-21" y="-11" width="42" height="22" rx="5" fill="#13867f"/>${ports(2, 6, 42)}
    <path d="M-12-5h24" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/>`,
  // two stacked boxes (switching + routing layer)
  l3switch: `<rect x="-18" y="-17" width="36" height="14" rx="4" fill="#2c6fb5"/>
    <rect x="-21" y="-6" width="42" height="18" rx="5" fill="#13867f"/>${ports(5, 6, 42)}
    <path d="M-6-10h12M2-13l4 3-4 3" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"/>`,
  // monitor on a stand
  pc: `<rect x="-17" y="-16" width="34" height="23" rx="3" fill="#3d4a5c"/>
    <rect x="-14" y="-13" width="28" height="17" rx="1.5" fill="#8fd3f0"/>
    <path d="M-4 7h8l2 7H-6z" fill="#3d4a5c"/><rect x="-11" y="13" width="22" height="3" rx="1.5" fill="#3d4a5c"/>`,
  // tower with drive bays and status leds
  server: `<rect x="-12" y="-19" width="24" height="38" rx="3" fill="#b0652a"/>
    ${[-13, -5, 3].map((y) => `<rect x="-8" y="${y}" width="16" height="5" rx="1" fill="#fff" opacity=".85"/>`).join('')}
    <circle cx="-5" cy="13" r="1.8" fill="#7cf29a"/><circle cx="1" cy="13" r="1.8" fill="#ffd36b"/>`,
};

// Small standalone <svg> string for palette buttons.
export const iconSvg = (type, size = 32) =>
  `<svg viewBox="-24 -24 48 48" width="${size}" height="${size}" aria-hidden="true">${ICONS[type] || ''}</svg>`;
