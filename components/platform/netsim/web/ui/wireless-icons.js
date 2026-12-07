// Device glyphs for the wireless family, same 48x48 box as icons.js (original drawings).
const waves = (x, y, c = 'var(--ns-dev-wifi,#1e9e9a)') => `<g fill="none" stroke="${c}" stroke-width="2.2" stroke-linecap="round">
  <path d="M${x - 5} ${y - 4}a7 7 0 0 1 10 0"/><path d="M${x - 9} ${y - 8}a13 13 0 0 1 18 0"/></g><circle cx="${x}" cy="${y}" r="2" fill="${c}"/>`;

export const WIFI_ICONS = {
  // open laptop: screen and keyboard deck
  laptop: `<path d="M-15-14h30v19h-30z" class="ns-f-host"/>
    <rect x="-12.5" y="-11.5" width="25" height="14" rx="1" class="ns-f-screen"/>
    <path d="M-20 8h40l-3 6h-34z" class="ns-f-host"/><rect x="-5" y="9.5" width="10" height="2" rx="1" fill="#fff" opacity=".7"/>`,
  // desktop box with two antennas
  wrouter: `<path d="M-13-6l-3-13M13-6l3-13" stroke="var(--ns-dev-router,#7350cf)" stroke-width="2.6" stroke-linecap="round"/>
    <rect x="-20" y="-7" width="40" height="17" rx="5" class="ns-f-router"/>
    ${[-12, -6, 0, 6].map((x) => `<rect x="${x}" y="4" width="4" height="3" rx="1" fill="#e9e2f8"/>`).join('')}
    ${waves(0, 1, '#fff')}`,
  // ceiling disc with radio waves
  ap: `<ellipse cx="0" cy="6" rx="19" ry="9" class="ns-f-wifi"/>
    <ellipse cx="0" cy="4" rx="13" ry="5" fill="#fff" opacity=".25"/>${waves(0, -6)}`,
  // lightweight AP: disc with a tunnel mark (dashed ring)
  lap: `<ellipse cx="0" cy="6" rx="19" ry="9" class="ns-f-wifi"/>
    <ellipse cx="0" cy="6" rx="12" ry="5" fill="none" stroke="#fff" stroke-width="1.8" stroke-dasharray="3 2.4"/>${waves(0, -6)}`,
  // rack unit with ports and a radio mark
  wlc: `<rect x="-21" y="-12" width="42" height="24" rx="4" class="ns-f-switch"/>
    ${[-17, -12, -7, -2].map((x) => `<rect x="${x}" y="4" width="4" height="4" rx="1" fill="#e9e2f8" opacity=".9"/>`).join('')}
    <g transform="translate(11 4)">${waves(0, 0, 'var(--ns-dev-wifi-on-dark,#4ce5e1)')}</g>`,
};
