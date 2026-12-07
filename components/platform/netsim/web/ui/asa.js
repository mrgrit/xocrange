// [asa] ASA firewall in the palette: glyph and label (the CLI comes from src/asa/cli.js through openTerminal).
import { ICONS } from './icons.js';
import { TYPE_LABEL } from './dom.js';

export const ASA_TYPES = ['asa'];

// rack unit with a brick wall face = "firewall appliance"
ICONS.asa = `<rect x="-21" y="-13" width="42" height="26" rx="4" class="ns-f-asa"/>
  <g fill="none" stroke="#fff" stroke-width="1.6" opacity=".9">
    <path d="M-16-7H16M-16 0H16M-16 7H16"/>
    <path d="M-8-13v6M8-13v6M0-7v7M-12 0v7M12 0v7M-4 7v6M4 7v6"/>
  </g>`;

TYPE_LABEL.asa = 'ASA 방화벽';
