// [threat] Test host ("시험 단말") in the palette: glyph and label. Its command prompt is the PC one
// with the extra "sim ..." commands (src/host/threat-sim.js).
import { ICONS } from './icons.js';
import { TYPE_LABEL } from './dom.js';

export const THREAT_TYPES = ['testhost'];

// PC monitor with a warning triangle on the screen
ICONS.testhost = `<rect x="-17" y="-16" width="34" height="23" rx="3" class="ns-f-threat"/>
    <rect x="-14" y="-13" width="28" height="17" rx="1.5" class="ns-f-screen"/>
    <path d="M0-11 L7 1 H-7 Z" fill="#d9822b"/><path d="M0-7v4" stroke="#fff" stroke-width="1.6" stroke-linecap="round"/><circle cx="0" cy="-1" r=".9" fill="#fff"/>
    <path d="M-4 7h8l2 7H-6z" class="ns-f-threat"/><rect x="-11" y="13" width="22" height="3" rx="1.5" class="ns-f-threat"/>`;

TYPE_LABEL.testhost = '시험 단말';
