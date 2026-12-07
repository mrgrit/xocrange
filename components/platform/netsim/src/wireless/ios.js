// IOS commands added for wireless: DHCP pool options (option 43 hands lightweight APs
// their controller addresses). Registered from cli.js with registerWifi(G).
import { HELP } from '../ios/help.js';

const NEW_HELP = {
  option: 'Raw DHCP options',
  hex: 'Data in hex format',
  ascii: 'Data in ASCII format',
};

export function registerWifi(G) {
  for (const [k, v] of Object.entries(NEW_HELP)) if (!(k in HELP)) HELP[k] = v;
  const pool = (s) => s.dev.cfg.dhcp.pools[s.ctx.pool];
  G.add('dhcp', 'option <code:0-254> (hex|ip|ascii) <v:LINE>', (s, a, neg) => {
    const p = pool(s);
    p.options ||= {};
    if (neg) { delete p.options[a.code]; return; }
    const v = a.v.trim();
    if (a.$kw[1] === 'hex' && !/^[0-9a-fA-F.]+$/.test(v)) return { invalidAt: 3 };
    if (a.$kw[1] === 'ip' && v.split(/\s+/).some((x) => !/^\d{1,3}(\.\d{1,3}){3}$/.test(x))) return { invalidAt: 3 }; // [voip] option 150 ip
    p.options[a.code] = { type: a.$kw[1], value: v };
  });
  G.add('dhcp', 'option <code:0-254>', (s, a, neg) => { if (neg && pool(s).options) delete pool(s).options[a.code]; }, { noOnly: true });
}

// running-config lines of a pool's options
export function poolOptionLines(p) {
  return Object.entries(p.options || {}).map(([c, o]) => ` option ${c} ${o.type} ${o.value}`);
}
