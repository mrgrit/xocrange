// [ops] running-config lines for boot, configuration register and file transfer settings.
import { encodeType7 } from './secrets.js';
import { hexReg } from '../engine/storage.js';

export function opsRunBlocks(d) {
  const c = d.cfg;
  const B = { top: [], post: [] };
  if (c.bootSystem?.length) B.top.push('boot-start-marker', ...c.bootSystem.map((f) => `boot system flash:${f}`), 'boot-end-marker', '!');
  if (c.tftpSource) B.post.push(`ip tftp source-interface ${c.tftpSource}`);
  if (c.ftpUser) B.post.push(`ip ftp username ${c.ftpUser}`);
  if (c.ftpPass != null) B.post.push(`ip ftp password ${c.passwordEncryption ? `7 ${encodeType7(c.ftpPass)}` : c.ftpPass}`);
  if (d.type === 'router' && d.ops && d.ops.confregNext !== 0x2102) B.post.push(`config-register ${hexReg(d.ops.confregNext)}`);
  if (B.post.length) B.post.push('!');
  return B;
}
