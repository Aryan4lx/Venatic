/** Shared vocabulary normalizers for firewall/Zeek fields. */

const ACTIONS: Record<string, string> = {
  allow: 'allow',
  accept: 'allow',
  pass: 'allow',
  permit: 'allow',
  block: 'deny',
  blocked: 'deny',
  denied: 'deny',
  deny: 'deny',
  drop: 'drop',
  reject: 'reject',
  reset: 'reset',
  close: 'close',
  timeout: 'timeout',
};

export function normalizeAction(raw: string | undefined | null): string | null {
  if (raw == null) return null;
  const v = raw.trim().toLowerCase();
  if (!v) return null;
  if (v in ACTIONS) return ACTIONS[v];
  if (v.startsWith('reject')) return 'reject';
  if (v.startsWith('reset')) return 'reset';
  return null;
}

const RCODES: Record<string, string> = {
  '0': 'NOERROR',
  '1': 'FORMERR',
  '2': 'SERVFAIL',
  '3': 'NXDOMAIN',
  '4': 'NOTIMP',
  '5': 'REFUSED',
  '6': 'YXDOMAIN',
  '7': 'YXRRSET',
  '8': 'NXRRSET',
  '9': 'NOTAUTH',
  '10': 'NOTZONE',
  NOERROR: 'NOERROR',
  NO_ERROR: 'NOERROR',
  FORMERR: 'FORMERR',
  SERVFAIL: 'SERVFAIL',
  NXDOMAIN: 'NXDOMAIN',
  NOTIMP: 'NOTIMP',
  REFUSED: 'REFUSED',
  YXDOMAIN: 'YXDOMAIN',
  YXRRSET: 'YXRRSET',
  NXRRSET: 'NXRRSET',
  NOTAUTH: 'NOTAUTH',
  NOTZONE: 'NOTZONE',
  BADVERS: 'BADVERS',
};

export function normalizeRcode(raw: string | undefined | null): string | null {
  if (raw == null) return null;
  const v = raw.trim().toUpperCase();
  return v ? RCODES[v] ?? null : null;
}
