// Input normalisation and validation shared by API handlers.

/** Ghana-friendly phone normalisation: "+233 24 412 3456" -> "0244123456". */
export function normalizePhone(input) {
  if (typeof input !== 'string') return '';
  let p = input.trim().replace(/[\s\-().]/g, '');
  if (p.startsWith('+233')) p = '0' + p.slice(4);
  else if (p.startsWith('00233')) p = '0' + p.slice(5);
  else if (/^233\d{9}$/.test(p)) p = '0' + p.slice(3);
  else if (/^\d{9}$/.test(p)) p = '0' + p;
  return p;
}

export function isValidPhone(p) {
  // Local Ghana numbers (0XXXXXXXXX) or international numbers with a leading +.
  return /^0\d{9}$/.test(p) || /^\+\d{8,15}$/.test(p);
}

/** All spellings a phone may have been stored under by older versions of the app. */
export function phoneVariants(raw) {
  const set = new Set();
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (trimmed) set.add(trimmed);
  const n = normalizePhone(trimmed);
  if (n) {
    set.add(n);
    if (/^0\d{9}$/.test(n)) {
      const rest = n.slice(1);
      set.add('+233' + rest);
      set.add('233' + rest);
      set.add(`${n.slice(0, 3)} ${n.slice(3, 6)} ${n.slice(6)}`);
    }
  }
  return [...set].slice(0, 30);
}

export function isValidEmail(e) {
  return typeof e === 'string' && e.length <= 254 && /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']{2,}$/.test(e);
}

export function cleanText(v, max) {
  if (v === undefined || v === null) return '';
  if (typeof v !== 'string') v = String(v);
  // Strip control characters, collapse surrounding whitespace.
  return v.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, max);
}

export const MEMBER_TYPES = ['regular', 'distant'];

export const PROTECTED_MEMBER_FIELDS = new Set([
  'id', 'pin', 'pinHash', 'approvalStatus', 'approvedAt', 'approvedBy', 'rejectedAt', 'rejectedBy',
  'rejectionReason', 'paymentStatus', 'feeAmount', 'createdAt', 'updatedAt', 'contact', 'fullName',
  'email', 'occupation', 'type', 'branchId', 'branchName', 'address', 'photoUrl', 'role', 'uid'
]);

export function isSafeCustomKey(key) {
  return typeof key === 'string' && /^[A-Za-z0-9_]{1,60}$/.test(key) && !PROTECTED_MEMBER_FIELDS.has(key);
}
