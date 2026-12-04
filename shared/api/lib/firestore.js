// Minimal Firestore REST client (server-side, privileged via service account).
// Set FIRESTORE_EMULATOR_HOST (e.g. "127.0.0.1:8080") to talk to the local emulator in tests.

import { getAccessToken, getProjectId } from './google.js';

// ---------- value encoding ----------
export function toValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (typeof v === 'string') return { stringValue: v };
  if (v instanceof Date) return { timestampValue: v.toISOString() };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(toValue) } };
  if (typeof v === 'object') return { mapValue: { fields: toFields(v) } };
  throw new Error(`Unsupported Firestore value: ${typeof v}`);
}

export function toFields(obj) {
  const fields = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) fields[k] = toValue(v);
  }
  return fields;
}

export function fromValue(v) {
  if (!v || typeof v !== 'object') return null;
  if ('nullValue' in v) return null;
  if ('booleanValue' in v) return v.booleanValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('stringValue' in v) return v.stringValue;
  if ('timestampValue' in v) return v.timestampValue;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(fromValue);
  if ('mapValue' in v) return fromFields(v.mapValue.fields || {});
  if ('referenceValue' in v) return v.referenceValue;
  if ('geoPointValue' in v) return v.geoPointValue;
  return null;
}

export function fromFields(fields = {}) {
  const out = {};
  for (const [k, v] of Object.entries(fields)) out[k] = fromValue(v);
  return out;
}

function docFromRest(d) {
  if (!d || !d.name) return null;
  const id = d.name.split('/').pop();
  return { id, name: d.name, ...fromFields(d.fields) };
}

// ---------- client ----------
export class Firestore {
  constructor(env, fetchImpl = fetch) {
    this.env = env;
    // Never call fetch as a method (this.fetch(...)): Cloudflare Workers throws "Illegal invocation".
    this.fetch = (...args) => fetchImpl(...args);
    this.projectId = getProjectId(env);
    const emu = env.FIRESTORE_EMULATOR_HOST;
    this.base = emu
      ? `http://${emu}/v1/projects/${this.projectId}/databases/(default)/documents`
      : `https://firestore.googleapis.com/v1/projects/${this.projectId}/databases/(default)/documents`;
    this.dbName = `projects/${this.projectId}/databases/(default)/documents`;
  }

  async headers() {
    const token = this.env.FIRESTORE_EMULATOR_HOST ? 'owner' : await getAccessToken(this.env, this.fetch);
    return { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  }

  async request(path, init = {}) {
    const res = await this.fetch(`${this.base}${path}`, { ...init, headers: await this.headers() });
    if (res.status === 404) return null;
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`Firestore ${init.method || 'GET'} ${path.split('?')[0]} failed (${res.status}): ${text.slice(0, 300)}`);
    }
    return res.json();
  }

  docName(path) {
    return `${this.dbName}/${path}`;
  }

  async get(path) {
    return docFromRest(await this.request(`/${path}`));
  }

  /** Equality / IN query on a single collection. filters: [[field, op, value]] with op '==' | 'in'. */
  async query(collectionId, filters = [], limit = 10) {
    const fieldFilters = filters.map(([field, op, value]) => ({
      fieldFilter: {
        field: { fieldPath: field },
        op: op === 'in' ? 'IN' : 'EQUAL',
        value: toValue(value)
      }
    }));
    const where = fieldFilters.length === 1
      ? fieldFilters[0]
      : fieldFilters.length > 1
        ? { compositeFilter: { op: 'AND', filters: fieldFilters } }
        : undefined;
    const body = { structuredQuery: { from: [{ collectionId }], limit } };
    if (where) body.structuredQuery.where = where;
    const res = await this.fetch(`${this.base}:runQuery`, {
      method: 'POST',
      headers: await this.headers(),
      body: JSON.stringify(body)
    });
    if (!res.ok) throw new Error(`Firestore query failed (${res.status}): ${(await res.text()).slice(0, 300)}`);
    const rows = await res.json();
    return rows.filter(r => r.document).map(r => docFromRest(r.document));
  }

  /**
   * Atomic batch. writes: [{ type: 'set'|'update'|'delete', path, data?, deleteFields?, mustExist?, mustNotExist? }]
   */
  async commit(writes) {
    const restWrites = writes.map(w => {
      const name = this.docName(w.path);
      if (w.type === 'delete') return { delete: name };
      const out = { update: { name, fields: toFields(w.data || {}) } };
      if (w.type === 'update') {
        out.updateMask = { fieldPaths: [...Object.keys(w.data || {}), ...(w.deleteFields || [])].map(quotePath) };
      }
      if (w.mustExist) out.currentDocument = { exists: true };
      if (w.mustNotExist) out.currentDocument = { exists: false };
      return out;
    });
    const res = await this.fetch(`${this.base}:commit`, {
      method: 'POST',
      headers: await this.headers(),
      body: JSON.stringify({ writes: restWrites })
    });
    if (!res.ok) throw new Error(`Firestore commit failed (${res.status}): ${(await res.text()).slice(0, 300)}`);
    return res.json();
  }

  set(path, data) {
    return this.commit([{ type: 'set', path, data }]);
  }

  delete(path) {
    return this.commit([{ type: 'delete', path }]);
  }

  update(path, data, deleteFields = []) {
    return this.commit([{ type: 'update', path, data, deleteFields, mustExist: true }]);
  }
}

function quotePath(p) {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(p) ? p : '`' + p.replace(/`/g, '\\`') + '`';
}
