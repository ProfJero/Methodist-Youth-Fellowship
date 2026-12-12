// A tiny stand-in for the ProfJero Connect SMS API, used by the API and browser tests.
import http from 'node:http';
import { renderSms, smsPages } from '../../shared/api/lib/sms.js';

export const FAKE_SMS_KEY = 'pk_live_test_key';
const PRICING = {
  services: [{
    service: 'sms', currency: 'GHS', unitPriceGhs: 0.06, minPurchaseUnits: 50, maxPurchaseUnits: null, active: true,
    packages: [
      { id: 'pkgStarter', name: 'Starter', units: 500, priceGhs: 20, effectiveRate: 0.04, active: true, displayOrder: 10 },
      { id: 'pkgBasic', name: 'Basic', units: 1300, priceGhs: 50, effectiveRate: 0.038462, active: true, displayOrder: 20 },
      { id: 'pkgOld', name: 'Retired', units: 10, priceGhs: 1, active: false, displayOrder: 5 }
    ]
  }]
};
export const DATA_BUNDLES = [
  { id: 'bMtn1', network: 'MTN', networkKey: 'MTN', size: '1GB', label: 'MTN 1GB Data', sellPriceGhs: 4.8, displayOrder: 1 },
  { id: 'bMtn2', network: 'MTN', networkKey: 'MTN', size: '2GB', label: 'MTN 2GB Data', sellPriceGhs: 9.6, displayOrder: 2 },
  { id: 'bAt1', network: 'AIRTELTIGO', networkKey: 'AirtelTigo', size: '1GB', label: 'AIRTELTIGO 1GB Data', sellPriceGhs: 4.8, displayOrder: 99001 },
  { id: 'bTel10', network: 'TELECEL', networkKey: 'Telecel', size: '10GB', label: 'TELECEL 10GB Data', sellPriceGhs: 47.6, displayOrder: 99010 },
  { id: '<bad id>', network: 'MTN', networkKey: 'MTN', size: '9GB', sellPriceGhs: 1, displayOrder: 3 }
];
const DEFAULT_SENDERS = [
  { senderId: 'MYF-ASKESE', status: 'approved' },
  { senderId: 'MYF-YOUTH', status: 'approved' },
  { senderId: 'MYF-PENDING', status: 'pending' }
];

export async function startFakeSms() {
  const state = { sent: [], estimates: 0, balance: 1000, failNext: null, idempotency: new Map(), batches: new Map(), senderIds: [...DEFAULT_SENDERS], campaigns: new Map(), payments: new Map(), paymentRequests: [], dataOrders: new Map(), dataRequests: [], dataCheckoutEnabled: true };
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null;
    const reply = (status, data) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(data)); };
    const error = (status, message) => reply(status, { error: { code: `http_${status}`, message, requestId: 'test' } });

    // Public data-bundle endpoints (no API key).
    if (req.url.startsWith('/public/data/')) {
      if (req.headers.authorization) return error(400, 'Public endpoint: do not send an API key');
      if (req.method === 'GET' && req.url === '/public/data/bundles') {
        return reply(200, { bundles: DATA_BUNDLES, networks: ['MTN', 'AirtelTigo', 'Telecel'], checkoutEnabled: state.dataCheckoutEnabled, checkoutMessage: state.dataCheckoutEnabled ? null : 'Paused for maintenance' });
      }
      if (req.method === 'POST' && req.url === '/public/data/orders') {
        const key = req.headers['idempotency-key'];
        if (!key || key.length < 8) return error(400, 'Idempotency-Key header is required');
        if (state.idempotency.has(key)) return reply(200, state.idempotency.get(key));
        const b = DATA_BUNDLES.find(x => x.id === body.bundleId);
        if (!b) return error(400, 'Unknown bundle');
        if (!/^233[2-5]\d{8}$/.test(body.recipientNumber || '')) return error(400, 'Invalid recipient number');
        state.dataRequests.push(body);
        const id = `dord_test${state.dataOrders.size + 1}`;
        const order = { id, bundleId: b.id, bundleLabel: b.label, network: b.network, recipientNumber: body.recipientNumber, amountGhs: b.sellPriceGhs, orderStatus: 'pending_payment', paymentStatus: 'pending', message: null, createdAt: new Date().toISOString(), completedAt: null };
        state.dataOrders.set(id, order);
        const out = { order, accessCode: `ac_${id}`, checkoutUrl: `https://checkout.example.test/data/${id}` };
        state.idempotency.set(key, out);
        return reply(201, out);
      }
      const ref = req.url.match(/^\/public\/data\/orders\/([^/?]+)\/refresh$/);
      if (req.method === 'POST' && ref) {
        const o = state.dataOrders.get(decodeURIComponent(ref[1]));
        return o ? reply(200, { order: o }) : error(404, 'Order not found');
      }
      return error(404, 'Not found');
    }
    if (req.headers.authorization !== `Bearer ${FAKE_SMS_KEY}`) return error(401, 'Invalid API key');
    if (state.failNext && req.method === 'POST' && req.url === '/v1/sms/send') { const s = state.failNext; state.failNext = null; return error(s, 'Simulated failure'); }

    const toMessages = () => body.recipients.map(r => {
      const phone = typeof r === 'string' ? r : r.phone;
      const text = renderSms(body.message, typeof r === 'string' ? {} : r.fields);
      return { phone, text, units: smsPages(text).pages };
    });

    if (req.method === 'GET' && req.url === '/v1/pricing') return reply(200, PRICING);
    if (req.method === 'POST' && req.url === '/v1/payments') {
      const key = req.headers['idempotency-key'];
      if (!key || key.length < 8) return error(400, 'Idempotency-Key header is required');
      if (state.idempotency.has(key)) return reply(200, state.idempotency.get(key));
      const pkg = PRICING.services[0].packages.find(p => p.id === body.packageId);
      if (body.packageId && !pkg) return error(400, 'Unknown package');
      const units = pkg ? pkg.units : body.units;
      const reference = `pja_test${state.payments.size + 1}`;
      const payment = { reference, packageId: body.packageId || null, units, amountGhs: pkg ? pkg.priceGhs : Math.round(units * 6) / 100, currency: 'GHS', status: 'pending', paidAt: null, walletCreditedAt: null };
      state.payments.set(reference, payment);
      state.paymentRequests.push(body);
      const out = { payment, checkoutUrl: `https://checkout.example.test/pay/${reference}` };
      state.idempotency.set(key, out);
      return reply(201, out);
    }
    const pay = req.url.match(/^\/v1\/payments\/([^/?]+)$/);
    if (req.method === 'GET' && pay) {
      const p = state.payments.get(decodeURIComponent(pay[1]));
      return p ? reply(200, { payment: p }) : error(404, 'Not found');
    }
    const cancel = req.url.match(/^\/v1\/campaigns\/([^/]+)\/cancel$/);
    if (req.method === 'POST' && cancel) {
      const c = state.campaigns.get(decodeURIComponent(cancel[1]));
      if (!c) return error(404, 'Not found');
      c.status = 'cancelled';
      return reply(200, { campaign: c });
    }
    if (req.method === 'GET' && req.url === '/v1/sender-ids') return reply(200, { senderIds: state.senderIds, count: state.senderIds.length });
    if (req.method === 'GET' && req.url === '/v1/balance') return reply(200, { availableUnits: state.balance, lowBalance: state.balance < 50 });
    if (req.method === 'POST' && req.url === '/v1/sms/estimate') {
      state.estimates++;
      const msgs = toMessages();
      const units = msgs.reduce((a, m) => a + m.units, 0);
      return reply(200, { recipients: msgs.length, units, availableUnits: state.balance, sufficient: units <= state.balance, personalized: true });
    }
    if (req.method === 'POST' && req.url === '/v1/sms/send') {
      const key = req.headers['idempotency-key'];
      if (!key || key.length < 8 || key.length > 120) return error(400, 'Idempotency-Key header is required');
      if (state.idempotency.has(key)) return reply(200, state.idempotency.get(key));
      if (!body.senderId) return error(400, 'senderId is required');
      if (!state.senderIds.some(s => s.senderId === body.senderId && s.status === 'approved')) return error(403, 'Sender ID is not approved for you');
      const msgs = toMessages();
      const units = msgs.reduce((a, m) => a + m.units, 0);
      if (units > state.balance) return error(402, 'Insufficient units.');
      let out;
      if (body.scheduleAt) {
        const campaign = { id: `camp_${state.idempotency.size}`, status: 'scheduled', nextRunAt: body.scheduleAt, estimate: { recipients: msgs.length, units } };
        state.campaigns.set(campaign.id, { ...campaign, recipients: msgs.map(m => m.phone), message: body.message, senderId: body.senderId });
        out = { scheduled: true, campaign };
      } else {
        state.balance -= units;
        for (const m of msgs) state.sent.push({ to: m.phone, text: m.text, senderId: body.senderId, key });
        out = { batch: { id: key, status: 'submitting', totalRecipients: msgs.length, totalUnitsReserved: units, totalUnitsCharged: 0 }, records: [] };
        state.batches.set(key, msgs);
      }
      state.idempotency.set(key, out);
      return reply(201, out);
    }
    const m = req.url.match(/^\/v1\/sms\/batches\/(.+)$/);
    if (req.method === 'GET' && m) {
      const msgs = state.batches.get(decodeURIComponent(m[1]));
      if (!msgs) return error(404, 'Not found');
      const units = msgs.reduce((a, x) => a + x.units, 0);
      return reply(200, {
        batch: { id: m[1], status: 'completed', totalUnitsCharged: units, submittedCount: msgs.length, failedCount: 0, deliveredCount: msgs.length },
        records: msgs.map(x => ({ recipient: x.phone, status: 'delivered', unitsCharged: x.units }))
      });
    }
    return error(404, 'Not found');
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}`;
  return {
    url,
    state,
    env: { PROFJERO_SMS_API_KEY: FAKE_SMS_KEY, PROFJERO_SMS_SENDER_ID: 'MYF-ASKESE', PROFJERO_SMS_BASE_URL: url },
    reset() { state.sent = []; state.estimates = 0; state.balance = 1000; state.failNext = null; state.idempotency.clear(); state.batches.clear(); state.senderIds = [...DEFAULT_SENDERS]; state.campaigns.clear(); state.payments.clear(); state.paymentRequests = []; state.dataOrders.clear(); state.dataRequests = []; state.dataCheckoutEnabled = true; },
    dataStatus(id, orderStatus, paymentStatus = 'paid') { const o = state.dataOrders.get(id); o.orderStatus = orderStatus; o.paymentStatus = paymentStatus; if (orderStatus === 'delivered') o.completedAt = new Date().toISOString(); },
    pay(reference) { const p = state.payments.get(reference); p.status = 'success'; p.paidAt = new Date().toISOString(); p.walletCreditedAt = p.paidAt; state.balance += p.units; },
    lastTo(phone) { return [...state.sent].reverse().find(s => s.to === phone); },
    close() { server.close(); }
  };
}
