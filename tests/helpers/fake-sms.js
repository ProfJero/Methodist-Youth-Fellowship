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
const DEFAULT_SENDERS = [
  { senderId: 'MYF-ASKESE', status: 'approved' },
  { senderId: 'MYF-YOUTH', status: 'approved' },
  { senderId: 'MYF-PENDING', status: 'pending' }
];

export async function startFakeSms() {
  const state = { sent: [], estimates: 0, balance: 1000, failNext: null, idempotency: new Map(), batches: new Map(), senderIds: [...DEFAULT_SENDERS], campaigns: new Map(), payments: new Map(), paymentRequests: [] };
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null;
    const reply = (status, data) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(data)); };
    const error = (status, message) => reply(status, { error: { code: `http_${status}`, message, requestId: 'test' } });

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
    reset() { state.sent = []; state.estimates = 0; state.balance = 1000; state.failNext = null; state.idempotency.clear(); state.batches.clear(); state.senderIds = [...DEFAULT_SENDERS]; state.campaigns.clear(); state.payments.clear(); state.paymentRequests = []; },
    pay(reference) { const p = state.payments.get(reference); p.status = 'success'; p.paidAt = new Date().toISOString(); p.walletCreditedAt = p.paidAt; state.balance += p.units; },
    lastTo(phone) { return [...state.sent].reverse().find(s => s.to === phone); },
    close() { server.close(); }
  };
}
