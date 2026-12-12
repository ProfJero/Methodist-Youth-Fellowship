// Security rules tests. Run with: npm run test:rules  (starts the Firestore emulator)
import { test, before, after, beforeEach } from 'node:test';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import {
  initializeTestEnvironment, assertSucceeds, assertFails
} from '@firebase/rules-unit-testing';
import {
  doc, getDoc, getDocs, setDoc, updateDoc, addDoc, deleteDoc, collection, query, where, collectionGroup,
  serverTimestamp, deleteField, orderBy, limit, Timestamp
} from 'firebase/firestore';

let env;
const host = process.env.FIRESTORE_EMULATOR_HOST || '127.0.0.1:8080';
const [hostname, port] = host.split(':');

before(async () => {
  env = await initializeTestEnvironment({
    projectId: 'demo-myf',
    firestore: { rules: readFileSync(new URL('../../firestore.rules', import.meta.url), 'utf8'), host: hostname, port: Number(port) }
  });
});
after(async () => { await env?.cleanup(); });

beforeEach(async () => {
  await env.clearFirestore();
  await env.withSecurityRulesDisabled(async ctx => {
    const db = ctx.firestore();
    const m = (id, status, extra = {}) => setDoc(doc(db, 'members', id), {
      fullName: `Member ${id}`, contact: `02400000${id.length}`, approvalStatus: status, type: 'regular', branchId: 'b1', ...extra
    });
    await m('alice', 'approved');
    await m('bob', 'approved');
    await m('penny', 'pending');
    await m('rex', 'rejected');
    await setDoc(doc(db, 'memberSecrets', 'alice'), { pinHash: 'pbkdf2-sha256$100000$abc$def' });
    await setDoc(doc(db, 'branches', 'b1'), { name: 'Ebenezer' });
    await setDoc(doc(db, 'branches', 'b2'), { name: 'Wesley' });
    await setDoc(doc(db, 'settings', 'customFields'), { fields: [] });
    const past = Timestamp.fromMillis(Date.now() - 86400000);
    const future = Timestamp.fromMillis(Date.now() + 86400000);
    await setDoc(doc(db, 'announcements', 'a1'), { title: 'Hello', message: 'World', createdAt: '2026-01-01', publishAt: past });
    await setDoc(doc(db, 'announcements', 'aLater'), { title: 'Scheduled', publishAt: future });
    await setDoc(doc(db, 'announcements', 'aDraft'), { title: 'Draft', publishAt: null });
    await setDoc(doc(db, 'devotionals', 'd1'), { verse: 'v', date: '2026-01-01', publishAt: past });
    await setDoc(doc(db, 'devotionals', 'dLater'), { verse: 'tomorrow', publishAt: future });
    await setDoc(doc(db, 'dailyWords', '2026-01-01'), { text: 'Word', ref: 'Ps 1:1', publishAt: past });
    await setDoc(doc(db, 'dailyWords', '2099-01-01'), { text: 'Future word', publishAt: future });
    await setDoc(doc(db, 'smsPayments', 'pja1'), { status: 'pending' });
    await setDoc(doc(db, 'smsSchedules', 's1'), { name: 'Christmas' });
    await setDoc(doc(db, 'dataOrders', 'o1'), { memberId: 'alice', orderStatus: 'delivered' });
    await setDoc(doc(db, 'notifications', 'n1'), { title: 'x' });
    await setDoc(doc(db, 'pinResetRequests', 'r1'), { memberId: 'alice', status: 'pending' });
    await setDoc(doc(db, 'users', 'super1'), { role: 'super_admin', email: 'boss@x.com' });
    await setDoc(doc(db, 'users', 'branch1'), { role: 'branch_admin', email: 'branch@x.com', branchId: 'b1' });
    await setDoc(doc(db, 'onlineStatus', 'bob'), { memberId: 'bob', memberName: 'Bob', isOnline: true });
    await setDoc(doc(db, 'chats', 'alice_bob', 'messages', 'msg1'), { text: 'hi', senderId: 'bob', receiverId: 'alice', read: false, timestamp: new Date() });
    await setDoc(doc(db, 'rateLimits', 'k'), { count: 1 });
    await setDoc(doc(db, 'pinResetCodes', 'alice'), { codeHash: 'x', attempts: 0 });
    await setDoc(doc(db, 'pinResetUsage', 'alice'), { count: 3 });
    await setDoc(doc(db, 'smsSettings', 'main'), { defaultSenderId: 'MYF' });
    await setDoc(doc(db, 'smsBatches', 'all1'), { message: 'Hi all', branchId: null });
    await setDoc(doc(db, 'smsBatches', 'b1msg'), { message: 'Hi b1', branchId: 'b1' });
  });
});

const visitor = () => env.unauthenticatedContext().firestore();
const member = id => env.authenticatedContext(`member_${id}`, { role: 'member', memberId: id }).firestore();
const stranger = () => env.authenticatedContext('randomUser', { email: 'random@gmail.com' }).firestore();
const superAdmin = () => env.authenticatedContext('super1', { email: 'boss@x.com' }).firestore();
const branchAdmin = () => env.authenticatedContext('branch1', { email: 'branch@x.com' }).firestore();
const approvedOnly = db => query(collection(db, 'members'), where('approvalStatus', '==', 'approved'));

// ---------- visitors ----------
const live = (db, col) => query(collection(db, col), where('publishAt', '<=', Timestamp.fromMillis(Date.now() - 120000)), orderBy('publishAt', 'desc'), limit(20));

test('visitors can read public content', async () => {
  const db = visitor();
  for (const col of ['announcements', 'devotionals', 'dailyWords']) {
    const snap = await assertSucceeds(getDocs(live(db, col)));
    assert.equal(snap.size, 1, col);
  }
  await assertSucceeds(getDoc(doc(db, 'announcements', 'a1')));
  await assertSucceeds(getDocs(collection(db, 'branches')));
  await assertSucceeds(getDoc(doc(db, 'settings', 'customFields')));
});

test('scheduled and draft content stays hidden until it goes live (admins see everything)', async () => {
  for (const db of [visitor(), member('alice'), stranger()]) {
    await assertFails(getDoc(doc(db, 'announcements', 'aLater')));
    await assertFails(getDoc(doc(db, 'announcements', 'aDraft')));
    await assertFails(getDoc(doc(db, 'devotionals', 'dLater')));
    await assertFails(getDoc(doc(db, 'dailyWords', '2099-01-01')));
    await assertFails(getDocs(collection(db, 'announcements')), 'unfiltered queries could reveal scheduled items');
  }
  for (const db of [superAdmin(), branchAdmin()]) {
    assert.equal((await assertSucceeds(getDocs(collection(db, 'announcements')))).size, 3);
    await assertSucceeds(getDoc(doc(db, 'dailyWords', '2099-01-01')));
    await assertSucceeds(setDoc(doc(db, 'dailyWords', '2026-12-25'), { text: 'Unto us a child is born', ref: 'Isaiah 9:6', publishAt: Timestamp.fromDate(new Date('2026-12-25T00:00:00Z')) }));
    await assertFails(setDoc(doc(db, 'dailyWords', 'christmas'), { text: 'x', publishAt: null }), 'ids are dates');
    await assertFails(setDoc(doc(db, 'dailyWords', '2026-12-26'), { text: 'x', publishAt: 'tomorrow' }), 'publishAt must be a timestamp');
    await assertFails(setDoc(doc(db, 'announcements', 'bad'), { title: 'x', publishAt: 'soon' }));
    await assertSucceeds(deleteDoc(doc(db, 'dailyWords', '2026-12-25')));
  }
  await assertFails(setDoc(doc(member('alice'), 'dailyWords', '2026-12-25'), { text: 'x', publishAt: null }));
});

test('SMS top-ups, scheduled messages and data orders are server-only', async () => {
  for (const db of [visitor(), member('alice'), superAdmin(), branchAdmin()]) {
    await assertFails(getDoc(doc(db, 'smsPayments', 'pja1')));
    await assertFails(setDoc(doc(db, 'smsPayments', 'pja2'), { status: 'success' }));
    await assertFails(getDoc(doc(db, 'smsSchedules', 's1')));
    await assertFails(setDoc(doc(db, 'smsSchedules', 's2'), { name: 'x' }));
    await assertFails(getDoc(doc(db, 'dataOrders', 'o1')));
    await assertFails(setDoc(doc(db, 'dataOrders', 'o2'), { memberId: 'alice', orderStatus: 'delivered' }));
  }
});

test('visitors cannot see members or any private data', async () => {
  const db = visitor();
  await assertFails(getDocs(collection(db, 'members')));
  await assertFails(getDocs(approvedOnly(db)));
  await assertFails(getDoc(doc(db, 'members', 'alice')));
  await assertFails(getDoc(doc(db, 'memberSecrets', 'alice')));
  await assertFails(getDocs(collection(db, 'notifications')));
  await assertFails(getDocs(collection(db, 'pinResetRequests')));
  await assertFails(getDocs(collection(db, 'users')));
  await assertFails(getDocs(collection(db, 'onlineStatus')));
  await assertFails(getDocs(collection(db, 'chats', 'alice_bob', 'messages')));
  await assertFails(getDoc(doc(db, 'rateLimits', 'k')));
});

test('visitors cannot write anything', async () => {
  const db = visitor();
  await assertFails(addDoc(collection(db, 'members'), { fullName: 'Hacker', approvalStatus: 'approved' }));
  await assertFails(updateDoc(doc(db, 'members', 'alice'), { approvalStatus: 'rejected' }));
  await assertFails(addDoc(collection(db, 'announcements'), { title: 'spam' }));
  await assertFails(addDoc(collection(db, 'notifications'), { title: 'spam' }));
  await assertFails(addDoc(collection(db, 'pinResetRequests'), { memberId: 'alice' }));
});

// ---------- signed-in accounts that are neither members nor admins ----------
test('a random Firebase account gets nothing and cannot promote itself to admin', async () => {
  const db = stranger();
  await assertFails(getDocs(approvedOnly(db)));
  await assertFails(setDoc(doc(db, 'users', 'randomUser'), { role: 'branch_admin', email: 'random@gmail.com' }));
  await assertFails(setDoc(doc(db, 'users', 'randomUser'), { role: 'super_admin', email: 'random@gmail.com' }));
  await assertFails(addDoc(collection(db, 'announcements'), { title: 'x' }));
});

test('only the bootstrap super-admin email may create its own super_admin profile', async () => {
  const db = env.authenticatedContext('bootUid', { email: 'admin@methodist.com' }).firestore();
  await assertFails(setDoc(doc(db, 'users', 'otherUid'), { role: 'super_admin' }));
  await assertSucceeds(setDoc(doc(db, 'users', 'bootUid'), { role: 'super_admin', email: 'admin@methodist.com' }));
});

test('a member token cannot pass as an admin', async () => {
  // Even if someone created a users/{uid} doc for a member uid, member tokens are never admins.
  await env.withSecurityRulesDisabled(ctx => setDoc(doc(ctx.firestore(), 'users', 'member_alice'), { role: 'super_admin' }));
  const db = member('alice');
  await assertFails(getDocs(collection(db, 'members')));
  await assertFails(getDocs(collection(db, 'notifications')));
});

// ---------- unapproved members ----------
test('pending / rejected members can only read their own record', async () => {
  for (const id of ['penny', 'rex']) {
    const db = member(id);
    await assertSucceeds(getDoc(doc(db, 'members', id)));
    await assertFails(getDoc(doc(db, 'members', 'alice')));
    await assertFails(getDocs(approvedOnly(db)));
    await assertFails(getDocs(collection(db, 'onlineStatus')));
    await assertFails(updateDoc(doc(db, 'members', id), { approvalStatus: 'approved' }));
  }
});

test('a member who is later rejected loses access immediately', async () => {
  await assertSucceeds(getDocs(approvedOnly(member('alice'))));
  await env.withSecurityRulesDisabled(ctx => updateDoc(doc(ctx.firestore(), 'members', 'alice'), { approvalStatus: 'rejected' }));
  await assertFails(getDocs(approvedOnly(member('alice'))));
});

// ---------- approved members ----------
test('approved members can browse approved members only', async () => {
  const db = member('alice');
  await assertSucceeds(getDocs(approvedOnly(db)));
  await assertSucceeds(getDoc(doc(db, 'members', 'bob')));
  await assertFails(getDocs(collection(db, 'members')), 'unfiltered list would include pending registrations');
  await assertFails(getDoc(doc(db, 'members', 'penny')));
  await assertFails(getDoc(doc(db, 'memberSecrets', 'alice')));
  await assertFails(getDocs(collection(db, 'notifications')));
  await assertFails(getDocs(collection(db, 'users')));
});

test('approved members can edit their own profile but not protected fields', async () => {
  const db = member('alice');
  const ref = doc(db, 'members', 'alice');
  await assertSucceeds(updateDoc(ref, { fullName: 'Alice Mensah', occupation: 'Nurse', address: 'Asamankese', email: 'a@x.com', updatedAt: 'now' }));
  await assertSucceeds(updateDoc(ref, { photoUrl: 'https://res.cloudinary.com/demo/image/upload/v1/myf/members/alice.jpg' }));
  await assertSucceeds(updateDoc(ref, { branchId: 'b2', branchName: 'Wesley' }));
  await assertFails(updateDoc(ref, { branchId: 'no-such-branch' }));
  await assertFails(updateDoc(ref, { photoUrl: 'javascript:alert(1)' }));
  await assertFails(updateDoc(ref, { photoUrl: 'https://evil.example.com/x.png' }));
  await assertFails(updateDoc(ref, { approvalStatus: 'pending' }));
  await assertFails(updateDoc(ref, { paymentStatus: true }));
  await assertFails(updateDoc(ref, { contact: '0200000000' }));
  await assertFails(updateDoc(ref, { pin: '1234' }));
  await assertFails(updateDoc(ref, { fullName: '' }));
  await assertFails(updateDoc(ref, { type: 'superuser' }));
  await assertFails(updateDoc(doc(db, 'members', 'bob'), { fullName: 'Hacked' }));
  await assertFails(deleteDoc(ref));
  await assertFails(setDoc(doc(db, 'memberSecrets', 'alice'), { pinHash: 'pbkdf2-sha256$1$a$b' }));
});

test('chat: only participants can read; senders cannot be spoofed', async () => {
  const alice = member('alice');
  const msgs = collection(alice, 'chats', 'alice_bob', 'messages');
  await assertSucceeds(getDocs(msgs));
  await assertSucceeds(addDoc(msgs, { text: 'hello', senderId: 'alice', senderName: 'Alice', receiverId: 'bob', timestamp: serverTimestamp(), read: false }));
  await assertFails(addDoc(msgs, { text: 'spoof', senderId: 'bob', senderName: 'Bob', receiverId: 'alice', timestamp: serverTimestamp(), read: false }));
  await assertFails(addDoc(msgs, { text: 'x'.repeat(2001), senderId: 'alice', senderName: 'Alice', receiverId: 'bob', timestamp: serverTimestamp(), read: false }));
  await assertFails(addDoc(msgs, { text: 'hi', senderId: 'alice', senderName: 'Alice', receiverId: 'bob', timestamp: serverTimestamp(), read: false, admin: true }));
  // Someone else's conversation
  await assertFails(getDocs(collection(alice, 'chats', 'bob_penny', 'messages')));
  await assertFails(addDoc(collection(alice, 'chats', 'bob_penny', 'messages'), { text: 'x', senderId: 'alice', senderName: 'A', receiverId: 'bob', timestamp: serverTimestamp(), read: false }));
  // Only the receiver can mark as read, and only the read flag
  await assertSucceeds(updateDoc(doc(alice, 'chats', 'alice_bob', 'messages', 'msg1'), { read: true, readAt: serverTimestamp() }));
  await assertFails(updateDoc(doc(member('bob'), 'chats', 'alice_bob', 'messages', 'msg1'), { text: 'edited' }));
  await assertFails(deleteDoc(doc(alice, 'chats', 'alice_bob', 'messages', 'msg1')));
});

test('unread badge query only returns your own incoming messages', async () => {
  const alice = member('alice');
  await assertSucceeds(getDocs(query(collectionGroup(alice, 'messages'), where('receiverId', '==', 'alice'), where('read', '==', false))));
  await assertFails(getDocs(query(collectionGroup(alice, 'messages'), where('receiverId', '==', 'bob'))));
});

test('presence: members can only set their own status', async () => {
  const db = member('alice');
  await assertSucceeds(getDocs(collection(db, 'onlineStatus')));
  await assertSucceeds(setDoc(doc(db, 'onlineStatus', 'alice'), { memberId: 'alice', memberName: 'Alice', isOnline: true, lastSeen: serverTimestamp() }));
  await assertFails(setDoc(doc(db, 'onlineStatus', 'bob'), { memberId: 'bob', memberName: 'Bob', isOnline: false, lastSeen: serverTimestamp() }));
});

// ---------- admins ----------
test('admins manage members and can set (not read) PIN hashes', async () => {
  for (const db of [superAdmin(), branchAdmin()]) {
    await assertSucceeds(getDocs(collection(db, 'members')));
    await assertSucceeds(updateDoc(doc(db, 'members', 'penny'), { approvalStatus: 'approved' }));
    await assertSucceeds(setDoc(doc(db, 'memberSecrets', 'penny'), { pinHash: 'pbkdf2-sha256$100000$c2FsdA==$aGFzaA==', updatedAt: 'now' }));
    await assertSucceeds(updateDoc(doc(db, 'members', 'alice'), { pin: deleteField() }));
    await assertFails(setDoc(doc(db, 'memberSecrets', 'penny'), { pinHash: '1234' }), 'plain-text PIN rejected');
    await assertFails(getDoc(doc(db, 'memberSecrets', 'alice')));
    await assertSucceeds(getDocs(collection(db, 'notifications')));
    await assertSucceeds(getDocs(collection(db, 'pinResetRequests')));
    await assertSucceeds(addDoc(collection(db, 'announcements'), { title: 'News' }));
    await assertFails(getDoc(doc(db, 'rateLimits', 'k')));
  }
});

test('only the super admin manages branches and admin accounts', async () => {
  await assertSucceeds(addDoc(collection(superAdmin(), 'branches'), { name: 'New' }));
  await assertFails(addDoc(collection(branchAdmin(), 'branches'), { name: 'New' }));
  await assertSucceeds(getDocs(collection(superAdmin(), 'users')));
  await assertFails(getDocs(collection(branchAdmin(), 'users')));
  await assertSucceeds(setDoc(doc(superAdmin(), 'users', 'newAdmin'), { role: 'branch_admin', branchId: 'b2' }));
  await assertFails(setDoc(doc(branchAdmin(), 'users', 'newAdmin2'), { role: 'branch_admin' }));
  await assertFails(updateDoc(doc(branchAdmin(), 'users', 'branch1'), { role: 'super_admin' }));
  await assertSucceeds(updateDoc(doc(branchAdmin(), 'users', 'branch1'), { fullName: 'Branch Leader' }));
  await assertFails(deleteDoc(doc(superAdmin(), 'users', 'super1')), 'super admin cannot delete themself');
});

test('SMS reset codes are server-only; SMS history is admin-only and read-only', async () => {
  for (const db of [visitor(), member('alice'), stranger(), superAdmin()]) {
    await assertFails(getDoc(doc(db, 'pinResetCodes', 'alice')));
    await assertFails(setDoc(doc(db, 'pinResetCodes', 'alice'), { codeHash: 'y' }));
  }
  await assertSucceeds(getDoc(doc(superAdmin(), 'smsBatches', 'all1')));
  await assertSucceeds(getDocs(collection(superAdmin(), 'smsBatches')));
  await assertSucceeds(getDoc(doc(branchAdmin(), 'smsBatches', 'b1msg')));
  await assertFails(getDoc(doc(branchAdmin(), 'smsBatches', 'all1')));
  await assertSucceeds(getDocs(query(collection(branchAdmin(), 'smsBatches'), where('branchId', '==', 'b1'))));
  for (const db of [visitor(), member('alice'), stranger()]) await assertFails(getDoc(doc(db, 'smsBatches', 'all1')));
  await assertFails(setDoc(doc(superAdmin(), 'smsBatches', 'x'), { message: 'fake' }));
});

test('self-service reset counters and SMS templates are server-only (even for admins)', async () => {
  for (const db of [visitor(), member('alice'), stranger(), branchAdmin(), superAdmin()]) {
    await assertFails(getDoc(doc(db, 'pinResetUsage', 'alice')));
    await assertFails(setDoc(doc(db, 'pinResetUsage', 'alice'), { count: 0 }));
    await assertFails(deleteDoc(doc(db, 'pinResetUsage', 'alice')));
    await assertFails(getDoc(doc(db, 'smsSettings', 'main')));
    await assertFails(setDoc(doc(db, 'smsSettings', 'main'), { templates: {} }));
  }
});
