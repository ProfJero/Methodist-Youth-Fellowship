// Admin content pages: announcements (formatted text, scheduling), devotionals and the
// "word for today" (month planner, scheduling, CSV import).
//
// Visibility: every item has publishAt (a Firestore Timestamp, or null for drafts). Members and
// visitors only see an item once publishAt has passed; the Firestore rules enforce this.
import {
    collection, doc, onSnapshot, query, orderBy, addDoc, setDoc, updateDoc, deleteDoc, writeBatch, Timestamp
} from "https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js";
import { sanitizeRichText, richTextToPlain, FONT_FAMILIES } from './richtext.js';
import { dayKey, dayStart, addDays } from './schedule.js';

let ctx = null; // { db, showToast, escapeHtml, uploadToCloudinary, user(), activeTab() }
const esc = v => ctx.escapeHtml(v ?? '');

export function initContent(c) { ctx = c; }

// ==================== shared helpers ====================
export function toMs(v) {
    if (v == null) return NaN;
    if (typeof v.toMillis === 'function') return v.toMillis();
    if (v instanceof Date) return v.getTime();
    return Date.parse(v);
}

/** 'live' | 'scheduled' | 'draft' */
export function contentStatus(item) {
    if (item && 'publishAt' in item) {
        if (item.publishAt == null) return 'draft';
        return toMs(item.publishAt) > Date.now() ? 'scheduled' : 'live';
    }
    return item?.published === false ? 'draft' : 'live';
}

const STATUS_LABEL = { live: 'Live', scheduled: 'Scheduled', draft: 'Draft' };
const STATUS_ICON = { live: 'fa-circle-check', scheduled: 'fa-clock', draft: 'fa-pen' };
function statusChip(status, when) {
    const extra = status === 'scheduled' && when ? ` · ${esc(fmtDateTime(when))}` : '';
    return `<span class="chip chip-${status}"><i class="fas ${STATUS_ICON[status]}"></i> ${STATUS_LABEL[status]}${extra}</span>`;
}

function fmtDateTime(v) {
    const t = toMs(v);
    return Number.isFinite(t) ? new Date(t).toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' }) : '—';
}
function fmtDay(key, opts = { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' }) {
    return new Date(dayStart(key)).toLocaleDateString(undefined, { ...opts, timeZone: 'UTC' });
}
function toLocalInput(ms) {
    const d = new Date(ms);
    const pad = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function authorName() {
    const u = ctx.user() || {};
    return u.name || u.fullName || u.email || 'Admin';
}

/**
 * Waits for a Firestore write, but not forever: offline, writes are kept on this device and
 * synced later, so the promise only settles once the server has the change.
 */
export async function settleWrite(promise) {
    const timeout = new Promise(r => setTimeout(() => r('queued'), navigator.onLine ? 10000 : 400));
    const result = await Promise.race([promise.then(() => 'saved'), timeout]);
    if (result === 'queued') {
        promise.catch(e => { console.error(e); ctx.showToast(`A change made offline could not be saved: ${e.message}`, 'error'); });
    }
    return result;
}
// "Publish now" is stamped a few minutes back: the public site only asks for items published up to
// two minutes ago (so a phone with a fast clock is not refused), and a new item must show at once.
const publishNow = () => Timestamp.fromMillis(Date.now() - 3 * 60000);

function savedToast(result, message) {
    if (result === 'queued') ctx.showToast(`${message} (saved on this device — it will sync when you're back online)`, 'info');
    else ctx.showToast(message, 'success');
}

function openModal({ title, icon, body, footer, wide = false, onClose }) {
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container ${wide ? 'modal-wide' : ''}" role="dialog" aria-modal="true" aria-label="${esc(title)}">
            <div class="modal-header"><h3><i class="fas ${icon}"></i> ${esc(title)}</h3><button type="button" class="modal-close" aria-label="Close">&times;</button></div>
            <form novalidate>
                <div class="modal-body">${body}</div>
                <div class="modal-footer">${footer}</div>
            </form>
        </div>`;
    const close = () => { modal.remove(); document.removeEventListener('keydown', onKey); onClose?.(); };
    const onKey = e => { if (e.key === 'Escape') close(); };
    document.addEventListener('keydown', onKey);
    modal.querySelectorAll('.modal-close, [data-close]').forEach(b => b.addEventListener('click', close));
    document.body.appendChild(modal);
    return { modal, form: modal.querySelector('form'), close };
}

function busy(btn, on, label) {
    if (!btn) return;
    if (on) { btn.dataset.label = btn.innerHTML; btn.innerHTML = `<i class="fas fa-spinner fa-pulse"></i> ${label}`; btn.disabled = true; }
    else { btn.innerHTML = btn.dataset.label || btn.innerHTML; btn.disabled = false; }
}

// One-time upgrade of older documents (also done by the server's background job).
const migrated = new Set();
function migrateLegacy(col, docs, publishAtOf) {
    for (const d of docs) {
        if ('publishAt' in d || migrated.has(`${col}/${d.id}`)) continue;
        migrated.add(`${col}/${d.id}`);
        const when = publishAtOf(d);
        const data = { publishAt: d.published === false ? null : Timestamp.fromMillis(Number.isFinite(when) ? when : Date.now()) };
        if (col === 'devotionals' && Number.isFinite(when) && !d.day) data.day = dayKey(when);
        updateDoc(doc(ctx.db, col, d.id), data).catch(e => console.warn('Could not upgrade', col, d.id, e.message));
    }
}

// ==================== ANNOUNCEMENTS ====================
export let announcements = [];
let unsubAnnouncements = null;
let annFilter = 'all';
let annSearch = '';

export function startAnnouncements() {
    unsubAnnouncements?.();
    unsubAnnouncements = onSnapshot(query(collection(ctx.db, 'announcements'), orderBy('createdAt', 'desc')), snap => {
        announcements = snap.docs.map(d => ({ id: d.id, ...d.data() }));
        migrateLegacy('announcements', announcements, a => Date.parse(a.createdAt || a.updatedAt));
        if (ctx.activeTab() === 'announcements') renderAnnGrid();
        ctx.onChange?.('announcements');
    }, err => console.error('Announcements listener error:', err));
}

function annText(a) {
    return a.messageHtml ? richTextToPlain(a.messageHtml) : String(a.message || a.content || '');
}

function annSortKey(a) {
    const p = toMs(a.publishAt);
    return Number.isFinite(p) ? p : Date.parse(a.createdAt) || 0;
}

export function renderAnnouncementsPage(container) {
    container.innerHTML = `
        <div class="content-toolbar">
            <label class="search-field"><i class="fas fa-search" aria-hidden="true"></i>
                <input id="annSearch" type="search" placeholder="Search announcements…" aria-label="Search announcements" value="${esc(annSearch)}"></label>
            <div class="seg" id="annFilter" role="group" aria-label="Filter announcements"></div>
            <button id="addAnnouncementBtn" class="btn-gold"><i class="fas fa-plus"></i> New announcement</button>
        </div>
        <div id="annGrid" class="ann-grid" aria-live="polite"></div>`;
    container.querySelector('#addAnnouncementBtn').addEventListener('click', () => openAnnouncementEditor());
    container.querySelector('#annSearch').addEventListener('input', e => { annSearch = e.target.value; renderAnnGrid(); });
    container.querySelector('#annFilter').addEventListener('click', e => {
        const b = e.target.closest('button[data-filter]');
        if (!b) return;
        annFilter = b.dataset.filter;
        renderAnnGrid();
    });
    container.querySelector('#annGrid').addEventListener('click', onAnnAction);
    renderAnnGrid();
}

function renderAnnGrid() {
    const grid = document.getElementById('annGrid');
    const seg = document.getElementById('annFilter');
    if (!grid || !seg) return;
    const withStatus = announcements.map(a => ({ ...a, _status: contentStatus(a) }));
    const counts = { all: withStatus.length, live: 0, scheduled: 0, draft: 0, urgent: 0 };
    for (const a of withStatus) { counts[a._status]++; if (a.urgent) counts.urgent++; }
    seg.innerHTML = [['all', 'All'], ['live', 'Live'], ['scheduled', 'Scheduled'], ['draft', 'Drafts'], ['urgent', 'Urgent']]
        .map(([k, l]) => `<button type="button" data-filter="${k}" class="${annFilter === k ? 'active' : ''}" aria-pressed="${annFilter === k}">${l} <span>${counts[k]}</span></button>`).join('');
    const term = annSearch.trim().toLowerCase();
    const list = withStatus
        .filter(a => annFilter === 'all' || (annFilter === 'urgent' ? a.urgent : a._status === annFilter))
        .filter(a => !term || `${a.title || ''} ${annText(a)} ${a.author || ''}`.toLowerCase().includes(term))
        .sort((a, b) => ({ scheduled: 0, draft: 1, live: 2 }[a._status] - { scheduled: 0, draft: 1, live: 2 }[b._status]) || annSortKey(b) - annSortKey(a));
    if (!list.length) {
        grid.innerHTML = `<div class="empty-state ann-empty"><i class="fas fa-bullhorn"></i>
            <h3>${announcements.length ? 'Nothing matches' : 'No announcements yet'}</h3>
            <p>${announcements.length ? 'Try another search or filter.' : 'Share news, events and reminders with every member.'}</p></div>`;
        return;
    }
    grid.innerHTML = list.map(a => {
        const img = /^https:\/\/res\.cloudinary\.com\//.test(a.imageUrl || '') ? a.imageUrl.replace('/image/upload/', '/image/upload/c_fill,w_640,h_300,q_auto,f_auto/') : '';
        const text = annText(a);
        const when = a._status === 'scheduled' ? a.publishAt : (a.publishAt || a.createdAt);
        return `
        <article class="ann-card ${a.urgent ? 'is-urgent' : ''} st-${a._status}" data-id="${esc(a.id)}">
            ${img ? `<div class="ann-cover"><img src="${esc(img)}" alt="" loading="lazy"></div>` : '<div class="ann-accent" aria-hidden="true"></div>'}
            <div class="ann-body">
                <div class="ann-chips">${statusChip(a._status, a.publishAt)}${a.urgent ? '<span class="chip chip-urgent"><i class="fas fa-bolt"></i> Urgent</span>' : ''}</div>
                <h3 class="ann-title">${esc(a.title || 'Untitled')}</h3>
                <p class="ann-excerpt">${esc(text.slice(0, 260))}</p>
                <div class="ann-meta">
                    <span><i class="far fa-user"></i> ${esc(a.author || 'Admin')}</span>
                    <span><i class="far fa-calendar"></i> ${a._status === 'draft' ? 'Not published' : esc(fmtDateTime(when))}</span>
                </div>
            </div>
            <div class="ann-actions">
                ${a._status !== 'live' ? '<button type="button" class="btn-mini primary" data-act="publish"><i class="fas fa-paper-plane"></i> Publish now</button>' : ''}
                <button type="button" class="btn-mini" data-act="edit"><i class="fas fa-pen"></i> Edit</button>
                <button type="button" class="btn-mini" data-act="copy" title="Duplicate"><i class="far fa-copy"></i><span class="sr-only">Duplicate</span></button>
                <button type="button" class="btn-mini danger" data-act="delete" title="Delete"><i class="fas fa-trash"></i><span class="sr-only">Delete</span></button>
            </div>
        </article>`;
    }).join('');
}

async function onAnnAction(e) {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const a = announcements.find(x => x.id === btn.closest('.ann-card').dataset.id);
    if (!a) return;
    const act = btn.dataset.act;
    if (act === 'edit') return openAnnouncementEditor(a);
    if (act === 'copy') return openAnnouncementEditor({ ...a, id: null, title: `Copy of ${a.title || 'announcement'}`, publishAt: null, createdAt: null });
    try {
        if (act === 'publish') {
            savedToast(await settleWrite(updateDoc(doc(ctx.db, 'announcements', a.id), { publishAt: publishNow(), published: true, updatedAt: new Date().toISOString() })), '📢 Published');
        } else if (act === 'delete' && confirm(`Delete "${a.title || 'this announcement'}"? This cannot be undone.`)) {
            savedToast(await settleWrite(deleteDoc(doc(ctx.db, 'announcements', a.id))), 'Announcement deleted');
        }
    } catch (err) {
        ctx.showToast(`Error: ${err.message}`, 'error');
    }
}

const SIZE_OPTIONS = [['2', 'Small'], ['3', 'Normal'], ['4', 'Large'], ['5', 'Larger'], ['6', 'Huge']];

function editorToolbar() {
    return `
    <div class="rte-toolbar" role="toolbar" aria-label="Text formatting">
        <select data-cmd="formatBlock" title="Paragraph style" aria-label="Paragraph style">
            <option value="">Style</option><option value="p">Normal text</option><option value="h2">Heading</option><option value="h3">Subheading</option><option value="blockquote">Quote</option>
        </select>
        <select data-cmd="fontName" title="Font" aria-label="Font">
            <option value="">Font</option>${Object.keys(FONT_FAMILIES).map(f => `<option value="${esc(f)}" style="font-family:${esc(FONT_FAMILIES[f])}">${esc(f)}</option>`).join('')}
        </select>
        <select data-cmd="fontSize" title="Text size" aria-label="Text size">
            <option value="">Size</option>${SIZE_OPTIONS.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}
        </select>
        <span class="rte-sep"></span>
        <button type="button" data-cmd="bold" title="Bold (Ctrl+B)" aria-label="Bold"><i class="fas fa-bold"></i></button>
        <button type="button" data-cmd="italic" title="Italic (Ctrl+I)" aria-label="Italic"><i class="fas fa-italic"></i></button>
        <button type="button" data-cmd="underline" title="Underline (Ctrl+U)" aria-label="Underline"><i class="fas fa-underline"></i></button>
        <button type="button" data-cmd="strikeThrough" title="Strikethrough" aria-label="Strikethrough"><i class="fas fa-strikethrough"></i></button>
        <label class="rte-color" title="Text colour"><i class="fas fa-font"></i><input type="color" data-cmd="foreColor" value="#c0262d" aria-label="Text colour"></label>
        <label class="rte-color" title="Highlight"><i class="fas fa-highlighter"></i><input type="color" data-cmd="hiliteColor" value="#f2e633" aria-label="Highlight colour"></label>
        <span class="rte-sep"></span>
        <button type="button" data-cmd="insertUnorderedList" title="Bulleted list" aria-label="Bulleted list"><i class="fas fa-list-ul"></i></button>
        <button type="button" data-cmd="insertOrderedList" title="Numbered list" aria-label="Numbered list"><i class="fas fa-list-ol"></i></button>
        <button type="button" data-cmd="justifyLeft" title="Align left" aria-label="Align left"><i class="fas fa-align-left"></i></button>
        <button type="button" data-cmd="justifyCenter" title="Centre" aria-label="Centre"><i class="fas fa-align-center"></i></button>
        <button type="button" data-cmd="justifyRight" title="Align right" aria-label="Align right"><i class="fas fa-align-right"></i></button>
        <span class="rte-sep"></span>
        <button type="button" data-cmd="createLink" title="Add link" aria-label="Add link"><i class="fas fa-link"></i></button>
        <button type="button" data-cmd="removeFormat" title="Clear formatting" aria-label="Clear formatting"><i class="fas fa-eraser"></i></button>
        <button type="button" data-cmd="undo" title="Undo (Ctrl+Z)" aria-label="Undo"><i class="fas fa-rotate-left"></i></button>
        <button type="button" data-cmd="redo" title="Redo" aria-label="Redo"><i class="fas fa-rotate-right"></i></button>
    </div>`;
}

/** Wires a contenteditable editor to its toolbar. Returns { html(), text(), destroy() }. */
function setupEditor(root) {
    const editor = root.querySelector('.rte-editor');
    const toolbar = root.querySelector('.rte-toolbar');
    const counter = root.querySelector('.rte-count');
    let saved = null;
    const inEditor = node => node && (node === editor || editor.contains(node));
    const saveSel = () => {
        const s = window.getSelection();
        if (s.rangeCount && inEditor(s.anchorNode)) saved = s.getRangeAt(0).cloneRange();
        toolbar.querySelectorAll('button[data-cmd]').forEach(b => {
            if (['bold', 'italic', 'underline', 'strikeThrough', 'insertUnorderedList', 'insertOrderedList'].includes(b.dataset.cmd)) {
                let on = false;
                try { on = inEditor(s.anchorNode) && document.queryCommandState(b.dataset.cmd); } catch { /* unsupported */ }
                b.classList.toggle('active', on);
                b.setAttribute('aria-pressed', String(on));
            }
        });
    };
    const restore = () => {
        editor.focus();
        if (saved) { const s = window.getSelection(); s.removeAllRanges(); s.addRange(saved); }
    };
    const update = () => {
        const n = (editor.innerText || '').trim().length;
        if (counter) counter.textContent = `${n.toLocaleString()} characters`;
        editor.classList.toggle('is-empty', !n && !editor.querySelector('li'));
    };
    const exec = (cmd, value = null) => {
        restore();
        try { document.execCommand('styleWithCSS', false, true); } catch { /* old browsers */ }
        document.execCommand(cmd, false, value);
        saveSel();
        update();
    };
    document.addEventListener('selectionchange', saveSel);
    toolbar.addEventListener('mousedown', e => { if (e.target.closest('button')) e.preventDefault(); });
    toolbar.addEventListener('click', e => {
        const b = e.target.closest('button[data-cmd]');
        if (!b) return;
        if (b.dataset.cmd === 'createLink') {
            const url = (prompt('Link address (https://…)', 'https://') || '').trim();
            if (!url || url === 'https://') return;
            if (!/^(https?:\/\/|mailto:|tel:)/i.test(url)) { ctx.showToast('Links must start with https://, mailto: or tel:', 'warning'); return; }
            if (saved && saved.collapsed) exec('insertHTML', `<a href="${esc(url)}">${esc(url)}</a>`);
            else exec('createLink', url);
            return;
        }
        if (b.dataset.cmd === 'removeFormat') { exec('removeFormat'); exec('formatBlock', '<p>'); return; }
        exec(b.dataset.cmd);
    });
    toolbar.querySelectorAll('select[data-cmd]').forEach(sel => sel.addEventListener('change', () => {
        if (!sel.value) return;
        const cmd = sel.dataset.cmd;
        exec(cmd, cmd === 'formatBlock' ? `<${sel.value}>` : sel.value);
        sel.value = '';
    }));
    toolbar.querySelectorAll('input[type=color]').forEach(inp => inp.addEventListener('input', () => exec(inp.dataset.cmd, inp.value)));
    editor.addEventListener('paste', e => {
        e.preventDefault();
        const html = e.clipboardData.getData('text/html');
        const text = e.clipboardData.getData('text/plain');
        if (html) document.execCommand('insertHTML', false, sanitizeRichText(html));
        else document.execCommand('insertText', false, text);
        update();
    });
    editor.addEventListener('drop', e => e.preventDefault());
    editor.addEventListener('input', update);
    editor.addEventListener('keydown', e => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); toolbar.querySelector('[data-cmd=createLink]').click(); }
    });
    update();
    return {
        html: () => sanitizeRichText(editor.innerHTML),
        text: () => richTextToPlain(sanitizeRichText(editor.innerHTML)),
        focus: () => editor.focus(),
        destroy: () => document.removeEventListener('selectionchange', saveSel)
    };
}

function plainToHtml(text) {
    return String(text || '').split(/\n{2,}/).map(p => `<p>${esc(p).replace(/\n/g, '<br>')}</p>`).join('');
}

export function openAnnouncementEditor(a = null) {
    const isEdit = Boolean(a?.id);
    const status = a ? contentStatus(a) : 'live';
    const initialWhen = isEdit ? (status === 'live' ? 'now' : status === 'scheduled' ? 'later' : 'draft') : (a ? 'draft' : 'now');
    const laterMs = status === 'scheduled' ? toMs(a.publishAt) : Date.now() + 86400000;
    const html = a?.messageHtml ? sanitizeRichText(a.messageHtml) : plainToHtml(a?.message || a?.content || '');
    const cloudImg = /^https:\/\/res\.cloudinary\.com\//.test(a?.imageUrl || '') ? a.imageUrl : '';
    const { modal, form, close } = openModal({
        title: isEdit ? 'Edit announcement' : 'New announcement',
        icon: isEdit ? 'fa-pen' : 'fa-bullhorn',
        wide: true,
        body: `
            <div class="form-group">
                <label for="annTitle">Title *</label>
                <input type="text" id="annTitle" maxlength="140" required placeholder="e.g. Youth Rally this Saturday" value="${esc(a?.title || '')}">
            </div>
            <div class="form-group rte">
                <label id="annMsgLabel">Message *</label>
                ${editorToolbar()}
                <div class="rte-editor rich" id="annEditor" contenteditable="true" role="textbox" aria-multiline="true" aria-labelledby="annMsgLabel"
                     data-placeholder="Write your announcement… Use the toolbar for bold, colours, lists and more.">${html}</div>
                <div class="rte-foot"><span class="rte-count"></span><span>Tip: paste from Word or WhatsApp — unsafe formatting is removed.</span></div>
            </div>
            <div class="form-grid-2">
                <div class="form-group">
                    <label for="annImage">Picture (optional)</label>
                    <div id="annImagePreview">${cloudImg ? `<img src="${esc(cloudImg)}" alt="" class="ann-img-preview">` : ''}</div>
                    <input type="file" id="annImage" accept="image/*">
                    ${cloudImg ? '<label class="inline-check"><input type="checkbox" id="annRemoveImage"> Remove current picture</label>' : ''}
                </div>
                <div class="form-group">
                    <label for="annAuthor">Author</label>
                    <input type="text" id="annAuthor" maxlength="80" value="${esc(a?.author || authorName())}">
                    <label class="inline-check urgent-check"><input type="checkbox" id="annUrgent" ${a?.urgent ? 'checked' : ''}> <i class="fas fa-bolt"></i> Mark as urgent (shown first)</label>
                </div>
            </div>
            <fieldset class="form-group when-group">
                <legend>When should members see it?</legend>
                <div class="seg seg-radio">
                    <label><input type="radio" name="annWhen" value="now" ${initialWhen === 'now' ? 'checked' : ''}> <i class="fas fa-paper-plane"></i> ${isEdit && status === 'live' ? 'Keep published' : 'Publish now'}</label>
                    <label><input type="radio" name="annWhen" value="later" ${initialWhen === 'later' ? 'checked' : ''}> <i class="far fa-clock"></i> Schedule</label>
                    <label><input type="radio" name="annWhen" value="draft" ${initialWhen === 'draft' ? 'checked' : ''}> <i class="fas fa-pen"></i> Save as draft</label>
                </div>
                <div id="annLaterRow" class="when-later" ${initialWhen === 'later' ? '' : 'hidden'}>
                    <label for="annPublishAt">Publish on</label>
                    <input type="datetime-local" id="annPublishAt" value="${toLocalInput(laterMs)}">
                </div>
            </fieldset>`,
        footer: `
            <button type="button" class="btn-secondary" data-close>Cancel</button>
            <button type="submit" class="btn-gold" id="annSave"><i class="fas fa-save"></i> Save</button>`,
        onClose: () => ed.destroy()
    });
    const ed = setupEditor(modal);
    const $ = id => modal.querySelector(`#${id}`);
    const syncSaveLabel = () => {
        const when = form.annWhen.value;
        $('annLaterRow').hidden = when !== 'later';
        $('annSave').innerHTML = `<i class="fas ${when === 'draft' ? 'fa-save' : when === 'later' ? 'fa-clock' : 'fa-paper-plane'}"></i> ${when === 'draft' ? 'Save draft' : when === 'later' ? 'Schedule' : isEdit ? 'Save' : 'Publish'}`;
    };
    form.querySelectorAll('input[name=annWhen]').forEach(r => r.addEventListener('change', syncSaveLabel));
    syncSaveLabel();
    $('annImage').addEventListener('change', () => {
        const f = $('annImage').files[0];
        $('annImagePreview').innerHTML = f ? `<img src="${URL.createObjectURL(f)}" alt="" class="ann-img-preview">` : '';
    });
    setTimeout(() => (isEdit ? ed.focus() : $('annTitle').focus()), 50);

    form.addEventListener('submit', async e => {
        e.preventDefault();
        const title = $('annTitle').value.trim();
        const messageHtml = ed.html();
        const message = ed.text();
        if (!title) { ctx.showToast('Add a title', 'warning'); $('annTitle').focus(); return; }
        if (!message) { ctx.showToast('Write the announcement message', 'warning'); ed.focus(); return; }
        const when = form.annWhen.value;
        let publishAt = null;
        if (when === 'now') publishAt = isEdit && status === 'live' && a.publishAt ? Timestamp.fromMillis(toMs(a.publishAt)) : publishNow();
        if (when === 'later') {
            const t = new Date($('annPublishAt').value).getTime();
            if (!Number.isFinite(t)) { ctx.showToast('Choose when to publish', 'warning'); return; }
            if (t < Date.now() - 60000) { ctx.showToast('That time has passed. Choose a future time, or "Publish now".', 'warning'); return; }
            publishAt = Timestamp.fromMillis(t);
        }
        const btn = $('annSave');
        busy(btn, true, 'Saving…');
        try {
            const data = {
                title, messageHtml, message, content: message,
                urgent: $('annUrgent').checked,
                author: $('annAuthor').value.trim() || authorName(),
                publishAt, published: publishAt != null,
                updatedAt: new Date().toISOString()
            };
            const file = $('annImage').files?.[0];
            if (file) {
                if (!navigator.onLine) throw new Error('Pictures need an internet connection. Remove the picture or try again when online.');
                btn.innerHTML = '<i class="fas fa-spinner fa-pulse"></i> Uploading picture…';
                data.imageUrl = await ctx.uploadToCloudinary(file, 'announcements');
            } else if ($('annRemoveImage')?.checked) {
                data.imageUrl = '';
            } else if (!isEdit && a?.imageUrl) {
                data.imageUrl = a.imageUrl; // duplicate keeps the picture
            }
            let result;
            if (isEdit) result = await settleWrite(updateDoc(doc(ctx.db, 'announcements', a.id), data));
            else result = await settleWrite(addDoc(collection(ctx.db, 'announcements'), { ...data, createdAt: new Date().toISOString() }));
            savedToast(result, when === 'draft' ? '📝 Draft saved' : when === 'later' ? `📅 Scheduled for ${fmtDateTime(publishAt)}` : '📢 Announcement published');
            close();
        } catch (err) {
            ctx.showToast(`Error: ${err.message}`, 'error');
            busy(btn, false);
        }
    });
}

// ==================== MONTH PLANNER (devotionals + word for today) ====================
function plannerPrefs(kind) {
    try { return JSON.parse(localStorage.getItem(`myfPlanner:${kind}`)) || {}; } catch { return {}; }
}
function savePlannerPrefs(kind, p) {
    try { localStorage.setItem(`myfPlanner:${kind}`, JSON.stringify(p)); } catch { /* private mode */ }
}
const monthOf = key => key.slice(0, 7);
function shiftMonth(month, n) {
    const [y, m] = month.split('-').map(Number);
    const d = new Date(Date.UTC(y, m - 1 + n, 1));
    return d.toISOString().slice(0, 7);
}
function monthDays(month) {
    const [y, m] = month.split('-').map(Number);
    const count = new Date(Date.UTC(y, m, 0)).getUTCDate();
    return Array.from({ length: count }, (_, i) => `${month}-${String(i + 1).padStart(2, '0')}`);
}

/**
 * Renders a month calendar / list of items keyed by day.
 * cfg: { kind, noun, icon, byDay: Map, describe(item), open(day, item), extraButtons, onExtra(action, month) }
 */
function renderPlanner(container, cfg) {
    const prefs = plannerPrefs(cfg.kind);
    const today = dayKey();
    let month = /^\d{4}-\d{2}$/.test(prefs.month || '') ? prefs.month : monthOf(today);
    let view = prefs.view === 'list' ? 'list' : 'calendar';
    container.innerHTML = `
        <div class="planner" data-kind="${cfg.kind}">
            <div class="planner-head">
                <div class="planner-nav">
                    <button type="button" class="icon-btn" data-nav="-1" aria-label="Previous month"><i class="fas fa-chevron-left"></i></button>
                    <h2 class="planner-month" aria-live="polite"></h2>
                    <button type="button" class="icon-btn" data-nav="1" aria-label="Next month"><i class="fas fa-chevron-right"></i></button>
                    <button type="button" class="btn-mini" data-nav="today">Today</button>
                </div>
                <div class="planner-actions">
                    <div class="seg" role="group" aria-label="View">
                        <button type="button" data-view="calendar"><i class="far fa-calendar"></i> Calendar</button>
                        <button type="button" data-view="list"><i class="fas fa-list"></i> List</button>
                    </div>
                    ${cfg.extraButtons || ''}
                    <button type="button" class="btn-gold" data-act="new"><i class="fas fa-plus"></i> New ${esc(cfg.noun)}</button>
                </div>
            </div>
            <div class="planner-summary"></div>
            <div class="planner-body"></div>
        </div>`;
    const root = container.querySelector('.planner');
    const draw = () => {
        savePlannerPrefs(cfg.kind, { month, view });
        const days = monthDays(month);
        const label = new Date(dayStart(`${month}-01`)).toLocaleDateString(undefined, { month: 'long', year: 'numeric', timeZone: 'UTC' });
        root.querySelector('.planner-month').textContent = label;
        root.querySelectorAll('[data-view]').forEach(b => { b.classList.toggle('active', b.dataset.view === view); b.setAttribute('aria-pressed', String(b.dataset.view === view)); });
        const items = days.map(d => cfg.byDay().get(d)).filter(Boolean);
        const drafts = items.filter(i => contentStatus(i) === 'draft').length;
        const futureEmpty = days.filter(d => d >= today && !cfg.byDay().get(d));
        root.querySelector('.planner-summary').innerHTML = `
            <div class="planner-progress" title="${items.length} of ${days.length} days planned">
                <div class="bar"><span style="width:${Math.round(items.length / days.length * 100)}%"></span></div>
                <span><strong>${items.length}</strong> of ${days.length} days planned${drafts ? ` · <strong>${drafts}</strong> draft${drafts === 1 ? '' : 's'}` : ''}</span>
            </div>
            ${futureEmpty.length ? `<button type="button" class="btn-mini primary" data-act="next-empty" data-day="${futureEmpty[0]}"><i class="fas fa-forward"></i> Plan next empty day (${esc(fmtDay(futureEmpty[0], { day: 'numeric', month: 'short' }))})</button>` : (days[days.length - 1] >= today ? '<span class="chip chip-live"><i class="fas fa-check"></i> Every remaining day is planned</span>' : '')}
            <div class="planner-legend"><span class="lg lg-live">Live</span><span class="lg lg-scheduled">Scheduled</span><span class="lg lg-draft">Draft</span><span class="lg lg-empty">Empty</span></div>`;
        const body = root.querySelector('.planner-body');
        if (view === 'calendar') {
            const lead = new Date(dayStart(days[0])).getUTCDay();
            const cells = [];
            for (let i = 0; i < lead; i++) cells.push('<div class="pl-cell pl-out" aria-hidden="true"></div>');
            for (const d of days) {
                const item = cfg.byDay().get(d);
                const st = item ? contentStatus(item) : 'empty';
                const desc = item ? cfg.describe(item) : '';
                cells.push(`<button type="button" class="pl-cell st-${st} ${d === today ? 'is-today' : ''} ${d < today ? 'is-past' : ''}" data-day="${d}"
                    aria-label="${esc(fmtDay(d, { weekday: 'long', day: 'numeric', month: 'long' }))}: ${item ? `${STATUS_LABEL[st]} — ${esc(desc)}` : `no ${esc(cfg.noun)}`}">
                    <span class="pl-num">${Number(d.slice(8))}</span>
                    ${item ? `<span class="pl-text">${esc(desc)}</span>` : '<span class="pl-add"><i class="fas fa-plus"></i></span>'}
                </button>`);
            }
            while (cells.length % 7) cells.push('<div class="pl-cell pl-out" aria-hidden="true"></div>');
            body.innerHTML = `<div class="pl-grid">${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map(w => `<div class="pl-wd">${w}</div>`).join('')}${cells.join('')}</div>`;
        } else {
            body.innerHTML = days.length ? `<div class="pl-list">${days.map(d => {
                const item = cfg.byDay().get(d);
                const st = item ? contentStatus(item) : 'empty';
                return `<button type="button" class="pl-row st-${st} ${d === today ? 'is-today' : ''}" data-day="${d}">
                    <span class="pl-date"><strong>${Number(d.slice(8))}</strong><small>${esc(fmtDay(d, { weekday: 'short' }))}</small></span>
                    <span class="pl-row-text">${item ? esc(cfg.describe(item, true)) : `<em>No ${esc(cfg.noun)} yet</em>`}</span>
                    ${item ? statusChip(st) : '<span class="pl-row-add"><i class="fas fa-plus"></i> Add</span>'}
                </button>`;
            }).join('')}</div>` : '';
        }
    };
    root.addEventListener('click', e => {
        const t = e.target.closest('button');
        if (!t) return;
        if (t.dataset.nav) { month = t.dataset.nav === 'today' ? monthOf(today) : shiftMonth(month, Number(t.dataset.nav)); draw(); return; }
        if (t.dataset.view) { view = t.dataset.view; draw(); return; }
        if (t.dataset.day) { cfg.open(t.dataset.day, cfg.byDay().get(t.dataset.day)); return; }
        if (t.dataset.act === 'new') {
            const firstEmpty = monthDays(month).find(d => d >= today && !cfg.byDay().get(d)) || today;
            cfg.open(firstEmpty, cfg.byDay().get(firstEmpty));
            return;
        }
        if (t.dataset.act === 'next-empty') { cfg.open(t.dataset.day, cfg.byDay().get(t.dataset.day)); return; }
        if (t.dataset.act) cfg.onExtra?.(t.dataset.act, month, t);
    });
    draw();
    return { redraw: draw };
}

function dayPicker(id, value) {
    return `<input type="date" id="${id}" value="${esc(value)}" required>`;
}

// ==================== DEVOTIONALS ====================
export let devotionals = [];
let unsubDevotionals = null;
let devPlanner = null;

function devDay(d) {
    if (d.day && Number.isFinite(dayStart(d.day))) return d.day;
    const t = Date.parse(d.date);
    return Number.isFinite(t) ? dayKey(t) : null;
}
function devByDay() {
    const map = new Map();
    for (const d of devotionals) {
        const k = devDay(d);
        if (!k) continue;
        const cur = map.get(k);
        if (!cur || String(d.updatedAt || '') > String(cur.updatedAt || '')) map.set(k, d);
    }
    return map;
}

export function startDevotionals() {
    unsubDevotionals?.();
    unsubDevotionals = onSnapshot(collection(ctx.db, 'devotionals'), snap => {
        devotionals = snap.docs.map(d => ({ id: d.id, ...d.data() }));
        migrateLegacy('devotionals', devotionals, d => Date.parse(d.date));
        if (ctx.activeTab() === 'devotionals') devPlanner?.redraw();
        ctx.onChange?.('devotionals');
    }, err => console.error('Devotionals listener error:', err));
}

const DEV_CSV_COLUMNS = ['date', 'title', 'verse', 'reference', 'message', 'prayer'];

export function renderDevotionalsPage(container) {
    devPlanner = renderPlanner(container, {
        kind: 'devotionals',
        noun: 'devotional',
        byDay: devByDay,
        describe: (d, long) => long ? [d.title, d.verseRef, (d.message || '').slice(0, 90)].filter(Boolean).join(' · ') : (d.title || d.verseRef || 'Devotional'),
        open: (day, item) => openDevotionalEditor(day, item),
        extraButtons: `
            <button type="button" class="btn-outline" data-act="import" title="Columns: date, title, verse, reference, message, prayer"><i class="fas fa-file-import"></i> Import CSV</button>
            <button type="button" class="btn-mini" data-act="template" title="Download an example CSV file"><i class="fas fa-download"></i> CSV template</button>
            <input type="file" accept=".csv,text/csv" id="devCsv" hidden>`,
        onExtra: act => {
            if (act === 'import') document.getElementById('devCsv').click();
            if (act === 'template') downloadDevTemplate();
        }
    });
    container.querySelector('#devCsv').addEventListener('change', e => {
        const file = e.target.files[0];
        e.target.value = '';
        if (file) importDevotionalsCsv(file);
    });
}

function openDevotionalEditor(day, d = null, { fromNext = false } = {}) {
    const status = d ? contentStatus(d) : 'scheduled';
    const { modal, form, close } = openModal({
        title: d ? 'Edit devotional' : 'New devotional',
        icon: 'fa-bible',
        wide: true,
        body: `
            <div class="form-grid-2">
                <div class="form-group"><label for="devDate">Date *</label>${dayPicker('devDate', day)}
                    <small class="field-help" id="devDateHelp"></small></div>
                <div class="form-group"><label for="devTitle">Title</label><input type="text" id="devTitle" maxlength="120" placeholder="e.g. Peace that guards the heart" value="${esc(d?.title || '')}"></div>
            </div>
            <div class="form-group"><label for="devVerse">Bible verse *</label><textarea id="devVerse" rows="2" maxlength="1000" required placeholder="Let the peace of Christ rule in your hearts…">${esc(d?.verse || '')}</textarea></div>
            <div class="form-group"><label for="devRef">Reference *</label><input type="text" id="devRef" maxlength="80" required placeholder="e.g. Colossians 3:15" value="${esc(d?.verseRef || '')}"></div>
            <div class="form-group"><label for="devMessage">Message *</label><textarea id="devMessage" rows="5" maxlength="4000" required placeholder="The main devotional message">${esc(d?.message || '')}</textarea></div>
            <details class="more-paragraphs" ${d?.message2 || d?.message3 ? 'open' : ''}>
                <summary>More paragraphs (optional)</summary>
                <div class="form-group"><label for="devMessage2">Paragraph 2</label><textarea id="devMessage2" rows="3" maxlength="3000">${esc(d?.message2 || '')}</textarea></div>
                <div class="form-group"><label for="devMessage3">Paragraph 3</label><textarea id="devMessage3" rows="3" maxlength="3000">${esc(d?.message3 || '')}</textarea></div>
            </details>
            <div class="form-group"><label for="devPrayer">Prayer *</label><textarea id="devPrayer" rows="3" maxlength="2000" required placeholder="Lord, …">${esc(d?.prayer || '')}</textarea></div>
            <label class="inline-check"><input type="checkbox" id="devPublish" ${status !== 'draft' ? 'checked' : ''}> Publish automatically on this date (untick to keep as a draft)</label>`,
        footer: `
            ${d ? '<button type="button" class="btn-outline danger" id="devDelete"><i class="fas fa-trash"></i> Delete</button><span class="footer-spacer"></span>' : '<span class="footer-spacer"></span>'}
            <button type="button" class="btn-secondary" data-close>Cancel</button>
            <button type="submit" class="btn-outline" id="devSave" data-next="0"><i class="fas fa-save"></i> Save</button>
            <button type="submit" class="btn-gold" id="devSaveNext" data-next="1"><i class="fas fa-forward"></i> Save &amp; next day</button>`
    });
    const $ = id => modal.querySelector(`#${id}`);
    const help = () => {
        const k = $('devDate').value;
        const other = devByDay().get(k);
        const today = dayKey();
        $('devDateHelp').textContent = !k ? '' : other && other.id !== d?.id ? '⚠ This day already has a devotional — saving will replace it.'
            : k > today ? `Members will see it on ${fmtDay(k)}.` : k === today ? 'Members see it today.' : 'This date has passed (members see the most recent devotional).';
    };
    $('devDate').addEventListener('input', help);
    help();
    setTimeout(() => (fromNext ? $('devVerse') : $('devTitle')).focus(), 50);
    let next = false;
    $('devSave').addEventListener('click', () => { next = false; });
    $('devSaveNext').addEventListener('click', () => { next = true; });
    $('devDelete')?.addEventListener('click', async () => {
        if (!confirm('Delete this devotional?')) return;
        try { savedToast(await settleWrite(deleteDoc(doc(ctx.db, 'devotionals', d.id))), 'Devotional deleted'); close(); } catch (e) { ctx.showToast(`Error: ${e.message}`, 'error'); }
    });
    form.addEventListener('submit', async e => {
        e.preventDefault();
        const k = $('devDate').value;
        const start = dayStart(k);
        const fields = { verse: $('devVerse').value.trim(), verseRef: $('devRef').value.trim(), message: $('devMessage').value.trim(), prayer: $('devPrayer').value.trim() };
        if (!Number.isFinite(start)) { ctx.showToast('Choose a date', 'warning'); return; }
        const missing = Object.entries({ verse: 'Bible verse', verseRef: 'reference', message: 'message', prayer: 'prayer' }).find(([f]) => !fields[f]);
        if (missing) { ctx.showToast(`Add the ${missing[1]}`, 'warning'); $(({ verse: 'devVerse', verseRef: 'devRef', message: 'devMessage', prayer: 'devPrayer' })[missing[0]]).focus(); return; }
        const publish = $('devPublish').checked;
        const data = {
            ...fields,
            title: $('devTitle').value.trim(),
            message2: $('devMessage2').value.trim(),
            message3: $('devMessage3').value.trim(),
            day: k,
            date: new Date(start).toISOString(),
            publishAt: publish ? Timestamp.fromMillis(start) : null,
            published: publish,
            author: d?.author || authorName(),
            updatedAt: new Date().toISOString()
        };
        const btn = next ? $('devSaveNext') : $('devSave');
        busy(btn, true, 'Saving…');
        try {
            const other = devByDay().get(k);
            const writes = [];
            if (other && other.id !== d?.id) {
                if (!confirm(`${fmtDay(k)} already has a devotional${other.title ? ` ("${other.title}")` : ''}. Replace it?`)) { busy(btn, false); return; }
                writes.push(deleteDoc(doc(ctx.db, 'devotionals', other.id)));
            }
            if (d?.id) writes.push(updateDoc(doc(ctx.db, 'devotionals', d.id), data));
            else writes.push(setDoc(doc(ctx.db, 'devotionals', `day-${k}`), { ...data, createdAt: new Date().toISOString() }));
            const result = await settleWrite(Promise.all(writes));
            savedToast(result, publish ? `📖 Devotional for ${fmtDay(k, { day: 'numeric', month: 'short' })} saved` : '📝 Draft saved');
            close();
            if (next) {
                const nk = addDays(k, 1);
                openDevotionalEditor(nk, devByDay().get(nk), { fromNext: true });
            }
        } catch (err) {
            ctx.showToast(`Error: ${err.message}`, 'error');
            busy(btn, false);
        }
    });
}

/** Minimal RFC 4180 CSV parser (quotes, commas and new lines inside quotes). */
export function parseCsv(text) {
    const rows = [];
    let row = [], cell = '', quoted = false;
    const s = String(text).replace(/^﻿/, '');
    for (let i = 0; i < s.length; i++) {
        const c = s[i];
        if (quoted) {
            if (c === '"') { if (s[i + 1] === '"') { cell += '"'; i++; } else quoted = false; }
            else cell += c;
        } else if (c === '"') quoted = true;
        else if (c === ',') { row.push(cell); cell = ''; }
        else if (c === '\n' || c === '\r') {
            if (c === '\r' && s[i + 1] === '\n') i++;
            row.push(cell); cell = '';
            if (row.some(x => x.trim())) rows.push(row);
            row = [];
        } else cell += c;
    }
    row.push(cell);
    if (row.some(x => x.trim())) rows.push(row);
    return rows;
}

function csvDate(v) {
    const s = String(v || '').trim();
    let m = s.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
    if (m) return `${m[1]}-${m[2].padStart(2, '0')}-${m[3].padStart(2, '0')}`;
    m = s.match(/^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$/); // day/month/year (Ghana)
    if (m) return `${m[3]}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`;
    return '';
}

async function importDevotionalsCsv(file) {
    if (file.size > 2 * 1024 * 1024) { ctx.showToast('That file is too large (max 2 MB)', 'error'); return; }
    const rows = parseCsv(await file.text());
    const header = (rows.shift() || []).map(h => h.trim().toLowerCase());
    const col = name => header.indexOf(name === 'reference' && !header.includes('reference') ? 'ref' : name);
    if (col('date') < 0 || col('verse') < 0) {
        ctx.showToast(`The first row must name the columns: ${DEV_CSV_COLUMNS.join(', ')}`, 'error');
        downloadDevTemplate();
        return;
    }
    const items = [];
    const problems = [];
    rows.forEach((r, i) => {
        const get = n => (col(n) >= 0 ? String(r[col(n)] || '').trim() : '');
        const k = csvDate(get('date'));
        if (!Number.isFinite(dayStart(k))) { problems.push(`row ${i + 2}: date "${get('date')}"`); return; }
        if (!get('verse') || !get('message')) { problems.push(`row ${i + 2}: verse and message are required`); return; }
        items.push({ k, title: get('title').slice(0, 120), verse: get('verse').slice(0, 1000), verseRef: get('reference').slice(0, 80), message: get('message').slice(0, 4000), prayer: get('prayer').slice(0, 2000) });
    });
    if (!items.length) { ctx.showToast(`Nothing to import. ${problems.slice(0, 3).join('; ')}`, 'error'); return; }
    if (items.length > 400) { ctx.showToast('Import at most 400 days at a time', 'error'); return; }
    const existing = devByDay();
    const replacing = items.filter(it => existing.has(it.k)).length;
    if (!confirm(`Import ${items.length} devotional${items.length === 1 ? '' : 's'} (${items[0].k} to ${items[items.length - 1].k})?`
        + `${replacing ? `\n\n${replacing} day${replacing === 1 ? '' : 's'} already have one and will be replaced.` : ''}`
        + `${problems.length ? `\n\n${problems.length} row${problems.length === 1 ? '' : 's'} skipped: ${problems.slice(0, 3).join('; ')}` : ''}`
        + '\n\nEach one is published automatically on its date.')) return;
    try {
        const now = new Date().toISOString();
        let result = 'saved';
        for (let i = 0; i < items.length; i += 200) {
            const batch = writeBatch(ctx.db);
            for (const it of items.slice(i, i + 200)) {
                const old = existing.get(it.k);
                if (old && old.id !== `day-${it.k}`) batch.delete(doc(ctx.db, 'devotionals', old.id));
                const start = dayStart(it.k);
                batch.set(doc(ctx.db, 'devotionals', `day-${it.k}`), {
                    title: it.title, verse: it.verse, verseRef: it.verseRef, message: it.message, message2: '', message3: '', prayer: it.prayer,
                    day: it.k, date: new Date(start).toISOString(), publishAt: Timestamp.fromMillis(start), published: true,
                    author: authorName(), createdAt: now, updatedAt: now
                });
            }
            if (await settleWrite(batch.commit()) === 'queued') result = 'queued';
        }
        savedToast(result, `📖 ${items.length} devotional${items.length === 1 ? '' : 's'} imported`);
    } catch (e) {
        ctx.showToast(`Import failed: ${e.message}`, 'error');
    }
}

function downloadDevTemplate() {
    const today = dayKey();
    const csv = `${DEV_CSV_COLUMNS.join(',')}\n${today},"Peace that guards","Let the peace of Christ rule in your hearts.","Colossians 3:15","As a fellowship we are called to be peacemakers.","Lord, fill our hearts with your peace. Amen."\n`;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    a.download = 'devotionals-template.csv';
    a.click();
}

// ==================== WORD FOR TODAY ====================
export let dailyWords = [];
let unsubWords = null;
let wordPlanner = null;

// Public-domain (World English Bible) verses offered when filling empty days.
export const SUGGESTED_VERSES = [
    ['Let no one despise your youth; but be an example to those who believe, in word, in your way of life, in love, in spirit, in faith, and in purity.', '1 Timothy 4:12'],
    ['Trust in the LORD with all your heart, and don’t lean on your own understanding.', 'Proverbs 3:5'],
    ['I can do all things through Christ, who strengthens me.', 'Philippians 4:13'],
    ['For I know the thoughts that I think toward you, says the LORD, thoughts of peace, and not of evil, to give you hope and a future.', 'Jeremiah 29:11'],
    ['Your word is a lamp to my feet, and a light for my path.', 'Psalm 119:105'],
    ['Let the peace of Christ rule in your hearts, to which also you were called in one body, and be thankful.', 'Colossians 3:15'],
    ['Whatever you do, work heartily, as for the Lord, and not for men.', 'Colossians 3:23'],
    ['Even so, let your light shine before men, that they may see your good works, and glorify your Father who is in heaven.', 'Matthew 5:16'],
    ['Remember also your Creator in the days of your youth.', 'Ecclesiastes 12:1'],
    ['Be strong and courageous. Don’t be afraid, neither be dismayed: for the LORD your God is with you wherever you go.', 'Joshua 1:9'],
    ['Love is patient and is kind; love doesn’t envy. Love doesn’t brag, is not proud.', '1 Corinthians 13:4'],
    ['Behold, how good and how pleasant it is for brothers to live together in unity!', 'Psalm 133:1'],
    ['But those who wait for the LORD will renew their strength. They will mount up with wings like eagles.', 'Isaiah 40:31'],
    ['Do nothing through rivalry or through conceit, but in humility, each counting others better than himself.', 'Philippians 2:3'],
    ['This is the day that the LORD has made. We will rejoice and be glad in it!', 'Psalm 118:24'],
    ['Come to me, all you who labor and are heavily burdened, and I will give you rest.', 'Matthew 11:28'],
    ['The LORD is my shepherd: I shall lack nothing.', 'Psalm 23:1'],
    ['Rejoice in the Lord always! Again I will say, “Rejoice!”', 'Philippians 4:4'],
    ['Therefore if anyone is in Christ, he is a new creation.', '2 Corinthians 5:17'],
    ['Give thanks to the LORD, for he is good, for his loving kindness endures forever.', 'Psalm 136:1'],
    ['Seek first God’s Kingdom and his righteousness; and all these things will be given to you as well.', 'Matthew 6:33'],
    ['The joy of the LORD is your strength.', 'Nehemiah 8:10'],
    ['We know that all things work together for good for those who love God.', 'Romans 8:28'],
    ['Be kind to one another, tender hearted, forgiving each other, just as God also in Christ forgave you.', 'Ephesians 4:32'],
    ['Cast all your worries on him, because he cares for you.', '1 Peter 5:7'],
    ['God is our refuge and strength, a very present help in trouble.', 'Psalm 46:1'],
    ['Let us not be weary in doing good, for we will reap in due season, if we don’t give up.', 'Galatians 6:9'],
    ['A new commandment I give to you, that you love one another.', 'John 13:34'],
    ['Delight yourself also in the LORD, and he will give you the desires of your heart.', 'Psalm 37:4'],
    ['In everything give thanks, for this is the will of God in Christ Jesus toward you.', '1 Thessalonians 5:18'],
    ['The grace of the Lord Jesus Christ be with your spirit.', 'Philippians 4:23']
];

function wordsByDay() {
    const map = new Map();
    for (const w of dailyWords) if (Number.isFinite(dayStart(w.id))) map.set(w.id, w);
    return map;
}

export function startDailyWords() {
    unsubWords?.();
    unsubWords = onSnapshot(collection(ctx.db, 'dailyWords'), snap => {
        dailyWords = snap.docs.map(d => ({ id: d.id, ...d.data() }));
        if (ctx.activeTab() === 'words') wordPlanner?.redraw();
    }, err => console.error('Word for today listener error:', err));
}

export function renderWordsPage(container) {
    wordPlanner = renderPlanner(container, {
        kind: 'words',
        noun: 'word',
        byDay: wordsByDay,
        describe: (w, long) => long ? `“${(w.text || '').slice(0, 110)}” — ${w.ref || ''}` : (w.ref || (w.text || '').slice(0, 30)),
        open: (day, item) => openWordEditor(day, item),
        extraButtons: '<button type="button" class="btn-outline" data-act="autofill" title="Fill the empty days of this month with suggested Bible verses"><i class="fas fa-wand-magic-sparkles"></i> Fill empty days</button>',
        onExtra: (act, month) => { if (act === 'autofill') autofillWords(month); }
    });
}

function openWordEditor(day, w = null, { fromNext = false } = {}) {
    const status = w ? contentStatus(w) : 'scheduled';
    const { modal, form, close } = openModal({
        title: w ? 'Edit word for today' : 'New word for today',
        icon: 'fa-quote-left',
        body: `
            <div class="form-group"><label for="wordDate">Date *</label>${dayPicker('wordDate', day)}<small class="field-help" id="wordDateHelp"></small></div>
            <div class="form-group"><label for="wordText">Bible verse or word *</label><textarea id="wordText" rows="4" maxlength="1000" required placeholder="Your word is a lamp to my feet, and a light for my path.">${esc(w?.text || '')}</textarea></div>
            <div class="form-group"><label for="wordRef">Reference</label><input type="text" id="wordRef" maxlength="80" placeholder="e.g. Psalm 119:105" value="${esc(w?.ref || '')}"></div>
            <label class="inline-check"><input type="checkbox" id="wordPublish" ${status !== 'draft' ? 'checked' : ''}> Show it on the website on this date</label>
            <p class="field-help">On days without a word, the website shows a verse from its built-in list.</p>`,
        footer: `
            ${w ? '<button type="button" class="btn-outline danger" id="wordDelete"><i class="fas fa-trash"></i> Delete</button><span class="footer-spacer"></span>' : '<span class="footer-spacer"></span>'}
            <button type="button" class="btn-secondary" data-close>Cancel</button>
            <button type="submit" class="btn-outline" id="wordSave"><i class="fas fa-save"></i> Save</button>
            <button type="submit" class="btn-gold" id="wordSaveNext"><i class="fas fa-forward"></i> Save &amp; next day</button>`
    });
    const $ = id => modal.querySelector(`#${id}`);
    const help = () => {
        const k = $('wordDate').value;
        const other = wordsByDay().get(k);
        $('wordDateHelp').textContent = other && other.id !== w?.id ? '⚠ This day already has a word — saving will replace it.' : k > dayKey() ? `Shown on ${fmtDay(k)}.` : '';
    };
    $('wordDate').addEventListener('input', help);
    help();
    setTimeout(() => $('wordText').focus(), 50);
    let next = false;
    $('wordSave').addEventListener('click', () => { next = false; });
    $('wordSaveNext').addEventListener('click', () => { next = true; });
    $('wordDelete')?.addEventListener('click', async () => {
        if (!confirm('Delete this word for today?')) return;
        try { savedToast(await settleWrite(deleteDoc(doc(ctx.db, 'dailyWords', w.id))), 'Deleted'); close(); } catch (e) { ctx.showToast(`Error: ${e.message}`, 'error'); }
    });
    form.addEventListener('submit', async e => {
        e.preventDefault();
        const k = $('wordDate').value;
        const start = dayStart(k);
        const text = $('wordText').value.trim();
        if (!Number.isFinite(start)) { ctx.showToast('Choose a date', 'warning'); return; }
        if (!text) { ctx.showToast('Write the verse or word', 'warning'); $('wordText').focus(); return; }
        const publish = $('wordPublish').checked;
        const btn = next ? $('wordSaveNext') : $('wordSave');
        busy(btn, true, 'Saving…');
        try {
            const writes = [setDoc(doc(ctx.db, 'dailyWords', k), {
                text, ref: $('wordRef').value.trim(), day: k,
                publishAt: publish ? Timestamp.fromMillis(start) : null,
                author: w?.author || authorName(), createdAt: w?.createdAt || new Date().toISOString(), updatedAt: new Date().toISOString()
            })];
            if (w && w.id !== k) writes.push(deleteDoc(doc(ctx.db, 'dailyWords', w.id)));
            savedToast(await settleWrite(Promise.all(writes)), `✨ Word for ${fmtDay(k, { day: 'numeric', month: 'short' })} saved`);
            close();
            if (next) {
                const nk = addDays(k, 1);
                openWordEditor(nk, wordsByDay().get(nk), { fromNext: true });
            }
        } catch (err) {
            ctx.showToast(`Error: ${err.message}`, 'error');
            busy(btn, false);
        }
    });
}

async function autofillWords(month) {
    const today = dayKey();
    const byDay = wordsByDay();
    const empty = monthDays(month).filter(d => d >= today && !byDay.has(d));
    if (!empty.length) { ctx.showToast('Every remaining day of this month already has a word', 'info'); return; }
    if (!confirm(`Fill ${empty.length} empty day${empty.length === 1 ? '' : 's'} with suggested Bible verses? You can edit or delete any of them afterwards.`)) return;
    try {
        const batch = writeBatch(ctx.db);
        const now = new Date().toISOString();
        for (const d of empty) {
            const [text, ref] = SUGGESTED_VERSES[Math.floor(dayStart(d) / 86400000) % SUGGESTED_VERSES.length];
            batch.set(doc(ctx.db, 'dailyWords', d), { text, ref: `${ref} (WEB)`, day: d, publishAt: Timestamp.fromMillis(dayStart(d)), author: authorName(), createdAt: now, updatedAt: now });
        }
        savedToast(await settleWrite(batch.commit()), `✨ ${empty.length} day${empty.length === 1 ? '' : 's'} filled`);
    } catch (e) {
        ctx.showToast(`Error: ${e.message}`, 'error');
    }
}
