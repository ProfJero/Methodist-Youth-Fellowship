document.body.classList.add('loading');

// Firebase Imports
import { initializeApp } from "https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js";
import { getFirestore, collection, addDoc, getDocs, query, where, orderBy, deleteDoc, doc, updateDoc, getDoc, setDoc, onSnapshot, writeBatch, limit, deleteField, connectFirestoreEmulator } from "https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js";
import { getAuth, signInWithEmailAndPassword, signOut, onAuthStateChanged, updatePassword, sendPasswordResetEmail, connectAuthEmulator } from "https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js";
import { hashPin } from "./js/pin.js";
import { smsPages, unknownPlaceholders, renderSms, SMS_FIELDS, MAX_SMS_LENGTH, MAX_TEMPLATE_LENGTH, validateTemplate } from "./js/sms.js";

// Firebase Config
const firebaseConfig = {
    apiKey: "AIzaSyBg1zkYh-9n2-xRVUqDxSBigYct6NJNbIM",
    authDomain: "methodist-youth-fellowship.firebaseapp.com",
    projectId: "methodist-youth-fellowship",
    storageBucket: "methodist-youth-fellowship.firebasestorage.app",
    messagingSenderId: "229227093608",
    appId: "1:229227093608:web:353cef3049184ad295a5dd"
};

const app = initializeApp(firebaseConfig);
const db = getFirestore(app);
const auth = getAuth(app);

// Automated tests point the portal at the local Firebase emulators (never set in production).
if (window.__MYF_EMULATORS__) {
    const [h, p] = window.__MYF_EMULATORS__.firestore.split(':');
    connectFirestoreEmulator(db, h, Number(p));
    connectAuthEmulator(auth, window.__MYF_EMULATORS__.auth, { disableWarnings: true });
}

// Global State
let currentUser = null;
let currentUserData = null;
let membersList = [];
let branchesList = [];
let adminsList = [];
let activeTab = 'members';
let notifications = [];
let unsubscribeMembers = null;
let unsubscribeNotifications = null;
let announcements = [];
let devotionals = [];
let unsubscribeAnnouncements = null;
let unsubscribeDevotionals = null;
let pinResetRequests = [];
let unsubscribePinResetRequests = null;

// Custom Fields
let customFields = [];

const BOOTSTRAP_SUPER_ADMIN = 'admin@methodist.com';
let legacyPinMigrationStarted = false;

// Filters
let searchQuery = '';
let filterType = 'all';
let filterBranch = 'all';
let filterPayment = 'all';
let filterApproval = 'all';
let sortBy = 'name';
let sortOrder = 'asc';
let currentPage = 1;
let itemsPerPage = 10;

// Pending approvals selection
let selectedPendingMembers = new Set();

// ==================== HELPER FUNCTIONS ====================
const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"'`]/g, c => HTML_ESCAPES[c]);
}

// ==================== MEDIA (CLOUDINARY) ====================
function resizeImageFile(file, max = 1600) {
    return new Promise((resolve, reject) => {
        if (!file.type.startsWith('image/')) { reject(new Error('Please choose an image file')); return; }
        if (file.size > 20 * 1024 * 1024) { reject(new Error('Image is too large (max 20 MB)')); return; }
        const img = new Image();
        const url = URL.createObjectURL(file);
        img.onload = () => {
            const scale = Math.min(1, max / Math.max(img.width, img.height));
            const canvas = document.createElement('canvas');
            canvas.width = Math.round(img.width * scale);
            canvas.height = Math.round(img.height * scale);
            canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
            URL.revokeObjectURL(url);
            canvas.toBlob(b => b ? resolve(b) : reject(new Error('Could not read image')), 'image/jpeg', 0.85);
        };
        img.onerror = () => { URL.revokeObjectURL(url); resolve(file); };
        img.src = url;
    });
}

/** Uploads an image to Cloudinary using a signature from /api/cloudinary/sign. Returns the https URL. */
async function uploadToCloudinary(file, purpose = 'general', memberId = undefined) {
    const blob = await resizeImageFile(file);
    const idToken = await auth.currentUser.getIdToken();
    const sigRes = await fetch('/api/cloudinary/sign', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${idToken}` },
        body: JSON.stringify({ purpose, memberId })
    });
    const sig = await sigRes.json().catch(() => ({}));
    if (!sigRes.ok) throw new Error(sig.error || 'Media uploads are not configured on the server yet.');
    const form = new FormData();
    form.append('file', blob, 'upload.jpg');
    form.append('api_key', sig.apiKey);
    form.append('signature', sig.signature);
    Object.entries(sig.params).forEach(([k, v]) => form.append(k, v));
    const res = await fetch(sig.uploadUrl, { method: 'POST', body: form });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.secure_url) throw new Error(data.error?.message || 'Image upload failed');
    return data.secure_url;
}

// ==================== PIN SECURITY ====================
// PINs are never stored in plain text. The PBKDF2 hash lives in memberSecrets/{memberId},
// which no browser can read (see firestore.rules). The member API verifies it at login.
function generatePin() {
    const weak = new Set(['1234', '4321', '0123', '9876', '1212', '2580']);
    while (true) {
        const n = crypto.getRandomValues(new Uint32Array(1))[0] % 10000;
        const pin = String(n).padStart(4, '0');
        if (!/^(\d)\1{3}$/.test(pin) && !weak.has(pin)) return pin;
    }
}

async function setMemberPin(memberId, pin, extraMemberFields = {}) {
    const pinHash = await hashPin(pin);
    const now = new Date().toISOString();
    const batch = writeBatch(db);
    batch.set(doc(db, "memberSecrets", memberId), { pinHash, updatedAt: now, updatedBy: currentUser?.email || 'admin' });
    batch.update(doc(db, "members", memberId), { pin: deleteField(), pinResetAt: now, pinResetBy: currentUser?.email || 'Admin', ...extraMemberFields });
    await batch.commit();
}

/** One-time migration: move any plain-text PINs left by the old app into hashed memberSecrets. */
async function migrateLegacyPins() {
    if (currentUserData?.role !== 'super_admin') return;
    const legacy = membersList.filter(m => typeof m.pin === 'string' && m.pin);
    if (!legacy.length) return;
    let done = 0;
    for (const m of legacy) {
        try {
            const batch = writeBatch(db);
            if (/^\d{4}$/.test(m.pin)) {
                batch.set(doc(db, "memberSecrets", m.id), { pinHash: await hashPin(m.pin), updatedAt: new Date().toISOString(), updatedBy: 'migration' });
            }
            batch.update(doc(db, "members", m.id), { pin: deleteField() });
            await batch.commit();
            done++;
        } catch (e) {
            console.error('PIN migration failed for', m.id, e);
        }
    }
    if (done) showToast(`Secured ${done} member PIN${done === 1 ? '' : 's'} (moved to encrypted storage).`, 'info');
}

function csvCell(value) {
    let v = String(value ?? '');
    // Prevent spreadsheet formula injection when the export is opened in Excel/Sheets.
    if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
    return `"${v.replace(/"/g, '""')}"`;
}

function showToast(message, type = 'success') {
    const existingToast = document.querySelector('.toast');
    if (existingToast) existingToast.remove();
    
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    const iconMap = {
        success: 'fa-check-circle',
        error: 'fa-exclamation-circle',
        warning: 'fa-exclamation-triangle',
        info: 'fa-info-circle'
    };
    toast.innerHTML = `<i class="fas ${iconMap[type] || iconMap.success}"></i><span>${escapeHtml(message)}</span>`;
    document.body.appendChild(toast);
    setTimeout(() => toast.remove(), 3000);
}

const TAB_KEY = 'myfAdminTab';
function rememberTab(tab) {
    try { localStorage.setItem(TAB_KEY, tab); } catch { /* storage unavailable */ }
}
/** Re-opens the tab the admin was on before refreshing (if they may see it). */
function restoreTab() {
    let tab = null;
    try { tab = localStorage.getItem(TAB_KEY); } catch { /* storage unavailable */ }
    const superOnly = ['branches', 'admins'];
    const el = tab && document.querySelector(`.nav-item[data-tab="${CSS.escape(tab)}"]`);
    if (!el || (superOnly.includes(tab) && currentUserData?.role !== 'super_admin')) return;
    activeTab = tab;
    document.querySelectorAll('.nav-item').forEach(item => item.classList.toggle('active', item === el));
    const span = el.querySelector('span');
    document.getElementById('pageTitle').innerHTML = span ? span.innerHTML : 'Dashboard';
}
function endBoot() {
    document.documentElement.classList.remove('booting');
}

function showDashboard() {
    endBoot();
    const loginContainer = document.getElementById('loginContainer');
    const dashboardContainer = document.getElementById('dashboardContainer');
    if (loginContainer) loginContainer.style.display = 'none';
    if (dashboardContainer) dashboardContainer.style.display = 'block';
    document.body.classList.add('loaded');
}

function hideDashboard() {
    endBoot();
    const loginContainer = document.getElementById('loginContainer');
    const dashboardContainer = document.getElementById('dashboardContainer');
    if (loginContainer) loginContainer.style.display = 'flex';
    if (dashboardContainer) dashboardContainer.style.display = 'none';
}

function updatePendingBadge() {
    const pendingCount = membersList.filter(m => m.approvalStatus === 'pending').length;
    const badge = document.getElementById('pendingBadge');
    if (badge) {
        badge.textContent = pendingCount;
        badge.style.display = pendingCount > 0 ? 'inline-block' : 'none';
    }
}

// ==================== SAFE LOAD FUNCTIONS ====================
async function safeLoadMembers() {
    try {
        const membersRef = collection(db, "members");
        const q = query(membersRef, orderBy("createdAt", "desc"));
        const snapshot = await getDocs(q);
        membersList = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
        updatePendingBadge();
        if (activeTab === 'members') renderMembersPage();
        else if (activeTab === 'dashboard') renderDashboardPage();
        else if (activeTab === 'pending') renderPendingApprovalsPage();
        return true;
    } catch (error) {
        console.error("Error loading members:", error);
        membersList = [];
        if (activeTab === 'members') renderMembersPage();
        return false;
    }
}

async function safeLoadPinResetRequests() {
    try {
        const requestsRef = collection(db, "pinResetRequests");
        const q = query(requestsRef, orderBy("createdAt", "desc"));
        const snapshot = await getDocs(q);
        pinResetRequests = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
        updatePinResetBadge();
        if (activeTab === 'pinresetrequests') renderPinResetRequestsPage();
        return true;
    } catch (error) {
        console.error("Error loading PIN reset requests:", error);
        pinResetRequests = [];
        return false;
    }
}

async function safeLoadNotifications() {
    try {
        const notificationsRef = collection(db, "notifications");
        const q = query(notificationsRef, orderBy("createdAt", "desc"), limit(50));
        const snapshot = await getDocs(q);
        notifications = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
        updateNotificationBadge();
        return true;
    } catch (error) {
        console.error("Error loading notifications:", error);
        notifications = [];
        return false;
    }
}

// ==================== LOAD CUSTOM FIELDS ====================
async function loadCustomFields() {
    try {
        const settingsRef = doc(db, "settings", "customFields");
        const settingsDoc = await getDoc(settingsRef);
        
        if (settingsDoc.exists()) {
            customFields = settingsDoc.data().fields || [];
            customFields = customFields.map(field => ({
                ...field,
                key: field.key ? field.key.replace(/[~*/[\]/]/g, '_') : field.label.toLowerCase().replace(/[^a-z0-9]/g, '_')
            }));
        } else {
            customFields = [
                { label: "Home District", key: "home_district", type: "text" },
                { label: "Birthday", key: "birthday", type: "date" },
                { label: "Skills and Talents", key: "skills_talents", type: "text" }
            ];
            await saveCustomFieldsToFirestore();
        }
    } catch (error) {
        console.error("Error loading custom fields:", error);
        const saved = localStorage.getItem('mcg_custom_fields');
        if (saved) customFields = JSON.parse(saved);
    }
}

async function saveCustomFieldsToFirestore() {
    try {
        const settingsRef = doc(db, "settings", "customFields");
        await setDoc(settingsRef, { fields: customFields, updatedAt: new Date().toISOString() });
        localStorage.setItem('mcg_custom_fields', JSON.stringify(customFields));
        return true;
    } catch (error) {
        console.error("Error saving custom fields:", error);
        return false;
    }
}

// ==================== LOAD BRANCHES ====================
async function loadBranches() {
    try {
        const snap = await getDocs(collection(db, "branches"));
        branchesList = snap.docs.map(d => ({ id: d.id, ...d.data() }));
        return true;
    } catch (error) {
        console.error("Error loading branches:", error);
        branchesList = [];
        return false;
    }
}

// ==================== LOAD ADMINS ====================
async function loadAdmins() {
    if (currentUserData?.role !== 'super_admin') return;
    try {
        const usersSnapshot = await getDocs(collection(db, "users"));
        const admins = [];
        usersSnapshot.forEach(doc => {
            const data = doc.data();
            if (['branch_admin', 'super_admin'].includes(data.role)) {
                admins.push({ id: doc.id, ...data });
            }
        });
        adminsList = admins;
    } catch (error) {
        console.error("Error loading admins:", error);
        adminsList = [];
    }
}

// ==================== NOTIFICATIONS ====================
function setupNotificationsListener() {
    if (unsubscribeNotifications) unsubscribeNotifications();
    
    try {
        const notificationsRef = collection(db, "notifications");
        const q = query(notificationsRef, orderBy("createdAt", "desc"), limit(50));
        
        unsubscribeNotifications = onSnapshot(q, (snapshot) => {
            notifications = [];
            snapshot.forEach(doc => {
                notifications.push({ id: doc.id, ...doc.data() });
            });
            updateNotificationBadge();
            if (document.getElementById('notificationPanel')?.classList.contains('open')) {
                renderNotificationPanel();
            }
        }, (error) => {
            console.error("Notifications listener error:", error);
            safeLoadNotifications();
        });
    } catch (error) {
        console.error("Failed to setup notifications:", error);
        safeLoadNotifications();
    }
}

async function addApprovalNotification(member, status, reason = '') {
    try {
        const notification = {
            title: status === 'approved' ? "Member Approved" : "Member Rejected",
            message: status === 'approved' 
                ? `${member.fullName} has been approved as a member.` 
                : `${member.fullName}'s registration was rejected.${reason ? ` Reason: ${reason}` : ''}`,
            memberId: member.id,
            type: 'approval',
            read: false,
            createdAt: new Date().toISOString()
        };
        await addDoc(collection(db, "notifications"), notification);
    } catch (error) {
        console.error("Failed to add approval notification:", error);
    }
}

function updateNotificationBadge() {
    const unreadCount = notifications.filter(n => !n.read).length;
    const pendingRequests = pinResetRequests ? pinResetRequests.filter(r => r.status === 'pending').length : 0;
    const totalPending = unreadCount + pendingRequests;
    
    const badge = document.getElementById('notificationBadge');
    if (badge) {
        if (totalPending > 0) {
            badge.textContent = totalPending > 99 ? '99+' : totalPending;
            badge.classList.remove('hidden');
        } else {
            badge.classList.add('hidden');
        }
    }
}

function renderNotificationPanel() {
    const listContainer = document.getElementById('notificationList');
    if (!listContainer) return;
    
    if (notifications.length === 0) {
        listContainer.innerHTML = '<div class="notification-empty">No notifications</div>';
        return;
    }
    
    listContainer.innerHTML = notifications.map(notif => `
        <div class="notification-item ${!notif.read ? 'unread' : ''}" data-id="${notif.id}" data-member-id="${notif.memberId}">
            <div class="notification-icon">
                <i class="fas ${notif.type === 'approval' ? 'fa-user-check' : 'fa-user-plus'}"></i>
            </div>
            <div class="notification-content">
                <div class="notification-title">${escapeHtml(notif.title)}</div>
                <div class="notification-message">${escapeHtml(notif.message)}</div>
                <div class="notification-time">${new Date(notif.createdAt).toLocaleString()}</div>
            </div>
        </div>
    `).join('');
    
    document.querySelectorAll('.notification-item').forEach(item => {
        item.addEventListener('click', async () => {
            const notifId = item.dataset.id;
            const memberId = item.dataset.memberId;
            
            try {
                await updateDoc(doc(db, "notifications", notifId), { read: true });
            } catch (error) {
                console.error("Failed to mark notification as read:", error);
            }
            
            document.getElementById('notificationPanel').classList.remove('open');
            if (memberId) {
                activeTab = 'members';
                document.querySelectorAll('.nav-item').forEach(nav => nav.classList.remove('active'));
                document.querySelector('.nav-item[data-tab="members"]').classList.add('active');
                document.getElementById('pageTitle').innerHTML = 'Members Management';
                renderMembersPage();
                
                setTimeout(() => {
                    const memberRow = document.querySelector(`.member-row[data-id="${memberId}"]`);
                    if (memberRow) {
                        memberRow.scrollIntoView({ behavior: 'smooth', block: 'center' });
                        memberRow.style.backgroundColor = 'rgba(224, 165, 38, 0.2)';
                        setTimeout(() => { memberRow.style.backgroundColor = ''; }, 2000);
                    }
                }, 100);
            }
        });
    });
}

// ==================== ANNOUNCEMENTS MANAGEMENT ====================
function setupAnnouncementsListener() {
    if (unsubscribeAnnouncements) unsubscribeAnnouncements();
    
    try {
        const announcementsRef = collection(db, "announcements");
        const q = query(announcementsRef, orderBy("createdAt", "desc"));
        
        unsubscribeAnnouncements = onSnapshot(q, (snapshot) => {
            announcements = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
            if (activeTab === 'announcements') {
                renderAnnouncementsPage();
            }
        }, (error) => {
            console.error("Announcements listener error:", error);
            loadAnnouncementsOnce();
        });
    } catch (error) {
        console.error("Failed to setup announcements listener:", error);
        loadAnnouncementsOnce();
    }
}

async function loadAnnouncementsOnce() {
    try {
        const announcementsRef = collection(db, "announcements");
        const q = query(announcementsRef, orderBy("createdAt", "desc"));
        const snapshot = await getDocs(q);
        announcements = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
        if (activeTab === 'announcements') {
            renderAnnouncementsPage();
        }
    } catch (error) {
        console.error("Error loading announcements:", error);
        announcements = [];
    }
}

function renderAnnouncementsPage() {
    const container = document.getElementById('tabContent');
    if (!container) return;
    
    container.innerHTML = `
        <div class="action-bar">
            <button id="addAnnouncementBtn" class="btn-gold"><i class="fas fa-plus"></i> New Announcement</button>
        </div>
        <div class="table-container">
            <div class="table-responsive">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Title</th>
                            <th>Message</th>
                            <th>Status</th>
                            <th>Date</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${announcements.length === 0 ? `
                            <tr><td colspan="5"><div class="empty-state"><i class="fas fa-bullhorn"></i><p>No announcements yet. Create your first announcement!</p></div></td></tr>
                        ` : ''}
                        ${announcements.map(a => `
                            <tr>
                                <td><strong>${escapeHtml(a.title || 'Untitled')}</strong></td>
                                <td>${escapeHtml((a.message || a.content || '').substring(0, 100))}${(a.message || a.content || '').length > 100 ? '...' : ''}</td>
                                <td>${a.urgent ? '<span class="status-badge status-pending" style="background:#ffebee;color:#c62828;">URGENT</span>' : '<span class="status-badge status-regular">Normal</span>'}</td>
                                <td>${a.createdAt ? new Date(a.createdAt).toLocaleDateString() : '—'}</td>
                                <td class="action-buttons-cell">
                                    <button class="action-btn edit-announcement" data-id="${a.id}" title="Edit"><i class="fas fa-edit"></i></button>
                                    <button class="action-btn delete-announcement" data-id="${a.id}" title="Delete"><i class="fas fa-trash"></i></button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
    
    document.getElementById('addAnnouncementBtn')?.addEventListener('click', () => openAnnouncementModal());
    document.querySelectorAll('.edit-announcement').forEach(btn => {
        btn.addEventListener('click', () => {
            const announcement = announcements.find(a => a.id === btn.dataset.id);
            if (announcement) openAnnouncementModal(announcement);
        });
    });
    document.querySelectorAll('.delete-announcement').forEach(btn => {
        btn.addEventListener('click', async () => {
            if (confirm("Delete this announcement?")) {
                try {
                    await deleteDoc(doc(db, "announcements", btn.dataset.id));
                    showToast("Announcement deleted successfully");
                } catch (error) {
                    showToast("Error deleting announcement: " + error.message, 'error');
                }
            }
        });
    });
}

function openAnnouncementModal(announcement = null) {
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container">
            <div class="modal-header">
                <h3><i class="fas ${announcement ? 'fa-edit' : 'fa-bullhorn'}"></i> ${announcement ? 'Edit Announcement' : 'Create New Announcement'}</h3>
                <button class="modal-close">&times;</button>
            </div>
            <form id="announcementForm">
                <div class="modal-body">
                    <input type="hidden" id="announcementId" value="${announcement?.id || ''}">
                    
                    <div class="form-group">
                        <label><i class="fas fa-heading"></i> Title *</label>
                        <input type="text" id="announcementTitle" value="${escapeHtml(announcement?.title || '')}" required placeholder="Enter announcement title">
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-align-left"></i> Message *</label>
                        <textarea id="announcementMessage" rows="5" required placeholder="Write your announcement message here...">${escapeHtml(announcement?.message || announcement?.content || '')}</textarea>
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-image"></i> Image (optional)</label>
                        <div id="announcementImagePreview">${announcement?.imageUrl && /^https:\/\/res\.cloudinary\.com\//.test(announcement.imageUrl) ? `<img src="${escapeHtml(announcement.imageUrl)}" alt="" style="max-width:100%;max-height:180px;border-radius:10px;margin-bottom:.5rem">` : ''}</div>
                        <input type="file" id="announcementImage" accept="image/*">
                        ${announcement?.imageUrl ? '<label style="display:flex;gap:.4rem;align-items:center;margin-top:.4rem;font-weight:400"><input type="checkbox" id="announcementRemoveImage"> Remove current image</label>' : ''}
                        <small style="color:#6f6c8a">Stored on Cloudinary. Large photos are resized automatically.</small>
                    </div>
                    
                    <div class="checkbox-group">
                        <input type="checkbox" id="announcementUrgent" ${announcement?.urgent ? 'checked' : ''}>
                        <label><i class="fas fa-exclamation-triangle"></i> Mark as URGENT</label>
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-user-edit"></i> Author</label>
                        <input type="text" id="announcementAuthor" value="${escapeHtml(announcement?.author || currentUserData?.name || currentUserData?.fullName || currentUserData?.email || 'Admin')}" placeholder="Author name">
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary modal-close-btn">Cancel</button>
                    <button type="submit" class="btn-gold"><i class="fas fa-save"></i> ${announcement ? 'Update' : 'Publish'}</button>
                </div>
            </form>
        </div>
    `;
    document.body.appendChild(modal);
    
    document.getElementById('announcementForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = e.target.querySelector('[type="submit"]');
        const originalText = submitBtn.innerHTML;
        submitBtn.innerHTML = '<i class="fas fa-spinner fa-pulse"></i> Saving...';
        submitBtn.disabled = true;
        
        const id = document.getElementById('announcementId').value;
        const data = {
            title: document.getElementById('announcementTitle').value.trim(),
            message: document.getElementById('announcementMessage').value.trim(),
            content: document.getElementById('announcementMessage').value.trim(),
            urgent: document.getElementById('announcementUrgent').checked,
            author: document.getElementById('announcementAuthor').value.trim() || currentUserData?.name || currentUserData?.fullName || currentUserData?.email || 'Admin',
            updatedAt: new Date().toISOString()
        };
        
        try {
            const imageFile = document.getElementById('announcementImage')?.files?.[0];
            if (imageFile) {
                submitBtn.innerHTML = '<i class="fas fa-spinner fa-pulse"></i> Uploading image...';
                data.imageUrl = await uploadToCloudinary(imageFile, 'announcements');
            } else if (document.getElementById('announcementRemoveImage')?.checked) {
                data.imageUrl = '';
            }
            if (!id) {
                data.createdAt = new Date().toISOString();
                await addDoc(collection(db, "announcements"), data);
                showToast("📢 Announcement published successfully!", 'success');
            } else {
                await updateDoc(doc(db, "announcements", id), data);
                showToast("📝 Announcement updated successfully!", 'success');
            }
            modal.remove();
        } catch (error) {
            showToast("Error: " + error.message, 'error');
            submitBtn.innerHTML = originalText;
            submitBtn.disabled = false;
        }
    });
    
    modal.querySelectorAll('.modal-close, .modal-close-btn').forEach(btn => btn.addEventListener('click', () => modal.remove()));
}

// ==================== DEVOTIONALS MANAGEMENT ====================
function setupDevotionalsListener() {
    if (unsubscribeDevotionals) unsubscribeDevotionals();
    
    try {
        const devotionalsRef = collection(db, "devotionals");
        const q = query(devotionalsRef, orderBy("date", "desc"));
        
        unsubscribeDevotionals = onSnapshot(q, (snapshot) => {
            devotionals = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
            if (activeTab === 'devotionals') {
                renderDevotionalsPage();
            }
        }, (error) => {
            console.error("Devotionals listener error:", error);
            loadDevotionalsOnce();
        });
    } catch (error) {
        console.error("Failed to setup devotionals listener:", error);
        loadDevotionalsOnce();
    }
}

async function loadDevotionalsOnce() {
    try {
        const devotionalsRef = collection(db, "devotionals");
        const q = query(devotionalsRef, orderBy("date", "desc"));
        const snapshot = await getDocs(q);
        devotionals = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
        if (activeTab === 'devotionals') {
            renderDevotionalsPage();
        }
    } catch (error) {
        console.error("Error loading devotionals:", error);
        devotionals = [];
    }
}

function renderDevotionalsPage() {
    const container = document.getElementById('tabContent');
    if (!container) return;
    
    container.innerHTML = `
        <div class="action-bar">
            <button id="addDevotionalBtn" class="btn-gold"><i class="fas fa-plus"></i> New Devotional</button>
        </div>
        <div class="table-container">
            <div class="table-responsive">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Date</th>
                            <th>Verse</th>
                            <th>Reference</th>
                            <th>Status</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${devotionals.length === 0 ? `
                            <tr><td colspan="5"><div class="empty-state"><i class="fas fa-bible"></i><p>No devotionals yet. Create your first devotional!</p></div></td></tr>
                        ` : ''}
                        ${devotionals.map(d => `
                            <tr>
                                <td>${d.date ? new Date(d.date).toLocaleDateString() : '—'}</td>
                                <td><em>${escapeHtml((d.verse || '').substring(0, 60))}${(d.verse || '').length > 60 ? '...' : ''}</em></td>
                                <td><strong>${escapeHtml(d.verseRef || '—')}</strong></td>
                                <td><span class="status-badge status-regular">${d.published !== false ? 'Published' : 'Draft'}</span></td>
                                <td class="action-buttons-cell">
                                    <button class="action-btn edit-devotional" data-id="${d.id}" title="Edit"><i class="fas fa-edit"></i></button>
                                    <button class="action-btn delete-devotional" data-id="${d.id}" title="Delete"><i class="fas fa-trash"></i></button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
    
    document.getElementById('addDevotionalBtn')?.addEventListener('click', () => openDevotionalModal());
    document.querySelectorAll('.edit-devotional').forEach(btn => {
        btn.addEventListener('click', () => {
            const devotional = devotionals.find(d => d.id === btn.dataset.id);
            if (devotional) openDevotionalModal(devotional);
        });
    });
    document.querySelectorAll('.delete-devotional').forEach(btn => {
        btn.addEventListener('click', async () => {
            if (confirm("Delete this devotional?")) {
                try {
                    await deleteDoc(doc(db, "devotionals", btn.dataset.id));
                    showToast("Devotional deleted successfully");
                } catch (error) {
                    showToast("Error deleting devotional: " + error.message, 'error');
                }
            }
        });
    });
}

function openDevotionalModal(devotional = null) {
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container">
            <div class="modal-header">
                <h3><i class="fas ${devotional ? 'fa-edit' : 'fa-bible'}"></i> ${devotional ? 'Edit Devotional' : 'Create New Devotional'}</h3>
                <button class="modal-close">&times;</button>
            </div>
            <form id="devotionalForm">
                <div class="modal-body">
                    <input type="hidden" id="devotionalId" value="${devotional?.id || ''}">
                    
                    <div class="form-group">
                        <label><i class="fas fa-calendar-alt"></i> Date *</label>
                        <input type="date" id="devotionalDate" value="${devotional?.date ? new Date(devotional.date).toISOString().split('T')[0] : new Date().toISOString().split('T')[0]}" required>
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-quote-left"></i> Bible Verse *</label>
                        <textarea id="devotionalVerse" rows="2" required placeholder="Enter the Bible verse">${escapeHtml(devotional?.verse || '')}</textarea>
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-book"></i> Verse Reference *</label>
                        <input type="text" id="devotionalRef" value="${escapeHtml(devotional?.verseRef || '')}" required placeholder="e.g., Colossians 3:15">
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-pen-fancy"></i> Message (Part 1) *</label>
                        <textarea id="devotionalMessage" rows="3" required placeholder="Enter the main devotional message">${escapeHtml(devotional?.message || '')}</textarea>
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-pen-fancy"></i> Message (Part 2) <span style="color:var(--text-light);font-weight:400;font-size:0.7rem;">(optional)</span></label>
                        <textarea id="devotionalMessage2" rows="2" placeholder="Additional message (optional)">${escapeHtml(devotional?.message2 || '')}</textarea>
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-pen-fancy"></i> Message (Part 3) <span style="color:var(--text-light);font-weight:400;font-size:0.7rem;">(optional)</span></label>
                        <textarea id="devotionalMessage3" rows="2" placeholder="Additional message (optional)">${escapeHtml(devotional?.message3 || '')}</textarea>
                    </div>
                    
                    <div class="form-group">
                        <label><i class="fas fa-hands-praying"></i> Prayer *</label>
                        <textarea id="devotionalPrayer" rows="3" required placeholder="Enter a prayer">${escapeHtml(devotional?.prayer || '')}</textarea>
                    </div>
                    
                    <div class="checkbox-group">
                        <input type="checkbox" id="devotionalPublished" ${devotional?.published !== false ? 'checked' : ''}>
                        <label><i class="fas fa-globe"></i> Publish this devotional</label>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary modal-close-btn">Cancel</button>
                    <button type="submit" class="btn-gold"><i class="fas fa-save"></i> ${devotional ? 'Update' : 'Save'}</button>
                </div>
            </form>
        </div>
    `;
    document.body.appendChild(modal);
    
    document.getElementById('devotionalForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = e.target.querySelector('[type="submit"]');
        const originalText = submitBtn.innerHTML;
        submitBtn.innerHTML = '<i class="fas fa-spinner fa-pulse"></i> Saving...';
        submitBtn.disabled = true;
        
        const id = document.getElementById('devotionalId').value;
        const dateValue = document.getElementById('devotionalDate').value;
        const data = {
            date: dateValue ? new Date(dateValue).toISOString() : new Date().toISOString(),
            verse: document.getElementById('devotionalVerse').value.trim(),
            verseRef: document.getElementById('devotionalRef').value.trim(),
            message: document.getElementById('devotionalMessage').value.trim(),
            message2: document.getElementById('devotionalMessage2').value.trim(),
            message3: document.getElementById('devotionalMessage3').value.trim(),
            prayer: document.getElementById('devotionalPrayer').value.trim(),
            published: document.getElementById('devotionalPublished').checked,
            updatedAt: new Date().toISOString()
        };
        
        try {
            if (!id) {
                data.createdAt = new Date().toISOString();
                await addDoc(collection(db, "devotionals"), data);
                showToast("📖 Devotional saved successfully!", 'success');
            } else {
                await updateDoc(doc(db, "devotionals", id), data);
                showToast("📝 Devotional updated successfully!", 'success');
            }
            modal.remove();
        } catch (error) {
            showToast("Error: " + error.message, 'error');
            submitBtn.innerHTML = originalText;
            submitBtn.disabled = false;
        }
    });
    
    modal.querySelectorAll('.modal-close, .modal-close-btn').forEach(btn => btn.addEventListener('click', () => modal.remove()));
}

// ==================== PIN RESET FUNCTION ====================
async function resetMemberPIN(memberId) {
    const member = membersList.find(m => m.id === memberId);
    if (!member) {
        showToast("Member not found", 'error');
        return;
    }
    
    await loadSmsStatus();
    let choice = 'screen';
    if (smsStatus?.configured) {
        choice = await choosePinDelivery(member);
        if (!choice) return;
    } else if (!confirm(
        `Reset PIN for ${member.fullName}?\n\n` +
        `A new random PIN will be generated and shown to you once. ` +
        `Share it with the member privately (e.g. by phone); they can change it in their profile.`
    )) return;
    if (choice === 'sms') {
        try {
            const res = await adminApi('admin/pin-reset-sms', { memberId });
            showToast(`📱 New PIN sent to ${member.fullName} by SMS (${res.phone})`, 'success');
        } catch (error) {
            showToast("PIN not changed: " + error.message, 'error');
        }
        return;
    }
    const newPin = generatePin();
    
    try {
        await setMemberPin(memberId, newPin);
        
        showToast(`✅ PIN for ${member.fullName} has been reset`, 'success');
        showPinModal(member.fullName, newPin);
        renderMembersPage();
        renderDashboardPage();
        if (activeTab === 'pending') renderPendingApprovalsPage();
        
    } catch (error) {
        console.error("Error resetting PIN:", error);
        showToast("Error resetting PIN: " + error.message, 'error');
    }
}

function showPinModal(memberName, newPin) {
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container" style="max-width: 420px;">
            <div class="modal-header" style="background: linear-gradient(135deg, #e65100, #bf360c);">
                <h3><i class="fas fa-key"></i> PIN Reset Successful</h3>
                <button class="modal-close">&times;</button>
            </div>
            <div class="modal-body" style="text-align: center;">
                <div style="margin-bottom: 1.5rem;">
                    <div style="width: 72px; height: 72px; background: rgba(201, 160, 61, 0.15); border-radius: 50%; display: flex; align-items: center; justify-content: center; margin: 0 auto;">
                        <i class="fas fa-check-circle" style="font-size: 2.5rem; color: #2e7d32;"></i>
                    </div>
                </div>
                <p style="color: var(--text-light, #a0a0b8); margin-bottom: 0.5rem;">New PIN for</p>
                <h4 style="color: var(--text, #e0e0e0); margin-bottom: 1rem;">${escapeHtml(memberName)}</h4>
                <div class="pin-display">
                    <span class="pin-number">${newPin}</span>
                </div>
                <p style="font-size: 0.8rem; color: var(--text-light, #a0a0b8); margin-top: 0.75rem;">
                    <i class="fas fa-info-circle"></i> Member can use this PIN to login and change it later
                </p>
                <div class="pin-actions">
                    <button id="copyPinBtn" class="btn-copy">
                        <i class="fas fa-copy"></i> Copy PIN
                    </button>
                    <button id="closePinModalBtn" class="btn-done">
                        <i class="fas fa-check"></i> Done
                    </button>
                </div>
            </div>
        </div>
    `;
    document.body.appendChild(modal);
    
    document.getElementById('copyPinBtn')?.addEventListener('click', () => {
        navigator.clipboard.writeText(newPin).then(() => {
            showToast("📋 PIN copied to clipboard!", 'success');
        }).catch(() => {
            const textArea = document.createElement('textarea');
            textArea.value = newPin;
            document.body.appendChild(textArea);
            textArea.select();
            document.execCommand('copy');
            textArea.remove();
            showToast("📋 PIN copied to clipboard!", 'success');
        });
    });
    
    document.getElementById('closePinModalBtn')?.addEventListener('click', () => modal.remove());
    modal.querySelector('.modal-close')?.addEventListener('click', () => modal.remove());
    modal.addEventListener('click', (e) => {
        if (e.target === modal) modal.remove();
    });
}

// ==================== BULK APPROVAL ====================
async function bulkApproveMembers() {
    const membersToApprove = Array.from(selectedPendingMembers);
    if (membersToApprove.length === 0) {
        showToast("No members selected for approval", 'warning');
        return;
    }
    
    if (!confirm(`Are you sure you want to approve ${membersToApprove.length} member(s)?`)) return;
    
    let successCount = 0;
    let errorCount = 0;
    
    for (const memberId of membersToApprove) {
        const member = membersList.find(m => m.id === memberId);
        if (!member) continue;
        
        try {
            await updateDoc(doc(db, "members", memberId), {
                approvalStatus: 'approved',
                approvedAt: new Date().toISOString(),
                approvedBy: currentUser?.email,
                approvalNote: `Bulk approved by ${currentUser?.email}`
            });
            await addApprovalNotification(member, 'approved', 'Bulk approval');
            successCount++;
        } catch (error) {
            console.error(`Error approving ${member.fullName}:`, error);
            errorCount++;
        }
    }
    
    notifyApprovedBySms(membersToApprove);
    selectedPendingMembers.clear();
    showToast(`✅ Approved ${successCount} member(s) successfully${errorCount > 0 ? ` (${errorCount} failed)` : ''}`, 
              errorCount > 0 ? 'warning' : 'success');
    
    renderMembersPage();
    renderDashboardPage();
    if (activeTab === 'pending') renderPendingApprovalsPage();
    updatePendingBadge();
}

async function bulkRejectMembers() {
    const membersToReject = Array.from(selectedPendingMembers);
    if (membersToReject.length === 0) {
        showToast("No members selected for rejection", 'warning');
        return;
    }
    
    const reason = prompt(`Please provide a reason for rejecting ${membersToReject.length} member(s):`);
    if (!reason || reason.trim() === '') {
        showToast("A reason is required for rejection", 'warning');
        return;
    }
    
    if (!confirm(`Are you sure you want to REJECT ${membersToReject.length} member(s)?`)) return;
    
    let successCount = 0;
    let errorCount = 0;
    
    for (const memberId of membersToReject) {
        const member = membersList.find(m => m.id === memberId);
        if (!member) continue;
        
        try {
            await updateDoc(doc(db, "members", memberId), {
                approvalStatus: 'rejected',
                rejectionReason: reason,
                rejectedAt: new Date().toISOString(),
                rejectedBy: currentUser?.email
            });
            await addApprovalNotification(member, 'rejected', reason);
            successCount++;
        } catch (error) {
            console.error(`Error rejecting ${member.fullName}:`, error);
            errorCount++;
        }
    }
    
    selectedPendingMembers.clear();
    showToast(`❌ Rejected ${successCount} member(s)${errorCount > 0 ? ` (${errorCount} failed)` : ''}`, 
              errorCount > 0 ? 'warning' : 'success');
    
    renderMembersPage();
    renderDashboardPage();
    if (activeTab === 'pending') renderPendingApprovalsPage();
    updatePendingBadge();
}

// ==================== MEMBERS LISTENER ====================
function setupMembersListener() {
    if (unsubscribeMembers) unsubscribeMembers();
    
    if (!currentUserData) {
        console.log("Waiting for user data before setting up members listener");
        return;
    }
    
    try {
        const membersRef = collection(db, "members");
        const q = query(membersRef, orderBy("createdAt", "desc"));
        
        unsubscribeMembers = onSnapshot(q, async (snapshot) => {
            // (Registration notifications are created by the server API.)
            membersList = snapshot.docs.map(d => ({ id: d.id, ...d.data() }));
            updatePendingBadge();
            if (!legacyPinMigrationStarted) {
                legacyPinMigrationStarted = true;
                migrateLegacyPins();
            }
            
            if (activeTab === 'members') renderMembersPage();
            else if (activeTab === 'dashboard') renderDashboardPage();
            else if (activeTab === 'pending') renderPendingApprovalsPage();
        }, (error) => {
            console.error("Members listener error:", error);
            safeLoadMembers();
        });
    } catch (error) {
        console.error("Failed to setup members listener:", error);
        safeLoadMembers();
    }
}

// ==================== PIN RESET REQUESTS MANAGEMENT ====================
function setupPinResetRequestsListener() {
    if (unsubscribePinResetRequests) unsubscribePinResetRequests();
    
    try {
        const requestsRef = collection(db, "pinResetRequests");
        const q = query(requestsRef, orderBy("createdAt", "desc"));
        
        unsubscribePinResetRequests = onSnapshot(q, (snapshot) => {
            pinResetRequests = [];
            snapshot.forEach(doc => {
                pinResetRequests.push({ id: doc.id, ...doc.data() });
            });
            updatePinResetBadge();
            if (activeTab === 'pinresetrequests') {
                renderPinResetRequestsPage();
            }
        }, (error) => {
            console.error("PIN Reset Requests listener error:", error);
            safeLoadPinResetRequests();
        });
    } catch (error) {
        console.error("Failed to setup PIN reset requests listener:", error);
        safeLoadPinResetRequests();
    }
}

function updatePinResetBadge() {
    const pendingRequests = pinResetRequests.filter(r => r.status === 'pending').length;
    const badge = document.getElementById('pinResetBadge');
    if (badge) {
        badge.textContent = pendingRequests;
        badge.style.display = pendingRequests > 0 ? 'inline-block' : 'none';
    }
    updateNotificationBadge();
}

function renderPinResetRequestsPage() {
    const container = document.getElementById('tabContent');
    if (!container) return;
    
    const pendingRequests = pinResetRequests.filter(r => r.status === 'pending');
    const processedRequests = pinResetRequests.filter(r => r.status !== 'pending');
    
    container.innerHTML = `
        <div class="action-bar">
            <h3 style="color: var(--gold);"><i class="fas fa-key"></i> PIN Reset Requests</h3>
            <span style="margin-left: auto; color: var(--text-light); font-size: 0.85rem;">
                ${pendingRequests.length} pending request${pendingRequests.length !== 1 ? 's' : ''}
            </span>
        </div>
        
        ${pendingRequests.length > 0 ? `
            <div class="table-container" style="margin-bottom: 2rem;">
                <div style="padding: 0.75rem 1rem; background: rgba(230, 81, 0, 0.08); border-bottom: 1px solid var(--border);">
                    <h4 style="color: #e65100;"><i class="fas fa-clock"></i> Pending Requests</h4>
                </div>
                <div class="table-responsive">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>Requested By</th>
                                <th>Phone</th>
                                <th>Member Name</th>
                                <th>Date</th>
                                <th>Message</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${pendingRequests.map(req => `
                                <tr class="pin-request-row" data-id="${req.id}">
                                    <td><strong>${escapeHtml(req.requestedBy || req.memberName || '—')}</strong>${req.requestedVia === 'self-service-limit' ? '<br><span class="status-badge status-pending" title="This member has used all their self-service PIN resets">Used 3/3 self-resets</span>' : ''}</td>
                                    <td><a href="tel:${escapeHtml(req.requestedPhone || req.memberPhone)}" class="phone-link">${escapeHtml(req.requestedPhone || req.memberPhone)}</a></td>
                                    <td>${escapeHtml(req.memberName || '—')}</td>
                                    <td>${req.createdAt ? new Date(req.createdAt).toLocaleString() : '—'}</td>
                                    <td>${req.additionalMessage ? escapeHtml(req.additionalMessage.substring(0, 50)) + (req.additionalMessage.length > 50 ? '...' : '') : '—'}</td>
                                    <td class="action-buttons-cell">
                                        <button class="action-btn reset-pin-request" data-id="${req.id}" title="Reset PIN" style="color: #2e7d32;">
                                            <i class="fas fa-key"></i> Reset PIN
                                        </button>
                                        <button class="action-btn reject-request" data-id="${req.id}" title="Reject" style="color: #c62828;">
                                            <i class="fas fa-times"></i> Reject
                                        </button>
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        ` : `
            <div class="empty-state" style="margin-bottom: 2rem;">
                <i class="fas fa-check-circle" style="color: #2e7d32;"></i>
                <h3>No Pending Requests</h3>
                <p>All PIN reset requests have been processed.</p>
            </div>
        `}
        
        ${processedRequests.length > 0 ? `
            <div class="table-container">
                <div style="padding: 0.75rem 1rem; background: rgba(46, 125, 50, 0.05); border-bottom: 1px solid var(--border);">
                    <h4 style="color: #2e7d32;"><i class="fas fa-history"></i> Processed Requests</h4>
                </div>
                <div class="table-responsive">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>Requested By</th>
                                <th>Phone</th>
                                <th>Status</th>
                                <th>Date</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${processedRequests.map(req => `
                                <tr>
                                    <td>${escapeHtml(req.requestedBy || req.memberName || '—')}</td>
                                    <td>${escapeHtml(req.requestedPhone || req.memberPhone)}</td>
                                    <td>
                                        <span class="status-badge ${req.status === 'completed' ? 'status-paid' : 'status-pending'}">
                                            ${req.status === 'completed' ? '✓ Completed' : '✗ Rejected'}
                                        </span>
                                    </td>
                                    <td>${req.updatedAt ? new Date(req.updatedAt).toLocaleString() : '—'}</td>
                                    <td class="action-buttons-cell">
                                        <button class="action-btn view-request" data-id="${req.id}" title="View Details">
                                            <i class="fas fa-eye"></i>
                                        </button>
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        ` : ''}
    `;
    
    document.querySelectorAll('.reset-pin-request').forEach(btn => {
        btn.addEventListener('click', () => processPinResetRequest(btn.dataset.id, 'approve'));
    });
    document.querySelectorAll('.reject-request').forEach(btn => {
        btn.addEventListener('click', () => processPinResetRequest(btn.dataset.id, 'reject'));
    });
    document.querySelectorAll('.view-request').forEach(btn => {
        btn.addEventListener('click', () => showPinResetRequestDetail(btn.dataset.id));
    });
}

async function processPinResetRequest(requestId, action) {
    const request = pinResetRequests.find(r => r.id === requestId);
    if (!request) {
        showToast("Request not found", 'error');
        return;
    }
    
    if (action === 'approve') {
        const confirmReset = confirm(
            `Reset PIN for ${request.memberName}?\n\n` +
            `Requested by: ${request.requestedBy || '—'} (${request.requestedPhone || '—'})\n` +
            `Registered phone: ${request.memberPhone || '—'}\n\n` +
            `Only continue if you have confirmed this is really the member. ` +
            `You'll then choose to text the new PIN to them or see it once yourself.`
        );
        
        if (!confirmReset) return;
        await loadSmsStatus();
        const member = membersList.find(m => m.id === request.memberId) || { fullName: request.memberName, contact: request.memberPhone };
        const choice = smsStatus?.configured ? await choosePinDelivery(member) : 'screen';
        if (!choice) return;
        if (choice === 'sms') {
            try {
                const res = await adminApi('admin/pin-reset-sms', { memberId: request.memberId, requestId });
                showToast(`📱 New PIN sent to ${request.memberName} by SMS (${res.phone})`, 'success');
                renderPinResetRequestsPage();
                updatePinResetBadge();
            } catch (error) {
                showToast("PIN not changed: " + error.message, 'error');
            }
            return;
        }
        const newPin = generatePin();
        
        try {
            await setMemberPin(request.memberId, newPin, { pinResetRequestId: requestId });
            
            await updateDoc(doc(db, "pinResetRequests", requestId), {
                status: 'completed',
                processedBy: currentUser?.email || 'Admin',
                processedAt: new Date().toISOString(),
                updatedAt: new Date().toISOString()
            });
            
            showToast(`✅ PIN for ${request.memberName} has been reset`, 'success');
            showPinModal(request.memberName, newPin);
            renderPinResetRequestsPage();
            updatePinResetBadge();
            
        } catch (error) {
            console.error("Error resetting PIN:", error);
            showToast("Error resetting PIN: " + error.message, 'error');
        }
        
    } else if (action === 'reject') {
        const reason = prompt(`Reject PIN reset request for ${request.memberName}?\n\nPlease provide a reason for rejection:`);
        if (!reason || reason.trim() === '') {
            showToast("A reason is required for rejection", 'warning');
            return;
        }
        
        if (!confirm(`Reject this PIN reset request?`)) return;
        
        try {
            await updateDoc(doc(db, "pinResetRequests", requestId), {
                status: 'rejected',
                rejectionReason: reason,
                processedBy: currentUser?.email || 'Admin',
                processedAt: new Date().toISOString(),
                updatedAt: new Date().toISOString()
            });
            
            await addDoc(collection(db, "notifications"), {
                title: "❌ PIN Reset Rejected",
                message: `Your PIN reset request was rejected. Reason: ${reason}`,
                memberId: request.memberId,
                type: 'pin_reset_rejected',
                read: false,
                createdAt: new Date().toISOString()
            });
            
            showToast(`❌ PIN reset request for ${request.memberName} has been rejected.`, 'warning');
            renderPinResetRequestsPage();
            updatePinResetBadge();
            
        } catch (error) {
            console.error("Error rejecting request:", error);
            showToast("Error rejecting request: " + error.message, 'error');
        }
    }
}

function showPinResetRequestDetail(requestId) {
    const request = pinResetRequests.find(r => r.id === requestId);
    if (!request) return;
    
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container" style="max-width: 550px;">
            <div class="modal-header" style="background: linear-gradient(135deg, #C9A03D, #A8842F); color: white;">
                <h3><i class="fas fa-key"></i> PIN Reset Request Details</h3>
                <button class="modal-close" style="color: white;">&times;</button>
            </div>
            <div class="modal-body">
                <div style="display: grid; gap: 1rem;">
                    <div class="form-group">
                        <label><i class="fas fa-user"></i> Requested By</label>
                        <p><strong>${escapeHtml(request.requestedBy || '—')}</strong></p>
                    </div>
                    <div class="form-group">
                        <label><i class="fas fa-phone"></i> Phone</label>
                        <p><strong>${escapeHtml(request.requestedPhone || request.memberPhone)}</strong></p>
                    </div>
                    <div class="form-group">
                        <label><i class="fas fa-user-tag"></i> Member</label>
                        <p><strong>${escapeHtml(request.memberName || '—')}</strong></p>
                    </div>
                    <div class="form-group">
                        <label><i class="fas fa-calendar"></i> Requested At</label>
                        <p>${request.createdAt ? new Date(request.createdAt).toLocaleString() : '—'}</p>
                    </div>
                    ${request.additionalMessage ? `
                        <div class="form-group">
                            <label><i class="fas fa-comment"></i> Additional Message</label>
                            <p style="background: rgba(255,255,255,0.03); padding: 0.75rem; border-radius: 8px;">${escapeHtml(request.additionalMessage)}</p>
                        </div>
                    ` : ''}
                    <div class="form-group">
                        <label><i class="fas fa-info-circle"></i> Status</label>
                        <p>
                            <span class="status-badge ${request.status === 'pending' ? 'status-pending' : request.status === 'completed' ? 'status-paid' : 'status-rejected'}">
                                ${request.status === 'pending' ? '⏳ Pending' : 
                                  request.status === 'completed' ? '✓ Completed' : '✗ Rejected'}
                            </span>
                        </p>
                    </div>
                    ${false ? `
                        <div class="form-group" style="background: rgba(46, 125, 50, 0.05); padding: 1rem; border-radius: 12px; text-align: center;">
                            <label style="color: #2e7d32;"><i class="fas fa-key"></i> New PIN</label>
                            <p style="font-size: 2rem; font-weight: 700; letter-spacing: 8px; color: #C9A03D; font-family: monospace;">${request.newPin}</p>
                        </div>
                    ` : ''}
                    ${request.status === 'rejected' && request.rejectionReason ? `
                        <div class="form-group">
                            <label><i class="fas fa-exclamation-triangle"></i> Rejection Reason</label>
                            <p style="color: #c62828;">${escapeHtml(request.rejectionReason)}</p>
                        </div>
                    ` : ''}
                    ${request.processedBy ? `
                        <div class="form-group">
                            <label><i class="fas fa-user-cog"></i> Processed By</label>
                            <p>${escapeHtml(request.processedBy)}</p>
                        </div>
                    ` : ''}
                    ${request.processedAt ? `
                        <div class="form-group">
                            <label><i class="fas fa-clock"></i> Processed At</label>
                            <p>${new Date(request.processedAt).toLocaleString()}</p>
                        </div>
                    ` : ''}
                </div>
            </div>
            <div class="modal-footer">
                <button class="btn-secondary modal-close-btn">Close</button>
            </div>
        </div>
    `;
    document.body.appendChild(modal);
    modal.querySelectorAll('.modal-close, .modal-close-btn').forEach(btn => btn.addEventListener('click', () => modal.remove()));
}

// ==================== GET FILTERED MEMBERS ====================
function getFilteredMembers() {
    let filtered = [...membersList];
    
    if (searchQuery) {
        const queryLower = searchQuery.toLowerCase();
        filtered = filtered.filter(m => 
            m.fullName?.toLowerCase().includes(queryLower) ||
            m.contact?.toLowerCase().includes(queryLower) ||
            m.email?.toLowerCase().includes(queryLower)
        );
    }
    
    if (filterType !== 'all') {
        filtered = filtered.filter(m => m.type === filterType);
    }
    
    if (filterApproval !== 'all') {
        filtered = filtered.filter(m => m.approvalStatus === filterApproval);
    }
    
    if (currentUserData?.role === 'super_admin' && filterBranch !== 'all') {
        filtered = filtered.filter(m => m.branchId === filterBranch);
    } else if (currentUserData?.role !== 'super_admin' && currentUserData?.branchId) {
        filtered = filtered.filter(m => m.branchId === currentUserData.branchId);
    }
    
    if (filterPayment !== 'all') {
        filtered = filtered.filter(m => m.paymentStatus === (filterPayment === 'paid'));
    }
    
    filtered.sort((a, b) => {
        let aVal, bVal;
        if (sortBy === 'name') {
            aVal = (a.fullName || '').toLowerCase();
            bVal = (b.fullName || '').toLowerCase();
        } else if (sortBy === 'createdAt') {
            aVal = a.createdAt || '';
            bVal = b.createdAt || '';
        } else {
            aVal = a.type || '';
            bVal = b.type || '';
        }
        
        if (sortOrder === 'asc') {
            return aVal > bVal ? 1 : -1;
        } else {
            return aVal < bVal ? 1 : -1;
        }
    });
    
    return filtered;
}

// ==================== PENDING APPROVALS PAGE ====================
function renderPendingApprovalsPage() {
    const container = document.getElementById('tabContent');
    if (!container) return;
    
    const pendingMembers = membersList.filter(m => m.approvalStatus === 'pending');
    const hasPending = pendingMembers.length > 0;
    
    container.innerHTML = `
        <div class="pending-actions-bar">
            <div class="select-all-checkbox">
                <input type="checkbox" id="selectAllPending" ${selectedPendingMembers.size === pendingMembers.length && pendingMembers.length > 0 ? 'checked' : ''}>
                <label>Select All</label>
            </div>
            <div class="bulk-actions">
                <button id="bulkApproveBtn" class="bulk-approve-btn" ${pendingMembers.length === 0 ? 'disabled' : ''}>
                    <i class="fas fa-check-circle"></i> Bulk Approve (${selectedPendingMembers.size})
                </button>
                <button id="bulkRejectBtn" class="bulk-reject-btn" ${pendingMembers.length === 0 ? 'disabled' : ''}>
                    <i class="fas fa-times-circle"></i> Bulk Reject (${selectedPendingMembers.size})
                </button>
            </div>
        </div>
        <div id="pendingMembersList">
            ${!hasPending ? `
                <div class="pending-empty">
                    <i class="fas fa-check-circle"></i>
                    <h3>No Pending Approvals</h3>
                    <p>All member registrations have been processed.</p>
                </div>
            ` : ''}
            ${pendingMembers.map(member => `
                <div class="pending-card ${selectedPendingMembers.has(member.id) ? 'selected' : ''}" data-id="${member.id}">
                    <div class="pending-info">
                        <input type="checkbox" class="pending-checkbox" data-id="${member.id}" ${selectedPendingMembers.has(member.id) ? 'checked' : ''}>
                        <div class="pending-avatar">
                            <i class="fas fa-user fa-2x"></i>
                        </div>
                        <div class="pending-details">
                            <h4>${escapeHtml(member.fullName)}</h4>
                            <p><i class="fas fa-phone"></i> ${escapeHtml(member.contact)}</p>
                            <p><i class="fas fa-envelope"></i> ${escapeHtml(member.email || 'No email provided')}</p>
                            <p><i class="fas fa-calendar"></i> Registered: ${member.createdAt ? new Date(member.createdAt).toLocaleDateString() : 'Recently'}</p>
                            <p><i class="fas fa-tag"></i> ${member.type === 'regular' ? 'Regular Member' : 'Distant Member'} | Branch: ${escapeHtml(member.branchName || 'Main Church')}</p>
                        </div>
                    </div>
                    <div class="pending-actions">
                        <button class="view-single-btn" data-id="${member.id}" title="View Details">
                            <i class="fas fa-eye"></i> View
                        </button>
                        <button class="approve-single-btn" data-id="${member.id}" title="Approve">
                            <i class="fas fa-check-circle"></i> Approve
                        </button>
                        <button class="reject-single-btn" data-id="${member.id}" title="Reject">
                            <i class="fas fa-times-circle"></i> Reject
                        </button>
                    </div>
                </div>
            `).join('')}
        </div>
    `;
    
    document.querySelectorAll('.pending-checkbox').forEach(checkbox => {
        checkbox.addEventListener('change', (e) => {
            const memberId = checkbox.dataset.id;
            if (checkbox.checked) {
                selectedPendingMembers.add(memberId);
            } else {
                selectedPendingMembers.delete(memberId);
            }
            const card = document.querySelector(`.pending-card[data-id="${memberId}"]`);
            if (card) card.classList.toggle('selected', checkbox.checked);
            
            const count = selectedPendingMembers.size;
            const bulkApproveBtn = document.getElementById('bulkApproveBtn');
            const bulkRejectBtn = document.getElementById('bulkRejectBtn');
            if (bulkApproveBtn) bulkApproveBtn.innerHTML = `<i class="fas fa-check-circle"></i> Bulk Approve (${count})`;
            if (bulkRejectBtn) bulkRejectBtn.innerHTML = `<i class="fas fa-times-circle"></i> Bulk Reject (${count})`;
            
            const selectAll = document.getElementById('selectAllPending');
            if (selectAll) {
                const allCheckboxes = document.querySelectorAll('.pending-checkbox');
                selectAll.checked = allCheckboxes.length > 0 && Array.from(allCheckboxes).every(cb => cb.checked);
            }
        });
    });
    
    const selectAllCheckbox = document.getElementById('selectAllPending');
    if (selectAllCheckbox) {
        selectAllCheckbox.addEventListener('change', (e) => {
            const isChecked = e.target.checked;
            document.querySelectorAll('.pending-checkbox').forEach(checkbox => {
                checkbox.checked = isChecked;
                const memberId = checkbox.dataset.id;
                if (isChecked) {
                    selectedPendingMembers.add(memberId);
                } else {
                    selectedPendingMembers.delete(memberId);
                }
                const card = document.querySelector(`.pending-card[data-id="${memberId}"]`);
                if (card) card.classList.toggle('selected', isChecked);
            });
            const count = selectedPendingMembers.size;
            const bulkApproveBtn = document.getElementById('bulkApproveBtn');
            const bulkRejectBtn = document.getElementById('bulkRejectBtn');
            if (bulkApproveBtn) bulkApproveBtn.innerHTML = `<i class="fas fa-check-circle"></i> Bulk Approve (${count})`;
            if (bulkRejectBtn) bulkRejectBtn.innerHTML = `<i class="fas fa-times-circle"></i> Bulk Reject (${count})`;
        });
    }
    
    document.getElementById('bulkApproveBtn')?.addEventListener('click', bulkApproveMembers);
    document.getElementById('bulkRejectBtn')?.addEventListener('click', bulkRejectMembers);
    
    document.querySelectorAll('.approve-single-btn').forEach(btn => {
        btn.addEventListener('click', () => approveMember(btn.dataset.id));
    });
    document.querySelectorAll('.reject-single-btn').forEach(btn => {
        btn.addEventListener('click', () => rejectMember(btn.dataset.id));
    });
    document.querySelectorAll('.view-single-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const member = membersList.find(m => m.id === btn.dataset.id);
            if (member) showMemberDetail(member.id);
        });
    });
}

// ==================== EXPORT FUNCTIONS ====================
function exportToCSV() {
    const filtered = getFilteredMembers();
    const headers = ['Full Name', 'Phone', 'Email', 'Occupation', 'Type', 'Approval Status', 'Payment Status', 'Branch', 'Registration Date'];
    const rows = filtered.map(m => [
        m.fullName,
        m.contact,
        m.email || '',
        m.occupation || '',
        m.type === 'regular' ? 'Regular' : 'Distant',
        m.approvalStatus === 'approved' ? 'Approved' : (m.approvalStatus === 'pending' ? 'Pending' : 'Rejected'),
        m.paymentStatus ? 'Paid' : 'Pending',
        m.branchName || 'Main Church',
        m.createdAt ? new Date(m.createdAt).toLocaleDateString() : ''
    ]);
    
    const csvContent = [headers, ...rows].map(row => row.map(csvCell).join(',')).join('\n');
    const blob = new Blob(["\uFEFF" + csvContent], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    const url = URL.createObjectURL(blob);
    link.href = url;
    link.setAttribute('download', `members_${new Date().toISOString().slice(0,19)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showToast("CSV exported successfully");
}

function exportToPDF() {
    const element = document.getElementById('membersTableContainer');
    if (!element) return;
    
    const opt = {
        margin: [0.5, 0.5, 0.5, 0.5],
        filename: `members_${new Date().toISOString().slice(0,19)}.pdf`,
        image: { type: 'jpeg', quality: 0.98 },
        html2canvas: { scale: 2, letterRendering: true },
        jsPDF: { unit: 'in', format: 'a4', orientation: 'portrait' }
    };
    html2pdf().set(opt).from(element).save();
    showToast("PDF exported successfully");
}

function printMembers() {
    const originalTitle = document.title;
    document.title = 'MCG Youth Fellowship - Members List';
    window.print();
    document.title = originalTitle;
}

// ==================== DASHBOARD PAGE ====================
function renderDashboardPage() {
    const container = document.getElementById('tabContent');
    if (!container) return;
    
    const stats = {
        total: membersList.length,
        regular: membersList.filter(m => m.type === 'regular').length,
        distant: membersList.filter(m => m.type === 'distant').length,
        paid: membersList.filter(m => m.paymentStatus === true).length,
        pending: membersList.filter(m => m.paymentStatus === false).length,
        pendingApproval: membersList.filter(m => m.approvalStatus === 'pending').length,
        approved: membersList.filter(m => m.approvalStatus === 'approved').length,
        rejected: membersList.filter(m => m.approvalStatus === 'rejected').length,
        branches: branchesList.length,
        admins: adminsList.length,
        announcements: announcements.length,
        devotionals: devotionals.length
    };
    
    container.innerHTML = `
        <div class="dashboard-stats">
            <div class="stat-card-large">
                <div class="stat-icon-large"><i class="fas fa-users"></i></div>
                <div class="stat-value-large">${stats.total}</div>
                <div class="stat-label-large">Total Members</div>
            </div>
            <div class="stat-card-large" id="pendingApprovalCard" style="cursor: pointer;">
                <div class="stat-icon-large" style="background: rgba(230, 81, 0, 0.1);">
                    <i class="fas fa-hourglass-half" style="color: #e65100;"></i>
                </div>
                <div class="stat-value-large" style="color: #e65100;">${stats.pendingApproval}</div>
                <div class="stat-label-large">Pending Approval</div>
                <p style="font-size: 0.7rem; margin-top: 0.5rem; color: #C9A03D;">Click to review →</p>
            </div>
            <div class="stat-card-large">
                <div class="stat-icon-large"><i class="fas fa-check-circle" style="color: #2e7d32;"></i></div>
                <div class="stat-value-large" style="color: #2e7d32;">${stats.approved}</div>
                <div class="stat-label-large">Approved Members</div>
            </div>
            <div class="stat-card-large">
                <div class="stat-icon-large"><i class="fas fa-times-circle" style="color: #c62828;"></i></div>
                <div class="stat-value-large" style="color: #c62828;">${stats.rejected}</div>
                <div class="stat-label-large">Rejected</div>
            </div>
            <div class="stat-card-large">
                <div class="stat-icon-large"><i class="fas fa-coins"></i></div>
                <div class="stat-value-large">${stats.paid}</div>
                <div class="stat-label-large">Paid Registration</div>
            </div>
            <div class="stat-card-large">
                <div class="stat-icon-large"><i class="fas fa-bullhorn"></i></div>
                <div class="stat-value-large">${stats.announcements}</div>
                <div class="stat-label-large">Announcements</div>
            </div>
            <div class="stat-card-large">
                <div class="stat-icon-large"><i class="fas fa-bible"></i></div>
                <div class="stat-value-large">${stats.devotionals}</div>
                <div class="stat-label-large">Devotionals</div>
            </div>
            <div class="stat-card-large">
                <div class="stat-icon-large"><i class="fas fa-sitemap"></i></div>
                <div class="stat-value-large">${stats.branches}</div>
                <div class="stat-label-large">Branches</div>
            </div>
        </div>
    `;
    
    document.getElementById('pendingApprovalCard')?.addEventListener('click', () => {
        activeTab = 'pending';
        document.querySelectorAll('.nav-item').forEach(nav => nav.classList.remove('active'));
        document.querySelector('.nav-item[data-tab="pending"]').classList.add('active');
        document.getElementById('pageTitle').innerHTML = 'Pending Approvals';
        renderPendingApprovalsPage();
    });
}

// ==================== MEMBERS PAGE ====================
function renderMembersPage() {
    const container = document.getElementById('tabContent');
    if (!container) return;
    
    const filteredMembers = getFilteredMembers();
    const totalPages = Math.ceil(filteredMembers.length / itemsPerPage);
    const startIndex = (currentPage - 1) * itemsPerPage;
    const paginatedMembers = filteredMembers.slice(startIndex, startIndex + itemsPerPage);
    
    const branchFilterHtml = currentUserData?.role === 'super_admin' ? `
        <div class="filter-group">
            <select id="branchFilter">
                <option value="all" ${filterBranch === 'all' ? 'selected' : ''}>All Branches</option>
                ${branchesList.map(b => `<option value="${b.id}" ${filterBranch === b.id ? 'selected' : ''}>${escapeHtml(b.name)}</option>`).join('')}
            </select>
        </div>
    ` : '';
    
    container.innerHTML = `
        <div class="members-action-bar">
            <div class="action-buttons-group">
                <button id="addMemberBtn" class="btn-gold"><i class="fas fa-plus"></i> Add Member</button>
                <button id="importCSVBtn" class="btn-outline"><i class="fas fa-upload"></i> Import CSV</button>
                <button id="customFieldsBtn" class="btn-outline"><i class="fas fa-cog"></i> Custom Fields</button>
            </div>
            <div class="export-buttons">
                <button id="exportCSVBtn" class="btn-outline"><i class="fas fa-file-csv"></i> CSV</button>
                <button id="exportPDFBtn" class="btn-outline"><i class="fas fa-file-pdf"></i> PDF</button>
                <button id="printBtn" class="btn-outline"><i class="fas fa-print"></i> Print</button>
            </div>
        </div>
        
        <div class="filters-bar">
            <div class="filters-row">
                <div class="filter-group search-group">
                    <input type="text" id="searchInput" placeholder="🔍 Search by name, phone or email..." value="${escapeHtml(searchQuery)}">
                </div>
                <div class="filter-group">
                    <select id="typeFilter">
                        <option value="all" ${filterType === 'all' ? 'selected' : ''}>All Types</option>
                        <option value="regular" ${filterType === 'regular' ? 'selected' : ''}>Regular</option>
                        <option value="distant" ${filterType === 'distant' ? 'selected' : ''}>Distant</option>
                    </select>
                </div>
                ${branchFilterHtml}
                <div class="filter-group">
                    <select id="approvalFilter">
                        <option value="all" ${filterApproval === 'all' ? 'selected' : ''}>All Status</option>
                        <option value="pending" ${filterApproval === 'pending' ? 'selected' : ''}>Pending Approval</option>
                        <option value="approved" ${filterApproval === 'approved' ? 'selected' : ''}>Approved</option>
                        <option value="rejected" ${filterApproval === 'rejected' ? 'selected' : ''}>Rejected</option>
                    </select>
                </div>
                <div class="filter-group">
                    <select id="paymentFilter">
                        <option value="all" ${filterPayment === 'all' ? 'selected' : ''}>All Payments</option>
                        <option value="paid" ${filterPayment === 'paid' ? 'selected' : ''}>Paid</option>
                        <option value="pending" ${filterPayment === 'pending' ? 'selected' : ''}>Pending</option>
                    </select>
                </div>
                <div class="filter-group">
                    <select id="sortBy">
                        <option value="name" ${sortBy === 'name' ? 'selected' : ''}>Sort by Name</option>
                        <option value="createdAt" ${sortBy === 'createdAt' ? 'selected' : ''}>Sort by Date</option>
                        <option value="type" ${sortBy === 'type' ? 'selected' : ''}>Sort by Type</option>
                    </select>
                </div>
                <div class="filter-group">
                    <select id="sortOrder">
                        <option value="asc" ${sortOrder === 'asc' ? 'selected' : ''}>Ascending</option>
                        <option value="desc" ${sortOrder === 'desc' ? 'selected' : ''}>Descending</option>
                    </select>
                </div>
            </div>
        </div>
        
        <div id="membersTableContainer" class="table-container">
            <div class="table-responsive">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Member</th>
                            <th>Contact</th>
                            <th class="hide-mobile">Type</th>
                            <th class="hide-mobile">Approval</th>
                            <th class="hide-mobile">Fee Status</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${paginatedMembers.map(m => `
                            <tr class="member-row" data-id="${m.id}">
                                <td data-label="Member">
                                    <div class="member-name">${escapeHtml(m.fullName)}</div>
                                    <div class="member-occupation">${escapeHtml(m.occupation || '')}</div>
                                </td>
                                <td data-label="Contact">
                                    <a href="tel:${escapeHtml(m.contact)}" class="phone-link"><i class="fas fa-phone-alt"></i> ${escapeHtml(m.contact)}</a>
                                    <div class="member-email">${escapeHtml(m.email || '')}</div>
                                </td>
                                <td data-label="Type" class="hide-mobile">
                                    <span class="status-badge ${m.type === 'regular' ? 'status-regular' : 'status-distant'}">${m.type === 'regular' ? 'Regular' : 'Distant'}</span>
                                </td>
                                <td data-label="Approval" class="hide-mobile">
                                    ${m.approvalStatus === 'approved' ? '<span class="status-badge status-paid"><i class="fas fa-check-circle"></i> Approved</span>' : 
                                      m.approvalStatus === 'pending' ? '<span class="status-badge status-pending"><i class="fas fa-hourglass-half"></i> Pending</span>' :
                                      '<span class="status-badge status-pending" style="background:#ffebee;color:#c62828;"><i class="fas fa-times-circle"></i> Rejected</span>'}
                                </td>
                                <td data-label="Fee Status" class="hide-mobile">
                                    <span class="status-badge ${m.paymentStatus ? 'status-paid' : 'status-pending'}">
                                        <i class="fas ${m.paymentStatus ? 'fa-check-circle' : 'fa-clock'}"></i> ${m.paymentStatus ? 'Paid' : 'Pending'}
                                    </span>
                                </td>
                                <td data-label="Actions" class="action-buttons-cell">
                                    <button class="action-btn view" data-id="${m.id}" title="View"><i class="fas fa-eye"></i></button>
                                    <button class="action-btn edit" data-id="${m.id}" title="Edit"><i class="fas fa-edit"></i></button>
                                    ${m.approvalStatus === 'pending' ? `
                                        <button class="action-btn approve" data-id="${m.id}" title="Approve" style="color: #2e7d32;"><i class="fas fa-check-circle"></i></button>
                                        <button class="action-btn reject" data-id="${m.id}" title="Reject" style="color: #c62828;"><i class="fas fa-times-circle"></i></button>
                                    ` : ''}
                                    <button class="action-btn reset-pin" data-id="${m.id}" title="Reset PIN" style="color: #e65100;"><i class="fas fa-key"></i></button>
                                    <button class="action-btn delete" data-id="${m.id}" title="Delete"><i class="fas fa-trash"></i></button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
            ${filteredMembers.length === 0 ? '<div class="empty-state"><i class="fas fa-users-slash"></i><p>No members found.</p></div>' : ''}
            ${filteredMembers.length > itemsPerPage ? `
            <div class="pagination">
                <button class="btn-outline" id="prevPageBtn" ${currentPage === 1 ? 'disabled' : ''}><i class="fas fa-chevron-left"></i> Previous</button>
                <span>Page ${currentPage} of ${totalPages}</span>
                <button class="btn-outline" id="nextPageBtn" ${currentPage === totalPages ? 'disabled' : ''}>Next <i class="fas fa-chevron-right"></i></button>
            </div>
            ` : ''}
        </div>
    `;
    
    attachMemberEvents();
    attachFilterEvents();
    attachExportEvents();
    
    document.getElementById('addMemberBtn')?.addEventListener('click', () => openMemberModal());
    document.getElementById('importCSVBtn')?.addEventListener('click', () => {
        const input = document.createElement('input');
        input.type = 'file';
        input.accept = '.csv';
        input.onchange = (e) => handleCSVImport(e.target.files[0]);
        input.click();
    });
    document.getElementById('customFieldsBtn')?.addEventListener('click', () => openCustomFieldsModal());
}

function attachFilterEvents() {
    document.getElementById('searchInput')?.addEventListener('input', (e) => {
        searchQuery = e.target.value;
        currentPage = 1;
        renderMembersPage();
    });
    document.getElementById('typeFilter')?.addEventListener('change', (e) => {
        filterType = e.target.value;
        currentPage = 1;
        renderMembersPage();
    });
    document.getElementById('approvalFilter')?.addEventListener('change', (e) => {
        filterApproval = e.target.value;
        currentPage = 1;
        renderMembersPage();
    });
    document.getElementById('paymentFilter')?.addEventListener('change', (e) => {
        filterPayment = e.target.value;
        currentPage = 1;
        renderMembersPage();
    });
    if (currentUserData?.role === 'super_admin') {
        document.getElementById('branchFilter')?.addEventListener('change', (e) => {
            filterBranch = e.target.value;
            currentPage = 1;
            renderMembersPage();
        });
    }
    document.getElementById('sortBy')?.addEventListener('change', (e) => {
        sortBy = e.target.value;
        renderMembersPage();
    });
    document.getElementById('sortOrder')?.addEventListener('change', (e) => {
        sortOrder = e.target.value;
        renderMembersPage();
    });
    document.getElementById('prevPageBtn')?.addEventListener('click', () => {
        if (currentPage > 1) {
            currentPage--;
            renderMembersPage();
        }
    });
    document.getElementById('nextPageBtn')?.addEventListener('click', () => {
        const totalPages = Math.ceil(getFilteredMembers().length / itemsPerPage);
        if (currentPage < totalPages) {
            currentPage++;
            renderMembersPage();
        }
    });
}

function attachExportEvents() {
    document.getElementById('exportCSVBtn')?.addEventListener('click', exportToCSV);
    document.getElementById('exportPDFBtn')?.addEventListener('click', exportToPDF);
    document.getElementById('printBtn')?.addEventListener('click', printMembers);
}

function attachMemberEvents() {
    document.querySelectorAll('.view').forEach(btn => btn.addEventListener('click', () => showMemberDetail(btn.dataset.id)));
    document.querySelectorAll('.edit').forEach(btn => btn.addEventListener('click', () => editMember(btn.dataset.id)));
    document.querySelectorAll('.approve').forEach(btn => btn.addEventListener('click', () => approveMember(btn.dataset.id)));
    document.querySelectorAll('.reject').forEach(btn => btn.addEventListener('click', () => rejectMember(btn.dataset.id)));
    document.querySelectorAll('.reset-pin').forEach(btn => btn.addEventListener('click', () => resetMemberPIN(btn.dataset.id)));
    document.querySelectorAll('.delete').forEach(btn => btn.addEventListener('click', async () => {
        if (confirm("Delete this member permanently?")) {
            try {
                await deleteDoc(doc(db, "members", btn.dataset.id));
                showToast("Member deleted successfully");
                selectedPendingMembers.delete(btn.dataset.id);
                updatePendingBadge();
            } catch (error) {
                showToast("Error deleting member: " + error.message, 'error');
            }
        }
    }));
}

function showMemberDetail(id) {
    const m = membersList.find(x => x.id === id);
    if (!m) return;
    
    const customFieldsHtml = customFields.map(field => `
        <div class="form-group">
            <label>${escapeHtml(field.label)}</label>
            <p><strong>${escapeHtml(m[field.key] || '—')}</strong></p>
        </div>
    `).join('');
    
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container" style="max-width: 550px;">
            <div class="modal-header" style="background: linear-gradient(135deg, #C9A03D, #A8842F); color: white;">
                <h3><i class="fas fa-id-card"></i> Member Profile</h3>
                <button class="modal-close" style="color: white;">&times;</button>
            </div>
            <div class="modal-body">
                <div style="text-align: center; margin-bottom: 1.5rem;">
                    <div style="width: 80px; height: 80px; background: linear-gradient(135deg, #C9A03D, #A8842F); border-radius: 50%; display: flex; align-items: center; justify-content: center; margin: 0 auto 1rem;">
                        <i class="fas fa-user" style="font-size: 2.5rem; color: white;"></i>
                    </div>
                    <h2 style="margin: 0.5rem 0;">${escapeHtml(m.fullName)}</h2>
                    <p class="status-badge ${m.type === 'regular' ? 'status-regular' : 'status-distant'}">${m.type === 'regular' ? 'Regular Member' : 'Distant Member'}</p>
                    <p class="status-badge ${m.approvalStatus === 'approved' ? 'status-paid' : (m.approvalStatus === 'pending' ? 'status-pending' : 'status-pending')}" style="margin-top: 0.5rem;">
                        ${m.approvalStatus === 'approved' ? '✓ Approved' : (m.approvalStatus === 'pending' ? '⏳ Pending Approval' : '✗ Rejected')}
                    </p>
                </div>
                <div style="display: grid; gap: 1rem;">
                    <div class="form-group"><label><i class="fas fa-phone"></i> Phone</label><p><a href="tel:${escapeHtml(m.contact)}" style="color: #1565c0;">${escapeHtml(m.contact)}</a></p></div>
                    <div class="form-group"><label><i class="fas fa-envelope"></i> Email</label><p>${escapeHtml(m.email || '—')}</p></div>
                    <div class="form-group"><label><i class="fas fa-briefcase"></i> Occupation</label><p>${escapeHtml(m.occupation || '—')}</p></div>
                    <div class="form-group"><label><i class="fas fa-money-bill-wave"></i> Fee Status</label><p class="status-badge ${m.paymentStatus ? 'status-paid' : 'status-pending'}">${m.paymentStatus ? `Paid GHS ${m.feeAmount || 10}` : `Unpaid GHS ${m.feeAmount || 10}`}</p></div>
                    <div class="form-group"><label><i class="fas fa-building"></i> Branch</label><p>${escapeHtml(m.branchName || 'Main Church')}</p></div>
                    ${customFieldsHtml}
                    <div class="form-group"><label><i class="fas fa-calendar-alt"></i> Registered</label><p>${m.createdAt ? new Date(m.createdAt).toLocaleDateString() : '—'}</p></div>
                    ${m.approvalStatus === 'rejected' && m.rejectionReason ? `<div class="form-group"><label><i class="fas fa-exclamation-triangle"></i> Rejection Reason</label><p style="color: #c62828;">${escapeHtml(m.rejectionReason)}</p></div>` : ''}
                    ${m.approvedAt ? `<div class="form-group"><label><i class="fas fa-check-circle"></i> Approved On</label><p>${new Date(m.approvedAt).toLocaleString()}</p></div>` : ''}
                </div>
            </div>
            <div class="modal-footer">
                ${m.approvalStatus === 'pending' ? `
                    <button class="btn-gold" id="approveFromModal" style="background: #2e7d32;"><i class="fas fa-check-circle"></i> Approve</button>
                    <button class="btn-secondary" id="rejectFromModal" style="border-color: #c62828; color: #c62828;"><i class="fas fa-times-circle"></i> Reject</button>
                ` : ''}
                <button class="btn-gold" id="resetPinFromModal" style="background: #e65100;"><i class="fas fa-key"></i> Reset PIN</button>
                <button class="btn-secondary modal-close-btn">Close</button>
            </div>
        </div>
    `;
    document.body.appendChild(modal);
    
    if (m.approvalStatus === 'pending') {
        document.getElementById('approveFromModal')?.addEventListener('click', () => {
            modal.remove();
            approveMember(id);
        });
        document.getElementById('rejectFromModal')?.addEventListener('click', () => {
            modal.remove();
            rejectMember(id);
        });
    }
    
    document.getElementById('resetPinFromModal')?.addEventListener('click', () => {
        modal.remove();
        resetMemberPIN(id);
    });
    
    modal.querySelectorAll('.modal-close, .modal-close-btn').forEach(btn => btn.addEventListener('click', () => modal.remove()));
}

function editMember(id) {
    const m = membersList.find(x => x.id === id);
    if (m) openMemberModal(m);
}

// ==================== OPEN MEMBER MODAL - FIXED ====================
function openMemberModal(member = null) {
    // Build custom fields HTML
    const customFieldsHtml = customFields.length > 0 ? 
        customFields.map(field => `
            <div class="form-group">
                <label>${escapeHtml(field.label)}</label>
                <input type="${field.type}" id="custom_${field.key}" value="${escapeHtml(member?.[field.key] || '')}" placeholder="Enter ${escapeHtml(field.label)}">
            </div>
        `).join('') : `
            <div style="text-align: center; padding: 1rem; color: var(--gray);">
                <p><i class="fas fa-info-circle"></i> No custom fields configured.</p>
                <p style="font-size: 0.8rem; margin-top: 0.5rem;">Go to Members → Custom Fields to add some.</p>
            </div>
        `;
    
    // Build branch options
    const branchOptionsHtml = branchesList.map(b => `
        <option value="${b.id}" ${member?.branchId === b.id ? 'selected' : ''}>${escapeHtml(b.name)}</option>
    `).join('');
    
    const isSuperAdmin = currentUserData?.role === 'super_admin';
    
    // For super admin, show branch selector; for branch admin, show their branch
    const branchFieldHtml = isSuperAdmin ? `
        <div class="form-group">
            <label><i class="fas fa-sitemap"></i> Branch *</label>
            <select id="memBranch" required>
                <option value="">Select a branch</option>
                ${branchOptionsHtml}
            </select>
        </div>
    ` : `
        <div class="form-group">
            <label><i class="fas fa-sitemap"></i> Branch</label>
            <p style="padding: 0.75rem; background: var(--light-gray); border-radius: 8px; color: var(--gray);">
                <i class="fas fa-building"></i> ${escapeHtml(currentUserData?.branchName || 'Main Church')}
            </p>
            <input type="hidden" id="memBranch" value="${currentUserData?.branchId || ''}">
        </div>
    `;
    
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container" style="max-width: 550px; max-height: 85vh;">
            <div class="modal-header" style="background: linear-gradient(135deg, #C9A03D, #A8842F); color: white;">
                <h3><i class="fas ${member ? 'fa-edit' : 'fa-user-plus'}"></i> ${member ? 'Edit Member' : 'Register New Member'}</h3>
                <button class="modal-close" style="color: white;">&times;</button>
            </div>
            <form id="memberForm">
                <div class="modal-body" style="max-height: calc(85vh - 120px); overflow-y: auto;">
                    <input type="hidden" id="memberId" value="${member?.id || ''}">
                    
                    <div class="form-group"><label>Full Name *</label><input type="text" id="memName" value="${escapeHtml(member?.fullName || '')}" required placeholder="Enter full name"></div>
                    <div class="form-group"><label>Phone / WhatsApp *</label><input type="text" id="memContact" value="${escapeHtml(member?.contact || '')}" required placeholder="Enter phone number"></div>
                    <div class="form-group"><label>Email</label><input type="email" id="memEmail" value="${escapeHtml(member?.email || '')}" placeholder="Enter email address"></div>
                    <div class="form-group"><label>Occupation</label><input type="text" id="memOccupation" value="${escapeHtml(member?.occupation || '')}" placeholder="Enter occupation"></div>
                    <div class="form-group"><label>Home Address</label><textarea id="memAddress" rows="2" placeholder="Enter home address">${escapeHtml(member?.address || '')}</textarea></div>
                    
                    ${branchFieldHtml}
                    
                    <div class="form-group"><label>Membership Type</label><select id="memType">
                        <option value="regular" ${member?.type === 'regular' ? 'selected' : ''}>Regular (Local Attendee)</option>
                        <option value="distant" ${member?.type === 'distant' ? 'selected' : ''}>Distant (In Travels/Abroad)</option>
                    </select></div>
                    
                    <div class="form-group"><label>Registration Fee (GHS)</label><input type="number" id="feeAmount" step="0.5" value="${member?.feeAmount || 10}" placeholder="Amount in GHS"></div>
                    
                    <div class="checkbox-group">
                        <input type="checkbox" id="paymentStatus" ${member?.paymentStatus ? 'checked' : ''}> 
                        <label style="font-weight: 500;">✓ Mark Registration Fee as PAID</label>
                    </div>
                    
                    <div class="form-group"><label>Approval Status</label><select id="approvalStatus">
                        <option value="pending" ${member?.approvalStatus === 'pending' ? 'selected' : ''}>Pending</option>
                        <option value="approved" ${member?.approvalStatus === 'approved' ? 'selected' : ''}>Approved</option>
                        <option value="rejected" ${member?.approvalStatus === 'rejected' ? 'selected' : ''}>Rejected</option>
                    </select></div>
                    
                    <div style="border-top: 1px solid var(--border); margin: 1rem 0; padding-top: 1rem;">
                        <h4 style="margin-bottom: 1rem; color: #C9A03D;"><i class="fas fa-layer-group"></i> Additional Information</h4>
                        ${customFieldsHtml}
                    </div>
                    
                    ${!member ? `
                        <div style="background: #fff3e0; padding: 0.75rem 1rem; border-radius: 8px; margin-top: 1rem; border-left: 4px solid #e65100;">
                            <p style="font-size: 0.8rem; color: #e65100;">
                                <i class="fas fa-info-circle"></i> 
                                <strong>Note:</strong> New members will receive a 4-digit PIN after registration.
                            </p>
                        </div>
                    ` : ''}
                </div>
                <div class="modal-footer">
                    <button type="submit" class="btn-gold"><i class="fas fa-save"></i> ${member ? 'Update Member' : 'Save Member'}</button>
                    <button type="button" class="btn-secondary modal-close-btn">Cancel</button>
                </div>
            </form>
        </div>
    `;
    document.body.appendChild(modal);
    
    // Form submission handler
    document.getElementById('memberForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = e.target.querySelector('[type="submit"]');
        const originalText = submitBtn.innerHTML;
        submitBtn.innerHTML = '<i class="fas fa-spinner fa-pulse"></i> Saving...';
        submitBtn.disabled = true;
        
        const id = document.getElementById('memberId').value;
        const branchId = document.getElementById('memBranch').value;
        const selectedBranch = branchesList.find(b => b.id === branchId);
        
        const data = {
            fullName: document.getElementById('memName').value.trim(),
            contact: document.getElementById('memContact').value.trim(),
            email: document.getElementById('memEmail').value.trim(),
            occupation: document.getElementById('memOccupation').value.trim(),
            address: document.getElementById('memAddress').value.trim(),
            type: document.getElementById('memType').value,
            feeAmount: parseFloat(document.getElementById('feeAmount').value) || 10,
            paymentStatus: document.getElementById('paymentStatus').checked,
            approvalStatus: document.getElementById('approvalStatus').value,
            branchId: branchId || null,
            branchName: selectedBranch?.name || 'Main Church',
            updatedAt: new Date().toISOString()
        };
        
        // Add custom fields
        customFields.forEach(field => {
            const value = document.getElementById(`custom_${field.key}`)?.value || '';
            if (value) data[field.key] = value;
        });
        
        try {
            if (!id) {
                data.createdAt = new Date().toISOString();
                data.photoUrl = data.photoUrl || '';
                
                const docRef = await addDoc(collection(db, "members"), data);
                // Text a random PIN straight to the member when SMS is set up; otherwise show it once.
                await loadSmsStatus();
                let pinSent = null;
                if (smsStatus?.configured) {
                    try {
                        pinSent = await adminApi('admin/pin-reset-sms', { memberId: docRef.id });
                    } catch (e) {
                        showToast(`The PIN could not be texted (${e.message}). It is shown on screen instead.`, 'warning');
                    }
                }
                const newPin = pinSent ? null : generatePin();
                if (newPin) {
                    await setDoc(doc(db, "memberSecrets", docRef.id), {
                        pinHash: await hashPin(newPin),
                        updatedAt: new Date().toISOString(),
                        updatedBy: currentUser?.email || 'admin'
                    });
                }
                if (data.approvalStatus === 'approved') notifyApprovedBySms([docRef.id]);
                
                // Create notification for admin
                await addDoc(collection(db, "notifications"), {
                    title: "New Member Registration",
                    message: `${data.fullName} has registered and is awaiting approval.`,
                    memberId: docRef.id,
                    type: 'approval_needed',
                    read: false,
                    createdAt: new Date().toISOString()
                });
                
                if (newPin) {
                    showToast(`✅ Member added successfully!`, 'success');
                    showPinModal(data.fullName, newPin);
                } else {
                    showToast(`✅ Member added. Their PIN was sent by SMS to ${pinSent.phone}.`, 'success');
                }
                
            } else {
                const before = membersList.find(m => m.id === id);
                await updateDoc(doc(db, "members", id), data);
                if (data.approvalStatus === 'approved' && before?.approvalStatus !== 'approved') notifyApprovedBySms([id]);
                showToast("Member updated successfully!", 'success');
            }
            modal.remove();
        } catch (error) {
            showToast("Error: " + error.message, 'error');
            submitBtn.innerHTML = originalText;
            submitBtn.disabled = false;
        }
    });
    
    modal.querySelectorAll('.modal-close, .modal-close-btn').forEach(btn => btn.addEventListener('click', () => modal.remove()));
}

function openCustomFieldsModal() {
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container" style="max-width: 500px;">
            <div class="modal-header">
                <h3><i class="fas fa-cog"></i> Manage Custom Fields</h3>
                <button class="modal-close">&times;</button>
            </div>
            <div class="modal-body">
                <p style="margin-bottom: 1rem; color: var(--text-light);">Add custom fields to collect more information from members.</p>
                <div id="customFieldsList" style="margin-bottom: 1rem;">
                    ${customFields.map((field, index) => `
                        <div style="display: flex; gap: 0.5rem; margin-bottom: 0.5rem; align-items: center;">
                            <input type="text" value="${escapeHtml(field.label)}" class="field-label-${index}" style="flex: 1; padding: 0.5rem; border: 1px solid var(--border); border-radius: 8px; background: var(--darker); color: var(--text);" placeholder="Field Label">
                            <select class="field-type-${index}" style="padding: 0.5rem; border: 1px solid var(--border); border-radius: 8px; background: var(--darker); color: var(--text);">
                                <option value="text" ${field.type === 'text' ? 'selected' : ''}>Text</option>
                                <option value="date" ${field.type === 'date' ? 'selected' : ''}>Date</option>
                                <option value="number" ${field.type === 'number' ? 'selected' : ''}>Number</option>
                            </select>
                            <button class="remove-field-btn action-btn delete" data-index="${index}"><i class="fas fa-trash"></i></button>
                        </div>
                    `).join('')}
                </div>
                <button id="addFieldBtn" class="btn-outline" style="width: 100%;"><i class="fas fa-plus"></i> Add Field</button>
            </div>
            <div class="modal-footer">
                <button id="saveFieldsBtn" class="btn-gold">Save Changes</button>
                <button class="btn-secondary modal-close-btn">Cancel</button>
            </div>
        </div>
    `;
    document.body.appendChild(modal);
    
    let currentFields = [...customFields];
    
    function sanitizeKey(label) {
        return label.toLowerCase()
            .replace(/[^a-z0-9]/g, '_')
            .replace(/_+/g, '_')
            .replace(/^_|_$/g, '');
    }
    
    const updateFieldsList = () => {
        const container = document.getElementById('customFieldsList');
        container.innerHTML = currentFields.map((field, index) => `
            <div style="display: flex; gap: 0.5rem; margin-bottom: 0.5rem; align-items: center;">
                <input type="text" value="${escapeHtml(field.label)}" class="field-label-${index}" style="flex: 1; padding: 0.5rem; border: 1px solid var(--border); border-radius: 8px; background: var(--darker); color: var(--text);" placeholder="Field Label">
                <select class="field-type-${index}" style="padding: 0.5rem; border: 1px solid var(--border); border-radius: 8px; background: var(--darker); color: var(--text);">
                    <option value="text" ${field.type === 'text' ? 'selected' : ''}>Text</option>
                    <option value="date" ${field.type === 'date' ? 'selected' : ''}>Date</option>
                    <option value="number" ${field.type === 'number' ? 'selected' : ''}>Number</option>
                </select>
                <button class="remove-field-btn action-btn delete" data-index="${index}"><i class="fas fa-trash"></i></button>
            </div>
        `).join('');
        
        document.querySelectorAll('.remove-field-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const idx = parseInt(btn.dataset.index);
                currentFields.splice(idx, 1);
                updateFieldsList();
            });
        });
    };
    
    updateFieldsList();
    
    document.getElementById('addFieldBtn')?.addEventListener('click', () => {
        currentFields.push({ label: "New Field", key: "new_field", type: "text" });
        updateFieldsList();
        setTimeout(() => {
            const newInput = document.querySelector(`.field-label-${currentFields.length - 1}`);
            if (newInput) newInput.focus();
        }, 100);
    });
    
    document.getElementById('saveFieldsBtn')?.addEventListener('click', async () => {
        const validatedFields = [];
        const usedKeys = new Set();
        
        for (let i = 0; i < currentFields.length; i++) {
            const labelInput = document.querySelector(`.field-label-${i}`);
            const typeSelect = document.querySelector(`.field-type-${i}`);
            
            if (labelInput && labelInput.value.trim()) {
                const label = labelInput.value.trim();
                let key = sanitizeKey(label);
                let finalKey = key;
                let counter = 1;
                while (usedKeys.has(finalKey)) {
                    finalKey = `${key}_${counter}`;
                    counter++;
                }
                usedKeys.add(finalKey);
                
                validatedFields.push({
                    label: label,
                    key: finalKey,
                    type: typeSelect?.value || 'text'
                });
            }
        }
        
        customFields = validatedFields;
        await saveCustomFieldsToFirestore();
        showToast(`Saved ${customFields.length} custom fields!`, 'success');
        modal.remove();
        if (activeTab === 'members') renderMembersPage();
    });
    
    modal.querySelectorAll('.modal-close, .modal-close-btn').forEach(btn => btn.addEventListener('click', () => modal.remove()));
}

async function handleCSVImport(file) {
    if (!file) return;
    const text = await file.text();
    const lines = text.split('\n').slice(1);
    let imported = 0;
    for (let line of lines) {
        if (!line.trim()) continue;
        const cols = line.split(',').map(c => c.replace(/"/g, '').trim());
        if (cols.length >= 2 && cols[0]) {
            try {
                await addDoc(collection(db, "members"), {
                    fullName: cols[0],
                    contact: cols[1] || 'N/A',
                    email: cols[2] || '',
                    occupation: cols[3] || '',
                    type: 'regular',
                    approvalStatus: 'pending',
                    paymentStatus: true,
                    feeAmount: 10,
                    branchId: currentUserData?.role === 'super_admin' ? null : (currentUserData?.branchId || null),
                    branchName: currentUserData?.role === 'super_admin' ? 'Main Church' : (currentUserData?.branchName || 'Branch'),
                    createdAt: new Date().toISOString()
                });
                imported++;
            } catch (error) {
                console.error("Error importing member:", error);
            }
        }
    }
    showToast(`Imported ${imported} members successfully`);
}

// ==================== BRANCHES TAB ====================
async function renderBranchesTab() {
    if (currentUserData?.role !== 'super_admin') {
        document.getElementById('tabContent').innerHTML = '<div class="empty-state"><i class="fas fa-lock"></i><p>Access restricted to Super Admin only</p></div>';
        return;
    }
    
    await loadBranches();
    const container = document.getElementById('tabContent');
    
    container.innerHTML = `
        <div class="action-bar"><button id="addBranchBtn" class="btn-gold"><i class="fas fa-plus"></i> Add New Branch</button></div>
        <div class="table-container">
            <div class="table-responsive">
                <table class="data-table"><thead><tr><th>Branch Name</th><th>Location</th><th>Created</th><th>Actions</th></tr></thead><tbody>
                    ${branchesList.map(b => `<tr><td><strong>${escapeHtml(b.name)}</strong></td><td>${escapeHtml(b.location || '—')}</td><td>${b.createdAt ? new Date(b.createdAt).toLocaleDateString() : '—'}</td><td class="action-buttons-cell"><button class="delete-branch action-btn delete" data-id="${b.id}"><i class="fas fa-trash"></i></button></td></tr>`).join('')}
                </tbody>
                ${branchesList.length === 0 ? '<tr><td colspan="4"><div class="empty-state"><i class="fas fa-store-slash"></i><p>No branches found.</p></div></td></tr>' : ''}
            </table>
            </div>
        </div>
    `;
    
    document.getElementById('addBranchBtn')?.addEventListener('click', async () => {
        const name = prompt("Enter branch name:");
        if (name) {
            const location = prompt("Enter branch location:");
            await addDoc(collection(db, "branches"), { name, location: location || '', createdAt: new Date().toISOString() });
            showToast(`Branch "${name}" added`);
            renderBranchesTab();
        }
    });
    
    document.querySelectorAll('.delete-branch').forEach(btn => btn.addEventListener('click', async () => {
        if (confirm("Delete this branch?")) {
            await deleteDoc(doc(db, "branches", btn.dataset.id));
            showToast("Branch deleted");
            renderBranchesTab();
        }
    }));
}

// ==================== ADMINS TAB - FIXED ====================
/** Shows a generated password once (only used when it could not be sent by SMS). */
function showPasswordOnce(title, email, password, note = '') {
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container" style="max-width: 440px;">
            <div class="modal-header"><h3><i class="fas fa-key"></i> ${escapeHtml(title)}</h3><button class="modal-close">&times;</button></div>
            <div class="modal-body" style="text-align:center">
                ${note ? `<p style="color:#e65100;font-size:.85rem;margin-bottom:1rem">${escapeHtml(note)}</p>` : ''}
                <p style="opacity:.8">Password for <strong>${escapeHtml(email)}</strong></p>
                <div class="pin-display"><span class="pin-number admin-password">${escapeHtml(password)}</span></div>
                <p style="font-size:.8rem;opacity:.75;margin-top:.75rem">Shown only once. Give it to them privately; they should change it under Settings.</p>
            </div>
            <div class="modal-footer"><button type="button" class="btn-gold modal-close-btn">Done</button></div>
        </div>`;
    document.body.appendChild(modal);
    modal.querySelectorAll('.modal-close, .modal-close-btn').forEach(b => b.addEventListener('click', () => modal.remove()));
}

async function addBranchAdmin() {
    if (branchesList.length === 0) await loadBranches();
    await loadSmsStatus();
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-container" style="max-width: 520px;">
            <div class="modal-header"><h3><i class="fas fa-user-shield"></i> Add Admin</h3><button class="modal-close">&times;</button></div>
            <form id="adminForm" novalidate>
                <div class="modal-body">
                    <div class="form-group"><label for="admName">Full name *</label><input id="admName" maxlength="100" required autocomplete="off"></div>
                    <div class="form-group"><label for="admEmail">Email (used to log in) *</label><input id="admEmail" type="email" maxlength="254" required autocomplete="off"></div>
                    <div class="form-group"><label for="admPhone">Phone number *</label><input id="admPhone" type="tel" maxlength="20" placeholder="0244123456" required autocomplete="off"></div>
                    <div class="form-group"><label for="admRole">Role</label>
                        <select id="admRole"><option value="branch_admin">Branch Admin (one branch)</option><option value="super_admin">Super Admin (everything)</option></select></div>
                    <div class="form-group" id="admBranchGroup"><label for="admBranch">Branch *</label>
                        <select id="admBranch">${branchesList.map(b => `<option value="${escapeHtml(b.id)}">${escapeHtml(b.name)}</option>`).join('') || '<option value="">Create a branch first</option>'}</select></div>
                    <p class="adm-note"><i class="fas fa-info-circle"></i> A random password is created automatically${smsStatus?.configured ? ' and texted to the new admin with the "New admin account" message (SMS Messages → Automatic messages). You will not see it.' : '. SMS is not set up, so it will be shown to you once.'}</p>
                    <div id="admError" class="adm-error" hidden></div>
                </div>
                <div class="modal-footer">
                    <button type="submit" class="btn-gold" id="admSave"><i class="fas fa-user-plus"></i> Create admin</button>
                    <button type="button" class="btn-secondary modal-close-btn">Cancel</button>
                </div>
            </form>
        </div>`;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelectorAll('.modal-close, .modal-close-btn').forEach(b => b.addEventListener('click', close));
    const role = modal.querySelector('#admRole');
    role.addEventListener('change', () => { modal.querySelector('#admBranchGroup').hidden = role.value !== 'branch_admin'; });
    modal.querySelector('#admName').focus();
    modal.querySelector('#adminForm').addEventListener('submit', async e => {
        e.preventDefault();
        const errBox = modal.querySelector('#admError');
        errBox.hidden = true;
        modal.querySelectorAll('.invalid').forEach(el => el.classList.remove('invalid'));
        const body = {
            fullName: modal.querySelector('#admName').value.trim(),
            email: modal.querySelector('#admEmail').value.trim(),
            phone: modal.querySelector('#admPhone').value.trim(),
            role: role.value,
            branchId: role.value === 'branch_admin' ? modal.querySelector('#admBranch').value : ''
        };
        const btn = modal.querySelector('#admSave');
        btn.disabled = true;
        try {
            const res = await adminApi('admin/admins/create', body);
            close();
            if (res.delivered === 'sms') {
                showToast(`✅ ${body.fullName} added. Login details sent by SMS to ${res.phone}.`, 'success');
            } else {
                showPasswordOnce('Admin created', body.email.toLowerCase(), res.password, res.smsError ? `The SMS could not be sent: ${res.smsError}` : '');
            }
            await loadAdmins();
            renderAdminsTab();
        } catch (err) {
            const fieldMap = { fullName: '#admName', email: '#admEmail', phone: '#admPhone', branchId: '#admBranch' };
            Object.keys(err.errors || {}).forEach(k => modal.querySelector(fieldMap[k])?.classList.add('invalid'));
            errBox.textContent = err.errors ? Object.values(err.errors).join(' · ') : err.message;
            errBox.hidden = false;
            btn.disabled = false;
        }
    });
}

async function resetAdminPassword(admin) {
    await loadSmsStatus();
    const canSms = smsStatus?.configured && admin.phone;
    const choice = await new Promise(resolve => {
        const modal = document.createElement('div');
        modal.className = 'modal-overlay';
        modal.innerHTML = `
            <div class="modal-container" style="max-width: 460px;">
                <div class="modal-header"><h3><i class="fas fa-key"></i> Reset password</h3><button class="modal-close">&times;</button></div>
                <div class="modal-body">
                    <p>Reset the password for <strong>${escapeHtml(admin.fullName || admin.email)}</strong>?</p>
                    <div class="pin-choice">
                        <button type="button" class="pin-choice-btn" data-choice="sms" ${canSms ? '' : 'disabled'}>
                            <i class="fas fa-comment-sms"></i>
                            <span><strong>Text a new random password</strong><small>${canSms ? `Sent to ${escapeHtml(maskPhone(admin.phone))}. You won't see it.` : (smsStatus?.configured ? 'No phone number on this admin.' : 'SMS is not set up yet.')}</small></span>
                        </button>
                        <button type="button" class="pin-choice-btn" data-choice="email">
                            <i class="fas fa-envelope"></i>
                            <span><strong>Email a reset link</strong><small>Firebase sends a link to ${escapeHtml(admin.email)}.</small></span>
                        </button>
                    </div>
                </div>
            </div>`;
        const done = v => { modal.remove(); resolve(v); };
        modal.querySelector('.modal-close').addEventListener('click', () => done(null));
        modal.addEventListener('click', e => { if (e.target === modal) done(null); });
        modal.querySelectorAll('.pin-choice-btn').forEach(b => b.addEventListener('click', () => done(b.dataset.choice)));
        document.body.appendChild(modal);
    });
    if (choice === 'email') {
        try {
            await sendPasswordResetEmail(auth, admin.email);
            showToast('Password reset email sent to ' + admin.email);
        } catch (e) {
            showToast('Could not send the email: ' + e.message, 'error');
        }
    } else if (choice === 'sms') {
        try {
            const res = await adminApi('admin/admins/reset-password', { uid: admin.id });
            if (res.delivered === 'sms') showToast(`📱 New password sent by SMS to ${res.phone}`, 'success');
            else showPasswordOnce('Password reset', admin.email, res.password);
        } catch (e) {
            showToast('Password not changed: ' + e.message, 'error');
        }
    }
}

async function renderAdminsTab() {
    // Check if user is super admin
    if (!currentUserData || currentUserData.role !== 'super_admin') {
        document.getElementById('tabContent').innerHTML = `
            <div class="empty-state" style="padding: 4rem 2rem;">
                <i class="fas fa-lock" style="font-size: 3rem; color: #c62828; margin-bottom: 1rem;"></i>
                <h3 style="color: #c62828;">Access Restricted</h3>
                <p style="color: var(--gray);">This section is only available to Super Admin users.</p>
                <p style="color: var(--gray); font-size: 0.85rem; margin-top: 0.5rem;">
                    <i class="fas fa-info-circle"></i> 
                    You are currently signed in as: <strong>${escapeHtml(currentUserData?.name || currentUserData?.fullName || currentUser?.email || 'Unknown')}</strong>
                </p>
                <p style="color: var(--gray); font-size: 0.85rem;">
                    Role: <strong>${escapeHtml(currentUserData?.role || 'Unknown')}</strong>
                </p>
            </div>
        `;
        return;
    }
    
    await loadAdmins();
    const container = document.getElementById('tabContent');
    
    container.innerHTML = `
        <div class="action-bar">
            <button id="addAdminBtn" class="btn-gold"><i class="fas fa-user-plus"></i> Add Admin</button>
            <span style="margin-left: auto; color: var(--text-light); font-size: 0.85rem;">
                ${adminsList.length} Admin${adminsList.length !== 1 ? 's' : ''}
            </span>
        </div>
        <div class="table-container">
            <div class="table-responsive">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Admin</th>
                            <th>Phone</th>
                            <th>Role / Branch</th>
                            <th>Created</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${adminsList.length === 0 ? `
                            <tr><td colspan="5"><div class="empty-state"><i class="fas fa-user-slash"></i><p>No admins found. Add your first branch admin!</p></div></td></tr>
                        ` : ''}
                        ${adminsList.map(a => `
                            <tr>
                                <td><strong>${escapeHtml(a.fullName || a.name || a.email)}</strong><br><small>${escapeHtml(a.email)}</small></td>
                                <td>${a.phone ? escapeHtml(a.phone) : '<small style="opacity:.6">—</small>'}</td>
                                <td>${a.role === 'super_admin' ? 'Super Admin' : 'Branch Admin'}<br><small>${escapeHtml(a.branchName || '—')}</small></td>
                                <td>${a.createdAt ? new Date(a.createdAt).toLocaleDateString() : '—'}</td>
                                <td class="action-buttons-cell">
                                    ${a.id === currentUser?.uid ? '<small style="opacity:.6">You</small>' : `
                                    <button class="reset-pwd action-btn" data-id="${escapeHtml(a.id)}" title="Reset Password">
                                        <i class="fas fa-key"></i>
                                    </button>
                                    <button class="delete-admin action-btn delete" data-id="${escapeHtml(a.id)}" title="Remove Admin">
                                        <i class="fas fa-trash"></i>
                                    </button>`}
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        </div>
    `;
    
    document.getElementById('addAdminBtn')?.addEventListener('click', addBranchAdmin);
    
    document.querySelectorAll('.reset-pwd').forEach(btn => {
        btn.addEventListener('click', () => {
            const admin = adminsList.find(a => a.id === btn.dataset.id);
            if (admin) resetAdminPassword(admin);
        });
    });
    
    document.querySelectorAll('.delete-admin').forEach(btn => {
        btn.addEventListener('click', async () => {
            const admin = adminsList.find(a => a.id === btn.dataset.id);
            if (!admin || !confirm(`Remove ${admin.fullName || admin.email} as an admin?\n\nTheir login will be disabled.`)) return;
            try {
                await adminApi('admin/admins/remove', { uid: admin.id });
                await loadAdmins();
                renderAdminsTab();
                showToast("Admin removed and login disabled");
            } catch (error) {
                showToast("Error removing admin: " + error.message, 'error');
            }
        });
    });
}

// ==================== SETTINGS TAB ====================
function renderSettingsTab() {
    const container = document.getElementById('tabContent');
    container.innerHTML = `
        <div style="max-width: 500px; margin: 0 auto;">
            <div class="table-container" style="padding: 2rem;">
                <h3 style="margin-bottom: 1.5rem;"><i class="fas fa-key" style="color: #C9A03D;"></i> Change Password</h3>
                <form id="changePwdForm">
                    <div class="form-group"><label>Current Password</label><input type="password" id="currentPwd" required style="width:100%;padding:0.75rem;border-radius:12px;border:1px solid var(--border);background:var(--darker);color:var(--text);"></div>
                    <div class="form-group"><label>New Password</label><input type="password" id="newPwd" required style="width:100%;padding:0.75rem;border-radius:12px;border:1px solid var(--border);background:var(--darker);color:var(--text);"></div>
                    <div class="form-group"><label>Confirm Password</label><input type="password" id="confirmPwd" required style="width:100%;padding:0.75rem;border-radius:12px;border:1px solid var(--border);background:var(--darker);color:var(--text);"></div>
                    <button type="submit" class="btn-gold" style="width: 100%;"><i class="fas fa-save"></i> Update Password</button>
                </form>
            </div>
        </div>
    `;
    
    document.getElementById('changePwdForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const current = document.getElementById('currentPwd').value;
        const newPwd = document.getElementById('newPwd').value;
        const confirm = document.getElementById('confirmPwd').value;
        if (newPwd !== confirm) { showToast("Passwords don't match", 'error'); return; }
        try {
            await signInWithEmailAndPassword(auth, currentUser.email, current);
            await updatePassword(currentUser, newPwd);
            showToast("Password updated successfully!");
            e.target.reset();
        } catch (err) { showToast("Error: " + err.message, 'error'); }
    });
}

// ==================== APPROVAL FUNCTIONS ====================
async function approveMember(memberId) {
    const member = membersList.find(m => m.id === memberId);
    if (!member) return;
    
    const reason = prompt(`Approve ${member.fullName}?\n\nYou can add an optional message:`);
    if (reason === null) return;
    
    try {
        await updateDoc(doc(db, "members", memberId), {
            approvalStatus: 'approved',
            approvedAt: new Date().toISOString(),
            approvedBy: currentUser?.email,
            approvalNote: reason || 'Approved by admin'
        });
        
        await addApprovalNotification(member, 'approved', reason);
        showToast(`${member.fullName} has been approved!`, 'success');
        notifyApprovedBySms([memberId]);
        selectedPendingMembers.delete(memberId);
        renderMembersPage();
        renderDashboardPage();
        if (activeTab === 'pending') renderPendingApprovalsPage();
        updatePendingBadge();
    } catch (error) {
        console.error("Error approving member:", error);
        showToast("Error approving member: " + error.message, 'error');
    }
}

async function rejectMember(memberId) {
    const member = membersList.find(m => m.id === memberId);
    if (!member) return;
    
    const reason = prompt(`Reject ${member.fullName}'s registration?\n\nPlease provide a reason for rejection:`);
    if (!reason || reason.trim() === '') {
        showToast("A reason is required for rejection", 'warning');
        return;
    }
    
    try {
        await updateDoc(doc(db, "members", memberId), {
            approvalStatus: 'rejected',
            rejectionReason: reason,
            rejectedAt: new Date().toISOString(),
            rejectedBy: currentUser?.email
        });
        
        await addApprovalNotification(member, 'rejected', reason);
        showToast(`${member.fullName} has been rejected.`, 'warning');
        selectedPendingMembers.delete(memberId);
        renderMembersPage();
        renderDashboardPage();
        if (activeTab === 'pending') renderPendingApprovalsPage();
        updatePendingBadge();
    } catch (error) {
        console.error("Error rejecting member:", error);
        showToast("Error rejecting member: " + error.message, 'error');
    }
}

// ==================== LOAD CURRENT USER DATA ====================
async function loadCurrentUserData(uid) {
    try {
        const userDocRef = doc(db, "users", uid);
        const userDoc = await getDoc(userDocRef);
        
        if (userDoc.exists()) {
            currentUserData = userDoc.data();
            // Support both field names: 'name' and 'fullName'
            if (!currentUserData.fullName && currentUserData.name) {
                currentUserData.fullName = currentUserData.name;
            }
            if (!currentUserData.name && currentUserData.fullName) {
                currentUserData.name = currentUserData.fullName;
            }
        } else if (currentUser.email === BOOTSTRAP_SUPER_ADMIN) {
            // First-time setup for the original super admin account only.
            const userData = {
                email: currentUser.email,
                name: 'Super Admin',
                fullName: 'Super Admin',
                role: 'super_admin',
                branchId: null,
                branchName: 'All Branches',
                createdAt: new Date().toISOString()
            };
            await setDoc(doc(db, "users", uid), userData);
            currentUserData = userData;
        } else {
            // Any other Firebase account without an admin profile is NOT an admin.
            currentUserData = null;
            showToast("This account does not have admin access. Ask the Super Admin to add you.", 'error');
            await signOut(auth);
            return false;
        }
        if (!['super_admin', 'branch_admin'].includes(currentUserData.role)) {
            currentUserData = null;
            showToast("This account does not have admin access.", 'error');
            await signOut(auth);
            return false;
        }
        
        // Update UI with user info
        const roleDisplay = document.getElementById('userRoleDisplay');
        const branchDisplay = document.getElementById('userBranchDisplay');
        const emailDisplay = document.getElementById('currentUserEmail');
        
        if (roleDisplay) {
            if (currentUserData.role === 'super_admin') {
                roleDisplay.innerHTML = '<i class="fas fa-crown"></i> Super Admin';
            } else {
                roleDisplay.innerHTML = '<i class="fas fa-user-tie"></i> Branch Admin';
            }
        }
        
        if (branchDisplay) {
            if (currentUserData.role === 'super_admin') {
                branchDisplay.innerText = 'Access: All Branches';
            } else {
                branchDisplay.innerText = `Branch: ${currentUserData.branchName || 'Not Assigned'}`;
            }
        }
        
        if (emailDisplay) {
            emailDisplay.innerText = currentUser.email;
        }
        
        // Show/hide tabs based on role
        const branchesNavItem = document.querySelector('.nav-item[data-tab="branches"]');
        const adminsNavItem = document.querySelector('.nav-item[data-tab="admins"]');
        
        if (currentUserData.role !== 'super_admin') {
            if (branchesNavItem) branchesNavItem.style.display = 'none';
            if (adminsNavItem) adminsNavItem.style.display = 'none';
        } else {
            if (branchesNavItem) branchesNavItem.style.display = 'flex';
            if (adminsNavItem) adminsNavItem.style.display = 'flex';
        }
        
        // Load data
        await loadBranches();
        await loadCustomFields();
        
        // Setup listeners
        setupMembersListener();
        setupNotificationsListener();
        setupAnnouncementsListener();
        setupDevotionalsListener();
        setupPinResetRequestsListener();
        
        // Load initial tab (the one open before a refresh, if any)
        restoreTab();
        loadTabContent();
        
        return true;
    } catch (error) {
        console.error("Error loading user data:", error);
        return false;
    }
}

// ==================== LOAD TAB CONTENT ====================
async function loadTabContent() {
    if (activeTab === 'dashboard') {
        renderDashboardPage();
    } else if (activeTab === 'pending') {
        renderPendingApprovalsPage();
    } else if (activeTab === 'members') {
        renderMembersPage();
    } else if (activeTab === 'branches') {
        await renderBranchesTab();
    } else if (activeTab === 'admins') {
        await renderAdminsTab();
    } else if (activeTab === 'announcements') {
        renderAnnouncementsPage();
    } else if (activeTab === 'devotionals') {
        renderDevotionalsPage();
    } else if (activeTab === 'pinresetrequests') {
        renderPinResetRequestsPage();
    } else if (activeTab === 'settings') {
        renderSettingsTab();
    } else if (activeTab === 'sms') {
        renderSmsPage();
    }
}

// ==================== MARK ALL NOTIFICATIONS READ ====================
async function markAllNotificationsRead() {
    try {
        const batch = writeBatch(db);
        notifications.forEach(notif => {
            if (!notif.read) {
                const ref = doc(db, "notifications", notif.id);
                batch.update(ref, { read: true });
            }
        });
        await batch.commit();
        showToast("All notifications marked as read");
    } catch (error) {
        console.error("Failed to mark all as read:", error);
        showToast("Error marking notifications as read", 'error');
    }
}

async function clearAllNotifications() {
    if (confirm("Delete all notifications? This action cannot be undone.")) {
        try {
            const batch = writeBatch(db);
            notifications.forEach(notif => {
                const ref = doc(db, "notifications", notif.id);
                batch.delete(ref);
            });
            await batch.commit();
            showToast("All notifications cleared");
        } catch (error) {
            console.error("Failed to clear notifications:", error);
            showToast("Error clearing notifications", 'error');
        }
    }
}

// ==================== INIT APP ====================
async function initApp() {
    const mobileToggle = document.getElementById('mobileMenuToggle');
    if (mobileToggle) {
        mobileToggle.addEventListener('click', () => {
            document.getElementById('sidebar').classList.toggle('open');
        });
    }
    
    document.addEventListener('click', (e) => {
        const sidebar = document.getElementById('sidebar');
        const toggle = document.getElementById('mobileMenuToggle');
        if (window.innerWidth < 768 && sidebar && sidebar.classList.contains('open') && 
            !sidebar.contains(e.target) && e.target !== toggle && !toggle?.contains(e.target)) {
            sidebar.classList.remove('open');
        }
    });
    
    const notificationBell = document.getElementById('notificationBell');
    const notificationPanel = document.getElementById('notificationPanel');
    const closePanelBtn = document.getElementById('closeNotificationPanel');
    const markAllReadBtn = document.getElementById('markAllReadBtn');
    const clearAllBtn = document.getElementById('clearAllNotificationsBtn');
    
    if (notificationBell) {
        notificationBell.addEventListener('click', () => {
            renderNotificationPanel();
            notificationPanel.classList.toggle('open');
        });
    }
    
    if (closePanelBtn) {
        closePanelBtn.addEventListener('click', () => {
            notificationPanel.classList.remove('open');
        });
    }
    
    if (markAllReadBtn) {
        markAllReadBtn.addEventListener('click', markAllNotificationsRead);
    }
    
    if (clearAllBtn) {
        clearAllBtn.addEventListener('click', clearAllNotifications);
    }
    
    document.querySelectorAll('.nav-item').forEach(el => {
        el.addEventListener('click', (e) => {
            e.preventDefault();
            activeTab = el.dataset.tab;
            rememberTab(activeTab);
            const span = el.querySelector('span');
            document.getElementById('pageTitle').innerHTML = span ? span.innerHTML : 'Dashboard';
            document.querySelectorAll('.nav-item').forEach(item => item.classList.remove('active'));
            el.classList.add('active');
            if (window.innerWidth < 768) document.getElementById('sidebar').classList.remove('open');
            loadTabContent();
        });
    });
    
    document.getElementById('loginForm')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const btn = document.getElementById('loginBtn');
        const email = document.getElementById('loginEmail').value;
        const password = document.getElementById('loginPassword').value;
        
        btn.innerHTML = '<i class="fas fa-spinner fa-pulse"></i> Signing in...';
        btn.disabled = true;
        
        try {
            await signInWithEmailAndPassword(auth, email, password);
        } catch (error) {
            const friendly = {
                'auth/invalid-credential': 'Incorrect email or password.',
                'auth/wrong-password': 'Incorrect email or password.',
                'auth/user-not-found': 'Incorrect email or password.',
                'auth/too-many-requests': 'Too many attempts. Please wait a few minutes and try again.',
                'auth/network-request-failed': 'Network error. Check your connection.'
            };
            showToast(friendly[error.code] || ("Login failed: " + error.message), 'error');
            btn.innerHTML = '<i class="fas fa-sign-in-alt"></i> Sign In';
            btn.disabled = false;
        }
    });
    
 document.getElementById('logoutBtn')?.addEventListener('click', async () => { 
        rememberTab('members');
        await signOut(auth); 
        window.location.reload(); 
    });
}

// ==================== AUTH STATE ====================
onAuthStateChanged(auth, async (user) => {
    if (user) {
        currentUser = user;
        const success = await loadCurrentUserData(user.uid);
        document.body.classList.remove('loading');
        document.body.classList.add('loaded');
        if (success && currentUserData) {
            showDashboard();
        } else if (auth.currentUser) {
            hideDashboard();
            showToast("Could not load your admin profile. Check your connection and refresh.", 'error');
        } else {
            hideDashboard();
        }
    } else {
        currentUser = null;
        currentUserData = null;
        hideDashboard();
        document.body.classList.remove('loading');
        document.body.classList.add('loaded');
    }
});

initApp();
// Never leave the splash up forever (e.g. offline on first load).
setTimeout(() => { if (document.documentElement.classList.contains('booting')) hideDashboard(); }, 10000);
// ==================== SMS (ProfJero Connect) ====================
// All SMS goes through the server API (/api/admin/...), which holds the ProfJero key
// and looks up members' phone numbers itself — the browser never sees the key.
let smsStatus = null;          // { configured, senderId, availableUnits, lowBalance }
let smsHistory = [];
let smsSelected = new Set();

async function adminApi(path, body, method = 'POST') {
    const idToken = await auth.currentUser.getIdToken();
    let res;
    try {
        res = await fetch(`/api/${path}`, {
            method,
            headers: { 'content-type': 'application/json', authorization: `Bearer ${idToken}` },
            body: method === 'GET' ? undefined : JSON.stringify(body || {})
        });
    } catch {
        throw new Error('You appear to be offline.');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) {
        const err = new Error(data.error || (res.status === 404 ? 'The server API is not deployed yet.' : 'Something went wrong. Please try again.'));
        err.status = res.status;
        err.errors = data.errors;
        err.code = data.code;
        throw err;
    }
    return data;
}

async function loadSmsStatus(force = false) {
    if (smsStatus && !force) return smsStatus;
    try {
        smsStatus = await adminApi('admin/sms/status', null, 'GET');
    } catch (e) {
        smsStatus = { configured: false, error: e.message };
    }
    return smsStatus;
}

async function loadSmsHistory() {
    try {
        const base = collection(db, 'smsBatches');
        const q = currentUserData?.role === 'super_admin'
            ? query(base, orderBy('createdAt', 'desc'), limit(50))
            : query(base, where('branchId', '==', currentUserData?.branchId || '__none__'));
        const snap = await getDocs(q);
        smsHistory = snap.docs.map(d => ({ id: d.id, ...d.data() }))
            .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt))).slice(0, 50);
    } catch (e) {
        console.error('Could not load SMS history', e);
        smsHistory = [];
    }
}

function maskPhone(p) {
    const s = String(p || '');
    return s.length >= 7 ? `${s.slice(0, 3)}****${s.slice(-3)}` : s;
}

function smsStatusBadge(status) {
    const map = { completed: ['#e8f5e9', '#2e7d32'], partial: ['#fff8e1', '#b26a00'], failed: ['#ffebee', '#c62828'], scheduled: ['#e3f2fd', '#1565c0'] };
    const [bg, fg] = map[status] || ['#f1f0f9', '#241a6b'];
    return `<span class="status-badge" style="background:${bg};color:${fg};">${escapeHtml(status || 'sent')}</span>`;
}

function smsApprovedMembers() {
    return membersList.filter(m => m.approvalStatus === 'approved'
        && (currentUserData?.role === 'super_admin' || m.branchId === currentUserData?.branchId));
}

const SMS_KIND_LABELS = {
    bulk: 'Bulk message', memberRegistered: 'Registration', memberApproved: 'Approval', resetCode: 'PIN reset code',
    resetLimit: 'Reset limit reached', newPin: 'New PIN', adminWelcome: 'New admin', adminPassword: 'Admin password reset'
};

/** Automatic message templates. Everyone sees them; only the Super Admin can edit. */
async function renderSmsTemplates(isSuper, status) {
    const card = document.getElementById('smsTemplatesCard');
    if (!card) return;
    let settings;
    try {
        settings = await adminApi('admin/sms/settings', null, 'GET');
    } catch (e) {
        card.innerHTML = `<div class="sms-card sms-warn"><i class="fas fa-triangle-exclamation"></i><div>${escapeHtml(e.message)}</div></div>`;
        return;
    }
    if (activeTab !== 'sms' || !document.body.contains(card)) return;
    const ro = isSuper ? '' : 'disabled';
    card.innerHTML = `
        <form id="smsTplForm" class="sms-card sms-templates" novalidate>
            <h3><i class="fas fa-robot"></i> Automatic messages</h3>
            <p class="sms-muted sms-help">These are sent automatically. Fields in {braces} are filled in for each person.
                PINs, codes and passwords are always random, and they are hidden (****) in the message history.
                ${isSuper ? '' : '<br><strong>Only the Super Admin can change these.</strong>'}</p>
            <div class="form-group">
                <label for="tplSender">Sender ID for automatic messages</label>
                <select id="tplSender" ${ro}>
                    ${(status.senderIds || []).map(id => `<option value="${escapeHtml(id)}" ${id === (settings.defaultSenderId || status.defaultSenderId) ? 'selected' : ''}>${escapeHtml(id)}</option>`).join('') || '<option value="">No approved Sender ID</option>'}
                </select>
            </div>
            <div class="sms-tpl-grid">
            ${Object.entries(settings.templates).map(([key, t]) => `
                <div class="sms-tpl" data-key="${escapeHtml(key)}">
                    <div class="sms-tpl-head">
                        <strong>${escapeHtml(t.label)}</strong>
                        ${t.optional ? `<label class="sms-switch"><input type="checkbox" class="tpl-enabled" ${t.enabled ? 'checked' : ''} ${ro}> On</label>` : '<span class="sms-muted">Always on</span>'}
                    </div>
                    <p class="sms-muted">${escapeHtml(t.description)}</p>
                    <div class="sms-fields">${t.fields.map(f => `<button type="button" class="sms-chip tpl-chip" data-field="${escapeHtml(f)}" ${ro}>{${escapeHtml(f)}}${t.required.includes(f) ? ' *' : ''}</button>`).join('')}</div>
                    <textarea class="tpl-text" rows="4" maxlength="${MAX_TEMPLATE_LENGTH}" ${ro}>${escapeHtml(t.text)}</textarea>
                    <div class="sms-meta"><span class="tpl-error"></span>${isSuper ? '<button type="button" class="link-btn tpl-default">Restore default</button>' : ''}</div>
                </div>`).join('')}
            </div>
            ${isSuper ? '<div class="sms-actions"><button type="submit" class="btn-gold" id="tplSaveBtn"><i class="fas fa-save"></i> Save automatic messages</button></div>' : ''}
        </form>`;
    if (!isSuper) return;
    const form = document.getElementById('smsTplForm');
    form.querySelectorAll('.sms-tpl').forEach(box => {
        const key = box.dataset.key;
        const area = box.querySelector('.tpl-text');
        const check = () => { box.querySelector('.tpl-error').textContent = validateTemplate(key, area.value); };
        area.addEventListener('input', check);
        box.querySelectorAll('.tpl-chip').forEach(chip => chip.addEventListener('click', () => {
            const token = `{${chip.dataset.field}}`;
            const { selectionStart: a, selectionEnd: b, value } = area;
            area.value = value.slice(0, a) + token + value.slice(b);
            area.focus();
            area.selectionStart = area.selectionEnd = a + token.length;
            check();
        }));
        box.querySelector('.tpl-default')?.addEventListener('click', () => { area.value = settings.templates[key].defaultText; check(); });
    });
    form.addEventListener('submit', async e => {
        e.preventDefault();
        const templates = {};
        let firstError = '';
        form.querySelectorAll('.sms-tpl').forEach(box => {
            const key = box.dataset.key;
            const text = box.querySelector('.tpl-text').value.trim();
            const err = validateTemplate(key, text);
            box.querySelector('.tpl-error').textContent = err;
            if (err && !firstError) firstError = err;
            templates[key] = { text, enabled: box.querySelector('.tpl-enabled') ? box.querySelector('.tpl-enabled').checked : true };
        });
        if (firstError) { showToast(firstError, 'warning'); return; }
        const btn = document.getElementById('tplSaveBtn');
        btn.disabled = true;
        try {
            await adminApi('admin/sms/settings', { templates, defaultSenderId: document.getElementById('tplSender').value });
            showToast('✅ Automatic messages saved', 'success');
        } catch (err) {
            showToast(err.message, 'error');
        } finally {
            btn.disabled = false;
        }
    });
}

async function renderSmsPage() {
    const container = document.getElementById('tabContent');
    if (!container) return;
    container.innerHTML = `<div class="loading-spinner"><i class="fas fa-spinner fa-pulse"></i><p>Loading SMS…</p></div>`;
    const [status] = await Promise.all([loadSmsStatus(true), loadSmsHistory()]);
    if (activeTab !== 'sms') return;
    const isSuper = currentUserData?.role === 'super_admin';
    const myBranch = branchesList.find(b => b.id === currentUserData?.branchId);
    const approved = smsApprovedMembers();

    const statusCard = !status.configured ? `
        <div class="sms-card sms-warn">
            <i class="fas fa-triangle-exclamation"></i>
            <div><strong>SMS is not set up yet.</strong>
            <p>${status.error ? escapeHtml(status.error) : 'Add <code>PROFJERO_SMS_API_KEY</code> and <code>PROFJERO_SMS_SENDER_ID</code> to the Cloudflare Pages project settings, then redeploy.'}</p></div>
        </div>` : `
        <div class="sms-stats">
            <div class="sms-stat"><span class="sms-stat-label">Approved Sender IDs</span><span class="sms-stat-value">${(status.senderIds || []).length}</span>
                <span class="sms-stat-sub">${escapeHtml((status.senderIds || []).join(', ') || 'None yet — request one in ProfJero')}</span></div>
            <div class="sms-stat ${status.lowBalance ? 'low' : ''}"><span class="sms-stat-label">Units available</span>
                <span class="sms-stat-value" id="smsBalance">${status.availableUnits == null ? '—' : Number(status.availableUnits).toLocaleString()}</span>
                ${status.lowBalance ? '<span class="sms-stat-note">Low balance — top up in your ProfJero dashboard</span>' : ''}
                ${status.balanceError ? `<span class="sms-stat-note">${escapeHtml(status.balanceError)}</span>` : ''}</div>
            <div class="sms-stat"><span class="sms-stat-label">Approved members</span><span class="sms-stat-value">${approved.length}</span></div>
        </div>`;

    container.innerHTML = `
        ${statusCard}
        <div class="sms-layout">
            <form id="smsForm" class="sms-card" novalidate>
                <h3><i class="fas fa-paper-plane"></i> New message</h3>
                <div class="form-group">
                    <label for="smsSender">Send as (Sender ID)</label>
                    <select id="smsSender">${(status.senderIds || []).map(id => `<option value="${escapeHtml(id)}" ${id === status.defaultSenderId ? 'selected' : ''}>${escapeHtml(id)}</option>`).join('') || '<option value="">No approved Sender ID</option>'}</select>
                </div>
                <div class="form-group">
                    <label for="smsAudience">Send to</label>
                    <select id="smsAudience">
                        <option value="all">${isSuper ? 'All approved members' : `All approved members of ${escapeHtml(myBranch?.name || 'my branch')}`}</option>
                        ${isSuper ? '<option value="branch">Approved members of one branch</option>' : ''}
                        <option value="members">Selected members…</option>
                    </select>
                </div>
                <div class="form-group" id="smsBranchGroup" hidden>
                    <label for="smsBranch">Branch</label>
                    <select id="smsBranch">${branchesList.map(b => `<option value="${escapeHtml(b.id)}">${escapeHtml(b.name)}</option>`).join('')}</select>
                </div>
                <div class="form-group" id="smsTypeGroup">
                    <label for="smsType">Membership type</label>
                    <select id="smsType"><option value="">Any</option><option value="regular">Regular</option><option value="distant">Distant</option></select>
                </div>
                <div class="form-group" id="smsPickGroup" hidden>
                    <label for="smsPickSearch">Members <span id="smsPickCount" class="sms-muted"></span></label>
                    <input id="smsPickSearch" type="search" placeholder="Search by name or phone">
                    <div id="smsPickList" class="sms-pick-list"></div>
                </div>
                <div class="form-group">
                    <label for="smsMessage">Message</label>
                    <div class="sms-fields">Insert:
                        ${SMS_FIELDS.map(f => `<button type="button" class="sms-chip" data-field="${f}">{${f}}</button>`).join('')}
                    </div>
                    <textarea id="smsMessage" rows="6" maxlength="${MAX_SMS_LENGTH}" placeholder="Hello {first_name}, youth rally this Saturday at 4pm. God bless!"></textarea>
                    <div class="sms-meta"><span id="smsCounter">0 characters · 0 SMS pages</span><span id="smsUnicode"></span></div>
                </div>
                <div class="sms-preview" id="smsPreview" hidden><span class="sms-muted">Preview</span><p></p></div>
                <div class="checkbox-group">
                    <input type="checkbox" id="smsScheduleToggle"><label for="smsScheduleToggle">Schedule for later</label>
                </div>
                <div class="form-group" id="smsScheduleGroup" hidden>
                    <label for="smsScheduleAt">Send at</label>
                    <input type="datetime-local" id="smsScheduleAt">
                </div>
                <div id="smsEstimate" class="sms-estimate" hidden></div>
                <div class="sms-actions">
                    <button type="button" id="smsEstimateBtn" class="btn-outline" ${status.configured ? '' : 'disabled'}><i class="fas fa-calculator"></i> Check cost</button>
                    <button type="submit" id="smsSendBtn" class="btn-gold" ${status.configured && (status.senderIds || []).length ? '' : 'disabled'}><i class="fas fa-paper-plane"></i> Send</button>
                </div>
            </form>
            <div class="sms-card">
                <h3><i class="fas fa-clock-rotate-left"></i> Recent messages</h3>
                <div class="table-responsive">
                    <table class="data-table sms-history">
                        <thead><tr><th>Message</th><th>To</th><th>Status</th><th>Date</th><th></th></tr></thead>
                        <tbody>
                        ${smsHistory.length === 0 ? `<tr><td colspan="5"><div class="empty-state"><i class="fas fa-comment-sms"></i><p>No messages sent yet.</p></div></td></tr>` : ''}
                        ${smsHistory.map(h => `
                            <tr>
                                <td class="sms-history-msg"><span class="sms-kind">${escapeHtml(SMS_KIND_LABELS[h.kind] || 'Bulk message')}${h.senderId ? ` · ${escapeHtml(h.senderId)}` : ''}</span>${escapeHtml(h.message || '')}</td>
                                <td>${escapeHtml(h.audience || '')}<br><small class="sms-muted">${Number(h.recipients || 0)} recipient${h.recipients === 1 ? '' : 's'}${h.deliveredCount ? ` · ${Number(h.deliveredCount)} delivered` : ''}${h.failedCount ? ` · ${Number(h.failedCount)} failed` : ''}</small></td>
                                <td>${smsStatusBadge(h.scheduled ? 'scheduled' : h.status)}</td>
                                <td><small>${h.scheduleAt ? `Scheduled for<br>${escapeHtml(new Date(h.scheduleAt).toLocaleString())}` : escapeHtml(h.createdAt ? new Date(h.createdAt).toLocaleString() : '—')}</small><br><small class="sms-muted">${escapeHtml(h.sentBy || '')}</small></td>
                                <td>${h.providerBatchId ? `<button class="action-btn sms-refresh" data-id="${escapeHtml(h.id)}" title="Refresh delivery status"><i class="fas fa-rotate"></i></button>` : ''}</td>
                            </tr>`).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
        <div id="smsTemplatesCard"></div>`;

    renderSmsTemplates(isSuper, status);
    const $ = id => document.getElementById(id);
    const audienceSel = $('smsAudience');
    const msgBox = $('smsMessage');
    let requestId = crypto.randomUUID();
    let lastEstimateKey = null;

    const payload = () => {
        const type = audienceSel.value;
        const audience = { type };
        if (type === 'branch') audience.branchId = $('smsBranch').value;
        if (type === 'members') audience.memberIds = [...smsSelected];
        else if ($('smsType').value) audience.memberType = $('smsType').value;
        const body = { message: msgBox.value.trim(), audience, senderId: $('smsSender').value };
        if ($('smsScheduleToggle').checked && $('smsScheduleAt').value) body.scheduleAt = new Date($('smsScheduleAt').value).toISOString();
        return body;
    };

    const invalidate = () => { $('smsEstimate').hidden = true; lastEstimateKey = null; };

    const renderPickList = () => {
        const term = $('smsPickSearch').value.trim().toLowerCase();
        const list = approved.filter(m => !term || (m.fullName || '').toLowerCase().includes(term) || (m.contact || '').includes(term)).slice(0, 200);
        $('smsPickList').innerHTML = list.length ? list.map(m => `
            <label class="sms-pick"><input type="checkbox" value="${escapeHtml(m.id)}" ${smsSelected.has(m.id) ? 'checked' : ''}>
                <span>${escapeHtml(m.fullName || 'Unnamed')}</span><small>${escapeHtml(m.contact || 'no phone')} · ${escapeHtml(m.branchName || '')}</small></label>`).join('')
            : '<p class="sms-muted" style="padding:.75rem">No approved members match.</p>';
        $('smsPickCount').textContent = smsSelected.size ? `(${smsSelected.size} selected)` : '';
    };

    const updateCounter = () => {
        const msg = msgBox.value;
        const sample = approved[0] ? { first_name: (approved[0].fullName || 'Ama').split(' ')[0], name: approved[0].fullName || 'Ama Mensah', branch: approved[0].branchName || 'MYF' } : { first_name: 'Ama', name: 'Ama Mensah', branch: 'MYF' };
        const rendered = renderSms(msg, sample);
        const info = smsPages(rendered);
        $('smsCounter').textContent = `${msg.length} / ${MAX_SMS_LENGTH} characters · about ${info.pages} SMS page${info.pages === 1 ? '' : 's'} per person`;
        $('smsUnicode').textContent = info.unicode ? 'Contains emoji/special characters: 70 characters per page' : '';
        const unknown = unknownPlaceholders(msg);
        const preview = $('smsPreview');
        preview.hidden = !msg.trim();
        preview.querySelector('p').textContent = unknown.length ? `Unknown field: ${unknown.map(f => `{${f}}`).join(', ')}` : rendered;
        preview.classList.toggle('bad', unknown.length > 0);
        invalidate();
    };

    audienceSel.addEventListener('change', () => {
        $('smsBranchGroup').hidden = audienceSel.value !== 'branch';
        $('smsPickGroup').hidden = audienceSel.value !== 'members';
        $('smsTypeGroup').hidden = audienceSel.value === 'members';
        if (audienceSel.value === 'members') renderPickList();
        invalidate();
    });
    ['smsBranch', 'smsType', 'smsScheduleAt', 'smsSender'].forEach(id => $(id).addEventListener('change', invalidate));
    $('smsScheduleToggle').addEventListener('change', e => { $('smsScheduleGroup').hidden = !e.target.checked; invalidate(); });
    $('smsPickSearch').addEventListener('input', renderPickList);
    $('smsPickList').addEventListener('change', e => {
        if (e.target.type !== 'checkbox') return;
        e.target.checked ? smsSelected.add(e.target.value) : smsSelected.delete(e.target.value);
        $('smsPickCount').textContent = smsSelected.size ? `(${smsSelected.size} selected)` : '';
        invalidate();
    });
    msgBox.addEventListener('input', updateCounter);
    document.querySelectorAll('.sms-chip').forEach(chip => chip.addEventListener('click', () => {
        const token = `{${chip.dataset.field}}`;
        const { selectionStart: a, selectionEnd: b, value } = msgBox;
        msgBox.value = value.slice(0, a) + token + value.slice(b);
        msgBox.focus();
        msgBox.selectionStart = msgBox.selectionEnd = a + token.length;
        updateCounter();
    }));

    const validate = () => {
        const body = payload();
        if (!body.message) { showToast('Write a message first', 'warning'); msgBox.focus(); return null; }
        if (unknownPlaceholders(body.message).length) { showToast(`You can only use ${SMS_FIELDS.map(f => `{${f}}`).join(', ')}`, 'warning'); return null; }
        if (body.audience.type === 'members' && !body.audience.memberIds.length) { showToast('Select at least one member', 'warning'); return null; }
        if ($('smsScheduleToggle').checked && !body.scheduleAt) { showToast('Choose when to send', 'warning'); return null; }
        return body;
    };

    const estimate = async body => {
        const est = await adminApi('admin/sms/estimate', body);
        const box = $('smsEstimate');
        box.hidden = false;
        box.className = `sms-estimate ${est.sufficient ? '' : 'bad'}`;
        box.innerHTML = `<strong>${est.recipients.toLocaleString()}</strong> recipient${est.recipients === 1 ? '' : 's'} · <strong>${Number(est.units).toLocaleString()}</strong> unit${est.units === 1 ? '' : 's'}
            · ${Number(est.availableUnits).toLocaleString()} available
            ${est.skipped ? `<br><small>${est.skipped} member${est.skipped === 1 ? '' : 's'} skipped (no valid phone number)</small>` : ''}
            ${est.sufficient ? '' : '<br><strong>Not enough units — top up your ProfJero wallet first.</strong>'}`;
        lastEstimateKey = JSON.stringify(body);
        return est;
    };

    $('smsEstimateBtn').addEventListener('click', async () => {
        const body = validate();
        if (!body) return;
        const btn = $('smsEstimateBtn');
        btn.disabled = true;
        try { await estimate(body); } catch (e) { showToast(e.message, 'error'); } finally { btn.disabled = false; }
    });

    $('smsForm').addEventListener('submit', async e => {
        e.preventDefault();
        const body = validate();
        if (!body) return;
        const btn = $('smsSendBtn');
        btn.disabled = true;
        const original = btn.innerHTML;
        btn.innerHTML = '<i class="fas fa-spinner fa-pulse"></i> Sending…';
        try {
            const est = await estimate(body);
            if (!est.sufficient) return;
            const when = body.scheduleAt ? `on ${new Date(body.scheduleAt).toLocaleString()}` : 'now';
            if (!confirm(`Send this SMS as ${est.senderId} ${when} to ${est.recipients} member${est.recipients === 1 ? '' : 's'}?\n\nIt will use about ${est.units} unit${est.units === 1 ? '' : 's'}.\n\nExample:\n${est.sample}`)) return;
            const res = await adminApi('admin/sms/send', { ...body, requestId });
            showToast(res.batch?.scheduled ? '📅 SMS scheduled' : `✅ SMS sent to ${res.batch?.recipients ?? est.recipients} member(s)`, 'success');
            requestId = crypto.randomUUID();
            smsSelected = new Set();
            await renderSmsPage();
        } catch (err) {
            showToast(err.message, 'error');
        } finally {
            if (document.body.contains(btn)) { btn.disabled = false; btn.innerHTML = original; }
        }
    });

    document.querySelectorAll('.sms-refresh').forEach(b => b.addEventListener('click', async () => {
        b.disabled = true;
        try {
            await adminApi('admin/sms/batch', { id: b.dataset.id });
            await renderSmsPage();
        } catch (err) {
            showToast(err.message, 'error');
            b.disabled = false;
        }
    }));
}

/** Texts newly approved members (if the "Member approved" message is on). Never blocks the UI. */
function notifyApprovedBySms(memberIds) {
    if (!memberIds.length) return;
    loadSmsStatus().then(st => {
        if (!st?.configured) return;
        return adminApi('admin/member-approved', { memberIds }).then(r => {
            if (r.sent) showToast(`📱 Approval SMS sent to ${r.sent} member${r.sent === 1 ? '' : 's'}`, 'info');
        });
    }).catch(e => console.warn('Approval SMS failed', e));
}

/** Asks how a new PIN should reach the member. Resolves 'sms', 'screen' or null (cancelled). */
function choosePinDelivery(member) {
    return new Promise(resolve => {
        const canSms = smsStatus?.configured && /^0\d{9}$/.test(String(member.contact || '').replace(/[\s-]/g, '').replace(/^(\+?233)/, '0'));
        const modal = document.createElement('div');
        modal.className = 'modal-overlay';
        modal.innerHTML = `
            <div class="modal-container" style="max-width: 460px;">
                <div class="modal-header"><h3><i class="fas fa-key"></i> Reset PIN</h3><button class="modal-close">&times;</button></div>
                <div class="modal-body">
                    <p>A new random PIN will be created for <strong>${escapeHtml(member.fullName || 'this member')}</strong>. How should they get it?</p>
                    <div class="pin-choice">
                        <button type="button" class="pin-choice-btn" data-choice="sms" ${canSms ? '' : 'disabled'}>
                            <i class="fas fa-comment-sms"></i>
                            <span><strong>Text it to the member</strong><small>${canSms ? `Sent by SMS to ${escapeHtml(maskPhone(member.contact))}. You won't see the PIN.` : (smsStatus?.configured ? 'No valid phone number on record.' : 'SMS is not set up yet.')}</small></span>
                        </button>
                        <button type="button" class="pin-choice-btn" data-choice="screen">
                            <i class="fas fa-eye"></i>
                            <span><strong>Show it to me</strong><small>Shown once on this screen; give it to the member privately.</small></span>
                        </button>
                    </div>
                </div>
            </div>`;
        const done = v => { modal.remove(); resolve(v); };
        modal.querySelector('.modal-close').addEventListener('click', () => done(null));
        modal.addEventListener('click', e => { if (e.target === modal) done(null); });
        modal.querySelectorAll('.pin-choice-btn').forEach(b => b.addEventListener('click', () => done(b.dataset.choice)));
        document.body.appendChild(modal);
    });
}
