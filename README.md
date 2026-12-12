# Methodist Youth Fellowship – Asamankese Circuit

Member platform (`members/`) and admin portal (`admin/`) for the MYF, hosted on Cloudflare Pages with
Firebase (Firestore + Auth) for data, Cloudinary for images and ProfJero Connect for SMS.

| Folder | What it is | Deployed at |
| --- | --- | --- |
| `members/` | Public site + members-only community (PWA) | e.g. `askese-myf-register.pages.dev` |
| `admin/` | Admin portal (PWA) | e.g. `myf-askese.pages.dev` |
| `shared/api/` | Server API (Cloudflare Pages Functions), used by both sites | `/api/*` on each site |
| `firestore.rules` | Database security rules — **this is what keeps member data private** | Firebase |

## Who can see what

| | Visitor | Pending / rejected | Approved member | Admin |
| --- | :-: | :-: | :-: | :-: |
| Announcements, daily devotion, word for today (once their publish time has passed) | ✅ | ✅ | ✅ | ✅ |
| Scheduled and draft content | ❌ | ❌ | ❌ | ✅ |
| Register / reset PIN (SMS code or admin request) | ✅ | ✅ | ✅ | – |
| Data bundle prices | ✅ | ✅ | ✅ | ✅ |
| Buy data bundles (own orders only) | ❌ | ❌ | ✅ | – |
| Send bulk SMS, text a new PIN to a member | ❌ | ❌ | ❌ | ✅ (branch admins: own branch) |
| Member directory, profiles, chat, presence | ❌ | ❌ (own record only) | ✅ approved members only | ✅ |
| PIN hashes | ❌ | ❌ | ❌ | write only |

Members log in with phone + 4-digit PIN through `POST /api/login`. The server checks the PIN against a salted
PBKDF2 hash (stored in `memberSecrets`, never readable by browsers), locks the account for 15 minutes after
5 wrong attempts, and returns a Firebase custom token with `{ role: 'member', memberId }`. Firestore rules
then re-check on every request that the member is still approved, so rejecting someone revokes access immediately.

## One-time setup

### 1. Cloudflare Pages (both projects)
Build settings: **Framework preset: None**, build command empty (or `exit 0`).

* Members project: build output directory `members` *(or root directory `members`, output `.`)*
* Admin project: build output directory `admin` *(or root directory `admin`, output `.`)*

The API is picked up automatically from `functions/` (repo root) or `members/functions` / `admin/functions`,
whichever matches the project's root directory.

Add these under **Settings → Variables and Secrets** (Production *and* Preview) on **both** projects:

| Name | Type | Value |
| --- | --- | --- |
| `FIREBASE_SERVICE_ACCOUNT` | Secret | Full JSON of a service-account key (Firebase console → Project settings → Service accounts → *Generate new private key*) |
| `FIREBASE_PROJECT_ID` | Variable | `methodist-youth-fellowship` |
| `CLOUDINARY_CLOUD_NAME` | Variable | from the Cloudinary dashboard |
| `CLOUDINARY_API_KEY` | Variable | from the Cloudinary dashboard |
| `CLOUDINARY_API_SECRET` | Secret | from the Cloudinary dashboard |
| `CLOUDINARY_FOLDER` | Variable | optional, defaults to `myf` |
| `PROFJERO_SMS_API_KEY` | Secret | ProfJero Connect secret key (`pk_live_…`, from *API & Integrations*) |
| `PROFJERO_SMS_SENDER_ID` | Variable | optional fallback Sender ID; admins choose from all **approved** Sender IDs on the account |
| `MEMBER_SITE_URL` | Variable | recommended, e.g. `https://askese-myf-register.pages.dev` — the `{login_url}` in member texts |
| `ADMIN_SITE_URL` | Variable | optional, e.g. `https://myf-askese.pages.dev` — the `{login_url}` in admin texts (defaults to the admin site itself) |

Check it worked: `https://<site>/api/health` should return `{"ok":true,"firebase":true,"cloudinary":true,"sms":true}`.

### SMS (ProfJero Connect)
The API key stays on the server; browsers only call `/api/...`.

* **Sender IDs:** every Sender ID with status *approved* on the ProfJero account is listed in the admin portal.
  Admins pick one per bulk message; the Super Admin picks the one used for automatic messages.
* **Automatic messages** (admin portal → *SMS Messages → Automatic messages*, editable by the Super Admin):
  member registration, member approved, PIN reset code, self-service limit reached, new PIN from an admin,
  new admin account, admin password reset. Required fields (e.g. `{pin}`, `{password}`) are enforced. Optional
  messages can be switched off. PINs, codes and passwords are always random.
* **Forgot PIN (members):** *Log in → Forgot your PIN?* texts a 6-digit code (valid 10 minutes, 5 tries, stored
  hashed). Entering it sets a new PIN and logs the member in — no admin needed. Each member can do this **3 times**
  (counter in the server-only `pinResetUsage` collection). After that, asking again creates a PIN reset request for
  the admins (marked "Used 3/3 self-resets") and texts the member that an admin will help.
* **Admins:** the Super Admin adds admins (name, email, phone, role, branch). A random password is created on the
  server and texted to the new admin; the Super Admin never sees it (it is shown once only if SMS is not set up).
  *Reset password* texts a new random password; *Remove* deletes the admin profile and disables the login.
* **Member PINs from admins:** resetting a PIN (or adding a member by hand) can text a random PIN to the member.
* **Bulk SMS:** all approved members, one branch, a membership type or hand-picked members, plus any other
  phone numbers typed or pasted in (one per line, optional name after a comma; up to 1,000). `{first_name}`,
  `{name}`, `{branch}` (typed numbers without a name are greeted as "Friend"); cost check; send later.
  Branch admins only reach their own branch's members.
* **Scheduled & repeating SMS** (*SMS Messages → Scheduled*): once, daily, weekly, monthly or yearly, with an
  optional end date and quick starts (Youth Week, Christmas, New Year, Easter, weekly meeting). Upcoming sends
  are booked with ProfJero ahead of time (up to 5 within 35 days) and topped up automatically whenever the
  site is used (at most every 3 hours) and when the Scheduled page is opened, so no server cron is needed.
  Pausing, editing or deleting cancels the booked sends. Stored server-only in `smsSchedules`.
* **Buy SMS** (*SMS Messages → Buy SMS*): ProfJero packages or a custom number of units; payment by Mobile
  Money or card on the ProfJero checkout page, which returns to `?tab=sms&payment=return`. Purchases are kept
  server-only in `smsPayments`. Set `ADMIN_SITE_URL` (e.g. `https://myf-askese.pages.dev`) on the admin
  Pages project if the return address should differ from the address the admin used.
* **Message history** (`smsBatches`, read-only for admins) includes automatic messages, with PINs, codes and
  passwords shown as `****`. Note that ProfJero's own dashboard still shows the full text it delivered.
* Limits: registration texts are capped at 300 a day (protects the wallet from fake sign-ups); codes 3 per
  number and 5 per device per hour.

### Data bundles (member site)
Members buy MTN, Telecel and AirtelTigo data on **Buy Data** (`members/data.html`, also in the menu and on
the home page). Bundles and prices come live from ProfJero Connect's public data service (the same one behind
profjeroconnect.pages.dev/data), so price changes there show up here within 5 minutes. No API key is needed.
* Visitors can see the prices; approved members can buy, for their own number (filled in for them) or anyone
  else's. The network is detected from the number; buying a bundle for another network needs the member to
  tick "This number has moved to …" (ported numbers).
* Payment is by Paystack (Mobile Money or card) in a popup on the page. If the popup can't load, the member is
  sent to Paystack's checkout page and sees the order's progress when they come back.
* The order goes to ProfJero Connect, which collects the money and delivers the data. MYF keeps a copy of each
  order (`dataOrders`, server-only) so members see **My data orders** with live status (paid → sending →
  delivered). Retrying a closed payment re-uses the same order; members are limited to 20 orders an hour.
* API: `POST /api/data/bundles`, `/api/data/buy`, `/api/data/order`, `/api/data/orders`.
  `PROFJERO_DATA_BASE_URL` (optional) points it at a different ProfJero server.

### Content scheduling
* **Announcements:** formatted text (bold, italic, underline, fonts, sizes, colours, lists, alignment, links).
  The HTML is cleaned by an allow-list (`admin/js/richtext.js`, same copy in `members/assets/`) when saved and
  again when shown. Publish now, schedule for a date and time, or keep as a draft.
* **Devotionals** and **Word for Today:** month planner — click a day, write, *Save & next day* to plan a
  whole month in one sitting. Devotionals can also be imported from CSV
  (`date,title,verse,reference,message,prayer`). Each item appears at midnight (Ghana time) on its date.
  Days without a Word for Today fall back to the built-in verse list.
* Visibility is enforced by the Firestore rules (`publishAt <= request.time`), not just hidden in the page.
* Older announcements/devotionals get a `publishAt` automatically the first time the server runs.

### Offline use (admin portal)
The admin portal is installable and works offline: pages load from a service worker cache, data comes from
Firestore's on-device copy, and changes made offline (announcements, devotionals, words, members) are saved on
the device and synced when back online. SMS and payments need a connection. Logging out clears the device copy.
Sections are cached after first load, so switching between them is instant and refreshes in the background.

### Installing the app (both sites)
Both sites are installable apps. On Android, Chrome, Edge and desktop browsers an **Install** card appears
a moment after the page opens; one tap opens the browser's install dialog. On iPhone/iPad (Safari has no
install dialog) the card shows the three "Share → Add to Home Screen" steps. "Not now" hides the card for
3 days (14 days after three dismissals); an **Install app** button stays in the header (members) and the
menu (admins). Nothing is shown once the app is installed. Code: `members/assets/install.js`
(identical copy in `admin/js/install.js`).

### Phones and tablets
The admin portal uses a slide-out menu below 900px, tables turn into cards below 700px, and forms open full
screen on phones with Save/Cancel always in reach. `npm run test:e2e` checks 320–1366px widths for sideways
scrolling on both sites (`tests/e2e/mobile.test.js`).

### 2. Firestore rules and index
```bash
npm install
npx firebase login
npm run deploy:rules
```
**Re-deploy the rules after this update** — they add the `dailyWords` collection and the publish-time checks;
without them the Word for Today page cannot save.
Deploy the rules **after** the new site code and secrets are live (the old pages read the members
collection directly and stop working once the rules are on — that is intended).

### 3. Firebase Authentication
Keep **Email/Password** enabled (admins). Members use custom tokens; nothing else to enable.

### 4. Existing data
* The first time the Super Admin opens the admin portal, any old plain-text PINs are moved into hashed
  `memberSecrets` automatically. Members whose PIN was never stored just use *Forgot PIN?* (SMS code).
* Admin accounts need a `users/{uid}` document with `role: super_admin | branch_admin`. Any other Firebase
  account is refused (previously any sign-up became an admin).

## Tests
```bash
npm test            # unit tests (PIN hashing, tokens, validation)
npm run test:rules  # Firestore rules on the emulator (needs Java)
npm run test:api    # API endpoints on the Firestore + Auth emulators
npm run test:e2e    # Playwright browser tests of both sites on the emulators
```
