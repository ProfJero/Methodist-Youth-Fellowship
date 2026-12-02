# Methodist Youth Fellowship – Asamankese Circuit

Member platform (`members/`) and admin portal (`admin/`) for the MYF, hosted on Cloudflare Pages with
Firebase (Firestore + Auth) for data and Cloudinary for images.

| Folder | What it is | Deployed at |
| --- | --- | --- |
| `members/` | Public site + members-only community (PWA) | e.g. `askese-myf-register.pages.dev` |
| `admin/` | Admin portal (PWA) | e.g. `myf-askese.pages.dev` |
| `shared/api/` | Server API (Cloudflare Pages Functions), used by both sites | `/api/*` on each site |
| `firestore.rules` | Database security rules — **this is what keeps member data private** | Firebase |

## Who can see what

| | Visitor | Pending / rejected | Approved member | Admin |
| --- | :-: | :-: | :-: | :-: |
| Announcements, daily devotion, verse of the day | ✅ | ✅ | ✅ | ✅ |
| Register / request PIN reset | ✅ | ✅ | – | – |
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

Check it worked: `https://<site>/api/health` should return `{"ok":true,"firebase":true,"cloudinary":true}`.

### 2. Firestore rules and index
```bash
npm install
npx firebase login
npm run deploy:rules
```
Deploy the rules **after** the new site code and secrets are live (the old pages read the members
collection directly and stop working once the rules are on — that is intended).

### 3. Firebase Authentication
Keep **Email/Password** enabled (admins). Members use custom tokens; nothing else to enable.

### 4. Existing data
* The first time the Super Admin opens the admin portal, any old plain-text PINs are moved into hashed
  `memberSecrets` automatically. Members whose PIN was never stored just use *Forgot PIN?*.
* Admin accounts need a `users/{uid}` document with `role: super_admin | branch_admin`. Any other Firebase
  account is refused (previously any sign-up became an admin).

## Tests
```bash
npm test            # unit tests (PIN hashing, tokens, validation)
npm run test:rules  # Firestore rules on the emulator (needs Java)
npm run test:api    # API endpoints on the emulator
npm run test:e2e    # Playwright browser tests of both sites on the emulators
```
