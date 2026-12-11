# ⚡ FitPulse - Pro Edition

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-2.2+-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-07405E?style=for-the-badge&logo=sqlite&logoColor=white)
![PWA](https://img.shields.io/badge/PWA-installable-5A0FC8?style=for-the-badge&logo=pwa&logoColor=white)

A mobile-first fitness, nutrition and BMI tracker for Bangladeshi diets. Log meals from a built-in database of local and packaged foods, scan barcodes, track weight and water, and get daily calorie and macro targets worked out from your body data. The interface works in **Bengali and English**, in **dark and light mode**, and can be installed on a phone as a PWA.

🔗 **Live site:** https://anonk3814.pythonanywhere.com

---

## ✨ Features

**Body analyzer and targets**
- Mifflin-St Jeor BMR, TDEE (sedentary x 1.2), BMI with status, and ideal weight range.
- Daily targets from your goal: calories (`lose` -500 kcal, `gain` +400 kcal, `maintain` = TDEE, never below 1200), protein (1.6 g/kg, or 1.8 g/kg to gain), fat (25% of calories), sugar limit (36 g male / 25 g female) and water (weight x 0.033 L).

**Food diary**
- Four meal cards per day: breakfast, lunch, snacks, dinner.
- 120+ built-in foods (Bangladeshi dishes, street food, drinks, sweets, fruit, packaged items) with Banglish search tags such as `bhat`, `ruti`, `dim`.
- Add, edit and delete your own foods. Editing a built-in food keeps your changes, nutrition included.
- Live calorie, protein, carb, fat and sugar totals, plus a macro doughnut chart.

**Barcode scanner**
- Camera scanning of EAN-13, EAN-8, UPC-A, UPC-E, Code 128 and Code 39 with 1x to 3x zoom, or type the number by hand.
- Unknown barcodes are looked up on [OpenFoodFacts](https://world.openfoodfacts.org). Values are stored per gram, and the default portion is the pack's serving size (100 g when the pack has none).

**Tracking**
- Daily weight, a 7-day weight chart, water counter in 250 ml steps, and calories burned.
- Goal-based workout checklists that add burned calories when ticked.
- Smart meal suggestions based on the calories and protein you have left.

**Accounts and sync**
- Register, log in, change your password and delete your account. Sessions last 10 years.
- Every change is saved to the server straight away, and again when you close or hide the app.
- Only what changed is sent, so two devices editing different days never overwrite each other. A device that comes back to the foreground picks up changes made elsewhere.

**Admin portal (`/admin`)**
- See all users, edit profiles (targets are recalculated automatically), reset passwords, delete users and change the admin password.
- Shows each user's last reported GPS position if they allowed location access.

---

## 🧱 Tech stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.10+, Flask |
| Database | SQLite (one file, `physique.db`) |
| Frontend | A single `index.html` with vanilla HTML, CSS (glassmorphism) and JavaScript |
| Libraries | [Chart.js](https://www.chartjs.org/) (charts), [html5-qrcode](https://github.com/mebjas/html5-qrcode) (scanner) |
| External API | OpenFoodFacts (barcodes missing from the local database) |
| Hosting | Works on PythonAnywhere, Render or any WSGI host |

---

## 🚀 Run locally

```bash
git clone https://github.com/anonk38/fitpulse.git
cd fitpulse
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python flask_app.py
```

Open http://localhost:5000. The database file is created on first start.

The admin portal is at http://localhost:5000/admin with username `admin` and password `1234`, unless you set `FITPULSE_ADMIN_PASSWORD` before the first start. **Change it right away**: the dashboard shows a warning until you do.

### Configuration

All settings are optional environment variables.

| Variable | Purpose |
| --- | --- |
| `FITPULSE_SECRET_KEY` | Key that signs session cookies. If unset, a random key is created once and saved in `.secret_key` (git-ignored). Changing it signs everyone out. |
| `FITPULSE_ADMIN_PASSWORD` | Admin password used when the database is first created. Default `1234`. |
| `FITPULSE_ADMIN_RECOVERY_KEY` | Turns on the "forgot admin password" form. Leave unset to keep it off. |
| `FITPULSE_COOKIE_SECURE` | Set to `1` when the site runs on HTTPS so cookies are never sent over plain HTTP. |
| `FITPULSE_PROXY_HOPS` | Number of reverse proxies in front of the app (for correct client IPs in rate limiting). Default `0`. |
| `FITPULSE_DB` | Path of the SQLite file. Default `physique.db` next to `flask_app.py`. |
| `PORT` | Port for `python flask_app.py`. Default `5000`. |

If you lose the admin password and have not set a recovery key, run this on the server:

```bash
python flask_app.py reset-admin
```

### Deploy on PythonAnywhere

1. Upload the project, then create a virtualenv and run `pip install -r requirements.txt`.
2. On the **Web** tab, create a Flask app and point the WSGI file at the project:

   ```python
   import os, sys

   project_home = '/home/yourusername/fitpulse'   # the folder that contains flask_app.py
   if project_home not in sys.path:
       sys.path.insert(0, project_home)

   os.environ['FITPULSE_COOKIE_SECURE'] = '1'
   os.environ['FITPULSE_ADMIN_RECOVERY_KEY'] = 'choose-a-long-random-value'

   from flask_app import app as application
   ```

3. Reload the web app.

---

## 📁 Project structure

```text
fitpulse/
├── flask_app.py      # Flask backend: auth, data sync, admin portal, SQLite
├── index.html        # Complete frontend (UI, i18n dictionary, food database, scanner)
├── requirements.txt  # Python dependencies
└── .gitignore        # keeps databases and secrets out of Git
```

---

## 🗄️ Data model

**`users`**

| Column | Content |
| --- | --- |
| `username` (primary key) | 3-32 characters: `a-z`, `0-9`, `.`, `-`, `_` |
| `password` | Salted PBKDF2 hash. Old SHA-256 hashes are upgraded on the next login. |
| `profile` | JSON: goal, gender, date of birth, height, weights, daily targets, language, theme |
| `customFoodDB` | JSON array of the user's own foods and edits of built-in foods |
| `history` | JSON object keyed by date (`YYYY-MM-DD`): `weight`, `water`, `burned`, `logs[]`, `completedWorkouts[]` |
| `rev` | Counter that goes up on every save, so devices can tell when they are out of date |
| `latitude`, `longitude`, `altitude`, `last_location_update` | Last reported position, shown in the admin portal |

**`admin_config`**: `key` / `val` pairs. Holds the admin password hash.

Days with nothing in them are never stored.

---

## 🔌 API

All endpoints return JSON and use the session cookie. Errors include a short `code`.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Create an account and log in |
| `POST` | `/api/auth/login` | Log in |
| `POST` | `/api/auth/logout` | Log out |
| `POST` | `/api/auth/reset-password` | Change a password. Needs `username`, `old_password` and `new_password`. |
| `POST` | `/api/auth/delete-account` | Delete the logged-in account |
| `GET` | `/api/get-data` | Load `profile`, `customFoodDB`, `history` and `rev` |
| `POST` | `/api/save-data` | Save changes. Patch form: `{"mode": "patch", "baseRev", "profile"?, "customFoodDB"?, "days"?, "deletedDays"?}` |
| `POST` | `/api/sync-location` | Store the user's last position |
| `GET`/`POST` | `/admin` | Admin login and dashboard |
| `POST` | `/admin/api/*` | Admin actions (need the admin session and a CSRF token) |

---

## 🔒 Security notes

- Passwords are stored as salted PBKDF2-SHA256 hashes. Signing in with an old SHA-256 hash upgrades it automatically.
- Changing a password needs the current one. A user who has forgotten it asks the admin for a reset from the dashboard.
- Login, password change and admin login are rate limited (8 tries per 10 minutes per user and address; limits are kept per server process).
- State-changing requests from another site are rejected. Admin actions also need a per-session CSRF token, and the admin session expires after 2 hours.
- The admin dashboard and the diary escape all user-supplied text, so a username or food name cannot run script.
- The session key and admin recovery key come from the environment, never from the source code.
- Never commit `*.db` files or `.secret_key`: they hold user data and the signing key. `.gitignore` already excludes them.
- The app records the position of users who allow location access in the browser, and the admin can see it. If you run it for other people, tell them.

---

## 👤 Developer

**Anon Khan**
- Facebook: [Anon Khan](https://www.facebook.com/anonk3814)
- GitHub: [@anonk38](https://github.com/anonk38)
