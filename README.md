# ORYA SCANNER PRO — AO Security
*Understand Before You Open.* — Developer: Abdulbayes ORYA

Online-first link-safety scanner. Dari / Pashto / English. Links are **never opened or executed**.

## Structure
- `docs/` — frontend PWA (static; served by GitHub Pages and used by Capacitor)
- `backend/` — Node.js + Express + SQLite API (SSRF guard, rate limit, VirusTotal, Google Safe Browsing, DNS, redirect chain)
- `capacitor.config.json`, `package.json` — Android packaging

## Backend
```
cd backend && npm install
cp .env.example .env      # add VIRUSTOTAL_API_KEY / GOOGLE_SAFE_BROWSING_KEY, set ALLOWED_ORIGIN
npm start                 # http://localhost:3000/api/health
```
Deploy to Render, Railway or Fly.io (Node >= 18, persistent disk for `DB_PATH`). Keys live only in server env vars.
Third-party lookups run only when the user ticks the consent box in Settings.

## Frontend (GitHub Pages)
Repo Settings → Pages → Branch `main`, folder `/docs`. Open the site → Settings → enter your backend URL (HTTPS).

## Android APK
```
npm install
npx cap add android
npx cap sync android
```
Add to `android/app/src/main/AndroidManifest.xml` inside `<manifest>`:
`<uses-permission android:name="android.permission.INTERNET"/>` and `<uses-permission android:name="android.permission.CAMERA"/>`.
Then `npx cap open android` → Build → Build APK(s) (Android Studio, JDK 17). Replace launcher icons via Android Studio → Image Asset using `docs/icon-512.png`.

## Risk scoring
Sum of weighted indicators (capped at 100). Levels: 0-19 low, 20-39 moderate, 40-59 suspicious, 60-79 high, 80-100 critical. A confirmed provider detection is shown as critical. No findings never means safe.

## Status / roadmap
Implemented: dashboard, scanner, decoder, history, settings, about, help, trilingual UI, backend, PWA, Capacitor config.
Not yet implemented: QR scanner, Domain Inspector, Domain Comparison, Phishing/Redirect pages, Favorites, Notifications, Statistics, Privacy Center, PDF export, in-app update info.

© 2026 AO Security. MIT License. Results are indicators, not guarantees.
