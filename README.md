# WorkSpace Pro — Functional Educational Web App

This is a full-stack starter app using Node.js, Express, SQLite and vanilla HTML/CSS/JavaScript.

## Requirements
- Node.js 20 or newer
- npm

## Run locally
1. Extract the ZIP.
2. Open a terminal in the extracted `workspace-pro-functional-app` folder.
3. Run `npm install`.
4. Set a strong session secret before starting:
   - macOS/Linux: `export SESSION_SECRET="use-a-long-random-secret"`
   - Windows PowerShell: `$env:SESSION_SECRET="use-a-long-random-secret"`
5. Start with `npm start`.
6. Visit `http://localhost:3000`.

## Included
- User registration and sign-in with bcrypt password hashing
- SQLite database for user accounts and app data
- Session cookies with HttpOnly and SameSite settings
- Mailbox-style member-to-member in-app messaging
- File uploads, downloads and deletion (10 MB per file)
- Private documents with create, edit and delete
- Personal events with create and delete
- Personal contacts with create and delete
- Per-user ownership checks on private resources

## Important limitations and deployment notes
- “Mail” means internal messages between registered WorkSpace Pro users. It does not send or receive external email.
- This is an educational starter, not a security-audited production service.
- Before public deployment: set a unique strong SESSION_SECRET; use HTTPS; configure secure cookies; add CSRF protection; add email verification and password reset; validate/scan uploaded files and serve them from non-executable storage; add backups, logging, monitoring, database migration and retention policies; review privacy/legal obligations.
- The default demo session secret is only a development fallback. Never deploy with it.
- The app is not affiliated with or endorsed by Google. It uses original WorkSpace Pro branding and does not imitate Google's sign-in page.
- Use fictional or test data until the application has been properly reviewed and secured.
