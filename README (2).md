# Property ERP — نظام إدارة العقارات

Files: `index.html` (the app), `server.js` (Node 18+, no dependencies), `Dockerfile`, `render.yaml`.

Run: `node server.js` then open http://localhost:3000 (first start prints the admin password once, or set `ADMIN_PASSWORD`).
Deploy: Render > New > Blueprint > select this repo (needs a paid instance for the persistent disk). Then set the system address in the app: Tenant requests > Settings.
Add users: `node server.js adduser <name> <admin|user|viewer> <password>`.
