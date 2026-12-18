PUBG CAFE - DEPLOYMENT PACKAGE

Files:
- index.html: existing café UI with cloud login/state sync wired to the API
- server.js: Express + MongoDB backend; shared password auth; shared state
- package.json: backend dependencies and Render start command
- .gitignore: prevents .env and node_modules from being committed
- .env.example: variable names only; contains no real secrets

SECURITY
1. Rotate the MongoDB database-user password before deployment. The credentials previously uploaded in chat should be treated as exposed.
2. Never commit .env or the real MongoDB URI. Add secrets only in Render Environment Variables.
3. Set APP_INITIAL_PASSWORD to the initial shared password (jhansi@118) in Render for the first deployment. Change it after first login in Setup.
4. Set JWT_SECRET to a long random value (at least 32 random bytes).

RENDER BACKEND (Web Service)
- Repository: projectvdhr-oneui/pubg-cafe
- Root Directory: leave blank
- Build Command: npm install
- Start Command: npm start
- Environment: MONGODB_URI, DB_NAME=pubg_cafe, JWT_SECRET, APP_INITIAL_PASSWORD, FRONTEND_ORIGIN
- Health Check Path: /health

RENDER FRONTEND (Static Site)
- Publish Directory: .
- Build Command: leave blank
- After backend deployment, replace API_BASE at the top of index.html with the backend URL + nothing else, e.g. https://pubg-cafe-api.onrender.com
- Set FRONTEND_ORIGIN on backend to the exact Static Site URL.

IMPORTANT
The API uses one shared password and one shared data store. There are no admin accounts or separate user accounts. Password changes affect everyone. This is a single shared café workspace, not multi-tenant. Concurrent edits from different devices are last-write-wins; avoid editing the same record simultaneously.
