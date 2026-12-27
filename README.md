# MBOX LIVE

Custom Xbox LIVE-style account and social services for the Windows 8 and Windows 8.1 client research project.

This repository contains the **server backend**. It does not host game worlds or replace game gameplay servers.

## Stack
- Node.js 20+
- Express REST API
- PostgreSQL
- JWT authentication
- Render deployment via `render.yaml`

## API (v1)
- `GET /api/v1/health` — service health
- `POST /api/v1/auth/register` — create an MBOX LIVE account
- `POST /api/v1/auth/login` — sign in
- `GET /api/v1/users/me` — current profile
- `PATCH /api/v1/users/me` — update display name / gamertag
- `GET /api/v1/users/:id` — public profile
- `GET /api/v1/friends` — friend list and incoming requests
- `POST /api/v1/friends/requests` — send a friend request
- `POST /api/v1/friends/requests/:id/accept` — accept a request
- `DELETE /api/v1/friends/:id` — remove a friend
- `GET /api/v1/presence/:id` — read a user's presence
- `PUT /api/v1/presence` — update your presence
- `GET /api/v1/achievements` — list your achievements
- `POST /api/v1/achievements` — unlock an achievement (authenticated client)

## Local development
1. Install Node.js 20+ and PostgreSQL.
2. Copy `.env.example` to `.env` and set the values.
3. Run `npm install`.
4. Run `npm start`.

The server creates its tables on startup. Keep `JWT_SECRET` private and use a long random value.

## Render
1. Open Render and choose **New → Blueprint**.
2. Select this GitHub repository.
3. Render reads `render.yaml` and provisions the web service and PostgreSQL database.
4. After deployment, test `https://YOUR-SERVICE.onrender.com/api/v1/health`.

## Client compatibility
The API is the first backend layer, not yet a drop-in replacement for Microsoft's legacy Xbox LIVE native APIs. The Windows 8 and Windows 8.1 clients still need separate, carefully tested integration work. Do not change the original AppX packages; work on backups and keep patches reversible.
