const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { randomUUID } = require("crypto");

const app = express();
const port = Number(process.env.PORT || 3000);

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is required.");
  process.exit(1);
}
if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET is required.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSLMODE === "require" ? { rejectUnauthorized: false } : undefined
});

app.disable("x-powered-by");
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "32kb" }));
app.use("/api/", rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false }));

const asyncRoute = (handler) => (req, res, next) =>
  Promise.resolve(handler(req, res, next)).catch(next);

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY,
      username VARCHAR(24) NOT NULL UNIQUE,
      gamertag VARCHAR(16) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      bio VARCHAR(280) NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS friend_requests (
      id UUID PRIMARY KEY,
      sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      receiver_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(sender_id, receiver_id),
      CHECK(sender_id <> receiver_id)
    );
    CREATE TABLE IF NOT EXISTS presence (
      user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      state VARCHAR(16) NOT NULL DEFAULT 'offline',
      title VARCHAR(80) NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS achievements (
      id UUID PRIMARY KEY,
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      achievement_key VARCHAR(80) NOT NULL,
      title VARCHAR(100) NOT NULL,
      description VARCHAR(300) NOT NULL DEFAULT '',
      gamerscore INTEGER NOT NULL DEFAULT 0 CHECK (gamerscore >= 0),
      unlocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(user_id, achievement_key)
    );
    CREATE INDEX IF NOT EXISTS friend_requests_receiver_idx ON friend_requests(receiver_id, status);
    CREATE INDEX IF NOT EXISTS achievements_user_idx ON achievements(user_id);
  `);
}

function createToken(user) {
  return jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: "7d", issuer: "mbox-live" });
}

const authenticate = asyncRoute(async (req, res, next) => {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Authentication required." });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET, { issuer: "mbox-live" });
    const result = await pool.query(
      "SELECT id, username, gamertag, bio, created_at FROM users WHERE id = $1",
      [payload.sub]
    );
    if (!result.rowCount) return res.status(401).json({ error: "Account not found." });
    req.user = result.rows[0];
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token." });
  }
});

app.get("/api/v1/health", asyncRoute(async (_req, res) => {
  await pool.query("SELECT 1");
  res.json({ name: "MBOX LIVE API", version: "0.1.0", status: "online" });
}));

app.post("/api/v1/auth/register", asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const gamertag = String(req.body.gamertag || "").trim();
  const password = String(req.body.password || "");
  if (!/^[a-z0-9_]{3,24}$/.test(username))
    return res.status(400).json({ error: "Username must be 3-24 characters: letters, numbers, underscores." });
  if (!/^[A-Za-z0-9 _-]{3,16}$/.test(gamertag))
    return res.status(400).json({ error: "Gamertag must be 3-16 characters." });
  if (password.length < 10 || password.length > 128)
    return res.status(400).json({ error: "Password must be 10-128 characters." });

  const id = randomUUID();
  const hash = await bcrypt.hash(password, 12);
  try {
    const result = await pool.query(
      "INSERT INTO users (id, username, gamertag, password_hash) VALUES ($1,$2,$3,$4) RETURNING id, username, gamertag, bio, created_at",
      [id, username, gamertag, hash]
    );
    await pool.query("INSERT INTO presence (user_id, state) VALUES ($1, 'offline')", [id]);
    const user = result.rows[0];
    res.status(201).json({ token: createToken(user), user });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "Username or gamertag is already in use." });
    throw error;
  }
}));

app.post("/api/v1/auth/login", asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const result = await pool.query("SELECT * FROM users WHERE username = $1", [username]);
  if (!result.rowCount || !(await bcrypt.compare(password, result.rows[0].password_hash)))
    return res.status(401).json({ error: "Invalid username or password." });
  const user = result.rows[0];
  res.json({
    token: createToken(user),
    user: { id: user.id, username: user.username, gamertag: user.gamertag, bio: user.bio, created_at: user.created_at }
  });
}));

app.get("/api/v1/users/me", authenticate, (req, res) => res.json({ user: req.user }));

app.patch("/api/v1/users/me", authenticate, asyncRoute(async (req, res) => {
  const gamertag = req.body.gamertag === undefined ? req.user.gamertag : String(req.body.gamertag).trim();
  const bio = req.body.bio === undefined ? req.user.bio : String(req.body.bio).slice(0, 280);
  if (!/^[A-Za-z0-9 _-]{3,16}$/.test(gamertag))
    return res.status(400).json({ error: "Gamertag must be 3-16 characters." });
  try {
    const result = await pool.query(
      "UPDATE users SET gamertag=$1, bio=$2 WHERE id=$3 RETURNING id, username, gamertag, bio, created_at",
      [gamertag, bio, req.user.id]
    );
    res.json({ user: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "Gamertag is already in use." });
    throw error;
  }
}));

app.get("/api/v1/users/:id", authenticate, asyncRoute(async (req, res) => {
  const result = await pool.query(
    "SELECT id, username, gamertag, bio, created_at FROM users WHERE id=$1",
    [req.params.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: "User not found." });
  res.json({ user: result.rows[0] });
}));

app.get("/api/v1/friends", authenticate, asyncRoute(async (req, res) => {
  const friends = await pool.query(`
    SELECT u.id, u.username, u.gamertag, p.state AS presence, p.title AS current_title
    FROM friend_requests f
    JOIN users u ON u.id = CASE WHEN f.sender_id=$1 THEN f.receiver_id ELSE f.sender_id END
    LEFT JOIN presence p ON p.user_id=u.id
    WHERE f.status='accepted' AND (f.sender_id=$1 OR f.receiver_id=$1)
    ORDER BY u.gamertag
  `, [req.user.id]);
  const incoming = await pool.query(`
    SELECT f.id, u.id AS user_id, u.gamertag, f.created_at
    FROM friend_requests f JOIN users u ON u.id=f.sender_id
    WHERE f.receiver_id=$1 AND f.status='pending' ORDER BY f.created_at
  `, [req.user.id]);
  res.json({ friends: friends.rows, incomingRequests: incoming.rows });
}));

app.post("/api/v1/friends/requests", authenticate, asyncRoute(async (req, res) => {
  const target = String(req.body.userId || "");
  if (target === req.user.id) return res.status(400).json({ error: "You cannot add yourself." });
  const exists = await pool.query("SELECT id FROM users WHERE id=$1", [target]);
  if (!exists.rowCount) return res.status(404).json({ error: "User not found." });
  const prior = await pool.query(
    "SELECT id, sender_id, receiver_id, status FROM friend_requests WHERE (sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1)",
    [req.user.id, target]
  );
  if (prior.rowCount) {
    const row = prior.rows[0];
    if (row.status === "accepted") return res.status(409).json({ error: "Already friends." });
    if (row.sender_id === target) {
      await pool.query("UPDATE friend_requests SET status='accepted' WHERE id=$1", [row.id]);
      return res.json({ status: "accepted" });
    }
    return res.status(409).json({ error: "Friend request already pending." });
  }
  await pool.query("INSERT INTO friend_requests (id,sender_id,receiver_id) VALUES ($1,$2,$3)", [randomUUID(), req.user.id, target]);
  res.status(201).json({ status: "pending" });
}));

app.post("/api/v1/friends/requests/:id/accept", authenticate, asyncRoute(async (req, res) => {
  const result = await pool.query(
    "UPDATE friend_requests SET status='accepted' WHERE id=$1 AND receiver_id=$2 AND status='pending' RETURNING id",
    [req.params.id, req.user.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: "Pending request not found." });
  res.json({ status: "accepted" });
}));

app.delete("/api/v1/friends/:id", authenticate, asyncRoute(async (req, res) => {
  await pool.query(
    "DELETE FROM friend_requests WHERE status='accepted' AND ((sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1))",
    [req.user.id, req.params.id]
  );
  res.json({ status: "removed" });
}));

app.get("/api/v1/presence/:id", authenticate, asyncRoute(async (req, res) => {
  const result = await pool.query(
    "SELECT u.id, u.gamertag, p.state, p.title, p.updated_at FROM users u LEFT JOIN presence p ON p.user_id=u.id WHERE u.id=$1",
    [req.params.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: "User not found." });
  res.json({ presence: result.rows[0] });
}));

app.put("/api/v1/presence", authenticate, asyncRoute(async (req, res) => {
  const state = String(req.body.state || "online");
  const title = String(req.body.title || "").slice(0, 80);
  if (!["online", "away", "busy", "offline"].includes(state))
    return res.status(400).json({ error: "Invalid presence state." });
  const result = await pool.query(
    "INSERT INTO presence (user_id,state,title,updated_at) VALUES ($1,$2,$3,NOW()) ON CONFLICT (user_id) DO UPDATE SET state=EXCLUDED.state,title=EXCLUDED.title,updated_at=NOW() RETURNING state,title,updated_at",
    [req.user.id, state, title]
  );
  res.json({ presence: result.rows[0] });
}));

app.get("/api/v1/achievements", authenticate, asyncRoute(async (req, res) => {
  const result = await pool.query(
    "SELECT achievement_key,title,description,gamerscore,unlocked_at FROM achievements WHERE user_id=$1 ORDER BY unlocked_at DESC",
    [req.user.id]
  );
  res.json({ achievements: result.rows });
}));

app.post("/api/v1/achievements", authenticate, asyncRoute(async (req, res) => {
  const key = String(req.body.key || "").trim();
  const title = String(req.body.title || "").trim();
  const description = String(req.body.description || "").slice(0, 300);
  const gamerscore = Number(req.body.gamerscore || 0);
  if (!/^[A-Za-z0-9_.:-]{1,80}$/.test(key) || !title || title.length > 100 ||
      !Number.isInteger(gamerscore) || gamerscore < 0 || gamerscore > 100000)
    return res.status(400).json({ error: "Invalid achievement data." });
  const result = await pool.query(
    "INSERT INTO achievements (id,user_id,achievement_key,title,description,gamerscore) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (user_id,achievement_key) DO NOTHING RETURNING achievement_key,title,description,gamerscore,unlocked_at",
    [randomUUID(), req.user.id, key, title, description, gamerscore]
  );
  res.status(result.rowCount ? 201 : 200).json({ unlocked: Boolean(result.rowCount), achievement: result.rows[0] || null });
}));

app.use((req, res) => res.status(404).json({ error: "Route not found." }));
app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(500).json({ error: "Internal server error." });
});

initializeDatabase()
  .then(() => app.listen(port, () => console.log(`MBOX LIVE API listening on port ${port}`)))
  .catch((error) => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });

process.on("SIGTERM", async () => {
  await pool.end();
  process.exit(0);
});
