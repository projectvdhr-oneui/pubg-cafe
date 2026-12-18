
import { DurableObject } from "cloudflare:workers";
import { MongoClient } from "mongodb";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

export class MongoDBConnection extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env;
    this.client = new MongoClient(env.MONGODB_URI, {
      maxPoolSize: 1,
      minPoolSize: 0,
      serverSelectionTimeoutMS: 10000,
      maxIdleTimeMS: 20000
    });
    this.dbPromise = null;
  }

  async getDb() {
    if (!this.dbPromise) {
      this.dbPromise = this.client.connect()
        .then(() => this.client.db("pubg_cafe"))
        .catch(error => {
          this.dbPromise = null;
          throw error;
        });
    }
    return this.dbPromise;
  }

  json(data, status = 200, origin = "") {
    const allowed = (this.env.FRONTEND_ORIGIN || "")
      .split(",").map(x => x.trim()).filter(Boolean);

    const headers = {
      "Content-Type": "application/json",
      "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization"
    };

    if (origin && allowed.includes(origin)) {
      headers["Access-Control-Allow-Origin"] = origin;
      headers["Vary"] = "Origin";
    }

    return new Response(JSON.stringify(data), { status, headers });
  }

  async fetch(request) {
    const origin = request.headers.get("Origin") || "";
    const allowed = (this.env.FRONTEND_ORIGIN || "")
      .split(",").map(x => x.trim()).filter(Boolean);

    if (origin && !allowed.includes(origin)) {
      return this.json({ error: "Origin not allowed" }, 403);
    }

    if (request.method === "OPTIONS") {
      return this.json({}, 200, origin);
    }

    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/health" && request.method === "GET") {
        await this.getDb();
        return this.json({ ok: true, service: "pubg-cafe-api" }, 200, origin);
      }

      const db = await this.getDb();
      const accounts = db.collection("accounts");
      const states = db.collection("cafestates");

      if (path === "/api/login" && request.method === "POST") {
        const attempts = await this.ctx.storage.get("loginAttempts") || [];
        const now = Date.now();
        const recent = attempts.filter(t => now - t < 900000);

        if (recent.length >= 10) {
          return this.json({ error: "Too many attempts. Try again in 15 minutes." }, 429, origin);
        }

        recent.push(now);
        await this.ctx.storage.put("loginAttempts", recent);

        const body = await request.json();
        const password = typeof body.password === "string" ? body.password : "";

        if (!password || password.length > 200) {
          return this.json({ error: "Enter your password." }, 400, origin);
        }

        let account = await accounts.findOne({ _id: "shared-account" });

        if (!account) {
          const passwordHash = await bcrypt.hash(this.env.APP_INITIAL_PASSWORD, 12);
          try {
            await accounts.insertOne({
              _id: "shared-account",
              passwordHash,
              createdAt: new Date(),
              updatedAt: new Date()
            });
          } catch (error) {
            if (error.code !== 11000) throw error;
          }
          account = await accounts.findOne({ _id: "shared-account" });
        }

        if (!await bcrypt.compare(password, account.passwordHash)) {
          return this.json({ error: "Invalid password" }, 401, origin);
        }

        const token = jwt.sign(
          { scope: "cafe" },
          this.env.JWT_SECRET,
          { expiresIn: "12h", issuer: "pubg-cafe" }
        );

        return this.json({ token, expiresIn: 43200 }, 200, origin);
      }

      if (path === "/api/state" || path === "/api/change-password") {
        const auth = request.headers.get("Authorization") || "";
        const token = auth.replace(/^Bearer\s+/i, "");
        let payload;

        try {
          payload = jwt.verify(token, this.env.JWT_SECRET, { issuer: "pubg-cafe" });
          if (payload.scope !== "cafe") throw new Error("Invalid scope");
        } catch {
          return this.json({ error: "Session expired. Log in again." }, 401, origin);
        }

        if (path === "/api/state" && request.method === "GET") {
          const doc = await states.findOne({ _id: "shared-cafe-state" });
          return this.json({
            state: doc?.state || null,
            updatedAt: doc?.updatedAt || null
          }, 200, origin);
        }

        if (path === "/api/state" && request.method === "PUT") {
          const body = await request.json();
          const state = body.state;

          if (
            !state ||
            typeof state !== "object" ||
            Array.isArray(state) ||
            !Array.isArray(state.p) ||
            !Array.isArray(state.o) ||
            !Array.isArray(state.kh || []) ||
            !Array.isArray(state.ph || []) ||
            new TextEncoder().encode(JSON.stringify(state)).length >= 12 * 1024 * 1024
          ) {
            return this.json({ error: "Invalid or oversized café data." }, 400, origin);
          }

          await states.updateOne(
            { _id: "shared-cafe-state" },
            { $set: { state, updatedAt: new Date() } },
            { upsert: true }
          );

          return this.json({ ok: true }, 200, origin);
        }

        if (path === "/api/change-password" && request.method === "POST") {
          const body = await request.json();
          const oldPassword = typeof body.oldPassword === "string" ? body.oldPassword : "";
          const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";

          if (newPassword.length < 8 || newPassword.length > 200) {
            return this.json({ error: "New password must be 8–200 characters." }, 400, origin);
          }

          const account = await accounts.findOne({ _id: "shared-account" });

          if (!account || !await bcrypt.compare(oldPassword, account.passwordHash)) {
            return this.json({ error: "Current password is incorrect." }, 401, origin);
          }

          await accounts.updateOne(
            { _id: "shared-account" },
            { $set: { passwordHash: await bcrypt.hash(newPassword, 12), updatedAt: new Date() } }
          );

          const newToken = jwt.sign(
            { scope: "cafe" },
            this.env.JWT_SECRET,
            { expiresIn: "12h", issuer: "pubg-cafe" }
          );

          return this.json({ token: newToken, ok: true }, 200, origin);
        }
      }

      return this.json({ error: "Not found" }, 404, origin);
    } catch (error) {
      console.error("PUBG Cafe API error:", error);
      return this.json({ error: "Service temporarily unavailable." }, 500, origin);
    }
  }
}
