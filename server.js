// CuentaFace — servidor externo de rostros (standalone, sin Muse).
//
// Réplica fiel de las acciones del servidor de CuentaFace que viven en el
// espacio de Muse (~/workspace/ts-spaces/cuentaface/server/src/actions.ts):
// mismas tablas, mismas reglas, mismos mensajes de error en español.
//
// Qué guarda, por alias:
//   - plantilla facial: hasta 3 descriptores numéricos calculados en el
//     teléfono (nunca la foto).
//   - bóveda cifrada con AES-GCM (el texto cifrado, nunca las contraseñas
//     en claro) y la llave de esa copia (releaseKey).
//   - solo las huellas SHA-256 del PIN y del código de respaldo, nunca el
//     PIN ni el código.
// La llave de la copia solo se entrega tras reconocer el rostro (≥85%, o
// 70–84% confirmado con PIN/código) o tras comprobar la huella del PIN o
// del código. Las contraseñas de las cuentas nunca salen del cifrado.
//
// Cero dependencias: solo Node.js (>= 22, usa node:sqlite y node:http).
//   node server.js            # PORT=3000 por defecto
//   CUENTAFACE_DB=/ruta/a/cuentaface.db node server.js
//
// Endpoints:
//   GET  /health              { ok, service, version, cloudVaults }
//   GET  /                    página informativa (HTML, español)
//   POST /actions             { action, args }  — igual que el cliente de
//                             Muse (createActionClient): responde el
//                             resultado de la acción, o { error } con 400.
//   POST /api/<action>        mismo args como cuerpo JSON.
// Acciones: syncCloudVault, cloudLookup, cloudFaceLogin,
// cloudCompleteLogin, cloudSecretLogin, deleteCloudVault,
// createSupportCase, listSupportCases, getOwnerState, setupOwnerCode,
// ownerLogin, ownerSetCaseStatus, ownerGenerateTempCode,
// ownerRegenerateEmergency, useTempCode.

"use strict";

const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const PORT = Number(process.env.PORT || 3000);
const DB_PATH = process.env.CUENTAFACE_DB || path.join(__dirname, "cuentaface.db");
const MAX_BODY = 2 * 1024 * 1024; // 2 MB

// ---------------------------------------------------------------------------
// Base de datos
// ---------------------------------------------------------------------------

const db = new DatabaseSync(DB_PATH);
db.exec(`
  CREATE TABLE IF NOT EXISTS support_cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alias TEXT NOT NULL,
    topic TEXT NOT NULL,
    detail TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'simple',
    status TEXT NOT NULL DEFAULT 'Recibido',
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS owner_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS owner_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS cloud_vaults (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alias TEXT NOT NULL,
    alias_key TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    pin_hash TEXT NOT NULL,
    backup_hash TEXT NOT NULL,
    faces_json TEXT NOT NULL,
    vault_payload TEXT NOT NULL,
    release_key TEXT NOT NULL,
    account_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS temp_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL,
    alias TEXT,
    used INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );
`);

// ---------------------------------------------------------------------------
// Utilidades (idénticas a las de actions.ts)
// ---------------------------------------------------------------------------

function sha256Hex(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function randomHex(bytes) {
  return crypto.randomBytes(bytes).toString("hex");
}

function cosineSimilarity(a, b) {
  let dot = 0;
  let na = 0;
  let nb = 0;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    dot += x * y;
    na += x * x;
    nb += y * y;
  }
  if (na === 0 || nb === 0) return 0;
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

function similarityPercent(live, saved) {
  if (saved.length === 0) return 0;
  const best = Math.max(...saved.map((v) => cosineSimilarity(live, v)));
  return Math.round(Math.min(0.99, Math.max(0, (best - 0.55) / 0.45)) * 100);
}

function parseFaces(json) {
  try {
    const parsed = JSON.parse(json);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (v) => Array.isArray(v) && v.every((n) => typeof n === "number" && Number.isFinite(n)),
    );
  } catch {
    return [];
  }
}

function now() {
  return Date.now();
}

function iso(ms) {
  return new Date(ms).toISOString();
}

// ---------------------------------------------------------------------------
// Validación (refleja los esquemas zod de actions.ts)
// ---------------------------------------------------------------------------

class BadRequest extends Error {}

function reqString(v, name, min, max) {
  if (typeof v !== "string") throw new BadRequest(`${name} debe ser texto.`);
  const s = v.trim();
  if (s.length < min || s.length > max)
    throw new BadRequest(`${name} debe tener entre ${min} y ${max} caracteres.`);
  return s;
}

function reqAlias(v, min = 1) {
  return reqString(v, "alias", min, 60);
}

function reqHexHash(v, name = "huella") {
  if (typeof v !== "string" || !/^[0-9a-f]{64}$/.test(v))
    throw new BadRequest(`${name} no tiene el formato esperado.`);
  return v;
}

function reqDescriptor(v) {
  if (!Array.isArray(v) || v.length < 16 || v.length > 4096)
    throw new BadRequest("El descriptor facial debe tener entre 16 y 4096 números.");
  for (const n of v) {
    if (typeof n !== "number" || !Number.isFinite(n) || n < -100 || n > 100)
      throw new BadRequest("El descriptor facial tiene valores no válidos.");
  }
  return v;
}

function reqFaces(v) {
  if (!Array.isArray(v) || v.length < 1 || v.length > 3)
    throw new BadRequest("faces debe tener entre 1 y 3 descriptores.");
  return v.map(reqDescriptor);
}

function reqInt(v, name, min, max) {
  if (!Number.isInteger(v) || v < min || v > max)
    throw new BadRequest(`${name} debe ser un entero entre ${min} y ${max}.`);
  return v;
}

// ---------------------------------------------------------------------------
// Acceso a datos
// ---------------------------------------------------------------------------

function findCloudVault(alias) {
  const key = alias.trim().toLowerCase();
  return db.prepare("SELECT * FROM cloud_vaults WHERE alias_key = ? LIMIT 1").get(key) || null;
}

function appendCloudFace(id, faces, live) {
  const next = [...faces, live].slice(-3);
  db.prepare("UPDATE cloud_vaults SET faces_json = ?, updated_at = ? WHERE id = ?").run(
    JSON.stringify(next),
    now(),
    id,
  );
}

function caseShape(r) {
  return {
    id: r.id,
    alias: r.alias,
    topic: r.topic,
    detail: r.detail,
    kind: r.kind,
    status: r.status,
    created_at: iso(r.created_at),
  };
}

async function ownerConfigured() {
  return db.prepare("SELECT id FROM owner_config LIMIT 1").get() !== undefined;
}

async function checkOwner(code) {
  const row = db.prepare("SELECT code_hash FROM owner_config LIMIT 1").get();
  return !!row && row.code_hash === sha256Hex(code);
}

function logOwner(action, detail) {
  db.prepare("INSERT INTO owner_log (action, detail, created_at) VALUES (?, ?, ?)").run(
    action,
    detail,
    now(),
  );
}

// ---------------------------------------------------------------------------
// Acciones (misma lógica y mensajes que actions.ts)
// ---------------------------------------------------------------------------

const Actions = {
  createSupportCase(args) {
    const alias = reqString(args.alias, "alias", 1, 60);
    const topic = reqString(args.topic, "tema", 1, 80);
    const detail = reqString(args.detail, "detalle", 1, 1000);
    const kind = args.kind === undefined ? "simple" : args.kind;
    if (kind !== "simple" && kind !== "complejo")
      throw new BadRequest("kind debe ser 'simple' o 'complejo'.");
    const info = db
      .prepare(
        "INSERT INTO support_cases (alias, topic, detail, kind, status, created_at) VALUES (?, ?, ?, ?, 'Recibido', ?)",
      )
      .run(alias, topic, detail, kind, now());
    return { id: Number(info.lastInsertRowid) };
  },

  listSupportCases(args) {
    const limit = args.limit === undefined ? 50 : reqInt(args.limit, "limit", 1, 100);
    const rows = db
      .prepare("SELECT * FROM support_cases ORDER BY id DESC LIMIT ?")
      .all(limit);
    return { cases: rows.map(caseShape) };
  },

  getOwnerState() {
    return { configured: db.prepare("SELECT id FROM owner_config LIMIT 1").get() !== undefined };
  },

  setupOwnerCode(args) {
    if (typeof args.code !== "string" || args.code.length < 8 || args.code.length > 64)
      throw new BadRequest("El código de dueño debe tener entre 8 y 64 caracteres.");
    if (db.prepare("SELECT id FROM owner_config LIMIT 1").get())
      throw new BadRequest("Ya existe un código de dueño configurado.");
    db.prepare("INSERT INTO owner_config (code_hash, created_at) VALUES (?, ?)").run(
      sha256Hex(args.code),
      now(),
    );
    logOwner("Código de dueño creado", "Se configuró el acceso del dueño por primera vez.");
    return { ok: true };
  },

  ownerLogin(args) {
    if (typeof args.code !== "string" || args.code.length < 1 || args.code.length > 64)
      throw new BadRequest("Código de dueño no válido.");
    if (!checkOwnerSync(args.code)) return { ok: false, cases: [], log: [] };
    logOwner("Inicio de sesión del dueño", "Acceso al panel del dueño.");
    const cases = db
      .prepare("SELECT * FROM support_cases ORDER BY id DESC LIMIT 100")
      .all()
      .map(caseShape);
    const log = db
      .prepare("SELECT * FROM owner_log ORDER BY id DESC LIMIT 50")
      .all()
      .map((r) => ({ id: r.id, action: r.action, detail: r.detail, created_at: iso(r.created_at) }));
    return { ok: true, cases, log };
  },

  ownerSetCaseStatus(args) {
    if (typeof args.code !== "string" || args.code.length < 1 || args.code.length > 64)
      throw new BadRequest("Código de dueño no válido.");
    if (!checkOwnerSync(args.code)) throw new BadRequest("Código de dueño incorrecto.");
    const caseId = reqInt(args.caseId, "caseId", 1, Number.MAX_SAFE_INTEGER);
    if (!["Recibido", "En revisión", "Resuelto"].includes(args.status))
      throw new BadRequest("Estado no válido.");
    db.prepare("UPDATE support_cases SET status = ? WHERE id = ?").run(args.status, caseId);
    logOwner("Estado de caso actualizado", `Caso #${caseId} → ${args.status}.`);
    return { ok: true };
  },

  ownerGenerateTempCode(args) {
    if (typeof args.code !== "string" || args.code.length < 1 || args.code.length > 64)
      throw new BadRequest("Código de dueño no válido.");
    if (!checkOwnerSync(args.code)) throw new BadRequest("Código de dueño incorrecto.");
    const alias = typeof args.alias === "string" ? args.alias.trim().slice(0, 60) : "";
    const reason = reqString(args.reason, "motivo", 1, 200);
    const tempCode = randomHex(6).toUpperCase();
    db.prepare("INSERT INTO temp_codes (code, alias, used, created_at) VALUES (?, ?, 0, ?)").run(
      tempCode,
      alias || null,
      now(),
    );
    logOwner("Código temporal generado", `Para ${alias || "un usuario"} — motivo: ${reason}`);
    return { tempCode };
  },

  ownerRegenerateEmergency(args) {
    if (typeof args.code !== "string" || args.code.length < 1 || args.code.length > 64)
      throw new BadRequest("Código de dueño no válido.");
    if (!checkOwnerSync(args.code)) throw new BadRequest("Código de dueño incorrecto.");
    const alias = reqString(args.alias, "alias", 1, 60);
    const reason = reqString(args.reason, "motivo", 1, 200);
    const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    const bytes = crypto.randomBytes(12);
    const newCode = Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
    logOwner(
      "Código de emergencia regenerado",
      `Para ${alias} — motivo: ${reason}. El dueño entrega el código nuevo al usuario, quien lo guarda en su bóveda.`,
    );
    return { newCode };
  },

  useTempCode(args) {
    const tempCode =
      typeof args.tempCode === "string" ? args.tempCode.trim().toUpperCase() : "";
    if (tempCode.length < 4 || tempCode.length > 24) return { valid: false };
    const row = db
      .prepare("SELECT * FROM temp_codes WHERE code = ? LIMIT 1")
      .get(tempCode);
    if (!row || row.used === 1) return { valid: false };
    db.prepare("UPDATE temp_codes SET used = 1 WHERE id = ?").run(row.id);
    return { valid: true };
  },

  syncCloudVault(args) {
    const alias = reqAlias(args.alias, 2);
    const salt = reqString(args.salt, "salt", 8, 100);
    const pinHash = reqHexHash(args.pinHash, "pinHash");
    const backupHash = reqHexHash(args.backupHash, "backupHash");
    const faces = reqFaces(args.faces);
    if (typeof args.vaultPayload !== "string" || args.vaultPayload.length < 10 || args.vaultPayload.length > 600000)
      throw new BadRequest("vaultPayload debe tener entre 10 y 600000 caracteres.");
    if (
      typeof args.releaseKey !== "string" ||
      args.releaseKey.length < 16 ||
      args.releaseKey.length > 200
    )
      throw new BadRequest("releaseKey debe tener entre 16 y 200 caracteres.");
    const accountCount = reqInt(args.accountCount, "accountCount", 0, 100000);

    const existing = findCloudVault(alias);
    if (existing) {
      if (existing.salt !== salt) {
        throw new BadRequest(
          "Ese alias ya está usado en el servidor por otra bóveda. La copia no se guardó; la bóveda de este dispositivo sigue funcionando.",
        );
      }
      if (existing.pin_hash !== pinHash) {
        throw new BadRequest(
          "El PIN de esta bóveda no coincide con la copia guardada en el servidor. La copia no se actualizó.",
        );
      }
      db.prepare(
        `UPDATE cloud_vaults SET alias = ?, backup_hash = ?, faces_json = ?,
         vault_payload = ?, release_key = ?, account_count = ?, updated_at = ? WHERE id = ?`,
      ).run(
        alias,
        backupHash,
        JSON.stringify(faces),
        args.vaultPayload,
        args.releaseKey,
        accountCount,
        now(),
        existing.id,
      );
    } else {
      db.prepare(
        `INSERT INTO cloud_vaults
         (alias, alias_key, salt, pin_hash, backup_hash, faces_json, vault_payload, release_key, account_count, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        alias,
        alias.toLowerCase(),
        salt,
        pinHash,
        backupHash,
        JSON.stringify(faces),
        args.vaultPayload,
        args.releaseKey,
        accountCount,
        now(),
        now(),
      );
    }
    return { ok: true };
  },

  cloudLookup(args) {
    const alias = reqAlias(args.alias, 1);
    const row = findCloudVault(alias);
    if (!row) return { found: false, salt: "", hasFaces: false, accountCount: 0 };
    return {
      found: true,
      salt: row.salt,
      hasFaces: parseFaces(row.faces_json).length > 0,
      accountCount: row.account_count,
    };
  },

  cloudFaceLogin(args) {
    const alias = reqAlias(args.alias, 1);
    const descriptor = reqDescriptor(args.descriptor);
    const row = findCloudVault(alias);
    if (!row) return { found: false, percent: 0, band: null, vault: null };
    const faces = parseFaces(row.faces_json);
    const percent = similarityPercent(descriptor, faces);
    const band = percent >= 85 ? "high" : percent >= 70 ? "mid" : "low";
    if (band !== "high") return { found: true, percent, band, vault: null };
    appendCloudFace(row.id, faces, descriptor);
    return {
      found: true,
      percent,
      band,
      vault: { payload: row.vault_payload, releaseKey: row.release_key },
    };
  },

  cloudCompleteLogin(args) {
    const alias = reqAlias(args.alias, 1);
    const descriptor = reqDescriptor(args.descriptor);
    if (args.method !== "pin" && args.method !== "code")
      throw new BadRequest("method debe ser 'pin' o 'code'.");
    const secretHash = reqHexHash(args.secretHash, "secretHash");
    const row = findCloudVault(alias);
    if (!row) return { ok: false, percent: 0, vault: null };
    const faces = parseFaces(row.faces_json);
    const percent = similarityPercent(descriptor, faces);
    if (percent < 70) return { ok: false, percent, vault: null };
    const expected = args.method === "pin" ? row.pin_hash : row.backup_hash;
    if (secretHash !== expected) return { ok: false, percent, vault: null };
    appendCloudFace(row.id, faces, descriptor);
    return {
      ok: true,
      percent,
      vault: { payload: row.vault_payload, releaseKey: row.release_key },
    };
  },

  cloudSecretLogin(args) {
    const alias = reqAlias(args.alias, 1);
    if (args.method !== "pin" && args.method !== "code")
      throw new BadRequest("method debe ser 'pin' o 'code'.");
    const secretHash = reqHexHash(args.secretHash, "secretHash");
    const row = findCloudVault(alias);
    if (!row) return { ok: false, vault: null };
    const expected = args.method === "pin" ? row.pin_hash : row.backup_hash;
    if (secretHash !== expected) return { ok: false, vault: null };
    return { ok: true, vault: { payload: row.vault_payload, releaseKey: row.release_key } };
  },

  deleteCloudVault(args) {
    const alias = reqAlias(args.alias, 1);
    const pinHash = reqHexHash(args.pinHash, "pinHash");
    const row = findCloudVault(alias);
    if (!row || row.pin_hash !== pinHash) return { ok: false };
    db.prepare("DELETE FROM cloud_vaults WHERE id = ?").run(row.id);
    return { ok: true };
  },
};

function checkOwnerSync(code) {
  const row = db.prepare("SELECT code_hash FROM owner_config LIMIT 1").get();
  return !!row && row.code_hash === sha256Hex(code);
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

const LANDING = `<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>CuentaFace — Servidor de rostros</title>
<style>body{font-family:system-ui,sans-serif;background:#0B0F19;color:#F8FAFC;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.6}
h1{color:#60A5FA}a{color:#60A5FA}code{background:#131A2A;padding:2px 6px;border-radius:6px}
.card{background:#131A2A;border:1px solid #1E293B;border-radius:16px;padding:16px 20px;margin:16px 0}</style>
</head><body>
<h1>CuentaFace — Servidor de rostros</h1>
<p>Servidor de recuperación de CuentaFace. Guarda, por alias, la plantilla
facial (números calculados en el teléfono, <b>nunca la foto</b>) y una copia de
la bóveda cifrada con AES-GCM. La llave de la copia solo se entrega tras
reconocer el rostro (85% o más, o 70–84% confirmado con PIN o código) o tras
comprobar la huella del PIN o del código. Las contraseñas nunca salen del
cifrado; del PIN y del código solo se guarda su huella SHA-256.</p>
<div class="card"><b>Estado:</b> <a href="/health">/health</a><br>
<b>Acciones:</b> <code>POST /actions</code> con <code>{"action": "...", "args": {...}}</code><br>
<b>Directo:</b> <code>POST /api/&lt;acción&gt;</code> con los args como cuerpo JSON.</div>
<div class="card"><b>Acciones:</b> syncCloudVault, cloudLookup, cloudFaceLogin,
cloudCompleteLogin, cloudSecretLogin, deleteCloudVault, createSupportCase,
listSupportCases, getOwnerState, setupOwnerCode, ownerLogin,
ownerSetCaseStatus, ownerGenerateTempCode, ownerRegenerateEmergency,
useTempCode.</div>
<p>Privacidad: este servidor no guarda fotos, ni contraseñas en claro, ni
PINes ni códigos. Para borrar tu copia, usa «Borrar copia del servidor» en
CuentaFace (Mi Rostro / Seguridad).</p>
</body></html>`;

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new BadRequest("El cuerpo es demasiado grande."));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    // CORS preflight
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    if (req.method === "GET" && pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(LANDING);
      return;
    }

    if (req.method === "GET" && pathname === "/health") {
      const row = db.prepare("SELECT COUNT(*) AS n FROM cloud_vaults").get();
      sendJson(res, 200, {
        ok: true,
        service: "cuentaface-server",
        version: "1.0.0",
        cloudVaults: row.n,
      });
      return;
    }

    if (req.method === "POST" && (pathname === "/actions" || pathname.startsWith("/api/"))) {
      const raw = await readBody(req);
      let body;
      try {
        body = raw ? JSON.parse(raw) : {};
      } catch {
        throw new BadRequest("Cuerpo JSON inválido.");
      }
      let actionName;
      let args;
      if (pathname === "/actions") {
        actionName = body.action;
        args = body.args || {};
      } else {
        actionName = decodeURIComponent(pathname.slice("/api/".length));
        args = body || {};
      }
      if (typeof actionName !== "string" || !(actionName in Actions)) {
        sendJson(res, 404, { error: `Acción no conocida: ${String(actionName)}` });
        return;
      }
      const result = Actions[actionName](args || {});
      sendJson(res, 200, result);
      return;
    }

    sendJson(res, 404, { error: "Ruta no encontrada." });
  } catch (err) {
    if (err instanceof BadRequest) {
      sendJson(res, 400, { error: err.message });
    } else {
      console.error(err);
      sendJson(res, 500, { error: "Error interno del servidor." });
    }
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`CuentaFace server listening on http://0.0.0.0:${PORT} (db: ${DB_PATH})`);
});
