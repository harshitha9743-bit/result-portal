// BACKEND: server.js
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, "data.json");
const ADMIN = { user: "admin", pass: "admin123" };
const SUBJECTS = ["Cloud Computing", "Data Structures", "Database Systems", "Computer Networks", "Web Technologies"];

// ---------- password hashing ----------
function hash(pw, salt) {
  salt = salt || crypto.randomBytes(8).toString("hex");
  return salt + ":" + crypto.scryptSync(pw, salt, 32).toString("hex");
}
function verify(pw, stored) {
  const parts = stored.split(":");
  const test = crypto.scryptSync(pw, parts[0], 32);
  return crypto.timingSafeEqual(Buffer.from(parts[1], "hex"), test);
}

// ---------- database (JSON file) ----------
function loadDb() {
  if (!fs.existsSync(DB_FILE)) {
    const seed = [
      { srn: "SRN001", name: "Ananya Rao", pass: hash("ananya123"), marks: [92, 88, 95, 84, 90] },
      { srn: "SRN002", name: "Rohit Verma", pass: hash("rohit123"), marks: [76, 68, 72, 64, 35] }
    ];
    fs.writeFileSync(DB_FILE, JSON.stringify(seed, null, 2));
    return seed;
  }
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}
function saveDb(list) {
  fs.writeFileSync(DB_FILE, JSON.stringify(list, null, 2));
}
let students = loadDb();

// ---------- sessions ----------
const sessions = new Map();
function newSession(data) {
  const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, data);
  return token;
}
function getSession(req) {
  const h = req.headers["authorization"] || "";
  return sessions.get(h.replace("Bearer ", "")) || null;
}

// ---------- helpers ----------
function send(res, code, body) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", c => {
      data += c;
      if (data.length > 1e5) { reject(new Error("Body too large")); req.destroy(); }
    });
    req.on("end", () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch (e) { reject(new Error("Invalid JSON")); }
    });
  });
}
function publicStudent(s) {
  return { srn: s.srn, name: s.name, marks: s.marks };
}

// ---------- routes ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const p = url.pathname;

  try {
    if (req.method === "GET" && (p === "/" || p === "/index.html")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(path.join(__dirname, "index.html")));
    }

    if (req.method === "GET" && p === "/api/subjects") {
      return send(res, 200, SUBJECTS);
    }

    if (req.method === "POST" && p === "/api/admin/login") {
      const b = await readBody(req);
      if (b.username === ADMIN.user && b.password === ADMIN.pass) {
        return send(res, 200, { token: newSession({ role: "admin" }) });
      }
      return send(res, 401, { error: "Wrong admin username or password." });
    }

    if (req.method === "POST" && p === "/api/student/login") {
      const b = await readBody(req);
      const srn = String(b.srn || "").trim().toUpperCase();
      const s = students.find(x => x.srn === srn);
      if (s && verify(String(b.password || ""), s.pass)) {
        return send(res, 200, { token: newSession({ role: "student", srn: s.srn }) });
      }
      return send(res, 401, { error: "SRN or password is incorrect." });
    }

    if (req.method === "GET" && p === "/api/me/result") {
      const ses = getSession(req);
      if (!ses || ses.role !== "student") return send(res, 401, { error: "Please sign in." });
      const s = students.find(x => x.srn === ses.srn);
      if (!s) return send(res, 404, { error: "Record not found." });
      return send(res, 200, publicStudent(s));
    }

    if (p === "/api/students" || p.startsWith("/api/students/")) {
      const ses = getSession(req);
      if (!ses || ses.role !== "admin") return send(res, 401, { error: "Admin sign in required." });

      if (req.method === "GET" && p === "/api/students") {
        return send(res, 200, students.map(publicStudent));
      }

      if (req.method === "POST" && p === "/api/students") {
        const b = await readBody(req);
        const srn = String(b.srn || "").trim().toUpperCase();
        const name = String(b.name || "").trim();
        const marks = Array.isArray(b.marks) ? b.marks.map(m => Math.max(0, Math.min(100, Number(m) || 0))) : [];
        if (!srn || !name || marks.length !== SUBJECTS.length) {
          return send(res, 400, { error: "SRN, name and " + SUBJECTS.length + " marks are required." });
        }
        const i = students.findIndex(x => x.srn === srn);
        if (i >= 0 && !b.update) return send(res, 409, { error: "SRN " + srn + " already exists. Use Edit." });
        if (i < 0 && !b.password) return send(res, 400, { error: "Password is required for a new student." });
        const passHash = b.password ? hash(String(b.password)) : students[i].pass;
        const rec = { srn: srn, name: name, pass: passHash, marks: marks };
        if (i >= 0) students[i] = rec; else students.push(rec);
        saveDb(students);
        return send(res, 200, { ok: true, updated: i >= 0 });
      }

      if (req.method === "DELETE" && p.startsWith("/api/students/")) {
        const srn = decodeURIComponent(p.split("/")[3] || "").toUpperCase();
        students = students.filter(x => x.srn !== srn);
        saveDb(students);
        return send(res, 200, { ok: true });
      }
    }

    send(res, 404, { error: "Not found" });
  } catch (err) {
    send(res, 400, { error: err.message });
  }
});

server.listen(PORT, () => console.log("Result portal running at http://localhost:" + PORT));