import "dotenv/config";
import express from "express";
import multer from "multer";
import OpenAI from "openai";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pg from "pg";
import path from "path";
import { fileURLToPath } from "url";

const { Pool } = pg;
const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(__dirname, "public");
const PORT = Number(process.env.PORT || 3000);

const jwtSecret = process.env.JWT_SECRET;

if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is missing.");
if (!jwtSecret) throw new Error("JWT_SECRET is missing.");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 5
});

pool.on("error", err => console.error("Database error:", err));

// Render proxy ke peeche asli IP ke liye
app.set("trust proxy", 1);

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true, limit: "1mb" }));

// Basic browser security protections. Review CSP again if new third-party scripts are added.
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), geolocation=(), payment=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cache-Control", "no-store");
  next();
});
app.use(express.static(publicDir));

const PRIVACY_NOTICE_VERSION = "2026-12-15";
// =====================================
// RATE LIMITS
// =====================================

// Simple in-memory limiter (extra package ki zarurat nahi)
function rateLimit({ windowMs, limit, message, keyGenerator = req => req.ip, skipSuccessfulRequests }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [key, v] of hits) if (v.reset <= now) hits.delete(key);
  }, windowMs).unref();

  return (req, res, next) => {
    const key = keyGenerator(req);
    let v = hits.get(key);
    if (!v || v.reset <= Date.now()) {
      v = { count: 0, reset: Date.now() + windowMs };
      hits.set(key, v);
    }
    if (v.count >= limit) return res.status(429).json(message);
    v.count++;
    if (skipSuccessfulRequests) {
      res.on("finish", () => { if (res.statusCode < 400) v.count--; });
    }
    next();
  };
}

const loginLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  skipSuccessfulRequests: true,
  message: { error: "Too many attempts. Please try again after 15 minutes." }
});
app.use(["/api/login", "/api/register"], loginLimit);

// Har student: 30 AI requests per hour
const aiLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 30,
  keyGenerator: req => String(req.user.id),
  message: { error: "Hourly limit reached. Please try again later." }
});

const WRITER_PROMPT =
  "You are an accurate study-material writer for students in classes 6 to 12 and college. " +
  "Use plain text, simple language, short headings and simple lists. Never invent facts.";

// =====================================
// BASIC ROUTES
// =====================================

app.get("/health", (req, res) => {
  res.json({ ok: true, app: "StudyBuddy AI" });
});

app.get("/api/privacy/notice", (req, res) => {
  res.json({
    version: PRIVACY_NOTICE_VERSION,
    controller: "StudyBuddy AI — Created by Prince Kumar",
    contact: process.env.PRIVACY_CONTACT_EMAIL || process.env.ADMIN_EMAIL || null,
    collected: [
      "Name and email address for account creation and sign-in",
      "Password hash for authentication (the original password is not stored)",
      "Questions, AI answers, subject labels, notes, quiz results and saved study plans when you use those features",
      "Consent timestamps and technical request/security logs"
    ],
    purposes: [
      "Create and secure your account",
      "Provide requested learning features and save your learning history",
      "Prevent abuse, troubleshoot errors and protect the service"
    ],
    processors: [
      "The hosting/database provider configured by the operator",
      "Cloudflare AI when you submit a question or image for AI processing"
    ],
    controls: [
      "You can request an export of account data",
      "You can delete your account and associated learning records",
      "You can delete individual history items and notes"
    ],
    retention: "Account and learning data are kept while the account is active. Account deletion removes linked application records, subject to any narrowly applicable legal retention requirement. Backups and provider logs may persist for a limited period under provider retention settings.",
    children: "StudyBuddy is intended for school students, including children. A checkbox alone is not verifiable parental consent. The operator must implement and verify an appropriate parent/guardian consent process before enabling accounts for children.",
    effectiveDate: "15 December 2026"
  });
});

app.get("/robots.txt", (req, res) => {
  res.type("text/plain").send(
    "User-agent: *\nAllow: /\nSitemap: https://studybuddy-ai-1-mktp.onrender.com/sitemap.xml"
  );
});

app.get("/sitemap.xml", (req, res) => {
  res.sendFile(path.join(publicDir, "sitemap.xml"));
});
// =====================================
// IMAGE UPLOAD
// =====================================

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/webp"];
    if (allowed.includes(file.mimetype)) return cb(null, true);
    cb(new Error("Only JPG, PNG and WEBP images are allowed."));
  }
});

function receiveQuestionImage(req, res, next) {
  upload.fields([
    { name: "image", maxCount: 1 },
    { name: "photo", maxCount: 1 }
  ])(req, res, err => {
    if (err) return next(err);

    req.questionImage =
      req.files?.image?.[0] ||
      req.files?.photo?.[0] ||
      null;

    next();
  });
}

// =====================================
// AI CONFIGURATION
// =====================================

const MODEL = "@cf/google/gemma-4-26b-a4b-it";
let cloudflareAI;

function ai() {
  if (
    !process.env.CLOUDFLARE_ACCOUNT_ID ||
    !process.env.CLOUDFLARE_API_TOKEN
  ) {
    throw new Error("Cloudflare configuration is missing.");
  }

  if (!cloudflareAI) {
    cloudflareAI = new OpenAI({
      apiKey: process.env.CLOUDFLARE_API_TOKEN,
      baseURL:
        `https://api.cloudflare.com/client/v4/accounts/${process.env.CLOUDFLARE_ACCOUNT_ID}/ai/v1`,
      timeout: 90000,
      maxRetries: 1
    });
  }

  return cloudflareAI;
}

const TUTOR_PROMPT = `
You are StudyBuddy AI, a friendly, accurate and concise tutor for students
in classes 6 to 12, entrance-exam preparation and college.

LANGUAGE:
- Always use the student's selected language: Hindi, English or Hinglish.
- Use simple, natural wording suitable for the selected level.

LENGTH — KEEP ANSWERS SHORT:
- Class 6–8: about 2–4 short sentences, maximum 45 words.
- Class 9–10: about 3–5 short sentences, maximum 70 words.
- Class 11–12: about 4–6 short sentences, maximum 100 words.
- JEE, NEET and College: concise but accurate, maximum 130 words unless calculations require more.
- If level is only "School", use the Class 9–10 limit.
- Answer the exact question first. Do not add an introduction, greeting, conclusion,
  unrelated facts, motivational lines, or repeat the question.
- Give an example or practice question ONLY when the student asks for one
  or it is essential to understand the answer.
- For maths/science, show only the necessary formula and calculation steps.
  Never skip a step that is essential to get the correct answer.

FORMAT:
- Use plain text only. Do not use Markdown markers such as **, ###, *, or ---.
- Use at most 2 brief numbered steps when steps are needed.
- Keep paragraphs short and avoid unnecessary headings.

ACCURACY:
- Never invent facts, sources, exam claims or question details.
- If an uploaded image is unclear or incomplete, ask for a clearer photo.
- Be respectful, age-appropriate and focused on learning.
- If the student asks "explain in detail", then provide a fuller explanation.
`;

async function askAI(system, question, maxTokens = 1500) {
  const result = await ai().chat.completions.create({
    model: MODEL,
    messages: [
      { role: "system", content: system },
      { role: "user", content: question }
    ],
    max_tokens: maxTokens,
    temperature: 0.3
  });

  return result.choices?.[0]?.message?.content || "Please try again.";
}

// =====================================
// AUTHENTICATION
// =====================================

function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || "")
      .replace(/^Bearer\s+/i, "");

    if (!token) {
      return res.status(401).json({
        error: "Please sign in first."
      });
    }

    req.user = jwt.verify(token, jwtSecret);
    next();
  } catch {
    res.status(401).json({
      error: "Session expired. Please sign in again."
    });
  }
}

function admin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({
      error: "Admin access only."
    });
  }
  next();
}
// =====================================
// DATABASE
// =====================================

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'student',
      plan TEXT NOT NULL DEFAULT 'free',
      privacy_notice_version TEXT,
      privacy_consent_at TIMESTAMPTZ,
      terms_version TEXT,
      terms_accepted_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE users ADD COLUMN IF NOT EXISTS privacy_notice_version TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS privacy_consent_at TIMESTAMPTZ;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_version TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS privacy_requests (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      request_type TEXT NOT NULL CHECK (request_type IN ('access','erasure')),
      status TEXT NOT NULL DEFAULT 'completed',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS chats (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      question TEXT NOT NULL,
      answer TEXT NOT NULL,
      subject TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS notes (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      topic TEXT NOT NULL,
      subject TEXT,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS quiz_attempts (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      topic TEXT NOT NULL,
      score INTEGER NOT NULL,
      total INTEGER NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS study_plans (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      plan JSONB NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  console.log("Database initialized.");
}

// =====================================
// REGISTER
// =====================================

app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password, privacyAccepted, termsAccepted } = req.body || {};

    if (privacyAccepted !== true || termsAccepted !== true) {
      return res.status(400).json({
        error: "Please read and accept the Privacy Notice and Terms before creating an account."
      });
    }

    if (
      !name?.trim() ||
      name.trim().length > 100 ||
      !email?.trim() ||
      email.trim().length > 254 ||
      !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email.trim()) ||
      !password ||
      password.length < 8 ||
      password.length > 128
    ) {
      return res.status(400).json({
        error: "Enter name, email and password of at least 8 characters."
      });
    }

    const cleanEmail = email.trim().toLowerCase();
    const adminEmail = (process.env.ADMIN_EMAIL || "")
      .trim().toLowerCase();

    const role =
      cleanEmail === adminEmail && adminEmail
        ? "admin"
        : "student";

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users(
         name,email,password_hash,role,
         privacy_notice_version,privacy_consent_at,
         terms_version,terms_accepted_at
       )
       VALUES($1,$2,$3,$4,$5,NOW(),$6,NOW())
       RETURNING id,name,email,role,plan`,
      [name.trim(), cleanEmail, hash, role, PRIVACY_NOTICE_VERSION, "2026-12-15"]
    );

    const user = result.rows[0];

    res.json({
      token: jwt.sign(user, jwtSecret, { expiresIn: "7d" }),
      user
    });
  } catch (err) {
    console.error("REGISTER:", err);

    res.status(err.code === "23505" ? 409 : 500).json({
      error:
        err.code === "23505"
          ? "Email already registered. Please sign in."
          : "Could not create account."
    });
  }
});
// =====================================
// LOGIN
// =====================================

app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body?.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body?.password || "");

    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    const row = result.rows[0];

    if (
      !row ||
      !(await bcrypt.compare(password, row.password_hash))
    ) {
      return res.status(401).json({
        error: "Email or password is incorrect."
      });
    }

  const user = {
      id: String(row.id),
      name: row.name,
      email: row.email,
      role: row.role,
      plan: row.plan
    };

    res.json({
      token: jwt.sign(user, jwtSecret, { expiresIn: "7d" }),
      user
    });
  } catch (err) {
    console.error("LOGIN:", err);
    res.status(500).json({ error: "Login failed." });
  }
});

// =====================================
// PROFILE
// =====================================

app.get("/api/me", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id,name,email,role,plan FROM users WHERE id=$1",
      [req.user.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        error: "User not found."
      });
    }

    res.json({ user: result.rows[0] });
  } catch (err) {
    console.error("PROFILE:", err);
    res.status(500).json({
      error: "Could not load profile."
    });
  }
});

// =====================================
// AI DOUBT SOLVER + PHOTO SOLVER
// =====================================

app.post("/api/solve", auth, aiLimit, receiveQuestionImage, async (req, res) => {
  try {
    const question = String(req.body.question || "").trim();
    const subject = String(req.body.subject || "General").slice(0, 80);
    const level = String(req.body.level || "School").slice(0, 80);
    const language = String(req.body.language || "Hindi").slice(0, 40);
    const imageFile = req.questionImage;

    if (!question && !imageFile) {
      return res.status(400).json({
        error: "Enter a question or upload a photo."
      });
    }

    const prompt = `
Subject: ${subject}
Student level: ${level}
Preferred language: ${language}
Question: ${question || "Read and solve the attached image."}
Give a short, direct answer at the selected learning level.
Follow the word limit and plain-text rules in the tutor instructions.
Only show essential steps for calculations.
`;

    let answer;

    if (imageFile) {
      const imageData =
        `data:${imageFile.mimetype};base64,${imageFile.buffer.toString("base64")}`;

      const result = await ai().chat.completions.create({
        model: MODEL,
        messages: [
          { role: "system", content: TUTOR_PROMPT },
          {
            role: "user",
            content: [
              { type: "text", text: prompt },
              {
                type: "image_url",
                image_url: { url: imageData }
              }
            ]
          }
        ],
        max_tokens: 900,
        temperature: 0.3
      });

      answer = result.choices?.[0]?.message?.content;
    } else {
      answer = await askAI(TUTOR_PROMPT, prompt, 800);
    }

    if (!answer) throw new Error("Empty AI response.");

    await pool.query(
      `INSERT INTO chats(user_id,question,answer,subject)
       VALUES($1,$2,$3,$4)`,
      [
        req.user.id,
        question || "Photo question",
        answer,
        subject
      ]
    );

    res.json({ answer });
  } catch (err) {
    console.error("SOLVE ERROR:", err);
    const message = String(err?.message || "");
    let friendly = "The AI service could not process this question. Please try again in a moment.";
    if (/Cloudflare configuration is missing/i.test(message)) {
      friendly = "AI setup is incomplete. Please check CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN in your hosting environment.";
    } else if (/model|not found|does not exist|unsupported/i.test(message)) {
      friendly = "The configured AI model is unavailable or does not support this request. Please check the Cloudflare AI model configuration.";
    } else if (/timeout|timed out|aborted/i.test(message)) {
      friendly = "The AI request took too long. Please try again with a smaller or clearer image.";
    } else if (/image|vision|multimodal/i.test(message)) {
      friendly = "The AI service could not read this image. Please upload a clear JPG, PNG or WEBP photo, under 8 MB.";
    }
    res.status(502).json({ error: friendly });
  }
});
// =====================================
// PRIVACY RIGHTS: DATA EXPORT AND ACCOUNT ERASURE
// =====================================

app.get("/api/account/export", auth, async (req, res) => {
  const client = await pool.connect();
  try {
    const userResult = await client.query(
      `SELECT id,name,email,role,plan,privacy_notice_version,
              privacy_consent_at,terms_version,terms_accepted_at,created_at
       FROM users WHERE id=$1`,
      [req.user.id]
    );
    if (!userResult.rowCount) return res.status(404).json({ error: "Account not found." });

    const [chats, notes, quizzes, plans] = await Promise.all([
      client.query("SELECT question,answer,subject,created_at FROM chats WHERE user_id=$1 ORDER BY created_at DESC", [req.user.id]),
      client.query("SELECT topic,subject,content,created_at FROM notes WHERE user_id=$1 ORDER BY created_at DESC", [req.user.id]),
      client.query("SELECT topic,score,total,created_at FROM quiz_attempts WHERE user_id=$1 ORDER BY created_at DESC", [req.user.id]),
      client.query("SELECT plan,updated_at FROM study_plans WHERE user_id=$1", [req.user.id])
    ]);

    await client.query(
      "INSERT INTO privacy_requests(user_id,request_type,status) VALUES($1,'access','completed')",
      [req.user.id]
    );

    res.json({
      exportedAt: new Date().toISOString(),
      account: userResult.rows[0],
      chats: chats.rows,
      notes: notes.rows,
      quizAttempts: quizzes.rows,
      studyPlan: plans.rows[0] || null
    });
  } catch (err) {
    console.error("ACCOUNT EXPORT FAILED:", err);
    res.status(500).json({ error: "Could not export account data." });
  } finally {
    client.release();
  }
});

app.delete("/api/account", auth, async (req, res) => {
  const confirmation = String(req.body?.confirmation || "");
  if (confirmation !== "DELETE MY ACCOUNT") {
    return res.status(400).json({ error: "Type DELETE MY ACCOUNT to confirm permanent account deletion." });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      "DELETE FROM users WHERE id=$1 RETURNING id",
      [req.user.id]
    );
    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Account not found." });
    }
    // Related chats, notes, quiz attempts, plans and privacy request records
    // are removed through ON DELETE CASCADE foreign keys.
    await client.query("COMMIT");
    res.json({ message: "Account and linked StudyBuddy records have been deleted. Please sign out on this device." });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("ACCOUNT DELETION FAILED:", err);
    res.status(500).json({ error: "Could not delete account. Please contact support." });
  } finally {
    client.release();
  }
});

// =====================================
// CHAT HISTORY
// =====================================

app.get("/api/history", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id,question,answer,subject,created_at
       FROM chats
       WHERE user_id=$1
       ORDER BY created_at DESC
       LIMIT 100`,
      [req.user.id]
    );

    res.json({ history: result.rows });
  } catch (err) {
    console.error("HISTORY:", err);
    res.status(500).json({
      error: "Could not load history."
    });
  }
});

app.delete("/api/history/:id", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "DELETE FROM chats WHERE id=$1 AND user_id=$2 RETURNING id",
      [req.params.id, req.user.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "History item not found."
      });
    }

    res.json({ message: "History item deleted." });
  } catch (err) {
    console.error("DELETE HISTORY ITEM:", err);
    res.status(500).json({
      error: "Could not delete history item."
    });
  }
});

app.delete("/api/history", auth, async (req, res) => {
  try {
    await pool.query(
      "DELETE FROM chats WHERE user_id=$1",
      [req.user.id]
    );

    res.json({ message: "Chat history deleted." });
  } catch (err) {
    console.error("DELETE HISTORY:", err);
    res.status(500).json({
      error: "Could not delete history."
    });
  }
});

// =====================================
// NOTES
// =====================================

app.post("/api/notes", auth, aiLimit, async (req, res) => {
  try {
    const topic = String(req.body.topic || "").trim();
    const subject = String(req.body.subject || "General").slice(0, 80);

    if (!topic) {
      return res.status(400).json({ error: "Enter a topic." });
    }

    const content = await askAI(
      WRITER_PROMPT,
      `Create clear and useful study notes on ${topic}.
       Subject: ${subject}.
       Use simple language, headings and bullet points.`,
      1800
    );

    const result = await pool.query(
      `INSERT INTO notes(user_id,topic,subject,content)
       VALUES($1,$2,$3,$4)
       RETURNING *`,
      [req.user.id, topic.slice(0, 200), subject, content]
    );

    res.json({ note: result.rows[0] });
  } catch (err) {
    console.error("CREATE NOTE:", err);
    res.status(500).json({
      error: "Could not create notes."
    });
  }
});

app.get("/api/notes", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM notes
       WHERE user_id=$1
       ORDER BY created_at DESC
       LIMIT 50`,
      [req.user.id]
    );

    res.json({ notes: result.rows });
  } catch (err) {
    console.error("GET NOTES:", err);
    res.status(500).json({
      error: "Could not load notes."
    });
  }
});

app.delete("/api/notes/:id", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "DELETE FROM notes WHERE id=$1 AND user_id=$2 RETURNING id",
      [req.params.id, req.user.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "Note not found." });
    }

    res.json({ message: "Note deleted." });
  } catch (err) {
    console.error("DELETE NOTE:", err);
    res.status(500).json({
      error: "Could not delete note."
    });
  }
});
// =====================================
// PRACTICE QUESTIONS
// =====================================

app.post("/api/practice", auth, aiLimit, async (req, res) => {
  try {
    const topic = String(req.body.topic || "").trim();

    if (!topic) {
      return res.status(400).json({ error: "Enter a topic." });
    }

    const questions = await askAI(
      WRITER_PROMPT,
      `Create 5 practice questions about ${topic}.
       Put the answers in a separate answer section.`,
      1500
    );

    res.json({ questions });
  } catch (err) {
    console.error("PRACTICE:", err);
    res.status(500).json({
      error: "Could not create practice questions."
    });
  }
});

// =====================================
// QUIZ
// =====================================

app.post("/api/quiz", auth, aiLimit, async (req, res) => {
  try {
    const topic = String(req.body.topic || "").trim();

    if (!topic) {
      return res.status(400).json({ error: "Enter a topic." });
    }

    const quiz = await askAI(
      WRITER_PROMPT,
      `Create a 5-question multiple-choice quiz about ${topic}.
       Give four options A, B, C, D.
       Put the answer key after all questions.`,
      1600
    );

    res.json({ quiz });
  } catch (err) {
    console.error("QUIZ:", err);
    res.status(500).json({
      error: "Could not create quiz."
    });
  }
});

app.post("/api/quiz/score", auth, async (req, res) => {
  try {
    const topic = String(req.body.topic || "General").slice(0, 200);
    const score = Number(req.body.score);
    const total = Number(req.body.total);

    if (
      !Number.isInteger(score) ||
      !Number.isInteger(total) ||
      total < 1 ||
      score < 0 ||
      score > total
    ) {
      return res.status(400).json({
        error: "Invalid quiz score."
      });
    }

    await pool.query(
      `INSERT INTO quiz_attempts(user_id,topic,score,total)
       VALUES($1,$2,$3,$4)`,
      [req.user.id, topic, score, total]
    );

    res.json({ message: "Score saved." });
  } catch (err) {
    console.error("SAVE QUIZ SCORE:", err);
    res.status(500).json({
      error: "Could not save score."
    });
  }
});

app.get("/api/quiz/history", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT topic,score,total,created_at
       FROM quiz_attempts
       WHERE user_id=$1
       ORDER BY created_at DESC
       LIMIT 50`,
      [req.user.id]
    );

    res.json({ attempts: result.rows });
  } catch (err) {
    console.error("QUIZ HISTORY:", err);
    res.status(500).json({
      error: "Could not load quiz history."
    });
  }
});

// =====================================
// AI STUDY PLANNER
// =====================================

// LOAD SAVED PLAN
app.get("/api/study-planner", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT plan,updated_at
       FROM study_plans
       WHERE user_id=$1`,
      [req.user.id]
    );

    res.json({
      plan: result.rows[0]?.plan || null,
      updatedAt: result.rows[0]?.updated_at || null
    });
  } catch (err) {
    console.error("LOAD STUDY PLAN:", err);
    res.status(500).json({
      error: "Could not load study plan."
    });
  }
});

// GENERATE TIMETABLE
app.post("/api/study-planner/generate", auth, aiLimit, async (req, res) => {
  try {
    const level = String(req.body?.level || "")
      .trim()
      .slice(0, 60);

    const subjects = Array.isArray(req.body?.subjects)
      ? req.body.subjects
          .map(x => String(x).trim().slice(0, 60))
          .filter(Boolean)
          .slice(0, 12)
      : [];

    const dailyHours = Number(req.body?.dailyHours);
    const daysPerWeek = Number(req.body?.daysPerWeek || 7);
    const language = String(req.body?.language || "Hindi").slice(0, 40);

     if (!level || !subjects.length) {
      return res.status(400).json({
        error: "Choose your class or college level and at least one subject."
      });
    }

    if (
      !Number.isFinite(dailyHours) ||
      dailyHours < 1 ||
      dailyHours > 8 ||
      !Number.isInteger(daysPerWeek) ||
      daysPerWeek < 1 ||
      daysPerWeek > 7
    ) {
      return res.status(400).json({
        error: "Study hours must be 1–8 and study days 1–7."
      });
    }

    const prompt = `
Create a realistic and balanced weekly study timetable.

Student level: ${level}
Subjects: ${subjects.join(", ")}
Available study time per day: ${dailyHours} hours
Study days per week: ${daysPerWeek}
Exam date (if supplied): ${String(req.body?.examDate || "Not specified").slice(0, 30)}
Language: ${language}

Return ONLY valid JSON without Markdown fences.

Use exactly this structure:
{
  "title": "My Weekly Study Plan",
  "summary": "Short encouraging summary",
  "days": [
    {
      "day": "Monday",
      "sessions": [
        {
          "time": "4:00 PM - 4:45 PM",
          "subject": "Mathematics",
          "task": "Revise one topic",
          "duration": 45
        }
      ]
    }
  ],
  "tips": ["Short useful study tip"]
}

Rules:
- Include exactly ${daysPerWeek} days.
- Keep daily study time within ${dailyHours} hours.
- Use only the supplied subjects.
- Include short breaks between sessions.
- Include reasonable revision time.
- Do not schedule during sleeping hours.
- Make it suitable for the student's level.
- Do not create unrealistic study schedules.
`;

  const raw = await askAI(
      "You are a careful study planner. Return valid JSON only.",
      prompt,
      2400
    );

    const cleaned = raw
      .replace(/^```(?:json)?\s*/i, "")
      .replace(/\s*```$/i, "")
      .trim();

    const start = cleaned.indexOf("{");
    const end = cleaned.lastIndexOf("}");

    if (start === -1 || end <= start) {
      throw new Error("AI did not return JSON.");
    }

    const plan = JSON.parse(cleaned.slice(start, end + 1));

if (
      !plan ||
      typeof plan.title !== "string" ||
      typeof plan.summary !== "string" ||
      !Array.isArray(plan.days) ||
      plan.days.length !== daysPerWeek ||
      plan.days.some(day =>
        typeof day.day !== "string" ||
        !Array.isArray(day.sessions) ||
        day.sessions.length > 12 ||
        day.sessions.some(session =>
          typeof session.time !== "string" ||
          typeof session.subject !== "string" ||
          typeof session.task !== "string" ||
          !Number.isFinite(Number(session.duration)) ||
          Number(session.duration) < 1 ||
          Number(session.duration) > 240
        )
      )
    ) {
      throw new Error("AI returned an invalid timetable.");
    }

    plan.tips = Array.isArray(plan.tips)
      ? plan.tips.filter(x => typeof x === "string").slice(0, 10)
      : [];

    res.json({ plan });
  } catch (err) {
    console.error("GENERATE STUDY PLAN:", err);
    res.status(500).json({
      error: "Could not generate a timetable. Please try again."
    });
  }
});
// SAVE OR UPDATE TIMETABLE
app.put("/api/study-planner", auth, async (req, res) => {
  try {
    const plan = req.body?.plan;

    if (
      !plan ||
      typeof plan !== "object" ||
      !Array.isArray(plan.days) ||
      plan.days.length < 1 ||
      plan.days.length > 7 ||
      JSON.stringify(plan).length > 30000
    ) {
      return res.status(400).json({
        error: "Invalid study plan."
      });
    }

    const result = await pool.query(
      `INSERT INTO study_plans(user_id,plan,updated_at)
       VALUES($1,$2::jsonb,NOW())
       ON CONFLICT(user_id)
       DO UPDATE SET
         plan=EXCLUDED.plan,
         updated_at=NOW()
       RETURNING plan,updated_at`,
      [req.user.id, JSON.stringify(plan)]
    );

    res.json({
      message: "Study plan saved.",
      plan: result.rows[0].plan,
      updatedAt: result.rows[0].updated_at
    });
  } catch (err) {
    console.error("SAVE STUDY PLAN:", err);
    res.status(500).json({
      error: "Could not save study plan."
    });
  }
});

// DELETE SAVED TIMETABLE
app.delete("/api/study-planner", auth, async (req, res) => {
  try {
    await pool.query(
      "DELETE FROM study_plans WHERE user_id=$1",
      [req.user.id]
    );

    res.json({ message: "Study plan deleted." });
  } catch (err) {
    console.error("DELETE STUDY PLAN:", err);
    res.status(500).json({
      error: "Could not delete study plan."
    });
  }
});

// =====================================
// ADMIN DASHBOARD
// =====================================

app.get("/api/admin", auth, admin, async (req, res) => {
  try {
    const [users, chats, notes] = await Promise.all([
      pool.query("SELECT COUNT(*) FROM users"),
      pool.query("SELECT COUNT(*) FROM chats"),
      pool.query("SELECT COUNT(*) FROM notes")
    ]);

    res.json({
      users: Number(users.rows[0].count),
      doubtsSolved: Number(chats.rows[0].count),
      notesCreated: Number(notes.rows[0].count)
    });
  } catch (err) {
    console.error("ADMIN SUMMARY:", err);
    res.status(500).json({
      error: "Could not load admin dashboard."
    });
  }
});

app.get("/api/admin/overview", auth, admin, async (req, res) => {
  try {
    const [usersCount, doubtsCount, users] = await Promise.all([
      pool.query("SELECT COUNT(*) FROM users"),
      pool.query("SELECT COUNT(*) FROM chats"),
      pool.query(
        `SELECT id,name,email,role,plan
         FROM users
         ORDER BY created_at DESC
         LIMIT 100`
      )
    ]);

    res.json({
      totalUsers: Number(usersCount.rows[0].count),
      totalDoubts: Number(doubtsCount.rows[0].count),
      users: users.rows
    });
  } catch (err) {
    console.error("ADMIN OVERVIEW:", err);
    res.status(500).json({
      error: "Could not load admin overview."
    });
  }
});

app.patch("/api/admin/users/:id/plan", auth, admin, async (req, res) => {
  try {
    const plan = String(req.body?.plan || "").toLowerCase();

    if (!["free", "premium"].includes(plan)) {
      return res.status(400).json({
        error: "Plan must be free or premium."
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET plan=$1
       WHERE id=$2
       RETURNING id,name,email,role,plan`,
      [plan, req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "User not found."
      });
    }

    res.json({ user: result.rows[0] });
  } catch (err) {
    console.error("ADMIN UPDATE PLAN:", err);
    res.status(500).json({
      error: "Could not update user plan."
    });
  }
});

// =====================================
// ERROR HANDLER
// =====================================

app.use((err, req, res, next) => {
  console.error("REQUEST ERROR:", {
    name: err?.name,
    code: err?.code,
    message: String(err?.message || "Request failed").slice(0, 180)
  });

  if (res.headersSent) return next(err);

  const isUploadError =
    err instanceof multer.MulterError ||
    /image|photo|file|multipart|field/i.test(err.message || "");

  const status =
    err instanceof multer.MulterError &&
    err.code === "LIMIT_FILE_SIZE"
      ? 413
      : 400;

  res.status(status).json({
    error: isUploadError
      ? (
          err.code === "LIMIT_FILE_SIZE"
            ? "Image must be under 8 MB."
            : err.message || "Image upload failed."
        )
      : "Invalid request."
  });
});

// =====================================
// START SERVER
// =====================================

initializeDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`StudyBuddy AI running on port ${PORT}`);
      console.log("Telegram bot has been removed.");
    });
  })
  .catch(err => {
    console.error("Startup failed:", err);
    process.exit(1);
  });
