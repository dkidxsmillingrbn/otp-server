
// server.js
const express = require("express");
const cors = require("cors");
const admin = require("firebase-admin");
const Twilio = require("twilio");
require("dotenv").config();

const app = express();
app.use(express.json());

// CORS: longgarkan saat dev; di produksi batasi ke domain kamu
app.use(
  cors({
    origin: [
      "http://localhost:3000",
      "http://localhost:5173",
      "capacitor://localhost",
      "http://localhost",
      // "https://appkamu.com", // contoh domain produksi
    ],
  })
);

// ---------- Firebase Admin: pilih salah satu sumber kredensial ----------
// 1) Jika env FIREBASE_SA_JSON tersedia, parse dari env
let firebaseCredential;
if (process.env.FIREBASE_SA_JSON) {
  try {
    firebaseCredential = admin.credential.cert(
      JSON.parse(process.env.FIREBASE_SA_JSON)
    );
    console.log("Firebase: menggunakan kredensial dari FIREBASE_SA_JSON");
  } catch (e) {
    console.error("Gagal parse FIREBASE_SA_JSON:", e.message);
    process.exit(1);
  }
// 2) Jika tidak ada, coba file serviceAccount.json
} else {
  try {
    const sa = require("./serviceAccount.json");
    firebaseCredential = admin.credential.cert(sa);
    console.log("Firebase: menggunakan file serviceAccount.json");
  } catch (e) {
    console.error(
      "Tidak menemukan kredensial Firebase. Set FIREBASE_SA_JSON atau sediakan file serviceAccount.json di root."
    );
    process.exit(1);
  }
}

admin.initializeApp({ credential: firebaseCredential });

// ---------- Twilio Verify ----------
const { TWILIO_SID, TWILIO_AUTH, TWILIO_VERIFY_SID } = process.env;
if (!TWILIO_SID || !TWILIO_AUTH || !TWILIO_VERIFY_SID) {
  console.error("Missing Twilio envs (TWILIO_SID, TWILIO_AUTH, TWILIO_VERIFY_SID) di .env");
  process.exit(1);
}
const twilio = Twilio(TWILIO_SID, TWILIO_AUTH);

// (Opsional) rate limit sangat sederhana (in-memory)
const WINDOW_MS = 60_000; // 1 menit
const bucket = new Map();
function rl(key, limit = 5) {
  const now = Date.now();
  const hits = (bucket.get(key) || []).filter(t => now - t < WINDOW_MS);
  hits.push(now);
  bucket.set(key, hits);
  return hits.length <= limit;
}

// --------- Endpoints ---------

// Mulai OTP
app.post("/otp/start", async (req, res) => {
  const { phone, channel } = req.body; // phone: E.164 (+62...), channel: sms|whatsapp
  if (!phone) return res.status(400).json({ ok: false, error: "phone required (E.164)" });

  // rate limit per IP+nomor
  if (!rl(`start:${req.ip}:${phone}`, 5)) {
    return res.status(429).json({ ok: false, error: "Terlalu sering. Coba lagi sebentar." });
  }

  try {
    await twilio.verify.v2
      .services(TWILIO_VERIFY_SID)
      .verifications.create({ to: phone, channel: channel || "sms" });

    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ ok: false, error: e.message });
  }
});

// Verifikasi OTP → buat custom token Firebase
app.post("/otp/verify", async (req, res) => {
  const { phone, code } = req.body;
  if (!phone || !code) return res.status(400).json({ ok: false, error: "phone & code required" });

  if (!rl(`verify:${req.ip}:${phone}`, 10)) {
    return res.status(429).json({ ok: false, error: "Terlalu sering. Coba lagi sebentar." });
  }

  try {
    const check = await twilio.verify.v2
      .services(TWILIO_VERIFY_SID)
      .verificationChecks.create({ to: phone, code });

    if (check.status !== "approved") {
      return res.status(400).json({ ok: false, error: "Kode salah/expired" });
    }

    const uid = `phone:${phone}`;
    await ensureUser(uid, phone); // pastikan user ada di Firebase Auth
    const token = await admin.auth().createCustomToken(uid, { phone });
    res.json({ ok: true, token });
  } catch (e) {
    res.status(400).json({ ok: false, error: e.message });
  }
});

async function ensureUser(uid, phone) {
  try {
    await admin.auth().getUser(uid);
  } catch {
    await admin.auth().createUser({ uid, phoneNumber: phone });
  }
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`OTP server ready → http://localhost:${PORT}`));