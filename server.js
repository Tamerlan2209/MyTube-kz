/* =============================================================
   MyTube — собственный сервер (без Firebase/Supabase и т.п.)

   Что делает:
   - Раздаёт сайт (папка public/)
   - Хранит пользователей, видео, лайки, комментарии в data/db.json
   - Принимает загрузку видеофайлов и аватарок на диск (uploads/)
   - Даёт простое REST API для регистрации/входа/публикации видео

   ЭТА ВЕРСИЯ УСИЛЕНА ПО БЕЗОПАСНОСТИ. Кратко, что добавлено и зачем:
   - helmet: правильные защитные HTTP-заголовки (CSP, nosniff, HSTS и т.д.)
   - express-rate-limit: защита от подбора паролей и флуда запросов
   - hpp: защита от подделки параметров (HTTP Parameter Pollution)
   - Ограничение размера JSON-тела запроса (защита от DoS)
   - Токены сессий хранятся в базе в виде хэша, а не в открытом виде
   - Единое сообщение об ошибке при входе (не выдаём, существует ли имя)
   - "Фиктивное" сравнение пароля, если пользователь не найден
     (защита от атак по времени ответа / username enumeration)
   - Строгие ограничения длины полей (title/description/comment/username)
   - Проверка настоящего типа загружаемых файлов по сигнатуре байт
   - Атомарная и последовательная запись в JSON-базу (см. db.js)

   Запуск:
     cd server
     npm install
     npm start
   Дальше открой http://localhost:3000
   ============================================================= */

const path = require("path");
const crypto = require("crypto");
const express = require("express");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const hpp = require("hpp");
const { readDb, writeDb, nextId, withDb, cleanupExpiredSessions } = require("./db");
const storage = require("./storage");

// Подхватываем server/.env локально, если он есть (на хостинге переменные
// окружения задаются в панели управления, .env там не нужен).
try { require("dotenv").config(); } catch (e) { /* dotenv не обязателен */ }

const PORT = process.env.PORT || 3000;

// Ограничения на размер файлов (в мегабайтах) — можно менять
const MAX_VIDEO_SIZE_MB = 500;
const MAX_AVATAR_SIZE_MB = 5;
const SESSION_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000; // 30 дней

// Ограничения длины текстовых полей — защита от переполнения базы
// огромными строками (простой вид DoS) и от "мусорных" данных
const MAX_TITLE_LEN = 100;
const MAX_DESCRIPTION_LEN = 5000;
const MAX_COMMENT_LEN = 1000;

const app = express();

// Если сервер стоит за обратным прокси (Render, Railway, nginx и т.п.),
// это нужно, чтобы req.ip и rate-limit видели настоящий IP клиента,
// а не IP прокси-сервера.
app.set("trust proxy", 1);

/* ---------- Защитные HTTP-заголовки ---------- */
// Если видео/аватарки раздаются через Cloudflare R2, разрешаем загрузку
// медиа именно с этого конкретного адреса (а не с любого https-сайта)
const r2Origin = (() => {
  try { return process.env.R2_PUBLIC_URL ? new URL(process.env.R2_PUBLIC_URL).origin : null; }
  catch (e) { return null; }
})();
const mediaSources = ["'self'", "blob:", "data:"].concat(r2Origin ? [r2Origin] : []);
const imgSources = ["'self'", "data:", "blob:"].concat(r2Origin ? [r2Origin] : []);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: imgSources,
      mediaSrc: mediaSources,
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'none'"],
      frameAncestors: ["'none'"]
    }
  },
  // Отключаем: require-corp (значение по умолчанию в helmet) может заблокировать
  // загрузку видео/аватарок с внешнего домена R2, если тот не шлёт свои
  // собственные CORP-заголовки (мы это не контролируем).
  crossOriginEmbedderPolicy: false
}));

// Явно НЕ подключаем cors: авторизация идёт через Bearer-токен в заголовке
// Authorization, а не через cookie — поэтому классический CSRF (когда чужой
// сайт заставляет браузер сам подставить куки) здесь не работает "из коробки",
// и открытый CORS нам не нужен.

app.use(express.json({ limit: "100kb" })); // ограничиваем размер JSON-тела запроса
app.use(hpp()); // защита от дублирующихся/подделанных query-параметров

/* ---------- Ограничение частоты запросов (rate limiting) ---------- */
// Общий лимит на все /api-запросы — защита от простого флуда
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Слишком много запросов. Попробуйте позже." }
});
app.use("/api", apiLimiter);

// Строгий лимит на вход/регистрацию — защита от подбора паролей
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  message: { error: "Слишком много попыток входа. Подождите 15 минут." }
});

// Отдельный лимит на публикацию видео/комментариев — защита от спама
const postLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Слишком много публикаций подряд. Подождите немного." }
});

/* ---------- Раздача статики ---------- */
const PUBLIC_DIR = path.join(__dirname, "..", "public");
const UPLOADS_DIR = path.join(__dirname, "..", "uploads");
app.use(express.static(PUBLIC_DIR, { dotfiles: "deny" }));
// used только в локальном режиме (без R2). setHeaders дополнительно
// не даёт браузеру "угадывать" тип файла и исполнять его как HTML/JS.
app.use("/uploads", express.static(UPLOADS_DIR, {
  dotfiles: "deny",
  setHeaders: (res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Disposition", "inline");
  }
}));

/* ---------- Настройка загрузки файлов (multer) ----------
   Файлы принимаем в память (Buffer), а куда их сохранить —
   на диск или в Cloudflare R2 — решает server/storage.js.
   Здесь фильтруем по заявленному mimetype (быстрая первая проверка);
   storage.js затем ДОПОЛНИТЕЛЬНО проверяет настоящую сигнатуру байт,
   потому что mimetype из запроса легко подделать. */
const uploadVideo = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_VIDEO_SIZE_MB * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => cb(null, file.mimetype.startsWith("video/"))
});
const uploadAvatar = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_AVATAR_SIZE_MB * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => cb(null, file.mimetype.startsWith("image/"))
});

/* ---------- Вспомогательные функции ---------- */
const isValidUsername = (u) => /^[a-zA-Z0-9_]{3,20}$/.test(u || "");

// Обрезаем длину строки и убираем управляющие символы (кроме переносов строк)
function cleanText(str, maxLen) {
  if (typeof str !== "string") return "";
  return str.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").trim().slice(0, maxLen);
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function publicUser(u) {
  if (!u) return null;
  return { id: u.id, username: u.username, avatarUrl: u.avatarUrl || "", subscribedTo: u.subscribedTo || [] };
}

function publicVideo(v, viewerId) {
  return {
    id: v.id,
    title: v.title,
    description: v.description,
    videoUrl: v.videoUrl,
    authorId: v.authorId,
    authorUsername: v.authorUsername,
    authorAvatarUrl: v.authorAvatarUrl || "",
    createdAt: v.createdAt,
    views: v.views || 0,
    likesCount: (v.likes || []).length,
    likedByMe: viewerId ? (v.likes || []).includes(viewerId) : false
  };
}

/* ---------- Middleware авторизации ---------- */
function auth(required) {
  return (req, res, next) => {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    if (!token) {
      if (required) return res.status(401).json({ error: "Нужно войти в аккаунт" });
      req.user = null;
      return next();
    }
    const tokenHash = hashToken(token);
    const db = readDb();
    const session = db.sessions.find((s) => s.tokenHash === tokenHash);
    if (!session || session.expiresAt < Date.now()) {
      if (required) return res.status(401).json({ error: "Сессия истекла, войдите заново" });
      req.user = null;
      return next();
    }
    const user = db.users.find((u) => u.id === session.userId);
    if (!user) {
      if (required) return res.status(401).json({ error: "Пользователь не найден" });
      req.user = null;
      return next();
    }
    req.user = user;
    next();
  };
}

/* =============================================================
   АУТЕНТИФИКАЦИЯ
   ============================================================= */

app.post("/api/register", authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (!isValidUsername(username)) {
    return res.status(400).json({ error: "Имя пользователя: 3-20 символов, латиница/цифры/_" });
  }
  if (!password || typeof password !== "string" || password.length < 8 || password.length > 200) {
    return res.status(400).json({ error: "Пароль должен быть от 8 до 200 символов" });
  }

  try {
    const result = await withDb(async (db) => {
      const usernameLower = username.toLowerCase();
      if (db.users.some((u) => u.username.toLowerCase() === usernameLower)) {
        return { error: 409 };
      }

      const passwordHash = await bcrypt.hash(password, 12);
      const user = {
        id: nextId(db),
        username,
        passwordHash,
        avatarUrl: "",
        subscribedTo: [],
        createdAt: Date.now()
      };
      db.users.push(user);

      const token = crypto.randomBytes(32).toString("hex");
      db.sessions.push({ tokenHash: hashToken(token), userId: user.id, expiresAt: Date.now() + SESSION_LIFETIME_MS });

      return { token, user: publicUser(user) };
    });

    if (result.error === 409) return res.status(409).json({ error: "Это имя уже занято" });
    res.json(result);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Внутренняя ошибка сервера" });
  }
});

// Фиктивный хэш для сравнения времени ответа, когда пользователь не найден —
// иначе по времени ответа можно понять, существует ли такой логин
const DUMMY_HASH = "$2a$12$CwTycUXWue0Thq9StjUM0uJ8p6X0IJ9wZBqLkq0nB9m6QwQwQwQwq";

app.post("/api/login", authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "Неверное имя пользователя или пароль" });
  }

  const db = readDb();
  const user = db.users.find((u) => u.username.toLowerCase() === username.toLowerCase());

  const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
  if (!user || !ok) {
    return res.status(401).json({ error: "Неверное имя пользователя или пароль" });
  }

  const token = crypto.randomBytes(32).toString("hex");
  await withDb((db2) => {
    db2.sessions.push({ tokenHash: hashToken(token), userId: user.id, expiresAt: Date.now() + SESSION_LIFETIME_MS });
  });

  res.json({ token, user: publicUser(user) });
});

app.post("/api/logout", auth(false), async (req, res) => {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (token) {
    const tokenHash = hashToken(token);
    await withDb((db) => {
      db.sessions = db.sessions.filter((s) => s.tokenHash !== tokenHash);
    });
  }
  res.json({ ok: true });
});

app.get("/api/me", auth(false), (req, res) => {
  res.json({ user: publicUser(req.user) });
});

/* =============================================================
   ПРОФИЛЬ
   ============================================================= */

app.put("/api/profile", auth(true), uploadAvatar.single("avatar"), async (req, res) => {
  try {
    let savedAvatar = null;
    if (req.file) {
      savedAvatar = await storage.saveFile(req.file.buffer, "avatars", req.file.originalname, req.file.mimetype);
    }

    const result = await withDb((db) => {
      const user = db.users.find((u) => u.id === req.user.id);
      if (!user) return { error: 404 };

      const displayName = cleanText(req.body?.displayName, 20);
      if (displayName && isValidUsername(displayName)) {
        user.username = displayName;
      }
      if (savedAvatar) {
        user.avatarUrl = savedAvatar.url;
        user.avatarKey = savedAvatar.key;
      }

      db.videos.forEach((v) => {
        if (v.authorId === user.id) {
          v.authorUsername = user.username;
          v.authorAvatarUrl = user.avatarUrl;
        }
      });
      db.comments.forEach((c) => {
        if (c.authorId === user.id) {
          c.authorUsername = user.username;
          c.authorAvatarUrl = user.avatarUrl;
        }
      });

      return { user: publicUser(user) };
    });

    if (result.error === 404) return res.status(404).json({ error: "Пользователь не найден" });
    res.json(result);
  } catch (e) {
    console.error(e);
    res.status(e.statusCode || 500).json({ error: e.statusCode ? e.message : "Не удалось сохранить аватарку" });
  }
});

/* =============================================================
   ВИДЕО
   ============================================================= */

app.get("/api/videos", auth(false), (req, res) => {
  const db = readDb();
  const list = [...db.videos]
    .sort((a, b) => b.createdAt - a.createdAt)
    .map((v) => ({ ...publicVideo(v, req.user?.id), isMine: req.user ? v.authorId === req.user.id : false }));
  res.json({ videos: list });
});

app.post("/api/videos", auth(true), postLimiter, uploadVideo.single("video"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Видеофайл не получен (проверь формат и размер)" });

  const title = cleanText(req.body?.title, MAX_TITLE_LEN);
  const description = cleanText(req.body?.description, MAX_DESCRIPTION_LEN);
  if (!title) return res.status(400).json({ error: "Введи название видео" });

  let saved;
  try {
    saved = await storage.saveFile(req.file.buffer, "videos", req.file.originalname, req.file.mimetype);
  } catch (e) {
    console.error(e);
    return res.status(e.statusCode || 500).json({ error: e.statusCode ? e.message : "Не удалось сохранить видеофайл" });
  }

  const result = await withDb((db) => {
    const video = {
      id: nextId(db),
      title,
      description,
      videoUrl: saved.url,
      fileKey: saved.key,
      authorId: req.user.id,
      authorUsername: req.user.username,
      authorAvatarUrl: req.user.avatarUrl || "",
      createdAt: Date.now(),
      views: 0,
      likes: []
    };
    db.videos.push(video);
    return publicVideo(video, req.user.id);
  });

  res.json({ video: result });
});

app.delete("/api/videos/:id", auth(true), async (req, res) => {
  const result = await withDb((db) => {
    const video = db.videos.find((v) => v.id === req.params.id);
    if (!video) return { error: 404 };
    if (video.authorId !== req.user.id) return { error: 403 };

    db.videos = db.videos.filter((v) => v.id !== req.params.id);
    db.comments = db.comments.filter((c) => c.videoId !== req.params.id);
    return { fileKey: video.fileKey };
  });

  if (result.error === 404) return res.status(404).json({ error: "Видео не найдено" });
  if (result.error === 403) return res.status(403).json({ error: "Можно удалять только свои видео" });

  await storage.deleteFile(result.fileKey);
  res.json({ ok: true });
});

app.post("/api/videos/:id/view", async (req, res) => {
  const result = await withDb((db) => {
    const video = db.videos.find((v) => v.id === req.params.id);
    if (!video) return { error: 404 };
    video.views = (video.views || 0) + 1;
    return { views: video.views };
  });
  if (result.error === 404) return res.status(404).json({ error: "Видео не найдено" });
  res.json(result);
});

app.post("/api/videos/:id/like", auth(true), async (req, res) => {
  const result = await withDb((db) => {
    const video = db.videos.find((v) => v.id === req.params.id);
    if (!video) return { error: 404 };

    video.likes = video.likes || [];
    const idx = video.likes.indexOf(req.user.id);
    if (idx >= 0) video.likes.splice(idx, 1);
    else video.likes.push(req.user.id);

    return { likesCount: video.likes.length, likedByMe: idx < 0 };
  });
  if (result.error === 404) return res.status(404).json({ error: "Видео не найдено" });
  res.json(result);
});

app.post("/api/videos/:id/subscribe", auth(true), async (req, res) => {
  const result = await withDb((db) => {
    const video = db.videos.find((v) => v.id === req.params.id);
    if (!video) return { error: 404 };

    const me = db.users.find((u) => u.id === req.user.id);
    me.subscribedTo = me.subscribedTo || [];
    const idx = me.subscribedTo.indexOf(video.authorId);
    if (idx >= 0) me.subscribedTo.splice(idx, 1);
    else me.subscribedTo.push(video.authorId);

    return { subscribed: idx < 0 };
  });
  if (result.error === 404) return res.status(404).json({ error: "Видео не найдено" });
  res.json(result);
});

/* =============================================================
   КОММЕНТАРИИ
   ============================================================= */

app.get("/api/videos/:id/comments", (req, res) => {
  const db = readDb();
  const list = db.comments
    .filter((c) => c.videoId === req.params.id)
    .sort((a, b) => a.createdAt - b.createdAt)
    .map((c) => ({
      id: c.id, text: c.text, authorUsername: c.authorUsername,
      authorAvatarUrl: c.authorAvatarUrl || "", createdAt: c.createdAt
    }));
  res.json({ comments: list });
});

app.post("/api/videos/:id/comments", auth(true), postLimiter, async (req, res) => {
  const text = cleanText(req.body?.text, MAX_COMMENT_LEN);
  if (!text) return res.status(400).json({ error: "Комментарий пустой" });

  const result = await withDb((db) => {
    const video = db.videos.find((v) => v.id === req.params.id);
    if (!video) return { error: 404 };

    const comment = {
      id: nextId(db),
      videoId: req.params.id,
      text,
      authorId: req.user.id,
      authorUsername: req.user.username,
      authorAvatarUrl: req.user.avatarUrl || "",
      createdAt: Date.now()
    };
    db.comments.push(comment);
    return { comment };
  });

  if (result.error === 404) return res.status(404).json({ error: "Видео не найдено" });
  res.json(result);
});

/* ---------- 404 для остальных /api маршрутов ---------- */
app.use("/api", (req, res) => res.status(404).json({ error: "Не найдено" }));

/* ---------- Обработка ошибок multer и прочих ---------- */
app.use((err, req, res, next) => {
  if (err && err.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ error: "Файл слишком большой" });
  }
  if (err && err.type === "entity.too.large") {
    return res.status(413).json({ error: "Запрос слишком большой" });
  }
  if (err) {
    console.error(err);
    return res.status(500).json({ error: "Внутренняя ошибка сервера" });
  }
  next();
});

// Раз в час чистим просроченные сессии
setInterval(cleanupExpiredSessions, 60 * 60 * 1000);

app.listen(PORT, () => {
  console.log(`MyTube запущен: http://localhost:${PORT}`);
});
