/* =============================================================
   ХРАНИЛИЩЕ ФАЙЛОВ (видео и аватарки)

   У бесплатных хостингов (Render, Railway и т.п.) диск "эфемерный" —
   все загруженные файлы стираются при каждом перезапуске сервера.
   Поэтому файлы теперь можно хранить в Cloudflare R2 (бесплатно до
   10 ГБ) — тогда они переживают любые перезапуски и деплои.

   Как это работает:
   - Если в переменных окружения заданы данные R2 (см. .env.example) —
     используется R2, а файлы отдаются напрямую с R2_PUBLIC_URL.
   - Если R2 не настроен (например, ты просто тестируешь локально) —
     файлы автоматически сохраняются на диск в uploads/, как раньше.
     Ничего дополнительно настраивать для локальной разработки не надо.

   БЕЗОПАСНОСТЬ ЗАГРУЗКИ ФАЙЛОВ:
   Заголовок "Content-Type", который присылает браузер, легко подделать
   (это просто текстовое поле в запросе). Поэтому здесь мы ДОПОЛНИТЕЛЬНО
   проверяем настоящий тип файла по его первым байтам ("magic bytes") —
   так злоумышленник не сможет загрузить, например, исполняемый файл
   или HTML со скриптом под видом видео/картинки.
   ============================================================= */

const fs = require("fs");
const path = require("path");
const { fileTypeFromBuffer } = require("file-type");

const UPLOADS_DIR = path.join(__dirname, "..", "uploads");

const R2_ACCOUNT_ID = process.env.R2_ACCOUNT_ID;
const R2_ACCESS_KEY_ID = process.env.R2_ACCESS_KEY_ID;
const R2_SECRET_ACCESS_KEY = process.env.R2_SECRET_ACCESS_KEY;
const R2_BUCKET_NAME = process.env.R2_BUCKET_NAME;
const R2_PUBLIC_URL = process.env.R2_PUBLIC_URL; // например https://pub-xxxx.r2.dev или свой домен, БЕЗ слэша в конце

const isR2Enabled = Boolean(
  R2_ACCOUNT_ID && R2_ACCESS_KEY_ID && R2_SECRET_ACCESS_KEY && R2_BUCKET_NAME && R2_PUBLIC_URL
);

let s3Client = null;
let PutObjectCommand = null;
let DeleteObjectCommand = null;

if (isR2Enabled) {
  const { S3Client, PutObjectCommand: PutCmd, DeleteObjectCommand: DelCmd } = require("@aws-sdk/client-s3");
  PutObjectCommand = PutCmd;
  DeleteObjectCommand = DelCmd;
  s3Client = new S3Client({
    region: "auto",
    endpoint: `https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
    credentials: {
      accessKeyId: R2_ACCESS_KEY_ID,
      secretAccessKey: R2_SECRET_ACCESS_KEY
    }
  });
  console.log("Хранилище файлов: Cloudflare R2 (" + R2_BUCKET_NAME + ")");
} else {
  console.log("Хранилище файлов: локальный диск (uploads/). R2 не настроен — см. server/.env.example");
}

// Разрешённые "настоящие" типы файлов (по сигнатуре байтов, не по имени/заголовку)
const ALLOWED_VIDEO_TYPES = new Set(["mp4", "webm", "mov", "avi", "mkv", "quicktime", "m4v", "ogg"]);
const ALLOWED_IMAGE_TYPES = new Set(["jpg", "jpeg", "png", "gif", "webp"]);

function safeName(originalname) {
  return (originalname || "file").replace(/[^a-zA-Z0-9._-]/g, "_");
}

/**
 * Проверяет, что буфер файла действительно является видео/картинкой,
 * анализируя его настоящую сигнатуру, а не то, что написал клиент.
 * folder: "videos" | "avatars"
 * Бросает ошибку, если тип не совпадает с ожидаемым.
 */
async function verifyRealFileType(buffer, folder) {
  const detected = await fileTypeFromBuffer(buffer);
  const allowed = folder === "videos" ? ALLOWED_VIDEO_TYPES : ALLOWED_IMAGE_TYPES;

  if (!detected || !allowed.has(detected.ext)) {
    const kind = folder === "videos" ? "видеофайлом" : "картинкой";
    throw Object.assign(
      new Error(`Файл не распознан как настоящий ${kind}. Загрузка отклонена в целях безопасности.`),
      { statusCode: 400 }
    );
  }
  return detected;
}

/**
 * Сохраняет файл (Buffer) в хранилище.
 * folder: "videos" | "avatars"
 * Возвращает { url, key } — url кладём в базу и отдаём в браузер,
 * key нужен, только чтобы потом можно было удалить файл.
 */
async function saveFile(buffer, folder, originalname, mimetype) {
  // Проверяем реальную сигнатуру файла ДО того, как что-либо сохранить на диск/в R2
  const detected = await verifyRealFileType(buffer, folder);

  // Имя файла на диске строим по РЕАЛЬНОМУ расширению, а не по тому,
  // что прислал клиент — это исключает трюки вида "video.mp4.html"
  const base = safeName(originalname).replace(/\.[^.]*$/, "");
  const filename = `${Date.now()}_${base}.${detected.ext}`;
  const key = `${folder}/${filename}`;

  if (isR2Enabled) {
    await s3Client.send(new PutObjectCommand({
      Bucket: R2_BUCKET_NAME,
      Key: key,
      Body: buffer,
      ContentType: detected.mime,
      ContentDisposition: "inline"
    }));
    return { url: `${R2_PUBLIC_URL}/${key}`, key };
  }

  // Локальный режим — пишем на диск, как раньше
  const dir = path.join(UPLOADS_DIR, folder);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, filename), buffer);
  return { url: `/uploads/${folder}/${filename}`, key };
}

/**
 * Удаляет файл по ключу, который был возвращён из saveFile().
 */
async function deleteFile(key) {
  if (!key) return;

  if (isR2Enabled) {
    try {
      await s3Client.send(new DeleteObjectCommand({ Bucket: R2_BUCKET_NAME, Key: key }));
    } catch (e) {
      console.error("Не удалось удалить файл из R2:", e.message);
    }
    return;
  }

  // path.normalize + проверка, что итоговый путь не выходит за пределы UPLOADS_DIR
  // (защита от path traversal, даже если key когда-либо будет приходить извне)
  const fullPath = path.normalize(path.join(UPLOADS_DIR, key));
  if (!fullPath.startsWith(path.normalize(UPLOADS_DIR))) return;
  fs.unlink(fullPath, () => {});
}

module.exports = { saveFile, deleteFile, isR2Enabled };
