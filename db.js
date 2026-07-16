/* =============================================================
   Простейшая "база данных" на обычном JSON-файле.
   Никаких внешних сервисов — всё хранится в data/db.json
   прямо на твоём компьютере/сервере.

   ВАЖНО ПРО БЕЗОПАСНОСТЬ/СТАБИЛЬНОСТЬ:
   Node.js однопоточный, но между двумя строками кода в обработчике
   запроса (например, между чтением базы и записью в неё) event loop
   может переключиться на другой запрос. Если два запроса одновременно
   меняют базу (например, два человека регистрируются в одну секунду
   с одинаковым именем), можно потерять чьи-то данные ("race condition").

   Поэтому все изменения базы теперь идут через withDb() — очередь,
   которая гарантирует, что операции чтение+изменение+запись
   выполняются одна за другой, а не одновременно.
   ============================================================= */

const fs = require("fs");
const path = require("path");

const DATA_DIR = path.join(__dirname, "..", "data");
const DB_FILE = path.join(DATA_DIR, "db.json");

function ensureDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) {
    const initial = { users: [], sessions: [], videos: [], comments: [], nextId: 1 };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
  }
}

function readDb() {
  ensureDb();
  return JSON.parse(fs.readFileSync(DB_FILE, "utf-8"));
}

function writeDb(db) {
  const tmpFile = DB_FILE + ".tmp";
  fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2));
  fs.renameSync(tmpFile, DB_FILE);
}

function nextId(db) {
  const id = String(db.nextId);
  db.nextId += 1;
  return id;
}

let queue = Promise.resolve();

function withDb(fn) {
  const run = queue.then(async () => {
    const db = readDb();
    const result = await fn(db);
    writeDb(db);
    return result;
  });
  queue = run.then(() => {}, () => {});
  return run;
}

function cleanupExpiredSessions() {
  withDb((db) => {
    const before = db.sessions.length;
    db.sessions = db.sessions.filter((s) => s.expiresAt > Date.now());
    if (db.sessions.length !== before) {
      console.log(`Очистка сессий: удалено ${before - db.sessions.length} просроченных`);
    }
  }).catch((e) => console.error("Ошибка очистки сессий:", e));
}

module.exports = { readDb, writeDb, nextId, withDb, cleanupExpiredSessions, DATA_DIR };
