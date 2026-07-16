/* =============================================================
   M-TUBE — фронтенд, работает со своим собственным сервером
   (папка /server), без Firebase/Supabase и любых сторонних сервисов.
   Видео, лайки и комментарии видят все посетители сайта, потому
   что все данные хранятся на сервере, а не в браузере.
   ============================================================= */

const API = ""; // сервер раздаёт и сайт, и API с одного адреса

let token = localStorage.getItem("mtube_token") || null;
let currentUser = null;      // { id, username, avatarUrl, subscribedTo }
let activeVideoId = null;
let commentsPollTimer = null;
let videosPollTimer = null;
let allVideos = [];          // полный список видео с сервера (для поиска)
let searchQuery = "";

/* ---------- ХЕЛПЕРЫ ---------- */
const $ = (id) => document.getElementById(id);
const isValidUsername = (u) => /^[a-zA-Z0-9_]{3,20}$/.test(u);
const escapeHtml = (str = "") => str.replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[c]));
const formatDate = (ts) => new Date(ts).toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit", year: "numeric" });
const DEFAULT_AVATAR = "./images/default-avatar.svg";

function toggleModal(id, show) {
  const el = $(id);
  if (el) el.style.display = show ? "flex" : "none";
}

function showAuthRequired() {
  alert("Нужно войти в аккаунт, чтобы это сделать.");
  toggleModal("register-modal", true);
}

async function api(path, { method = "GET", body, isForm = false } = {}) {
  const headers = {};
  if (token) headers["Authorization"] = "Bearer " + token;
  if (!isForm && body) headers["Content-Type"] = "application/json";

  const res = await fetch(API + path, {
    method,
    headers,
    body: isForm ? body : (body ? JSON.stringify(body) : undefined)
  });

  let data = {};
  try { data = await res.json(); } catch (e) { /* пустой ответ */ }

  if (!res.ok) {
    throw new Error(data.error || `Ошибка сервера (${res.status})`);
  }
  return data;
}

/* ---------- ОБНОВЛЕНИЕ ШАПКИ ПОСЛЕ ВХОДА/ВЫХОДА ---------- */
function renderAuthUI() {
  const authBtn = $("google-auth-btn");
  const profileBtn = $("profile-nav-btn");

  if (currentUser) {
    if (authBtn) authBtn.style.display = "none";
    if (profileBtn) {
      profileBtn.style.display = "inline-flex";
      profileBtn.querySelector("span").textContent = "@" + currentUser.username;
      profileBtn.querySelector("img").src = currentUser.avatarUrl || DEFAULT_AVATAR;
    }
  } else {
    if (authBtn) authBtn.style.display = "inline-block";
    if (profileBtn) profileBtn.style.display = "none";
  }
}

async function loadMe() {
  if (!token) { renderAuthUI(); return; }
  try {
    const data = await api("/api/me");
    currentUser = data.user;
  } catch (e) {
    currentUser = null;
    token = null;
    localStorage.removeItem("mtube_token");
  }
  renderAuthUI();
}

/* ---------- ПРОВЕРКА, ЧТО СЕРВЕР ЗАПУЩЕН ---------- */
async function checkServer() {
  try {
    await fetch(API + "/api/videos");
  } catch (e) {
    const grid = $("video-grid");
    if (grid) {
      grid.innerHTML = `<p id="no-videos">⚠️ Не удаётся подключиться к серверу.
        Проверь, что он запущен: в папке <b>server</b> выполни <code>npm install</code>,
        затем <code>npm start</code>. Подробности — в README.md.</p>`;
    }
  }
}

/* ---------- МОБИЛЬНОЕ МЕНЮ (бургер) ---------- */

$("menu-toggle")?.addEventListener("click", () => {
  $("header-right")?.classList.toggle("open");
});

// Закрываем мобильное меню после клика по обычной ссылке (не по шестерёнке)
document.querySelectorAll(".header-right > .menu a").forEach((a) => {
  a.addEventListener("click", () => $("header-right")?.classList.remove("open"));
});

/* ---------- АВТОРИЗАЦИЯ ---------- */

$("google-auth-btn")?.addEventListener("click", (e) => {
  e.preventDefault();
  toggleModal("register-modal", true);
});

$("profile-nav-btn")?.addEventListener("click", (e) => {
  e.preventDefault();
  $("profile-preview-avatar").src = currentUser?.avatarUrl || DEFAULT_AVATAR;
  $("profile-display-name-input").value = currentUser?.username || "";
  toggleModal("profile-settings-modal", true);
});

let authMode = "register";
$("switch-auth-btn")?.addEventListener("click", (e) => {
  e.preventDefault();
  authMode = authMode === "register" ? "login" : "register";
  $("auth-title").textContent = authMode === "register" ? "Регистрация на MTube" : "Вход в MTube";
  $("submit-register-btn").textContent = authMode === "register" ? "Зарегистрироваться" : "Войти";
  $("confirm-password-group").style.display = authMode === "register" ? "block" : "none";
  $("switch-auth-btn").textContent = authMode === "register"
    ? "Уже есть аккаунт? Войти"
    : "Ещё нет аккаунта? Зарегистрироваться";
  $("username-error").textContent = "";
  $("password-error").textContent = "";
});

["reg-username", "reg-password", "reg-confirm-password"].forEach((id) => {
  $(id)?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      $("submit-register-btn")?.click();
    }
  });
});

$("submit-register-btn")?.addEventListener("click", async () => {
  const username = $("reg-username").value.trim();
  const password = $("reg-password").value;
  const confirmPassword = $("reg-confirm-password").value;
  $("username-error").textContent = "";
  $("password-error").textContent = "";

  if (!isValidUsername(username)) {
    $("username-error").textContent = "3-20 символов: латиница, цифры, _";
    return;
  }
  if (!password || password.length < 8) {
    $("password-error").textContent = "Пароль должен быть от 8 символов";
    return;
  }
  if (authMode === "register" && password !== confirmPassword) {
    $("password-error").textContent = "Пароли не совпадают";
    return;
  }

  try {
    const endpoint = authMode === "register" ? "/api/register" : "/api/login";
    const data = await api(endpoint, { method: "POST", body: { username, password } });
    token = data.token;
    currentUser = data.user;
    localStorage.setItem("mtube_token", token);
    renderAuthUI();

    toggleModal("register-modal", false);
    $("reg-username").value = "";
    $("reg-password").value = "";
    $("reg-confirm-password").value = "";
  } catch (err) {
    $("password-error").textContent = err.message;
  }
});

$("logout-btn")?.addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch (e) { /* игнор */ }
  token = null;
  currentUser = null;
  localStorage.removeItem("mtube_token");
  renderAuthUI();
  toggleModal("profile-settings-modal", false);
});

/* ---------- ПРОФИЛЬ ---------- */

$("save-profile-btn")?.addEventListener("click", async () => {
  if (!currentUser) return;
  const newName = $("profile-display-name-input").value.trim();
  const file = $("profile-avatar-input").files[0];

  const form = new FormData();
  if (newName) form.append("displayName", newName);
  if (file) form.append("avatar", file);

  try {
    const data = await api("/api/profile", { method: "PUT", body: form, isForm: true });
    currentUser = data.user;
    renderAuthUI();
    toggleModal("profile-settings-modal", false);
    alert("Профиль обновлён!");
    loadVideos();
  } catch (err) {
    alert("Ошибка при сохранении: " + err.message);
  }
});

/* ---------- ЗАГРУЗКА ВИДЕО ---------- */

$("open-upload-modal")?.addEventListener("click", (e) => {
  e.preventDefault();
  if (!currentUser) { showAuthRequired(); return; }
  toggleModal("upload-modal", true);
});

$("submit-video-btn")?.addEventListener("click", () => {
  if (!currentUser) { showAuthRequired(); return; }

  const file = $("video-file").files[0];
  const title = $("video-title").value.trim();
  const desc = $("video-desc").value.trim();

  if (!file) { alert("Выбери видеофайл!"); return; }
  if (!file.type.startsWith("video/")) { alert("Нужно выбрать видеофайл!"); return; }
  if (!title) { alert("Введи название видео!"); return; }

  const submitBtn = $("submit-video-btn");
  const progressWrap = $("upload-progress-wrap");
  const progressBar = $("upload-progress-bar");

  const form = new FormData();
  form.append("video", file);
  form.append("title", title);
  form.append("description", desc);

  submitBtn.disabled = true;
  submitBtn.textContent = "Загрузка...";
  if (progressWrap) progressWrap.style.display = "block";

  // Используем XMLHttpRequest вместо fetch, чтобы показать реальный прогресс загрузки
  const xhr = new XMLHttpRequest();
  xhr.open("POST", API + "/api/videos");
  if (token) xhr.setRequestHeader("Authorization", "Bearer " + token);

  xhr.upload.onprogress = (e) => {
    if (!e.lengthComputable) return;
    const pct = Math.round((e.loaded / e.total) * 100);
    if (progressBar) { progressBar.style.width = pct + "%"; progressBar.textContent = pct + "%"; }
  };

  xhr.onload = () => {
    submitBtn.disabled = false;
    submitBtn.textContent = "Опубликовать видео";
    if (progressWrap) progressWrap.style.display = "none";
    if (progressBar) { progressBar.style.width = "0%"; progressBar.textContent = ""; }

    let data = {};
    try { data = JSON.parse(xhr.responseText); } catch (e) { /* пусто */ }

    if (xhr.status >= 200 && xhr.status < 300) {
      $("video-file").value = "";
      $("video-title").value = "";
      $("video-desc").value = "";
      toggleModal("upload-modal", false);
      loadVideos();
    } else {
      alert("Ошибка загрузки: " + (data.error || xhr.status));
    }
  };

  xhr.onerror = () => {
    alert("Не удалось связаться с сервером. Проверь, что он запущен (см. README.md).");
    submitBtn.disabled = false;
    submitBtn.textContent = "Опубликовать видео";
    if (progressWrap) progressWrap.style.display = "none";
  };

  xhr.send(form);
});

/* ---------- ЛЕНТА ВИДЕО ---------- */

async function loadVideos() {
  const grid = $("video-grid");
  if (!grid) return;

  try {
    const data = await api("/api/videos");
    allVideos = data.videos;
  } catch (e) {
    return; // checkServer() уже покажет предупреждение при первом запуске
  }

  renderVideoGrid();
}

// Поиск по названию, описанию и имени автора — фильтруем уже загруженный
// список на клиенте, без лишних запросов к серверу.
function filterVideos(list, query) {
  const q = query.trim().toLowerCase();
  if (!q) return list;
  return list.filter((v) =>
    (v.title || "").toLowerCase().includes(q) ||
    (v.description || "").toLowerCase().includes(q) ||
    (v.authorUsername || "").toLowerCase().includes(q)
  );
}

function renderVideoGrid() {
  const grid = $("video-grid");
  if (!grid) return;

  const videos = filterVideos(allVideos, searchQuery);

  if (!allVideos.length) {
    grid.innerHTML = '<p id="no-videos">Видео пока нет. Нажмите на шестеренку -> Создать видео!</p>';
    return;
  }

  if (!videos.length) {
    grid.innerHTML = '<p id="no-search-results">Ничего не найдено по запросу «' + escapeHtml(searchQuery.trim()) + '»</p>';
    return;
  }

  grid.innerHTML = "";
  videos.forEach((v) => {
    const card = document.createElement("div");
    card.className = "video-card";
    card.innerHTML = `
      <video src="${v.videoUrl}" muted preload="metadata"></video>
      <div class="video-card-info">
        <h4>${escapeHtml(v.title)}</h4>
        <div class="video-card-author-row">
          <img class="video-card-avatar" src="${v.authorAvatarUrl || DEFAULT_AVATAR}" alt="">
          <p>@${escapeHtml(v.authorUsername)}</p>
        </div>
        <span class="video-date">${formatDate(v.createdAt)} · ${v.views || 0} просмотров</span>
        ${v.isMine ? `<button class="delete-card-btn" title="Удалить видео">🗑</button>` : ""}
      </div>`;

    card.addEventListener("click", (e) => {
      if (e.target.closest(".delete-card-btn")) return;
      openPlayer(v);
    });

    const delBtn = card.querySelector(".delete-card-btn");
    delBtn?.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (!confirm("Удалить это видео насовсем?")) return;
      try {
        await api(`/api/videos/${v.id}`, { method: "DELETE" });
        loadVideos();
      } catch (err) {
        alert("Не удалось удалить: " + err.message);
      }
    });

    grid.appendChild(card);
  });
}

$("search-input")?.addEventListener("input", (e) => {
  searchQuery = e.target.value;
  renderVideoGrid();
});

// Обновляем ленту сами (без Firebase-подписок) — раз в несколько секунд,
// чтобы у всех открытых вкладок появлялись новые видео и лайки.
function startVideosPolling() {
  if (videosPollTimer) clearInterval(videosPollTimer);
  videosPollTimer = setInterval(loadVideos, 5000);
}

/* ---------- ПЛЕЕР ---------- */

async function openPlayer(v) {
  activeVideoId = v.id;
  $("main-video-player").src = v.videoUrl;
  $("player-video-title").textContent = v.title;
  $("player-video-desc").textContent = v.description || "";
  $("player-video-author").textContent = "@" + v.authorUsername;
  if ($("player-video-avatar")) $("player-video-avatar").src = v.authorAvatarUrl || DEFAULT_AVATAR;

  api(`/api/videos/${v.id}/view`, { method: "POST" }).catch(() => {});

  const likeBtn = $("like-btn");
  $("like-count").textContent = v.likesCount || 0;
  likeBtn.classList.toggle("liked", !!v.likedByMe);

  const subBtn = $("subscribe-btn");
  const subscribed = currentUser?.subscribedTo?.includes(v.authorId);
  subBtn.textContent = subscribed ? "Вы подписаны" : "Подписаться";
  subBtn.classList.toggle("subscribed", !!subscribed);
  subBtn.style.display = (currentUser && currentUser.id === v.authorId) ? "none" : "inline-block";

  likeBtn.onclick = async () => {
    if (!currentUser) { showAuthRequired(); return; }
    try {
      const data = await api(`/api/videos/${v.id}/like`, { method: "POST" });
      likeBtn.classList.toggle("liked", data.likedByMe);
      $("like-count").textContent = data.likesCount;
    } catch (err) { alert(err.message); }
  };

  subBtn.onclick = async () => {
    if (!currentUser) { showAuthRequired(); return; }
    try {
      const data = await api(`/api/videos/${v.id}/subscribe`, { method: "POST" });
      subBtn.textContent = data.subscribed ? "Вы подписаны" : "Подписаться";
      subBtn.classList.toggle("subscribed", data.subscribed);
      currentUser.subscribedTo = currentUser.subscribedTo || [];
      if (data.subscribed) currentUser.subscribedTo.push(v.authorId);
      else currentUser.subscribedTo = currentUser.subscribedTo.filter((id) => id !== v.authorId);
    } catch (err) { alert(err.message); }
  };

  await loadComments(v.id);
  if (commentsPollTimer) clearInterval(commentsPollTimer);
  commentsPollTimer = setInterval(() => loadComments(v.id), 4000);

  toggleModal("player-modal", true);
}

async function loadComments(videoId) {
  try {
    const data = await api(`/api/videos/${videoId}/comments`);
    const list = $("comments-list");
    list.innerHTML = "";
    data.comments.forEach((c) => {
      const item = document.createElement("div");
      item.className = "comment-item";
      item.innerHTML = `
        <img class="comment-avatar" src="${c.authorAvatarUrl || DEFAULT_AVATAR}" alt="">
        <div class="comment-text-block"><b>@${escapeHtml(c.authorUsername)}</b> ${escapeHtml(c.text)}</div>`;
      list.appendChild(item);
    });
  } catch (e) { /* тихо игнорируем сбой одного опроса */ }
}

$("send-comment-btn")?.addEventListener("click", async () => {
  if (!currentUser) { showAuthRequired(); return; }
  const input = $("new-comment-text");
  const text = input.value.trim();
  if (!text || !activeVideoId) return;

  try {
    await api(`/api/videos/${activeVideoId}/comments`, { method: "POST", body: { text } });
    input.value = "";
    loadComments(activeVideoId);
  } catch (err) {
    alert(err.message);
  }
});

document.querySelector(".close-player")?.addEventListener("click", () => {
  toggleModal("player-modal", false);
  if (commentsPollTimer) clearInterval(commentsPollTimer);
  $("main-video-player").pause();
  $("main-video-player").src = "";
});

/* ---------- ЗАКРЫТИЕ МОДАЛОК ПО КЛИКУ НА ФОН ---------- */
window.onclick = (e) => {
  if (e.target.classList.contains("modal")) {
    e.target.style.display = "none";
    if (e.target.id === "player-modal") {
      if (commentsPollTimer) clearInterval(commentsPollTimer);
      $("main-video-player").pause();
      $("main-video-player").src = "";
    }
  }
};

/* ---------- СТАРТ ---------- */
(async function init() {
  await checkServer();
  await loadMe();
  await loadVideos();
  startVideosPolling();
})();
