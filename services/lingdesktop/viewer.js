const get = (id) => document.getElementById(id);
const path = "/desktop/vnc";
const workspace = get("workspace");
const screen = get("screen");
const keyboard = get("keyboardInput");
const toolbar = get("toolbar");
const reveal = get("reveal");
const take = get("takeover");
const dialog = get("secureDialog");
const secureText = get("secureText");
let ticket = document.querySelector("script[data-ticket]").dataset.ticket;
document.querySelector("script[data-ticket]").removeAttribute("data-ticket");
let RFB;
let connection;
let retry;
let failures = 0;
let controlPending = false;
let composing = false;

class AuthenticationError extends Error {}

async function api(endpoint, options = {}) {
  const response = await fetch(path + "/api/" + endpoint, {
    ...options,
    credentials: "same-origin",
    signal: AbortSignal.timeout(endpoint.startsWith("wallpaper?") ? 60000 : 12000),
  });
  if (response.status === 401) {
    location.replace(path + "/login");
    throw new AuthenticationError();
  }
  if (!response.headers.get("content-type")?.includes("application/json")) {
    throw new Error(response.status === 413 ? "网关拒绝过大的请求，请刷新页面后重试" : "服务器返回异常响应（HTTP " + response.status + "）");
  }
  const data = await response.json();
  if (!response.ok || data.ok === false) {
    const error = new Error(data.error || "请求失败");
    error.details = data;
    throw error;
  }
  return data;
}

function showMessage(message = "") {
  const element = get("controlMessage");
  element.textContent = message;
  element.hidden = !message;
}

function showStatus(message) {
  get("connInfo").textContent = message;
}

function setControl(current, owns, canControl, control = {}) {
  if (connection !== current) return;
  const enabled = current.connected && owns;
  current.owns = enabled;
  current.canControl = canControl;
  if (current.rfb) current.rfb.viewOnly = !enabled;
  get("modeBadge").textContent = enabled ? "本窗口控制"
    : control.mode === "human" ? "人工接管中" : control.owner_client_id ? "AI 控制中" : control.mode === "ai" ? "等待操作" : "仅观看";
  take.textContent = enabled ? "交还 AI" : "接管";
  take.disabled = !current.connected || !canControl || controlPending || (control.human_viewer_connected && !enabled);
  get("keyboard").disabled = !enabled;
  get("extraControls").hidden = !enabled;
  get("showDesktop").disabled = !enabled;
  get("wallpaperPick").disabled = !enabled;
  for (const b of document.querySelectorAll("#taskWindows button, #appEntries button")) b.disabled = !enabled;
  if (!enabled) {
    keyboard.blur();
    keyboard.value = "";
    if (dialog.open) dialog.close();
  }
}

async function poll(current) {
  if (connection !== current || !current.connected || current.polling) return;
  current.polling = true;
  const revision = current.revision;
  try {
    const result = await api("status?brief=1&viewer_id=" + current.id);
    if (revision === current.revision && !controlPending) {
      setControl(current, result.viewer.owns_control, result.viewer.can_control, result.control);
      refreshTaskbar(current);
    }
  } catch (error) {
    if (!(error instanceof AuthenticationError) && connection === current && revision === current.revision) {
      setControl(current, false, false);
    }
  } finally {
    current.polling = false;
  }
}

let taskbarSignature = "";
let taskbarMessageTimer;
function taskbarMessage(text) {
  const el = get("taskbarMessage");
  el.textContent = text;
  el.hidden = !text;
  clearTimeout(taskbarMessageTimer);
  if (text) taskbarMessageTimer = setTimeout(() => { el.hidden = true; }, 5000);
}
async function taskbarAction(action, fields) {
  const current = connection;
  if (!current?.owns || !current.connected) return taskbarMessage("请先接管桌面");
  try {
    await api("workspace", {method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({viewer_id:current.id, action, ...fields})});
    get("appMenu").hidden = true;
    get("appToggle").setAttribute("aria-expanded", "false");
    taskbarMessage(action === "launch" ? "应用已启动" : "");
    taskbarSignature = "";
    refreshTaskbar(current);
  } catch (error) { if (!(error instanceof AuthenticationError)) taskbarMessage(error.message); }
}
async function refreshTaskbar(current) {
  if (connection !== current || !current.connected || current.taskbarPolling) return;
  current.taskbarPolling = true;
  try {
    const data = await api("workspace?viewer_id=" + encodeURIComponent(current.id));
    if (connection !== current) return;
    const signature = JSON.stringify([current.owns, data.windows, data.apps]);
    if (signature === taskbarSignature) return;
    taskbarSignature = signature;
    const windows = get("taskWindows");
    windows.replaceChildren();
    for (const w of data.windows || []) {
      const b = document.createElement("button");
      b.type = "button"; b.textContent = w.title || w.wm_class || "窗口";
      b.title = b.textContent; b.disabled = !current.owns;
      b.classList.toggle("active", !!w.active);
      b.addEventListener("click", () => taskbarAction("focus", {window_id:w.window_id}));
      windows.append(b);
    }
    const apps = get("appEntries");
    apps.replaceChildren();
    for (const app of data.apps || []) {
      if (!app.installed || app.app_id === "ffplay") continue;
      const b = document.createElement("button");
      b.type = "button"; b.textContent = app.name; b.disabled = !current.owns;
      b.addEventListener("click", () => taskbarAction("launch", {app_id:app.app_id}));
      apps.append(b);
    }
  } catch (_) { /* keep the last state until reconnect */ }
  finally { current.taskbarPolling = false; }
}
get("showDesktop").addEventListener("click", () => taskbarAction("show_desktop", {}));
get("wallpaperPick").addEventListener("click", () => {
  if (connection?.owns) get("wallpaperFile").click();
});
get("wallpaperFile").addEventListener("change", async (event) => {
  const file = event.target.files?.[0];
  event.target.value = "";
  const current = connection;
  if (!file || !current?.owns) return;
  if (file.size > 8 * 1024 * 1024) return taskbarMessage("图片不能超过8 MiB");
  taskbarMessage("正在上传壁纸…");
  try {
    if (!file.size) throw new Error("图片为空");
    const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", await file.arrayBuffer())),
      n => n.toString(16).padStart(2,"0")).join("");
    let offset = 0, retries = 0;
    while (offset < file.size) {
      if (connection !== current || !current.owns) throw new Error("控制权已断开，请重新接管");
      const end = Math.min(file.size, offset + 192 * 1024);
      const query = new URLSearchParams({mode:"fit",viewer_id:current.id,sha256:hash,total:String(file.size),offset:String(offset)});
      let result;
      try {
        result = await api("wallpaper?" + query.toString(),
          {method:"POST", body:file.slice(offset,end), headers:{"Content-Type":"application/octet-stream"}});
      } catch (error) {
        const next = error.details?.next_offset;
        if (error.details?.error === "offset_mismatch" && Number.isInteger(next) && next >= 0 && next < file.size && retries++ < 3) {
          offset = next; continue;
        }
        throw error;
      }
      if (result.complete && result.wallpaper?.persistent) {
        taskbarMessage("壁纸已保存");
        return;
      }
      if (!Number.isInteger(result.next_offset) || result.next_offset <= offset || result.next_offset >= file.size)
        throw new Error("上传进度异常");
      offset = result.next_offset;
      taskbarMessage("上传壁纸 " + Math.floor(offset * 100 / file.size) + "%");
    }
    throw new Error("未收到壁纸保存确认");
  } catch (error) { if (!(error instanceof AuthenticationError)) taskbarMessage(error.message); }
});
get("appToggle").addEventListener("click", () => {
  const menu = get("appMenu");
  menu.hidden = !menu.hidden;
  get("appToggle").setAttribute("aria-expanded", String(!menu.hidden));
  if (!menu.hidden && connection) refreshTaskbar(connection);
});
function updateClock() {
  get("clock").textContent = new Date().toLocaleTimeString([], {hour:"2-digit", minute:"2-digit"});
}
updateClock(); setInterval(updateClock, 15000);

function dispose(current) {
  clearTimeout(current.timer);
  if (current.rfb) {
    current.rfb.viewOnly = true;
    current.rfb.disconnect();
  }
}

function reconnectLater(current, message) {
  if (connection !== current) return;
  current.connected = false;
  setControl(current, false, false);
  connection = null;
  dispose(current);
  showStatus(message);
  clearTimeout(retry);
  const backoff = Math.min(15000, 1200 * 1.7 ** failures++);
  retry = setTimeout(connect, backoff + Math.random() * 400);
}

async function connect() {
  clearTimeout(retry);
  const prior = connection;
  const current = {id: crypto.randomUUID(), revision: 0, connected: false, owns: false};
  connection = current;
  if (prior) dispose(prior);
  setControl(current, false, false);
  showMessage();
  showStatus("正在连接画面");
  // Import and authenticate independently to keep tunnel round trips off the critical path.
  current.timer = setTimeout(() => reconnectLater(current, "画面连接超时，等待重连"), 25000);
  try {
    const bundle = RFB || import(path + "/assets/rfb.bundle.mjs");
    const initial = ticket;
    ticket = "";
    const [mod, wsTicket] = await Promise.all([bundle, initial || api("ws-ticket").then((data) => data.ticket)]);
    RFB = mod;
    if (connection !== current) return;
    const url = new URL(path + "/ws", location.href);
    url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
    url.searchParams.set("viewer_id", current.id);
    const rfb = new RFB.default(screen, url.href, {wsProtocols: ["binary", "ld-ticket." + wsTicket]});
    current.rfb = rfb;
    rfb.scaleViewport = true;
    rfb.resizeSession = false;
    rfb.viewOnly = true;
    rfb.addEventListener("connect", () => {
      if (connection !== current) return;
      clearTimeout(current.timer);
      current.connected = true;
      failures = 0;
      showStatus("画面已连接");
      poll(current);
    });
    rfb.addEventListener("disconnect", () => reconnectLater(current, "画面断开，等待重连"));
    rfb.addEventListener("securityfailure", () => reconnectLater(current, "画面握手失败，等待重连"));
  } catch (error) {
    if (!(error instanceof AuthenticationError)) reconnectLater(current, "连接失败，等待重连");
  }
}

take.addEventListener("click", async () => {
  const current = connection;
  if (!current?.connected || controlPending) return;
  controlPending = true;
  current.revision++;
  take.disabled = true;
  showMessage();
  try {
    const result = await api("control", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({viewer_id: current.id, mode: current.owns ? "ai" : "human"}),
    });
    controlPending = false;
    setControl(current, result.owns_control, current.canControl, result.control);
  } catch (error) {
    if (!(error instanceof AuthenticationError)) showMessage(error.message);
  } finally {
    controlPending = false;
    if (connection === current) {
      take.disabled = !current.connected || !current.canControl;
      poll(current);
    }
  }
});

function sendKey(keysym, code) {
  const current = connection;
  if (current?.connected && current.owns) current.rfb.sendKey(keysym, code);
}

function sendText(text) {
  for (const char of text) {
    const point = char.codePointAt(0);
    if (point === 13) continue;
    sendKey(point === 10 ? 0xff0d : point <= 0xff ? point : 0x01000000 + point);
  }
}

keyboard.addEventListener("compositionstart", () => { composing = true; });
keyboard.addEventListener("compositionend", (event) => {
  composing = false;
  sendText(event.data || keyboard.value);
  keyboard.value = "";
});
keyboard.addEventListener("beforeinput", (event) => {
  if (composing || event.isComposing || !event.cancelable) return;
  if (event.inputType === "deleteContentBackward" || event.inputType === "deleteContentForward") {
    event.preventDefault();
    sendKey(event.inputType === "deleteContentBackward" ? 0xff08 : 0xffff);
  }
});
keyboard.addEventListener("input", (event) => {
  if (composing || event.isComposing) return;
  if (keyboard.value) sendText(keyboard.value);
  else if (event.inputType === "deleteContentBackward") sendKey(0xff08);
  keyboard.value = "";
});
keyboard.addEventListener("keydown", (event) => {
  if (composing || event.isComposing) return;
  const keys = {Enter: 0xff0d, Escape: 0xff1b, Tab: 0xff09, ArrowLeft: 0xff51, ArrowUp: 0xff52,
    ArrowRight: 0xff53, ArrowDown: 0xff54, Backspace: 0xff08, Delete: 0xffff};
  if (!(event.key in keys)) return;
  event.preventDefault();
  sendKey(keys[event.key], event.code);
});
get("keyboard").addEventListener("click", () => keyboard.focus({preventScroll: true}));
get("escape").addEventListener("click", () => sendKey(0xff1b, "Escape"));

get("fullscreen").addEventListener("click", async () => {
  try {
    if (document.fullscreenElement) {
      await document.exitFullscreen();
    } else {
      await workspace.requestFullscreen();
      await window.screen.orientation?.lock?.("landscape")?.catch(() => {});
    }
  } catch {
    showMessage("此浏览器无法进入全屏，可旋转手机横屏。");
  }
});
document.addEventListener("fullscreenchange", () => {
  get("fullscreen").textContent = document.fullscreenElement ? "退出全屏" : "全屏";
});
function fitViewport() {
  const bounds = window.visualViewport;
  // Keep canvas layout and pointer events in the same CSS coordinate space.
  // At normal scale the visual viewport can shrink for browser chrome/keyboard.
  // During page zoom, use layout dimensions rather than shifting the canvas twice.
  const unzoomed = bounds && Math.abs(bounds.scale - 1) < 0.02;
  workspace.style.height = unzoomed ? Math.floor(bounds.height) + "px" : "";
  workspace.style.top = "0px";
}
window.visualViewport?.addEventListener("resize", fitViewport);
window.visualViewport?.addEventListener("scroll", fitViewport);
fitViewport();

get("hide").addEventListener("click", () => { toolbar.hidden = true; reveal.hidden = false; reveal.focus(); });
reveal.addEventListener("click", () => { reveal.hidden = true; toolbar.hidden = false; get("hide").focus(); });
get("reconnect").addEventListener("click", () => { failures = 0; connect(); });
window.addEventListener("online", () => { if (!connection?.connected) connect(); });
window.addEventListener("pageshow", (event) => { if (event.persisted) connect(); });
window.addEventListener("pagehide", () => {
  clearTimeout(retry);
  const current = connection;
  connection = null;
  if (current) dispose(current);
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) {
    if (connection?.connected) poll(connection);
    else connect();
  }
});

get("secure").addEventListener("click", () => {
  secureText.type = "password";
  get("secureVisibility").textContent = "显示";
  get("secureMessage").textContent = "";
  dialog.showModal();
});
get("secureCancel").addEventListener("click", () => dialog.close());
get("secureVisibility").addEventListener("click", () => {
  const hide = secureText.type === "text";
  secureText.type = hide ? "password" : "text";
  get("secureVisibility").textContent = hide ? "显示" : "隐藏";
});
dialog.addEventListener("close", () => { secureText.value = ""; get("secureEnter").checked = false; });
get("secureForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const current = connection;
  if (!current?.owns) return;
  const submit = get("secureSubmit");
  submit.disabled = true;
  const text = secureText.value;
  secureText.value = "";
  try {
    await api("secure-input", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({viewer_id: current.id, text, enter: get("secureEnter").checked}),
    });
    dialog.close();
  } catch (error) {
    if (!(error instanceof AuthenticationError)) get("secureMessage").textContent = error.message;
  } finally {
    submit.disabled = false;
  }
});
setInterval(() => {
  if (!document.hidden && connection) poll(connection);
}, 4000);
connect();
