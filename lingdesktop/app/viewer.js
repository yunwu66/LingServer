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
    signal: AbortSignal.timeout(12000),
  });
  if (response.status === 401) {
    location.replace(path + "/login");
    throw new AuthenticationError();
  }
  const data = await response.json();
  if (!response.ok || data.ok === false) throw new Error(data.error || "请求失败");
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
    }
  } catch (error) {
    if (!(error instanceof AuthenticationError) && connection === current && revision === current.revision) {
      setControl(current, false, false);
    }
  } finally {
    current.polling = false;
  }
}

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
  workspace.style.height = bounds ? Math.floor(bounds.height) + "px" : "";
  workspace.style.top = bounds ? Math.floor(bounds.offsetTop) + "px" : "";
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
