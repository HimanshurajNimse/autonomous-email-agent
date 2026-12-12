// Email Agent — Simple, Clean ChatGPT-style Email Automation with Human-in-the-Loop

const SESSION_TOKEN_KEY = "email_agent_bearer_token";
const ACTIVE_THREAD_KEY = "email_agent_active_thread";

const state = {
  bearerToken: loadTabValue(SESSION_TOKEN_KEY) || "",
  threadId: loadTabValue(ACTIVE_THREAD_KEY) || createShortId(),
  threads: [],
  authenticated: false,
  authenticatedEmail: null,
  userName: null,
  userPicture: null,
  defaultEmail: "julie@example.com",
  googleClientId: "",
  googleOauthRedirectEnabled: false,
  mailConnected: false,
  mailProtocol: "sandbox",
  gisLoaded: false,
  authTab: "signin",
  providerMode: "auto", // Automatic Gemini -> Groq failover (falls back to mock only if 0 keys)
  pendingActions: [],
  busy: false,
};

const els = {
  appLayout: document.getElementById("app-layout"),
  workspace: document.getElementById("workspace"),
  closeSidebarBtn: document.getElementById("close-sidebar-btn"),
  openSidebarBtn: document.getElementById("open-sidebar-btn"),
  newThreadBtn: document.getElementById("new-thread-btn"),
  topbarNewBtn: document.getElementById("topbar-new-btn"),
  threadList: document.getElementById("thread-list"),
  sidebarAccountBtn: document.getElementById("sidebar-account-btn"),
  accountAvatar: document.getElementById("account-avatar"),
  accountAvatarImg: document.getElementById("account-avatar-img"),
  sidebarEmail: document.getElementById("sidebar-email"),
  runtimeSub: document.getElementById("runtime-sub"),
  openMailboxBtn: document.getElementById("open-mailbox-btn"),
  sentBadge: document.getElementById("sent-badge"),
  openLoginBtn: document.getElementById("open-login-btn"),
  signedInBar: document.getElementById("signed-in-bar"),
  syncGmailBtn: document.getElementById("sync-gmail-btn"),
  signedInEmail: document.getElementById("signed-in-email"),
  logoutBtn: document.getElementById("logout-btn"),
  themeToggleBtn: document.getElementById("theme-toggle-btn"),
  liveStatus: document.getElementById("live-status"),
  chatViewport: document.getElementById("chat-viewport"),
  chatLog: document.getElementById("chat-log"),
  heroHeading: document.getElementById("hero-heading"),
  apiKeyHint: document.getElementById("api-key-hint"),
  chatForm: document.getElementById("chat-form"),
  chatInput: document.getElementById("chat-input"),
  sendBtn: document.getElementById("send-btn"),
  starterGoogleChip: document.getElementById("starter-google-chip"),
  hitlPanel: document.getElementById("hitl-panel"),
  hitlQueueBadge: document.getElementById("hitl-queue-badge"),
  hitlForm: document.getElementById("hitl-form"),
  hitlTo: document.getElementById("hitl-to"),
  hitlSubject: document.getElementById("hitl-subject"),
  hitlBody: document.getElementById("hitl-body"),
  hitlApproveBtn: document.getElementById("hitl-approve-btn"),
  hitlResetBtn: document.getElementById("hitl-reset-btn"),
  hitlDiscardBtn: document.getElementById("hitl-discard-btn"),
  hitlReviseToggleBtn: document.getElementById("hitl-revise-toggle-btn"),
  hitlReviseBar: document.getElementById("hitl-revise-bar"),
  hitlReviseInput: document.getElementById("hitl-revise-input"),
  hitlReviseSendBtn: document.getElementById("hitl-revise-send-btn"),
  loginDialog: document.getElementById("login-dialog"),
  googleOauthBtn: document.getElementById("google-oauth-btn"),
  googleGisSlot: document.getElementById("google-gis-slot"),
  googleSetupBox: document.getElementById("google-setup-box"),
  gisOriginCode: document.getElementById("gis-origin-code"),
  oauthRedirectCode: document.getElementById("oauth-redirect-code"),
  setupGoogleCid: document.getElementById("setup-google-cid"),
  setupGoogleCsec: document.getElementById("setup-google-csec"),
  saveGoogleSetupBtn: document.getElementById("save-google-setup-btn"),
  tabSigninBtn: document.getElementById("tab-signin-btn"),
  tabSignupBtn: document.getElementById("tab-signup-btn"),
  signupNameField: document.getElementById("signup-name-field"),
  loginForm: document.getElementById("login-form"),
  loginName: document.getElementById("login-name"),
  loginEmail: document.getElementById("login-email"),
  loginPassword: document.getElementById("login-password"),
  fillDemoCredsBtn: document.getElementById("fill-demo-creds-btn"),
  toggleLoginPassword: document.getElementById("toggle-login-password"),
  loginError: document.getElementById("login-error"),
  cancelLoginBtn: document.getElementById("cancel-login-btn"),
  submitLoginBtn: document.getElementById("submit-login-btn"),
  mailboxDialog: document.getElementById("mailbox-dialog"),
  mailboxOwnerDesc: document.getElementById("mailbox-owner-desc"),
  gmailSyncBanner: document.getElementById("gmail-sync-banner"),
  mailboxSyncGmailBtn: document.getElementById("mailbox-sync-gmail-btn"),
  mailboxSyncError: document.getElementById("mailbox-sync-error"),
  refreshMailboxBtn: document.getElementById("refresh-mailbox-btn"),
  sentCount: document.getElementById("sent-count"),
  inboxCount: document.getElementById("inbox-count"),
  sentList: document.getElementById("sent-list"),
  inboxList: document.getElementById("inbox-list"),
};

function createShortId() {
  return crypto.randomUUID ? crypto.randomUUID().slice(0, 8) : Math.random().toString(36).slice(2, 10);
}

// Tab-scoped volatile storage ONLY (zero cookies, zero localStorage)
function loadTabValue(key) {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function saveTabValue(key, val) {
  try {
    if (!val) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, val);
  } catch {}
}

function wipeTabStorage() {
  state.bearerToken = "";
  try {
    sessionStorage.clear();
  } catch {}
}

function setBearerToken(token) {
  state.bearerToken = token || "";
  saveTabValue(SESSION_TOKEN_KEY, state.bearerToken);
}

function apiFetch(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (state.bearerToken) {
    headers.set("Authorization", `Bearer ${state.bearerToken}`);
  }
  return fetch(url, { ...options, headers, credentials: "omit" });
}

function threadsStorageKey() {
  const scope = (state.authenticatedEmail || "guest").toLowerCase();
  return `email_agent_tab_threads_${scope}`;
}

function loadThreadsList() {
  try {
    const parsed = JSON.parse(sessionStorage.getItem(threadsStorageKey()) || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveThreadsList() {
  saveTabValue(threadsStorageKey(), JSON.stringify(state.threads.slice(0, 20)));
}

function ensureThreadEntry(id, titleHint = "", persisted = false) {
  let entry = state.threads.find((t) => t.id === id);
  if (!entry) {
    entry = { id, title: titleHint || "New chat", persisted };
    state.threads.unshift(entry);
  } else {
    if (titleHint && entry.title === "New chat") {
      entry.title = titleHint;
    }
    if (persisted) {
      entry.persisted = true;
    }
  }
  saveThreadsList();
  renderThreadList();
}

function renderThreadList() {
  els.threadList.replaceChildren();
  for (const item of state.threads) {
    const row = document.createElement("div");
    row.className = "thread-item";
    row.dataset.active = String(item.id === state.threadId);

    const selectBtn = document.createElement("button");
    selectBtn.type = "button";
    selectBtn.className = "thread-select-btn";
    selectBtn.textContent = item.title;
    selectBtn.addEventListener("click", () => switchThread(item.id));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "thread-delete-btn";
    delBtn.setAttribute("aria-label", `Delete ${item.title}`);
    delBtn.textContent = "×";
    delBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      state.threads = state.threads.filter((t) => t.id !== item.id);
      saveThreadsList();
      if (item.id === state.threadId) startNewChat();
      else renderThreadList();
    });

    row.append(selectBtn, delBtn);
    els.threadList.appendChild(row);
  }
}

function setEmptyMode(isEmpty) {
  els.workspace.dataset.empty = String(isEmpty);
}

function currentPendingAction() {
  return state.pendingActions.length > 0 ? state.pendingActions[0] : null;
}

function applyUserSession(sessionData) {
  if (sessionData?.access_token) {
    setBearerToken(sessionData.access_token);
  }

  const prevEmail = state.authenticatedEmail;
  state.authenticated = Boolean(sessionData?.authenticated);
  state.authenticatedEmail = state.authenticated
    ? sessionData.authenticated_email || state.defaultEmail
    : null;
  state.userName = state.authenticated ? sessionData.name || null : null;
  state.userPicture = state.authenticated ? sessionData.picture || null : null;

  if (typeof sessionData?.google_client_id === "string") {
    state.googleClientId = sessionData.google_client_id;
  }
  if (typeof sessionData?.google_oauth_redirect_enabled === "boolean") {
    state.googleOauthRedirectEnabled = sessionData.google_oauth_redirect_enabled;
  }
  if (typeof sessionData?.mail_connected === "boolean") {
    state.mailConnected = sessionData.mail_connected;
  } else if (!state.authenticated) {
    state.mailConnected = false;
  }
  if (typeof sessionData?.mail_protocol === "string") {
    state.mailProtocol = sessionData.mail_protocol;
  } else if (!state.authenticated) {
    state.mailProtocol = "sandbox";
  }

  els.openLoginBtn.hidden = state.authenticated;
  els.signedInBar.hidden = !state.authenticated;
  els.starterGoogleChip.hidden = state.authenticated;
  els.accountAvatar.dataset.authenticated = String(state.authenticated);

  const canSyncGmail = state.authenticated && !state.mailConnected && Boolean(state.googleClientId);
  if (els.syncGmailBtn) els.syncGmailBtn.hidden = !canSyncGmail;
  if (els.gmailSyncBanner) els.gmailSyncBanner.hidden = !canSyncGmail;

  if (state.authenticated && state.authenticatedEmail) {
    const label = state.userName || state.authenticatedEmail;
    els.signedInEmail.textContent = state.authenticatedEmail;
    els.sidebarEmail.textContent = label;
    els.heroHeading.textContent = state.userName
      ? `What emails can I handle for you, ${state.userName.split(" ")[0]}?`
      : "What emails can I handle for you?";

    if (state.userPicture) {
      els.accountAvatarImg.src = state.userPicture;
      els.accountAvatarImg.hidden = false;
      els.accountAvatar.hidden = true;
    } else {
      els.accountAvatarImg.hidden = true;
      els.accountAvatar.hidden = false;
      els.accountAvatar.textContent = label[0].toUpperCase();
    }
    els.runtimeSub.textContent = state.mailConnected ? "Live email synced" : "Signed in";
  } else {
    els.sidebarEmail.textContent = "Sign in";
    els.heroHeading.textContent = "What emails can I handle for you?";
    els.accountAvatarImg.hidden = true;
    els.accountAvatar.hidden = false;
    els.accountAvatar.textContent = "?";
    els.runtimeSub.textContent = "Private session";
  }

  if (prevEmail !== state.authenticatedEmail) {
    state.threads = loadThreadsList();
    if (state.threads.length === 0) {
      const freshId = createShortId();
      state.threadId = freshId;
      saveTabValue(ACTIVE_THREAD_KEY, freshId);
      ensureThreadEntry(freshId, "New chat");
    } else {
      state.threadId = state.threads[0].id;
      saveTabValue(ACTIVE_THREAD_KEY, state.threadId);
      renderThreadList();
    }
  }
}

function setBusy(isBusy) {
  state.busy = isBusy;
  const locked = isBusy || Boolean(currentPendingAction());
  els.sendBtn.disabled = locked;
  els.chatInput.disabled = locked;
  els.hitlApproveBtn.disabled = isBusy;
  els.hitlDiscardBtn.disabled = isBusy;
  els.hitlReviseToggleBtn.disabled = isBusy;
  els.hitlReviseSendBtn.disabled = isBusy;
  for (const chip of document.querySelectorAll(".starter-chip")) {
    chip.disabled = locked;
  }
}

function setSidebarCollapsed(collapsed) {
  els.appLayout.dataset.sidebar = collapsed ? "collapsed" : "open";
  els.openSidebarBtn.hidden = !collapsed;
  els.topbarNewBtn.hidden = !collapsed;
}

function initThemeToggle() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  els.themeToggleBtn.addEventListener("click", () => {
    const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const stored = loadTabValue("color-scheme");
    const currentDark = stored ? stored === "dark" : sysDark;
    const target = currentDark ? "light" : "dark";
    const sysScheme = sysDark ? "dark" : "light";

    if (target === sysScheme) {
      saveTabValue("color-scheme", "");
      meta.content = "light dark";
    } else {
      saveTabValue("color-scheme", target);
      meta.content = target;
    }
  });
}

// ---------------------------------------------------------------------------
// Google Sign-In (OAuth 2.0 Redirect + Eager Google Identity Services GIS)
// ---------------------------------------------------------------------------
let gisLoadPromise = null;
let gisInitializedForClient = "";

function syncSetupOriginUrls() {
  const origin = window.location.origin;
  els.gisOriginCode.textContent = origin;
  els.oauthRedirectCode.textContent = `${origin}/api/v1/auth/google/callback`;
}

function ensureGoogleGisScript() {
  if (window.google?.accounts?.id) {
    return Promise.resolve(true);
  }
  if (gisLoadPromise) return gisLoadPromise;

  gisLoadPromise = new Promise((resolve) => {
    const script = document.createElement("script");
    script.src = "https://accounts.google.com/gsi/client";
    script.async = true;
    script.defer = true;
    script.addEventListener("load", () => resolve(Boolean(window.google?.accounts?.id)));
    script.addEventListener("error", () => {
      gisLoadPromise = null;
      resolve(false);
    });
    document.head.appendChild(script);
  });
  return gisLoadPromise;
}

async function maybeMountGoogleGisButton() {
  if (!state.googleClientId) {
    els.googleGisSlot.hidden = true;
    els.googleOauthBtn.hidden = false;
    return false;
  }
  if (state.googleOauthRedirectEnabled) {
    els.googleGisSlot.hidden = true;
    els.googleOauthBtn.hidden = false;
    els.googleSetupBox.hidden = true;
    return true;
  }

  els.googleSetupBox.hidden = true;
  const ok = await ensureGoogleGisScript();
  if (!ok || !window.google?.accounts?.id) {
    els.googleGisSlot.hidden = true;
    els.googleOauthBtn.hidden = false;
    return false;
  }

  if (gisInitializedForClient !== state.googleClientId) {
    window.google.accounts.id.initialize({
      client_id: state.googleClientId,
      callback: handleGoogleGisCallback,
      error_callback: (err) => {
        if (err?.type === "popup_failed_to_open") {
          els.loginError.textContent = "Popup blocked by browser. Please allow popups for Google Sign-In.";
          els.loginError.hidden = false;
        }
      },
      auto_select: false,
      use_fedcm_for_prompt: true,
    });
    gisInitializedForClient = state.googleClientId;
  }

  els.googleGisSlot.replaceChildren();
  window.google.accounts.id.renderButton(els.googleGisSlot, {
    theme: "outline",
    size: "large",
    shape: "pill",
    text: "continue_with",
    width: 340,
  });
  els.googleGisSlot.hidden = false;
  els.googleOauthBtn.hidden = true;
  return true;
}

async function handleGoogleGisCallback(response) {
  if (!response?.credential) return;
  els.loginError.hidden = true;
  try {
    const res = await apiFetch("/api/v1/auth/google/credential", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        credential: response.credential,
        thread_id: state.threadId,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Google verification failed.");
    applyUserSession(data);
    els.loginDialog.close();
    await Promise.all([refreshMailbox(), switchThread(state.threadId)]);
  } catch (err) {
    els.loginError.textContent = err instanceof Error ? err.message : String(err);
    els.loginError.hidden = false;
  }
}

async function triggerGoogleGmailSync() {
  if (!state.googleClientId) {
    openLoginModal();
    return;
  }
  if (els.mailboxSyncError) els.mailboxSyncError.hidden = true;
  const ok = await ensureGoogleGisScript();
  if (!ok || !window.google?.accounts?.oauth2) {
    const msg = "Google Identity script could not be loaded. Check your internet connection.";
    if (els.mailboxSyncError) {
      els.mailboxSyncError.textContent = msg;
      els.mailboxSyncError.hidden = false;
    } else {
      appendErrorBanner(msg);
    }
    return;
  }

  const tokenClient = window.google.accounts.oauth2.initTokenClient({
    client_id: state.googleClientId,
    scope:
      "openid email profile https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.send",
    hint: state.authenticatedEmail || undefined,
    callback: async (tokenResp) => {
      if (!tokenResp || tokenResp.error || !tokenResp.access_token) {
        if (tokenResp?.error && tokenResp.error !== "access_denied" && els.mailboxSyncError) {
          els.mailboxSyncError.textContent = `Google OAuth error: ${tokenResp.error_description || tokenResp.error}`;
          els.mailboxSyncError.hidden = false;
        }
        return;
      }
      try {
        const res = await apiFetch("/api/v1/auth/google/token", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            access_token: tokenResp.access_token,
            thread_id: state.threadId,
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Could not sync Gmail.");
        applyUserSession(data);
        if (els.mailboxSyncError) els.mailboxSyncError.hidden = true;
        await refreshMailbox();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (els.mailboxDialog?.open && els.mailboxSyncError) {
          els.mailboxSyncError.textContent = msg;
          els.mailboxSyncError.hidden = false;
        } else {
          if (els.mailboxSyncError) {
            els.mailboxSyncError.textContent = msg;
            els.mailboxSyncError.hidden = false;
          }
          els.mailboxDialog.returnValue = "";
          els.mailboxDialog.showModal();
        }
      }
    },
  });
  tokenClient.requestAccessToken({ prompt: "consent" });
}

async function handleGoogleButtonClick() {
  if (state.googleOauthRedirectEnabled) {
    const params = new URLSearchParams({ thread_id: state.threadId });
    window.location.href = `/api/v1/auth/google/login?${params.toString()}`;
    return;
  }
  if (state.googleClientId) {
    els.googleSetupBox.hidden = true;
    const ready = await maybeMountGoogleGisButton();
    if (ready && window.google?.accounts?.id) {
      window.google.accounts.id.prompt((notification) => {
        const reason = notification?.getNotDisplayedReason?.() || "";
        if (reason === "unregistered_origin") {
          const origin = window.location.origin;
          const extra = origin.startsWith("http://localhost:") ? " and http://localhost" : "";
          els.loginError.textContent = `Google blocked this origin (${origin}). In Google Cloud Console → Credentials → your Web Client ID, add ${origin}${extra} under "Authorized JavaScript origins" and click Save.`;
          els.loginError.hidden = false;
        }
      });
    }
    return;
  }
  syncSetupOriginUrls();
  els.googleSetupBox.hidden = !els.googleSetupBox.hidden;
  if (!els.googleSetupBox.hidden) {
    els.setupGoogleCid?.focus();
  }
}

async function saveGoogleOAuthSetup() {
  const cid = (els.setupGoogleCid?.value || "").trim();
  const csec = (els.setupGoogleCsec?.value || "").trim();
  if (!cid) {
    els.setupGoogleCid?.focus();
    return;
  }
  els.loginError.hidden = true;
  els.saveGoogleSetupBtn.disabled = true;
  try {
    const res = await apiFetch("/api/v1/auth/google/setup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: cid,
        client_secret: csec,
        enable_gmail_scopes: Boolean(csec),
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Could not save Google OAuth settings.");
    state.googleClientId = data.google_client_id;
    state.googleOauthRedirectEnabled = data.google_oauth_redirect_enabled;
    els.googleSetupBox.hidden = true;
    if (state.googleOauthRedirectEnabled) {
      handleGoogleButtonClick();
    } else {
      maybeMountGoogleGisButton();
    }
  } catch (err) {
    els.loginError.textContent = err instanceof Error ? err.message : String(err);
    els.loginError.hidden = false;
  } finally {
    els.saveGoogleSetupBtn.disabled = false;
  }
}

function setAuthTab(tab) {
  state.authTab = tab;
  const isSignup = tab === "signup";
  els.tabSigninBtn.setAttribute("aria-selected", String(!isSignup));
  els.tabSignupBtn.setAttribute("aria-selected", String(isSignup));
  els.signupNameField.hidden = !isSignup;
  els.fillDemoCredsBtn.hidden = isSignup;
  els.loginPassword.setAttribute("autocomplete", isSignup ? "new-password" : "current-password");
  els.submitLoginBtn.textContent = isSignup ? "Create account" : "Sign in";
  els.loginError.hidden = true;
}

function openLoginModal() {
  els.loginError.hidden = true;
  els.googleSetupBox.hidden = true;
  setAuthTab("signin");
  els.loginDialog.returnValue = "";
  els.loginDialog.showModal();
  maybeMountGoogleGisButton();
}

async function submitEmailAuth() {
  els.loginError.hidden = true;
  els.submitLoginBtn.disabled = true;
  const isSignup = state.authTab === "signup";
  const endpoint = isSignup ? "/api/v1/auth/register" : "/api/v1/auth/login";
  const body = {
    thread_id: state.threadId,
    email: els.loginEmail.value.trim(),
    password: els.loginPassword.value,
  };
  if (isSignup && els.loginName.value.trim()) {
    body.name = els.loginName.value.trim();
  }

  try {
    const res = await apiFetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Authentication failed.");

    applyUserSession(data);
    els.liveStatus.textContent = data.message;
    els.loginPassword.value = "";
    els.loginDialog.close();
    await Promise.all([refreshMailbox(), switchThread(state.threadId)]);
    els.chatInput.focus();
  } catch (err) {
    els.loginError.textContent = err instanceof Error ? err.message : String(err);
    els.loginError.hidden = false;
  } finally {
    els.submitLoginBtn.disabled = false;
  }
}

async function performLogoutAndClear() {
  const threadIds = state.threads.map((t) => t.id);
  try {
    await apiFetch("/api/v1/session/purge", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ thread_ids: threadIds, delete_account: false }),
    });
  } catch {}
  wipeTabStorage();
  applyUserSession({ authenticated: false });
  showHitlPanel([]);
  renderMessages([]);
  await refreshMailbox();
  els.liveStatus.textContent = "Signed out.";
}

// ---------------------------------------------------------------------------
// Copy Button Logic
// ---------------------------------------------------------------------------
const copyTimers = new WeakMap();
let lastCopyAnnounce = "";

async function copyTargetText(button, target) {
  const text = target.matches("input, textarea") ? target.value : target.innerText.trim();
  if (!text) return;
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    ok = false;
  }
  const tip = button.nextElementSibling;
  if (!tip) return;
  clearTimeout(copyTimers.get(button));
  button.removeAttribute("data-copied");
  button.removeAttribute("data-failed");
  let msg = ok ? "Copied" : "Copy failed";
  if (msg === lastCopyAnnounce) msg += "\u00A0";
  lastCopyAnnounce = msg;
  tip.textContent = "";
  button.setAttribute(ok ? "data-copied" : "data-failed", "");
  requestAnimationFrame(() => {
    tip.textContent = msg;
  });
  copyTimers.set(
    button,
    setTimeout(() => {
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      tip.textContent = "";
    }, 2000),
  );
}

function initCopyButtons() {
  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      (event) => {
        if (event.command === "--copy") copyTargetText(event.source, event.target);
      },
      true,
    );
  } else {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const btn = event.target.closest('button[command="--copy"]');
      if (!btn) return;
      const target = document.getElementById(btn.getAttribute("commandfor"));
      if (target) copyTargetText(btn, target);
    });
  }
}

// ---------------------------------------------------------------------------
// Clean ChatGPT Conversation Rendering
// ---------------------------------------------------------------------------
function scrollToBottom() {
  els.chatViewport.scrollTop = els.chatViewport.scrollHeight;
}

function createAssistantRow(contentNode) {
  const row = document.createElement("article");
  row.className = "turn-assistant";

  const avatar = document.createElement("div");
  avatar.className = "assistant-avatar";
  avatar.setAttribute("aria-hidden", "true");
  avatar.textContent = "✦";

  row.append(avatar, contentNode);
  return row;
}

function renderMessages(messages) {
  els.chatLog.replaceChildren();
  const visible = (messages || []).filter((m) => m.role === "user" || m.role === "assistant");
  const hasContent = visible.length > 0 || Boolean(currentPendingAction());
  setEmptyMode(!hasContent);

  if (visible.length === 0) return;

  for (const msg of visible) {
    if (msg.role === "user") {
      const pill = document.createElement("article");
      pill.className = "turn-user";
      pill.textContent = msg.content;
      els.chatLog.appendChild(pill);
    } else {
      const prose = document.createElement("div");
      prose.className = "assistant-prose";
      prose.textContent = msg.content;
      els.chatLog.appendChild(createAssistantRow(prose));
    }
  }

  scrollToBottom();
}

function appendOptimisticTurn(userText) {
  setEmptyMode(false);
  const pill = document.createElement("article");
  pill.className = "turn-user";
  pill.textContent = userText;
  els.chatLog.appendChild(pill);

  const dots = document.createElement("div");
  dots.className = "thinking-dots";
  dots.append(
    document.createElement("span"),
    document.createElement("span"),
    document.createElement("span"),
  );
  const thinkingRow = createAssistantRow(dots);
  thinkingRow.id = "thinking-row";
  els.chatLog.appendChild(thinkingRow);
  scrollToBottom();
}

function removeThinkingRow() {
  document.getElementById("thinking-row")?.remove();
}

function appendErrorBanner(text) {
  removeThinkingRow();
  setEmptyMode(false);
  const err = document.createElement("div");
  err.className = "turn-error";
  err.textContent = text;
  els.chatLog.appendChild(err);
  scrollToBottom();
}

// ---------------------------------------------------------------------------
// Effortless Human-in-the-Loop Draft Card
// ---------------------------------------------------------------------------
function isHitlEdited() {
  const action = currentPendingAction();
  if (!action) return false;
  const orig = action.args || {};
  return (
    els.hitlTo.value.trim() !== String(orig.to ?? "") ||
    els.hitlSubject.value.trim() !== String(orig.subject ?? "") ||
    els.hitlBody.value.trim() !== String(orig.body ?? "")
  );
}

function syncHitlEditState() {
  const edited = isHitlEdited();
  els.hitlApproveBtn.textContent = edited ? "Send edited email" : "Approve & send";
  els.hitlResetBtn.hidden = !edited;
}

function showHitlPanel(pendingActions) {
  state.pendingActions = Array.isArray(pendingActions) ? pendingActions : [];
  const action = currentPendingAction();
  els.hitlReviseBar.hidden = true;
  els.hitlReviseInput.value = "";

  if (!action) {
    els.hitlPanel.hidden = true;
    return;
  }

  setEmptyMode(false);
  const count = state.pendingActions.length;
  els.hitlQueueBadge.textContent =
    count > 1 ? `1 of ${count} drafts awaiting approval` : "Waiting for your approval";
  els.hitlTo.value = String(action.args?.to ?? "");
  els.hitlSubject.value = String(action.args?.subject ?? "");
  els.hitlBody.value = String(action.args?.body ?? "");
  syncHitlEditState();

  els.hitlPanel.hidden = false;
  els.liveStatus.textContent = "Email draft ready for your approval.";
  els.hitlApproveBtn.focus();
}

function buildDecisionsList(firstDecision) {
  const decisions = [firstDecision];
  // If multiple send_email calls were batched in one turn, keep remaining ones queued or rejected consistently
  for (let i = 1; i < state.pendingActions.length; i += 1) {
    if (firstDecision.type === "reject") {
      decisions.push({ type: "reject", message: firstDecision.message });
    } else {
      decisions.push({ type: "approve" });
    }
  }
  return decisions;
}

// ---------------------------------------------------------------------------
// Emails Modal & Health
// ---------------------------------------------------------------------------
function renderMailCollection(container, items, emptyText, dir) {
  container.replaceChildren();
  if (!items || items.length === 0) {
    const p = document.createElement("p");
    p.className = "empty-note";
    p.textContent = emptyText;
    container.appendChild(p);
    return;
  }

  for (const item of items) {
    const card = document.createElement("article");
    card.className = "mail-item";

    const title = document.createElement("p");
    title.className = "mail-item-title";
    title.textContent = item.subject || "(No subject)";

    const meta = document.createElement("p");
    meta.className = "mail-item-meta";
    meta.textContent = dir === "to" ? `To: ${item.recipient}` : `From: ${item.sender}`;

    const body = document.createElement("p");
    body.className = "mail-item-body";
    body.textContent = item.body;

    card.append(title, meta, body);
    container.appendChild(card);
  }
}

async function refreshMailbox() {
  try {
    const res = await apiFetch("/api/v1/mailbox?limit=25");
    if (!res.ok) return;
    const data = await res.json();
    if (data.active_protocol && data.active_protocol !== "sandbox") {
      state.mailConnected = true;
      state.mailProtocol = data.active_protocol;
      if (els.syncGmailBtn) els.syncGmailBtn.hidden = true;
      if (els.gmailSyncBanner) els.gmailSyncBanner.hidden = true;
      if (state.authenticated) els.runtimeSub.textContent = "Live email synced";
    }
    const sentLen = data.sent.length;
    els.sentCount.textContent = String(sentLen);
    els.inboxCount.textContent = String(data.inbox.length);
    els.sentBadge.textContent = String(sentLen);
    els.sentBadge.hidden = sentLen === 0;
    const modeNote =
      data.active_protocol && data.active_protocol !== "sandbox"
        ? "Live inbox & sent emails"
        : "Demo sandbox emails";
    els.mailboxOwnerDesc.textContent = `${modeNote} for ${data.active_email}`;
    renderMailCollection(els.sentList, data.sent, "No emails sent yet.", "to");
    renderMailCollection(els.inboxList, data.inbox, "Inbox is empty.", "from");
  } catch {}
}

function consumeOAuthHashFragment() {
  if (!window.location.hash || window.location.hash.length < 2) return null;
  const hashParams = new URLSearchParams(window.location.hash.slice(1));
  const token = hashParams.get("auth_token");
  const authError = hashParams.get("auth_error");

  if (token || authError) {
    window.history.replaceState({}, "", window.location.pathname + window.location.search);
  }
  if (token) {
    setBearerToken(token);
  }
  return authError;
}

async function loadSessionAndHealth() {
  try {
    const [healthRes, meRes] = await Promise.all([
      apiFetch("/health"),
      apiFetch("/api/v1/auth/me"),
    ]);

    if (healthRes.ok) {
      const h = await healthRes.json();
      if (h.default_email) state.defaultEmail = h.default_email;
      if (!h.api_key_configured && h.model !== "mock") {
        state.providerMode = "mock";
        els.apiKeyHint.hidden = false;
        els.apiKeyHint.textContent = "Demo mode active.";
      } else if (h.model === "mock") {
        state.providerMode = "mock";
        els.apiKeyHint.hidden = true;
      } else {
        state.providerMode = "auto";
        els.apiKeyHint.hidden = true;
      }
    }

    if (meRes.ok) {
      const me = await meRes.json();
      if (!me.authenticated && state.bearerToken) {
        setBearerToken("");
      }
      applyUserSession(me);
      if (state.googleClientId && !state.googleOauthRedirectEnabled) {
        ensureGoogleGisScript();
      }
    }
  } catch {}
}

// ---------------------------------------------------------------------------
// Thread Navigation & Chat Actions
// ---------------------------------------------------------------------------
async function switchThread(id) {
  state.threadId = id;
  saveTabValue(ACTIVE_THREAD_KEY, id);
  renderThreadList();
  showHitlPanel([]);
  renderMessages([]);

  const entry = state.threads.find((t) => t.id === id);
  if (!entry?.persisted) {
    setBusy(false);
    return;
  }

  try {
    const res = await apiFetch(`/api/v1/threads/${encodeURIComponent(id)}`);
    if (!res.ok) {
      setBusy(false);
      return;
    }
    const data = await res.json();
    if (data.exists) {
      if (!state.authenticated && data.authenticated) {
        applyUserSession({
          authenticated: true,
          authenticated_email: data.authenticated_email,
        });
      }
      showHitlPanel(data.pending_actions);
      renderMessages(data.messages);
    }
  } catch {}
  setBusy(false);
}

function startNewChat() {
  const freshId = createShortId();
  state.threadId = freshId;
  saveTabValue(ACTIVE_THREAD_KEY, freshId);
  ensureThreadEntry(freshId, "New chat");
  showHitlPanel([]);
  renderMessages([]);
  setBusy(false);
  els.chatInput.focus();
}

async function sendChatMessage(rawText) {
  const trimmed = rawText.trim();
  if (!trimmed || state.busy || currentPendingAction()) return;

  const shortTitle = trimmed.length > 30 ? `${trimmed.slice(0, 30)}…` : trimmed;
  ensureThreadEntry(state.threadId, shortTitle, true);

  appendOptimisticTurn(trimmed);
  els.chatInput.value = "";
  setBusy(true);

  try {
    const res = await apiFetch("/api/v1/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        thread_id: state.threadId,
        message: trimmed,
        provider_mode: state.providerMode,
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || `Request failed (${res.status})`);
    }

    if (data.authenticated && !state.authenticated) {
      applyUserSession({
        authenticated: true,
        authenticated_email: data.authenticated_email,
      });
    }
    showHitlPanel(data.pending_actions);
    renderMessages(data.messages);
    await refreshMailbox();
  } catch (err) {
    appendErrorBanner(err instanceof Error ? err.message : String(err));
  } finally {
    removeThinkingRow();
    setBusy(false);
    if (!currentPendingAction()) {
      els.chatInput.focus();
    }
  }
}

async function submitHitlDecision(firstDecision) {
  if (!currentPendingAction() || state.busy) return;
  const decisions = buildDecisionsList(firstDecision);
  setBusy(true);

  try {
    const res = await apiFetch("/api/v1/chat/resume", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        thread_id: state.threadId,
        decisions,
        provider_mode: state.providerMode,
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || `Resume failed (${res.status})`);
    }

    showHitlPanel(data.pending_actions);
    renderMessages(data.messages);
    await refreshMailbox();
  } catch (err) {
    appendErrorBanner(err instanceof Error ? err.message : String(err));
  } finally {
    setBusy(false);
    if (!currentPendingAction()) {
      els.chatInput.focus();
    }
  }
}

function initDialogLightDismissFallback() {
  if ("closedBy" in HTMLDialogElement.prototype) return;
  const outside = (e, dialog) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (e) => {
      pressedOutside = outside(e, dialog);
    });
    dialog.addEventListener("pointerup", (e) => {
      if (pressedOutside && outside(e, dialog)) dialog.close();
    });
  }
}

function bindEvents() {
  els.closeSidebarBtn.addEventListener("click", () => setSidebarCollapsed(true));
  els.openSidebarBtn.addEventListener("click", () => setSidebarCollapsed(false));
  els.newThreadBtn.addEventListener("click", startNewChat);
  els.topbarNewBtn.addEventListener("click", startNewChat);

  if (window.matchMedia("(max-width: 780px)").matches) {
    setSidebarCollapsed(true);
  }

  // Auth events
  els.openLoginBtn.addEventListener("click", openLoginModal);
  els.sidebarAccountBtn.addEventListener("click", () => {
    if (!state.authenticated) openLoginModal();
  });
  els.starterGoogleChip.addEventListener("click", () => {
    if (state.googleOauthRedirectEnabled) {
      handleGoogleButtonClick();
    } else if (state.googleClientId) {
      openLoginModal();
      handleGoogleButtonClick();
    } else {
      openLoginModal();
      handleGoogleButtonClick();
    }
  });
  els.googleOauthBtn.addEventListener("click", handleGoogleButtonClick);
  els.saveGoogleSetupBtn?.addEventListener("click", saveGoogleOAuthSetup);
  els.tabSigninBtn.addEventListener("click", () => setAuthTab("signin"));
  els.tabSignupBtn.addEventListener("click", () => setAuthTab("signup"));
  els.cancelLoginBtn.addEventListener("click", () => els.loginDialog.close());
  els.logoutBtn.addEventListener("click", performLogoutAndClear);

  els.fillDemoCredsBtn.addEventListener("click", () => {
    setAuthTab("signin");
    els.loginEmail.value = state.defaultEmail;
    els.loginPassword.value = "password123";
    els.loginError.hidden = true;
  });

  els.toggleLoginPassword.addEventListener("click", () => {
    const showing = els.loginPassword.type === "text";
    els.loginPassword.type = showing ? "password" : "text";
    els.toggleLoginPassword.setAttribute("aria-pressed", String(!showing));
    els.toggleLoginPassword.textContent = showing ? "Show" : "Hide";
  });

  els.loginForm.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!els.loginForm.reportValidity()) return;
    submitEmailAuth();
  });

  // IME-safe Enter-to-submit
  let lastCompositionEndAt = null;
  els.chatInput.addEventListener("compositionend", (e) => {
    lastCompositionEndAt = e.timeStamp;
  });

  els.chatInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      if (e.isComposing) return;
      if (lastCompositionEndAt !== null && Math.abs(e.timeStamp - lastCompositionEndAt) < 50) {
        return;
      }
      els.chatForm.requestSubmit();
    }
  });

  els.chatForm.addEventListener("submit", (e) => {
    e.preventDefault();
    sendChatMessage(els.chatInput.value);
  });

  for (const chip of document.querySelectorAll(".prompt-chip")) {
    chip.addEventListener("click", () => {
      sendChatMessage(chip.dataset.prompt || "");
    });
  }

  // Human-in-the-Loop Draft Card events
  for (const input of [els.hitlTo, els.hitlSubject, els.hitlBody]) {
    input.addEventListener("input", syncHitlEditState);
  }

  els.hitlResetBtn.addEventListener("click", () => {
    const action = currentPendingAction();
    if (!action) return;
    els.hitlTo.value = String(action.args?.to ?? "");
    els.hitlSubject.value = String(action.args?.subject ?? "");
    els.hitlBody.value = String(action.args?.body ?? "");
    syncHitlEditState();
  });

  els.hitlForm.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!els.hitlForm.reportValidity()) return;
    const action = currentPendingAction();
    if (isHitlEdited()) {
      submitHitlDecision({
        type: "edit",
        action_name: action?.name || "send_email",
        args: {
          to: els.hitlTo.value.trim(),
          subject: els.hitlSubject.value.trim(),
          body: els.hitlBody.value.trim(),
        },
      });
    } else {
      submitHitlDecision({ type: "approve" });
    }
  });

  // 1-Click Discard (no annoying modal)
  els.hitlDiscardBtn.addEventListener("click", () => {
    submitHitlDecision({
      type: "reject",
      message: "The user discarded this draft. Do not send it unless asked again.",
    });
  });

  // Inline "Ask AI to change" bar -> AI automatically re-drafts!
  els.hitlReviseToggleBtn.addEventListener("click", () => {
    const opening = els.hitlReviseBar.hidden;
    els.hitlReviseBar.hidden = !opening;
    if (opening) els.hitlReviseInput.focus();
  });

  const submitAiRevision = () => {
    const instructions = els.hitlReviseInput.value.trim();
    if (!instructions) {
      els.hitlReviseInput.focus();
      return;
    }
    submitHitlDecision({
      type: "reject",
      message: `Please revise the email draft and call send_email again with these changes: ${instructions}`,
    });
  };

  els.hitlReviseSendBtn.addEventListener("click", submitAiRevision);
  els.hitlReviseInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      submitAiRevision();
    }
  });

  // Emails modal & 1-click Gmail sync
  els.syncGmailBtn?.addEventListener("click", triggerGoogleGmailSync);
  els.mailboxSyncGmailBtn?.addEventListener("click", triggerGoogleGmailSync);

  els.openMailboxBtn.addEventListener("click", async () => {
    if (els.mailboxSyncError) els.mailboxSyncError.hidden = true;
    await refreshMailbox();
    els.mailboxDialog.returnValue = "";
    els.mailboxDialog.showModal();
  });

  els.refreshMailboxBtn.addEventListener("click", refreshMailbox);
}

async function init() {
  const oauthError = consumeOAuthHashFragment();
  state.threads = loadThreadsList();
  ensureThreadEntry(state.threadId, "New chat");
  initThemeToggle();
  initCopyButtons();
  initDialogLightDismissFallback();
  bindEvents();
  await loadSessionAndHealth();
  await Promise.all([refreshMailbox(), switchThread(state.threadId)]);
  if (oauthError) {
    openLoginModal();
    els.loginError.textContent = oauthError;
    els.loginError.hidden = false;
  }
}

init();
