/* VERDANT — Privacy Governance Platform Frontend (Vanilla JS, Zero External Deps) */

const state = {
  account: null,
  route: "overview",
  selectedUserId: "user_402",
  userDetail: null,
  erasureWizard: {
    userId: "user_402",
    step: 1,
    discovery: null,
    preview: null,
    result: null,
    tab: "wizard",
  },
  breachTab: "incidents",
  selectedIncident: null,
  reportType: "consent_activity",
  reportData: null,
  auditVerify: null,
  usersFilter: { search: "", status: "" },
  auditFilter: { action: "", search: "", user_ref: "" },
  consentFilter: { search: "", status: "" },
  erasureFilter: { locationSearch: "", requestSearch: "" },
  breachSearch: "",
  breachSeverity: "",
  breachRuleSearch: "",
  reportSearch: "",
  settingsSearch: "",
};

const ROUTE_META = {
  overview: { title: "Overview", subtitle: "Live privacy status across your connected application" },
  users: { title: "User Management", subtitle: "View profiles, personal vs business records, and privacy history" },
  consents: { title: "Consent Management", subtitle: "Granular permissions — people decide what data is used and why" },
  erasure: { title: "Data Erasure", subtitle: "Locate, remove or anonymise personal information across all storage layers" },
  breaches: { title: "Privacy Breaches", subtitle: "Detect suspicious access, review evidence, and notify affected users clearly" },
  audit: { title: "Audit Trail", subtitle: "Hash-chained activity log with SHA-256 tamper-detection checks" },
  reports: { title: "Reports", subtitle: "Operational reports and downloadable CSV/JSON summaries" },
  settings: { title: "Settings", subtitle: "Organisation preferences, detection rules, and known limitations" },
};

const ACTION_LABELS = {
  consent_granted: "Permission given",
  consent_withdrawn: "Permission withdrawn",
  consent_blocked: "Action blocked (no permission)",
  marketing_sms_sent: "Marketing SMS sent",
  erasure_requested: "Deletion request started",
  erasure_completed: "Personal data erased",
  data_access: "Profile viewed",
  export_activity: "Data exported",
  breach_detected: "Suspicious activity detected",
  incident_status_updated: "Incident status updated",
  detection_rule_updated: "Detection rule updated",
  retention_notice_simulated: "Retention notice (simulated)",
  retention_policy_executed: "Retention policy executed",
  settings_updated: "Settings updated",
  auth_login: "User signed in",
};

function esc(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtDate(iso) {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString("en-IN", {
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return String(iso);
  }
}

function shortHash(h) {
  if (!h) return "—";
  return h.slice(0, 10) + "…" + h.slice(-6);
}

function toast(message, type = "ok") {
  const wrap = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type === "error" ? "error" : type === "warn" ? "warn" : ""}`;
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 4200);
}

function openModal(title, bodyHtml, footerButtons = []) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = bodyHtml;
  const footer = document.getElementById("modal-footer");
  footer.innerHTML = "";
  for (const btn of footerButtons) {
    const b = document.createElement("button");
    b.className = `btn ${btn.cls || "btn-outline"}`;
    b.textContent = btn.label;
    b.onclick = () => btn.onClick && btn.onClick();
    footer.appendChild(b);
  }
  document.getElementById("modal-root").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("modal-root").classList.add("hidden");
}

async function api(url, opts = {}) {
  const options = {
    credentials: "same-origin",
    headers: { ...(opts.headers || {}) },
    ...opts,
  };
  if (options.body && typeof options.body === "object" && !(options.body instanceof FormData)) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.body);
  }
  const resp = await fetch(url, options);
  const ct = resp.headers.get("Content-Type") || "";
  let data = null;
  if (ct.includes("application/json")) {
    data = await resp.json();
  } else {
    data = await resp.text();
  }
  if (!resp.ok) {
    const msg = (data && data.error) || (data && data.message) || `Request failed (${resp.status})`;
    const err = new Error(msg);
    err.status = resp.status;
    err.data = data;
    throw err;
  }
  return data;
}

function isPrivileged() {
  return state.account && (state.account.role === "admin" || state.account.role === "privacy_officer");
}

function showLoginScreen() {
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("login-screen").classList.remove("hidden");
}

function showAppShell() {
  document.getElementById("login-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  document.getElementById("account-name").textContent = state.account.display_name;
  document.getElementById("account-role").textContent = state.account.role.replace("_", " ");
  // Show all 8 sidebar navigation items so every module is discoverable;
  // privileged endpoints remain strictly protected by backend RBAC.
  document.querySelectorAll(".nav-item").forEach((a) => {
    a.classList.remove("hidden");
  });
  if (state.account.role === "user" && state.account.linked_user_id) {
    state.selectedUserId = state.account.linked_user_id;
    state.erasureWizard.userId = state.account.linked_user_id;
  }
}

function setActiveNav(route) {
  document.querySelectorAll(".nav-item").forEach((el) => {
    el.classList.toggle("active", el.dataset.route === route);
  });
  const meta = ROUTE_META[route] || ROUTE_META.overview;
  document.getElementById("page-title").textContent = meta.title;
  document.getElementById("page-subtitle").textContent = meta.subtitle;
}

function navigate(route, extra = {}) {
  if (extra.userId) {
    state.selectedUserId = extra.userId;
    state.erasureWizard.userId = extra.userId;
  }
  if (extra.openUserDetail) {
    state.openUserDetailId = extra.openUserDetail;
  } else if (route !== "users") {
    state.openUserDetailId = null;
  }
  state.route = route;
  if (location.hash !== `#/${route}`) {
    history.replaceState(null, "", `#/${route}`);
  }
  // Close mobile sidebar
  document.getElementById("sidebar").classList.remove("open");
  document.getElementById("sidebar-backdrop").classList.add("hidden");
  renderCurrentRoute();
}

async function refreshNotificationBadge() {
  try {
    const data = await api("/api/verdant/notifications");
    const unread = (data.notifications || []).filter((n) => !n.is_read).length;
    const badge = document.getElementById("notif-badge");
    badge.textContent = String(unread);
    badge.classList.toggle("hidden", unread === 0);
  } catch {
    // ignore
  }
}

async function openNotificationsDrawer() {
  const drawer = document.getElementById("notif-drawer");
  const list = document.getElementById("notif-list");
  drawer.classList.remove("hidden");
  list.innerHTML = `<div class="loading-state">Loading notifications…</div>`;
  try {
    const data = await api("/api/verdant/notifications");
    const items = data.notifications || [];
    if (!items.length) {
      list.innerHTML = `<div class="empty-state">No notifications yet.</div>`;
      return;
    }
    list.innerHTML = items
      .map(
        (n) => `
      <div class="ntf-card ${n.is_read ? "" : "unread"}">
        <div class="flex justify-between items-center gap-2">
          <span class="badge ${n.severity === "high" ? "badge-red" : n.severity === "warning" ? "badge-amber" : "badge-green"}">${esc(n.category)}</span>
          <span class="text-xs muted">${esc(fmtDate(n.created_at))}</span>
        </div>
        <h4 class="mt-2" style="font-size:14px">${esc(n.title)}</h4>
        <p class="text-sm muted mt-1">${esc(n.message)}</p>
        <div class="flex justify-between items-center mt-2">
          <span class="text-xs muted">${n.is_simulated ? "Simulated notice" : `Ref: ${esc(n.user_id)}`}</span>
          ${n.is_read ? `<span class="text-xs muted">Read</span>` : `<button class="btn btn-outline btn-sm" data-mark-read="${esc(n.notification_ref)}">Mark read</button>`}
        </div>
      </div>`
      )
      .join("");
    list.querySelectorAll("[data-mark-read]").forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/verdant/notifications/${btn.dataset.markRead}/read`, { method: "POST" });
        await refreshNotificationBadge();
        openNotificationsDrawer();
      };
    });
  } catch (e) {
    list.innerHTML = `<div class="alert alert-danger">${esc(e.message)}</div>`;
  }
}

async function renderCurrentRoute() {
  const root = document.getElementById("view-root");
  setActiveNav(state.route);
  root.innerHTML = `<div class="loading-state">Loading ${esc(ROUTE_META[state.route]?.title || "view")}…</div>`;
  try {
    refreshNotificationBadge();
    switch (state.route) {
      case "overview": await renderOverview(root); break;
      case "users":
        if (state.openUserDetailId) await renderUserDetail(root, state.openUserDetailId);
        else await renderUsers(root);
        break;
      case "consents": await renderConsents(root); break;
      case "erasure": await renderErasure(root); break;
      case "breaches": await renderBreaches(root); break;
      case "audit": await renderAudit(root); break;
      case "reports": await renderReports(root); break;
      case "settings": await renderSettings(root); break;
      default: await renderOverview(root);
    }
  } catch (e) {
    if (e.status === 401 && state.account) {
      state.account = null;
      showLoginScreen();
      const errBox = document.getElementById("login-error");
      if (errBox) {
        errBox.textContent = "Your session expired. Please sign in again.";
        errBox.classList.remove("hidden");
      }
      return;
    }
    if (e.status === 403) {
      root.innerHTML = `
        <div class="card" style="max-width:560px;margin:24px auto;text-align:center;padding:32px">
          <h3 class="card-title">Privacy Officer or Admin Access Required</h3>
          <p class="text-sm muted mt-2">
            You are currently signed in as <strong>${esc(state.account?.display_name || "user")}</strong> (${esc((state.account?.role || "").replace("_", " "))}).
            The <strong>${esc(ROUTE_META[state.route]?.title || "this")}</strong> section is protected by backend role-based access control.
          </p>
          <div class="flex justify-between gap-2 mt-3" style="justify-content:center">
            <button class="btn btn-primary" id="switch-to-officer-btn">Switch Account (Sign in as Officer / Admin)</button>
            <button class="btn btn-outline" id="back-to-overview-btn">Back to Overview</button>
          </div>
        </div>`;
      document.getElementById("switch-to-officer-btn")?.addEventListener("click", async () => {
        await api("/api/verdant/auth/logout", { method: "POST" }).catch(() => {});
        state.account = null;
        showLoginScreen();
      });
      document.getElementById("back-to-overview-btn")?.addEventListener("click", () => navigate("overview"));
      return;
    }
    root.innerHTML = `<div class="alert alert-danger"><div><strong>Could not load this view.</strong><div class="mt-1">${esc(e.message)}</div></div></div>`;
  }
}

/* ==================== 1. OVERVIEW ==================== */
async function renderOverview(root) {
  const data = await api("/api/verdant/dashboard");
  const s = data.summary;
  const maxPurpose = Math.max(1, ...data.consent_distribution.map((p) => p.granted + p.withdrawn));
  const totalConsentActions = Math.max(1, s.active_consents + s.withdrawn_consents);
  const grantPct = Math.round((s.active_consents / totalConsentActions) * 100);
  const withdrawPct = s.active_consents + s.withdrawn_consents ? 100 - grantPct : 0;

  const totalInc = Math.max(1, s.detected_incidents);
  const sevMap = { critical: 0, high: 0, medium: 0, low: 0 };
  (data.incidents_by_severity || []).forEach((r) => { sevMap[r.severity] = r.cnt; });

  const totalErasure = Math.max(1, s.pending_erasures + s.completed_erasures + s.failed_erasures);

  root.innerHTML = `
    ${s.legacy_unverified_marketing > 0 ? `
      <div class="alert alert-amber mb-3">
        <div>
          <strong>The Consent Paradox insight:</strong> ${s.legacy_unverified_marketing} user(s) appear on the legacy marketing list without a recorded explicit opt-in permission. Marketing SMS is blocked for them until consent is explicitly granted.
        </div>
        <button class="btn btn-outline btn-sm" id="ov-go-consent">Review consents</button>
      </div>` : ""}

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">Total Registered Users</span><span class="badge badge-neutral">SQLite</span></div>
        <div class="kpi-value">${s.total_users}</div>
        <div class="kpi-foot">${s.active_users} active &middot; ${s.erased_users} erased &middot; ${s.minor_users} under 18</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">Active Consent Records</span><span class="badge badge-green">Granted</span></div>
        <div class="kpi-value">${s.active_consents}</div>
        <div class="kpi-foot">Explicitly granted across 5 purposes</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">Withdrawn Consents</span><span class="badge badge-red">Blocked</span></div>
        <div class="kpi-value">${s.withdrawn_consents}</div>
        <div class="kpi-foot">Enforced immediately by backend</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">Pending Erasure Requests</span><span class="badge badge-amber">In queue</span></div>
        <div class="kpi-value">${s.pending_erasures}</div>
        <div class="kpi-foot">Previewed &amp; awaiting confirmation</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">Completed Erasure Requests</span><span class="badge badge-green">Verified</span></div>
        <div class="kpi-value">${s.completed_erasures}</div>
        <div class="kpi-foot">With downloadable technical records</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">Detected Privacy Incidents</span><span class="badge ${s.open_incidents > 0 ? "badge-amber" : "badge-green"}">${s.open_incidents} open</span></div>
        <div class="kpi-value">${s.detected_incidents}</div>
        <div class="kpi-foot">Derived from real access logs &amp; rules</div>
      </div>
    </div>

    <div class="grid-2 mt-3">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Consent Distribution by Purpose</h3>
            <p class="card-desc">Live granted vs withdrawn counts from SQLite</p>
          </div>
          <span class="badge badge-green">5 categories</span>
        </div>
        ${data.consent_distribution.map((p) => {
          const gW = Math.round((p.granted / maxPurpose) * 100);
          const wW = Math.round((p.withdrawn / maxPurpose) * 100);
          return `
            <div class="chart-row">
              <span class="text-sm" title="${esc(p.title)}">${esc(p.title.length > 22 ? p.short_label : p.title)}</span>
              <div class="chart-track">
                <div class="chart-bar-green" style="width:${gW}%" title="Granted: ${p.granted}"></div>
                <div class="chart-bar-red" style="width:${wW}%" title="Withdrawn: ${p.withdrawn}"></div>
              </div>
              <span class="text-xs muted" style="text-align:right">${p.granted} on / ${p.withdrawn} off</span>
            </div>`;
        }).join("")}
        <div class="flex gap-3 mt-2 text-xs muted">
          <span><strong style="color:var(--green-primary)">&#9632;</strong> Granted (${s.active_consents})</span>
          <span><strong style="color:var(--danger)">&#9632;</strong> Withdrawn (${s.withdrawn_consents})</span>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Granted vs Withdrawn Ratio</h3>
            <p class="card-desc">Overall split of recorded permission decisions</p>
          </div>
        </div>
        <div class="flex items-center gap-3 flex-wrap">
          <svg width="144" height="144" viewBox="0 0 42 42" aria-label="Consent ratio chart">
            <circle cx="21" cy="21" r="15.915" fill="transparent" stroke="#F1EBD9" stroke-width="5.5"></circle>
            ${s.active_consents + s.withdrawn_consents > 0 ? `
              <circle cx="21" cy="21" r="15.915" fill="transparent" stroke="#78945B" stroke-width="5.5"
                stroke-dasharray="${grantPct} ${100 - grantPct}" stroke-dashoffset="25"></circle>
              <circle cx="21" cy="21" r="15.915" fill="transparent" stroke="#9E433B" stroke-width="5.5"
                stroke-dasharray="${withdrawPct} ${100 - withdrawPct}" stroke-dashoffset="${25 - grantPct}"></circle>` : ""}
            <text x="21" y="20.5" text-anchor="middle" font-size="6.8" font-weight="600" fill="#344936">${s.active_consents + s.withdrawn_consents}</text>
            <text x="21" y="25.5" text-anchor="middle" font-size="3.1" fill="#77796F">decisions</text>
          </svg>
          <div style="flex:1;min-width:170px">
            <div class="kv-item mb-2">
              <div class="kv-key">Active Permissions</div>
              <div class="kv-val" style="color:var(--green-forest)">${s.active_consents} (${s.active_consents + s.withdrawn_consents ? grantPct : 0}%)</div>
            </div>
            <div class="kv-item">
              <div class="kv-key">Withdrawn Permissions</div>
              <div class="kv-val" style="color:var(--danger)">${s.withdrawn_consents} (${withdrawPct}%)</div>
            </div>
          </div>
        </div>
        ${s.active_consents + s.withdrawn_consents === 0 ? `<p class="text-xs muted mt-2">No explicit consent decisions recorded yet. Open Consent Management to grant or withdraw permission for user_402.</p>` : ""}
      </div>
    </div>

    <div class="grid-sidebar mt-3">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Recent Privacy Activity</h3>
            <p class="card-desc">Live entries from the SHA-256 hash-chained audit trail</p>
          </div>
          ${isPrivileged() ? `<button class="btn btn-outline btn-sm" id="ov-go-audit">View full trail</button>` : ""}
        </div>
        ${data.recent_activity.length === 0 ? `<div class="empty-state">No audit events recorded yet. Grant a consent, run an erasure preview, or test the marketing SMS endpoint to generate activity.</div>` : `
        <div class="timeline">
          ${data.recent_activity.slice(0, 8).map((ev) => {
            const dotCls = ev.action.includes("withdrawn") || ev.action.includes("blocked") || ev.action.includes("breach") ? "danger"
              : ev.action.includes("erasure_requested") || ev.action.includes("retention") ? "warn"
              : ev.action.includes("access") || ev.action.includes("login") ? "info" : "";
            return `
              <div class="timeline-item">
                <div class="timeline-dot ${dotCls}"></div>
                <div>
                  <div class="flex justify-between items-center gap-2 flex-wrap">
                    <strong class="text-sm">${esc(ACTION_LABELS[ev.action] || ev.action)}</strong>
                    <span class="text-xs muted">${esc(fmtDate(ev.timestamp))}</span>
                  </div>
                  <div class="text-xs muted mt-1">
                    ${ev.user_ref ? `User: <code>${esc(ev.user_ref)}</code> &middot; ` : ""}Actor: ${esc(ev.actor)}${ev.purpose ? ` &middot; Purpose: ${esc(ev.purpose.replace(/_/g, " "))}` : ""}
                  </div>
                </div>
              </div>`;
          }).join("")}
        </div>`}
      </div>

      <div class="flex" style="flex-direction:column;gap:18px">
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Erasure Request Status</h3>
              <p class="card-desc">Live deletion pipeline breakdown</p>
            </div>
          </div>
          ${data.erasure_status.map((e) => {
            const w = Math.round((e.count / totalErasure) * 100);
            const cls = e.status === "Completed" ? "chart-bar-green" : e.status === "Failed" ? "chart-bar-red" : "chart-bar-amber";
            return `
              <div class="chart-row" style="grid-template-columns:145px 1fr 38px">
                <span class="text-sm">${esc(e.status)}</span>
                <div class="chart-track"><div class="${cls}" style="width:${w}%"></div></div>
                <span class="text-sm" style="text-align:right;font-weight:500">${e.count}</span>
              </div>`;
          }).join("")}
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Privacy Incident Overview</h3>
              <p class="card-desc">Severity breakdown from log analysis</p>
            </div>
          </div>
          ${["critical", "high", "medium", "low"].map((sev) => {
            const cnt = sevMap[sev] || 0;
            const w = Math.round((cnt / totalInc) * 100);
            const cls = sev === "critical" || sev === "high" ? "chart-bar-red" : sev === "medium" ? "chart-bar-amber" : "chart-bar-forest";
            return `
              <div class="chart-row" style="grid-template-columns:95px 1fr 38px">
                <span class="text-sm" style="text-transform:capitalize">${sev}</span>
                <div class="chart-track"><div class="${cls}" style="width:${w}%"></div></div>
                <span class="text-sm" style="text-align:right;font-weight:500">${cnt}</span>
              </div>`;
          }).join("")}
        </div>
      </div>
    </div>

    <div class="card mt-3">
      <div class="card-header">
        <div>
          <h3 class="card-title">Demonstration Shortcuts (user_402 — Ananya Kulkarni)</h3>
          <p class="card-desc">Walk through consent, erasure, breach detection, and audit verification on the real synthetic dataset.</p>
        </div>
      </div>
      <div class="flex flex-wrap gap-2">
        <button class="btn btn-primary btn-sm" id="qa-consent">Manage user_402 Consents</button>
        <button class="btn btn-soft btn-sm" id="qa-profile">View user_402 Profile</button>
        ${state.account.role !== "staff" ? `<button class="btn btn-outline btn-sm" id="qa-erasure">Inspect user_402 Data Footprint</button>` : ""}
        ${isPrivileged() ? `<button class="btn btn-outline btn-sm" id="qa-breaches">Review Access Log Incidents</button>` : ""}
      </div>
    </div>
  `;

  document.getElementById("ov-go-consent")?.addEventListener("click", () => navigate("consents", { userId: "user_402" }));
  document.getElementById("ov-go-audit")?.addEventListener("click", () => navigate("audit"));
  document.getElementById("qa-consent")?.addEventListener("click", () => navigate("consents", { userId: "user_402" }));
  document.getElementById("qa-profile")?.addEventListener("click", () => navigate("users", { openUserDetail: "user_402" }));
  document.getElementById("qa-erasure")?.addEventListener("click", () => navigate("erasure", { userId: "user_402" }));
  document.getElementById("qa-breaches")?.addEventListener("click", () => navigate("breaches"));
}

/* ==================== 2. USERS ==================== */
async function renderUsers(root) {
  const { search, status } = state.usersFilter;
  const qs = new URLSearchParams({ limit: "60", offset: "0" });
  if (search) qs.set("search", search);
  if (status) qs.set("status", status);
  const data = await api(`/api/verdant/users?${qs.toString()}`);

  root.innerHTML = `
    <div class="card">
      <div class="flex flex-wrap justify-between items-center gap-2 mb-3">
        <div class="flex flex-wrap items-center gap-2">
          <input id="users-search" type="text" value="${esc(search)}" placeholder="Search by name, user ID, email, or city…" style="width:300px;max-width:100%" />
          <button id="users-search-btn" class="btn btn-primary btn-sm">Search</button>
          ${search || status ? `<button id="users-clear-btn" class="btn btn-outline btn-sm">Clear</button>` : ""}
        </div>
        <div class="pill-group">
          <button class="pill ${status === "" ? "active" : ""}" data-status="">All (${data.total})</button>
          <button class="pill ${status === "active" ? "active" : ""}" data-status="active">Active</button>
          <button class="pill ${status === "minor" ? "active" : ""}" data-status="minor">Minors (&lt;18)</button>
          <button class="pill ${status === "erased" ? "active" : ""}" data-status="erased">Erased</button>
        </div>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>User ID</th>
              <th>Name</th>
              <th>Email</th>
              <th>Phone</th>
              <th>City</th>
              <th>Registered</th>
              <th>Privacy Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${data.users.length === 0 ? `<tr><td colspan="8" class="empty-state">No matching users found.</td></tr>` :
              data.users.map((u) => {
                const badgeCls = u.is_erased ? "badge-neutral" : u.withdrawn_consents > 0 ? "badge-red" : u.granted_consents > 0 ? "badge-green" : "badge-amber";
                return `
                  <tr>
                    <td>
                      <code class="text-sm">${esc(u.id)}</code>
                      ${u.id === "user_402" ? `<span class="badge badge-green" style="margin-left:4px;font-size:10.5px">Demo</span>` : ""}
                    </td>
                    <td>
                      <strong>${esc(u.name)}</strong>
                      ${u.is_minor && !u.is_erased ? `<div class="text-xs" style="color:var(--amber)">Minor (${u.age} yrs) — guardian check</div>` : ""}
                    </td>
                    <td class="text-sm">${esc(u.email)}</td>
                    <td class="text-sm mono">${esc(u.phone)}</td>
                    <td class="text-sm">${esc(u.city)}</td>
                    <td class="text-xs muted">${esc((u.created_at || "").slice(0, 10))}</td>
                    <td><span class="badge ${badgeCls}">${esc(u.privacy_status)}</span></td>
                    <td>
                      <div class="flex gap-1">
                        <button class="btn btn-soft btn-sm" data-view-user="${esc(u.id)}">View details</button>
                        <button class="btn btn-outline btn-sm" data-consent-user="${esc(u.id)}">Consents</button>
                      </div>
                    </td>
                  </tr>`;
              }).join("")}
          </tbody>
        </table>
      </div>
      <div class="text-xs muted mt-2">Showing ${data.users.length} of ${data.total} synthetic user record(s) from shop.db.</div>
    </div>
  `;

  document.getElementById("users-search-btn").onclick = () => {
    state.usersFilter.search = document.getElementById("users-search").value.trim();
    renderUsers(root);
  };
  document.getElementById("users-search").onkeydown = (e) => {
    if (e.key === "Enter") {
      state.usersFilter.search = e.target.value.trim();
      renderUsers(root);
    }
  };
  document.getElementById("users-clear-btn")?.addEventListener("click", () => {
    state.usersFilter = { search: "", status: "" };
    renderUsers(root);
  });
  root.querySelectorAll("[data-status]").forEach((p) => {
    p.onclick = () => {
      state.usersFilter.status = p.dataset.status;
      renderUsers(root);
    };
  });
  root.querySelectorAll("[data-view-user]").forEach((btn) => {
    btn.onclick = () => navigate("users", { openUserDetail: btn.dataset.viewUser });
  });
  root.querySelectorAll("[data-consent-user]").forEach((btn) => {
    btn.onclick = () => navigate("consents", { userId: btn.dataset.consentUser });
  });
}

async function renderUserDetail(root, userId) {
  const detail = await api(`/api/verdant/users/${encodeURIComponent(userId)}`);
  const u = detail.user;
  const biz = detail.business_records_summary;

  root.innerHTML = `
    <div class="flex justify-between items-center flex-wrap gap-2 mb-3">
      <button class="btn btn-outline btn-sm" id="ud-back">&larr; Back to Users</button>
      <div class="flex gap-2 flex-wrap">
        <button class="btn btn-primary btn-sm" id="ud-manage-consent">Manage Consents</button>
        ${!u.is_erased && state.account.role !== "staff" ? `<button class="btn btn-danger-outline btn-sm" id="ud-erase">Delete Personal Data</button>` : ""}
      </div>
    </div>

    <div class="card mb-3">
      <div class="flex justify-between items-start flex-wrap gap-2">
        <div>
          <div class="flex items-center gap-2 flex-wrap">
            <h2 style="font-size:20px">${esc(u.name)}</h2>
            <code class="chip">${esc(u.id)}</code>
            ${u.id === "user_402" ? `<span class="badge badge-green">Demonstration Account</span>` : ""}
            ${u.is_erased ? `<span class="badge badge-neutral">Personal Data Erased</span>` : ""}
            ${u.is_minor && !u.is_erased ? `<span class="badge badge-amber">Minor (${u.age} yrs) — guardian verification recommended</span>` : ""}
          </div>
          <p class="text-sm muted mt-1">Registered on ${esc(fmtDate(u.created_at))}</p>
        </div>
        <button class="btn btn-soft btn-sm" id="ud-test-sms">Test Marketing SMS</button>
      </div>
    </div>

    <div class="grid-2 mb-3">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Personal Information</h3>
            <p class="card-desc">Identifiable data that can be erased or anonymised</p>
          </div>
          <span class="badge badge-amber">Personal data</span>
        </div>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-key">Full name</div><div class="kv-val">${esc(u.name)}</div></div>
          <div class="kv-item"><div class="kv-key">Email address</div><div class="kv-val">${esc(u.email)}</div></div>
          <div class="kv-item"><div class="kv-key">Phone number</div><div class="kv-val mono">${esc(u.phone)}</div></div>
          <div class="kv-item"><div class="kv-key">Date of birth</div><div class="kv-val">${esc(u.dob || "[ERASED]")}${u.age ? ` (${u.age} yrs)` : ""}</div></div>
          <div class="kv-item"><div class="kv-key">City / PIN</div><div class="kv-val">${esc(u.city)} &middot; ${esc(u.pincode)}</div></div>
          <div class="kv-item"><div class="kv-key">Street address</div><div class="kv-val">${esc(u.address)}</div></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Non-Personal Business Records</h3>
            <p class="card-desc">Retained for accounting &amp; service integrity (even after erasure)</p>
          </div>
          <span class="badge badge-info">Business record</span>
        </div>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-key">Pseudonymous reference</div><div class="kv-val mono">${esc(biz.user_id)}</div></div>
          <div class="kv-item"><div class="kv-key">Total orders retained</div><div class="kv-val">${biz.orders_count} order(s)</div></div>
          <div class="kv-item"><div class="kv-key">Total order value</div><div class="kv-val">&#8377;${biz.total_order_value}</div></div>
          <div class="kv-item"><div class="kv-key">Support tickets retained</div><div class="kv-val">${biz.tickets_count} ticket(s)</div></div>
        </div>
        <p class="text-xs muted mt-2">When data is erased, shipping addresses, phone numbers, and free-text ticket messages are scrubbed while order amounts and metadata stay intact.</p>
      </div>
    </div>

    <div class="grid-2 mb-3">
      <div class="card">
        <h3 class="card-title mb-2">Orders (${detail.orders.length})</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Item</th><th>Amount</th><th>Status</th><th>Shipping Phone</th></tr></thead>
            <tbody>
              ${detail.orders.length === 0 ? `<tr><td colspan="5" class="muted text-sm">No orders.</td></tr>` :
                detail.orders.map((o) => `<tr>
                  <td>#${o.id}</td>
                  <td>${esc(o.item)}</td>
                  <td>&#8377;${o.amount}</td>
                  <td><span class="badge badge-neutral">${esc(o.status)}</span></td>
                  <td class="mono text-xs">${esc(o.ship_phone)}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h3 class="card-title mb-2">Support Tickets (${detail.tickets.length})</h3>
        ${detail.tickets.length === 0 ? `<div class="muted text-sm">No support tickets.</div>` :
          detail.tickets.map((t) => `
            <div class="kv-item mb-2">
              <div class="flex justify-between"><strong>Ticket #${t.id}</strong><span class="text-xs muted">${esc((t.created_at || "").slice(0, 10))}</span></div>
              <p class="text-sm mt-1">${esc(t.message)}</p>
            </div>`).join("")}
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h3 class="card-title mb-2">Consent History (${detail.consent_history.length})</h3>
        ${detail.consent_history.length === 0 ? `<div class="muted text-sm">No consent decisions recorded yet for this user.</div>` :
          `<div class="timeline">${detail.consent_history.slice(0, 8).map((h) => `
            <div class="timeline-item">
              <div class="timeline-dot ${h.action === "withdrawn" ? "danger" : ""}"></div>
              <div>
                <strong class="text-sm">${h.action === "granted" ? "Permission given" : "Permission withdrawn"}: ${esc(h.purpose_title || h.purpose_key)}</strong>
                <div class="text-xs muted">${esc(fmtDate(h.timestamp))} &middot; by ${esc(h.actor)} &middot; v${esc(h.consent_version)}</div>
              </div>
            </div>`).join("")}</div>`}
      </div>

      <div class="card">
        <h3 class="card-title mb-2">Erasure History (${detail.erasure_history.length})</h3>
        ${detail.erasure_history.length === 0 ? `<div class="muted text-sm">No erasure requests submitted for this user.</div>` :
          detail.erasure_history.map((er) => `
            <div class="kv-item mb-2">
              <div class="flex justify-between items-center">
                <code class="text-sm">${esc(er.request_ref)}</code>
                <span class="badge ${er.status === "completed" ? "badge-green" : "badge-amber"}">${esc(er.status)}</span>
              </div>
              <div class="text-xs muted mt-1">${esc(fmtDate(er.requested_at))}${er.certificate_id ? ` &middot; Cert: ${esc(er.certificate_id)}` : ""}</div>
              ${er.certificate_id ? `<a class="text-xs" style="display:inline-block;margin-top:4px;text-decoration:underline" href="/api/verdant/erasure/certificate/${esc(er.certificate_id)}?format=download">Download technical record</a>` : ""}
            </div>`).join("")}
      </div>
    </div>
  `;

  document.getElementById("ud-back").onclick = () => { state.openUserDetailId = null; renderUsers(root); };
  document.getElementById("ud-manage-consent").onclick = () => navigate("consents", { userId });
  document.getElementById("ud-erase")?.addEventListener("click", () => navigate("erasure", { userId }));
  document.getElementById("ud-test-sms").onclick = async () => {
    try {
      const res = await api(`/api/marketing/send/${encodeURIComponent(userId)}`, { method: "POST" });
      toast(`Marketing SMS allowed and logged for ${res.sent_to}.`);
    } catch (e) {
      toast(e.message, "warn");
    }
  };
}

/* ==================== 3. CONSENT MANAGEMENT ==================== */
async function renderConsents(root) {
  const uid = state.selectedUserId || "user_402";
  const [cData, hData] = await Promise.all([
    api(`/api/verdant/consents/${encodeURIComponent(uid)}`),
    api(`/api/verdant/consents/history?user_id=${encodeURIComponent(uid)}`),
  ]);

  const canChangeUser = state.account.role !== "user";
  const canEdit = state.account.role !== "staff";
  const searchTerm = (state.consentFilter.search || "").trim().toLowerCase();
  const statusFilter = state.consentFilter.status || "";

  const matchesCategory = (cat) => {
    if (statusFilter && cat.status !== statusFilter) return false;
    if (!searchTerm) return true;
    const hay = [
      cat.title,
      cat.short_label,
      cat.description,
      cat.why_used,
      cat.purpose_key,
      ...(cat.data_fields || []),
    ].join(" ").toLowerCase();
    return hay.includes(searchTerm);
  };

  const filteredCats = cData.categories.filter(matchesCategory);
  const filteredHistory = hData.history.filter((h) => {
    if (statusFilter && statusFilter !== "not_granted" && h.action !== statusFilter) return false;
    if (!searchTerm) return true;
    const hay = [h.purpose_title, h.purpose_key, h.action, h.actor, h.audit_event_id].join(" ").toLowerCase();
    return hay.includes(searchTerm);
  });

  root.innerHTML = `
    <div class="card mb-3">
      <div class="flex flex-wrap justify-between items-start gap-3">
        <div style="min-width:0;flex:1">
          <div class="flex items-center gap-2 flex-wrap">
            <h3 class="card-title">Managing permissions for ${esc(cData.user_name)}</h3>
            <code class="chip">${esc(cData.user_id)}</code>
            ${cData.is_erased ? `<span class="badge badge-neutral">Erased profile</span>` : ""}
          </div>
          <p class="card-desc">Every permission is independent — there is no single bundled &ldquo;I Agree&rdquo; button. Changes take effect immediately on the backend.</p>
        </div>
      </div>

      <div class="search-bar-row mt-3">
        <div class="search-bar-wrap">
          <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id="consent-search-input" class="search-bar-input" type="text" value="${esc(state.consentFilter.search)}" placeholder="Search permissions (e.g. SMS, email, analytics, phone)…" autocomplete="off" />
          ${state.consentFilter.search ? `<button id="consent-search-clear" class="search-clear-btn" type="button" aria-label="Clear search">&times;</button>` : ""}
        </div>

        ${canChangeUser ? `
          <div class="search-bar-wrap" style="max-width:340px">
            <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg>
            <input id="consent-user-input" class="search-bar-input" type="text" value="${esc(uid)}" placeholder="Find user by name, ID, email…" autocomplete="off" />
            <div id="consent-user-dropdown" class="search-dropdown hidden"></div>
          </div>
          <button id="consent-load-btn" class="btn btn-primary btn-sm" style="height:40px">Load user</button>
        ` : `<span class="text-xs muted">Viewing your own account (${esc(uid)}). Sign in as Privacy Officer or Admin to search other users.</span>`}
      </div>

      <div class="pill-group mt-2">
        <button class="pill ${statusFilter === "" ? "active" : ""}" data-cf-status="">All (${cData.categories.length})</button>
        <button class="pill ${statusFilter === "granted" ? "active" : ""}" data-cf-status="granted">Given (${cData.categories.filter((c) => c.status === "granted").length})</button>
        <button class="pill ${statusFilter === "withdrawn" ? "active" : ""}" data-cf-status="withdrawn">Withdrawn (${cData.categories.filter((c) => c.status === "withdrawn").length})</button>
        <button class="pill ${statusFilter === "not_granted" ? "active" : ""}" data-cf-status="not_granted">Not yet given (${cData.categories.filter((c) => c.status === "not_granted").length})</button>
      </div>

      ${cData.legacy_marketing_listed && cData.categories.find((c) => c.purpose_key === "marketing_sms")?.status !== "granted" ? `
        <div class="alert alert-amber mt-3">
          <div>This user is listed in the legacy <code>marketing_list</code> table without recorded explicit permission. Until permission is granted below, marketing SMS requests are blocked automatically.</div>
        </div>` : ""}
    </div>

    <div class="card mb-3" style="background:var(--bg-ivory-alt)">
      <div class="flex flex-wrap justify-between items-center gap-2">
        <div>
          <strong class="text-sm">Live Backend Enforcement Test</strong>
          <p class="text-xs muted">Calls <code>POST /api/marketing/send/${esc(uid)}</code> right now to verify whether Marketing SMS permission is actually enforced.</p>
        </div>
        <button id="test-sms-btn" class="btn btn-forest btn-sm">Trigger Marketing SMS Endpoint</button>
      </div>
      <div id="sms-test-result" class="hidden mt-2"></div>
    </div>

    ${filteredCats.length === 0 ? `
      <div class="card empty-state mb-3">
        No permissions matched &ldquo;${esc(state.consentFilter.search)}&rdquo;.
        <div class="mt-2"><button id="consent-reset-filter" class="btn btn-outline btn-sm">Reset filters</button></div>
      </div>` : `
    <div class="grid-2 mb-3">
      ${filteredCats.map((cat) => {
        const cls = cat.status === "granted" ? "is-granted" : cat.status === "withdrawn" ? "is-withdrawn" : "is-pending";
        const badgeCls = cat.status === "granted" ? "badge-green" : cat.status === "withdrawn" ? "badge-red" : "badge-amber";
        const statusLabel = cat.status === "granted" ? "Permission given" : cat.status === "withdrawn" ? "Withdrawn" : "Not yet given";
        return `
          <div class="consent-card ${cls}">
            <div class="flex justify-between items-start gap-2">
              <div>
                <h4 style="font-size:15.5px;font-weight:600">${esc(cat.title)}</h4>
                <p class="text-sm muted mt-1">${esc(cat.description)}</p>
              </div>
              <span class="badge ${badgeCls}">${statusLabel}</span>
            </div>

            <div>
              <div class="text-xs muted" style="font-weight:500">Data fields involved:</div>
              <div class="chip-list mt-1">${cat.data_fields.map((f) => `<span class="chip">${esc(f.replace(/_/g, " "))}</span>`).join("")}</div>
            </div>

            <div class="text-sm"><strong>Why we use this:</strong> <span class="muted">${esc(cat.why_used)}</span></div>

            <div class="kv-grid">
              <div class="kv-item" style="padding:7px 10px">
                <div class="kv-key">Granted on</div>
                <div class="kv-val text-xs">${esc(fmtDate(cat.granted_at))}</div>
              </div>
              <div class="kv-item" style="padding:7px 10px">
                <div class="kv-key">Withdrawn on</div>
                <div class="kv-val text-xs">${esc(fmtDate(cat.withdrawn_at))}</div>
              </div>
            </div>

            <div class="flex justify-between items-center flex-wrap gap-2">
              <span class="text-xs muted">Policy v${esc(cat.version)}${cat.protects_action ? ` &middot; Protects: <code>${esc(cat.protects_action)}</code>` : ""}</span>
              <div class="flex gap-2">
                <button class="btn btn-primary btn-sm" data-grant="${esc(cat.purpose_key)}" ${!canEdit || cData.is_erased || cat.status === "granted" ? "disabled" : ""}>Give Permission</button>
                <button class="btn btn-danger-outline btn-sm" data-withdraw="${esc(cat.purpose_key)}" ${!canEdit || cat.status === "withdrawn" ? "disabled" : ""}>Withdraw Permission</button>
              </div>
            </div>
          </div>`;
      }).join("")}
    </div>`}

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Permission Change History (${filteredHistory.length})</h3>
          <p class="card-desc">Every grant and withdrawal is recorded with its policy version and linked to the audit chain</p>
        </div>
      </div>
      ${filteredHistory.length === 0 ? `<div class="empty-state">No matching permission changes for ${esc(uid)}.</div>` : `
        <div class="table-wrap">
          <table>
            <thead><tr><th>When</th><th>Purpose</th><th>Change</th><th>Previous</th><th>Version</th><th>Actor</th><th>Audit Ref</th></tr></thead>
            <tbody>
              ${filteredHistory.map((h) => `
                <tr>
                  <td class="text-xs">${esc(fmtDate(h.timestamp))}</td>
                  <td>${esc(h.purpose_title || h.purpose_key)}</td>
                  <td><span class="badge ${h.action === "granted" ? "badge-green" : "badge-red"}">${h.action === "granted" ? "Given" : "Withdrawn"}</span></td>
                  <td class="text-xs muted">${esc((h.previous_status || "none").replace("_", " "))}</td>
                  <td class="text-xs">v${esc(h.consent_version)}</td>
                  <td class="text-xs">${esc(h.actor)}</td>
                  <td class="text-xs mono">${esc(h.audit_event_id || "—")}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>`}
    </div>
  `;

  // Live permission search input (keeps cursor focus across re-render)
  const searchInput = document.getElementById("consent-search-input");
  let searchTimer = null;
  searchInput?.addEventListener("input", (e) => {
    state.consentFilter.search = e.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      renderConsents(root).then(() => {
        const inp = document.getElementById("consent-search-input");
        if (inp) {
          inp.focus();
          inp.setSelectionRange(inp.value.length, inp.value.length);
        }
      });
    }, 180);
  });
  document.getElementById("consent-search-clear")?.addEventListener("click", () => {
    state.consentFilter.search = "";
    renderConsents(root);
  });
  document.getElementById("consent-reset-filter")?.addEventListener("click", () => {
    state.consentFilter = { search: "", status: "" };
    renderConsents(root);
  });
  root.querySelectorAll("[data-cf-status]").forEach((pill) => {
    pill.onclick = () => {
      state.consentFilter.status = pill.dataset.cfStatus;
      renderConsents(root);
    };
  });

  // Live user autocomplete search (for admins / officers / staff)
  const userInput = document.getElementById("consent-user-input");
  const userDrop = document.getElementById("consent-user-dropdown");
  let userTimer = null;
  if (userInput && userDrop) {
    userInput.addEventListener("input", () => {
      const q = userInput.value.trim();
      clearTimeout(userTimer);
      if (q.length < 2) {
        userDrop.classList.add("hidden");
        return;
      }
      userTimer = setTimeout(async () => {
        try {
          const res = await api(`/api/verdant/users?search=${encodeURIComponent(q)}&limit=8`);
          const list = res.users || [];
          if (!list.length) {
            userDrop.innerHTML = `<div class="muted text-xs" style="padding:10px 12px">No matching users.</div>`;
          } else {
            userDrop.innerHTML = list.map((u) => `
              <button type="button" class="search-dropdown-item" data-pick-uid="${esc(u.id)}">
                <div>
                  <strong class="text-sm">${esc(u.name)}</strong>
                  <div class="text-xs muted">${esc(u.email)}</div>
                </div>
                <code class="chip">${esc(u.id)}</code>
              </button>`).join("");
            userDrop.querySelectorAll("[data-pick-uid]").forEach((item) => {
              item.onclick = () => {
                state.selectedUserId = item.dataset.pickUid;
                userDrop.classList.add("hidden");
                renderConsents(root);
              };
            });
          }
          userDrop.classList.remove("hidden");
        } catch {
          userDrop.classList.add("hidden");
        }
      }, 200);
    });
    userInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        const val = userInput.value.trim();
        if (val) {
          state.selectedUserId = val;
          userDrop.classList.add("hidden");
          renderConsents(root);
        }
      }
    });
    userInput.addEventListener("blur", () => {
      setTimeout(() => userDrop.classList.add("hidden"), 180);
    });
  }

  document.getElementById("consent-load-btn")?.addEventListener("click", () => {
    const val = document.getElementById("consent-user-input").value.trim();
    if (val) {
      state.selectedUserId = val;
      renderConsents(root);
    }
  });

  document.getElementById("test-sms-btn").onclick = async () => {
    const box = document.getElementById("sms-test-result");
    box.classList.remove("hidden");
    try {
      const res = await api(`/api/marketing/send/${encodeURIComponent(uid)}`, { method: "POST" });
      box.className = "alert alert-green mt-2";
      box.innerHTML = `<div><strong>Allowed (HTTP 200):</strong> Simulated marketing SMS sent to <code>${esc(res.sent_to)}</code> — &ldquo;${esc(res.message)}&rdquo;. Recorded in <code>logs/app.log</code>.</div>`;
    } catch (e) {
      box.className = "alert alert-danger mt-2";
      box.innerHTML = `<div><strong>Blocked (HTTP ${e.status || 403}):</strong> ${esc(e.message)}</div>`;
    }
  };

  root.querySelectorAll("[data-grant]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const res = await api(`/api/verdant/consents/${encodeURIComponent(uid)}/grant`, {
          method: "POST",
          body: { purpose_key: btn.dataset.grant },
        });
        toast(`Permission given for ${res.purpose_title}.`);
        renderConsents(root);
      } catch (e) {
        toast(e.message, "error");
      }
    };
  });

  root.querySelectorAll("[data-withdraw]").forEach((btn) => {
    btn.onclick = () => {
      const pk = btn.dataset.withdraw;
      openModal(
        "Withdraw Permission",
        `<p>Are you sure you want to withdraw permission for <strong>${esc(pk.replace(/_/g, " "))}</strong> for <code>${esc(uid)}</code>?</p>
         <p class="text-sm muted mt-2">This takes effect immediately. Any backend actions relying on this permission (such as sending marketing SMS) will be blocked right away.</p>`,
        [
          { label: "Cancel", cls: "btn-outline", onClick: closeModal },
          {
            label: "Withdraw Permission",
            cls: "btn-danger",
            onClick: async () => {
              closeModal();
              try {
                const res = await api(`/api/verdant/consents/${encodeURIComponent(uid)}/withdraw`, {
                  method: "POST",
                  body: { purpose_key: pk },
                });
                toast(`Permission withdrawn for ${res.purpose_title}.`, "warn");
                renderConsents(root);
              } catch (e) {
                toast(e.message, "error");
              }
            },
          },
        ]
      );
    };
  });
}

/* ==================== 4. DATA ERASURE ==================== */
async function renderErasure(root) {
  const wz = state.erasureWizard;
  const isPriv = isPrivileged();
  const requestsData = await api("/api/verdant/erasure/requests");

  root.innerHTML = `
    <div class="tabs">
      <button class="tab-btn ${wz.tab === "wizard" ? "active" : ""}" data-er-tab="wizard">Delete My Personal Data</button>
      <button class="tab-btn ${wz.tab === "history" ? "active" : ""}" data-er-tab="history">Erasure Requests (${requestsData.requests.length})</button>
      ${isPriv ? `<button class="tab-btn ${wz.tab === "retention" ? "active" : ""}" data-er-tab="retention">Retention Schedule</button>` : ""}
    </div>
    <div id="erasure-tab-content"></div>
  `;

  root.querySelectorAll("[data-er-tab]").forEach((btn) => {
    btn.onclick = () => {
      wz.tab = btn.dataset.erTab;
      renderErasure(root);
    };
  });

  const body = document.getElementById("erasure-tab-content");
  if (wz.tab === "history") {
    renderErasureHistoryTab(body, requestsData.requests);
  } else if (wz.tab === "retention" && isPriv) {
    await renderRetentionTab(body);
  } else {
    renderErasureWizardTab(body);
  }
}

function renderErasureWizardTab(container) {
  const wz = state.erasureWizard;
  const canPickAny = state.account.role !== "user";
  const steps = ["1. Find user", "2. Locate data", "3. Review plan", "4. Confirm & erase", "5. Verified certificate"];

  container.innerHTML = `
    <div class="stepper">
      ${steps.map((s, i) => {
        const idx = i + 1;
        const cls = wz.step === idx ? "active" : wz.step > idx ? "done" : "";
        return `<span class="step-pill ${cls}">${esc(s)}</span>`;
      }).join("")}
    </div>

    <div class="card mb-3">
      <div class="text-sm" style="font-weight:500;color:var(--text-secondary);margin-bottom:8px">
        ${canPickAny ? "Search user by name, ID, email, or city to inspect across all 10 storage locations" : "Inspect your personal data across all 10 storage locations"}
      </div>
      <div class="search-bar-row">
        <div class="search-bar-wrap" style="max-width:420px">
          <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id="er-user-input" class="search-bar-input" type="text" value="${esc(wz.userId)}" ${canPickAny ? "" : "readonly"} placeholder="Search user (e.g. user_402, Ananya, email)…" autocomplete="off" />
          ${canPickAny && wz.userId ? `<button id="er-user-clear" class="search-clear-btn" type="button" aria-label="Clear user">&times;</button>` : ""}
          <div id="er-user-dropdown" class="search-dropdown hidden"></div>
        </div>
        <button id="er-discover-btn" class="btn btn-primary" style="height:40px">Discover Personal Data</button>
        ${wz.discovery ? `<button id="er-reset-btn" class="btn btn-outline" style="height:40px">Start over</button>` : ""}
      </div>
      ${!canPickAny ? `<p class="text-xs muted mt-2">Viewing your own account (${esc(wz.userId)}). Sign in as Privacy Officer or Admin to search other users.</p>` : ""}
    </div>

    ${wz.discovery ? renderDiscoveryPanel(wz.discovery, wz.preview) : ""}
    ${wz.result ? renderErasureResultPanel(wz.result) : ""}
  `;

  const erUserInput = document.getElementById("er-user-input");
  const erUserDrop = document.getElementById("er-user-dropdown");
  const runDiscover = async (overrideUid) => {
    const uid = (overrideUid || erUserInput.value).trim();
    if (!uid) return toast("Please enter a user ID.", "warn");
    try {
      const disc = await api(`/api/verdant/erasure/discover/${encodeURIComponent(uid)}`);
      wz.userId = uid;
      wz.discovery = disc;
      wz.preview = null;
      wz.result = null;
      state.erasureFilter.locationSearch = "";
      wz.step = 2;
      renderErasureWizardTab(container);
    } catch (e) {
      toast(e.message, "error");
    }
  };

  document.getElementById("er-discover-btn").onclick = () => runDiscover();
  document.getElementById("er-user-clear")?.addEventListener("click", () => {
    wz.userId = "";
    erUserInput.value = "";
    erUserInput.focus();
  });

  if (canPickAny && erUserInput && erUserDrop) {
    let erTimer = null;
    erUserInput.addEventListener("input", () => {
      const q = erUserInput.value.trim();
      clearTimeout(erTimer);
      if (q.length < 2) {
        erUserDrop.classList.add("hidden");
        return;
      }
      erTimer = setTimeout(async () => {
        try {
          const res = await api(`/api/verdant/users?search=${encodeURIComponent(q)}&limit=8`);
          const list = res.users || [];
          if (!list.length) {
            erUserDrop.innerHTML = `<div class="muted text-xs" style="padding:10px 12px">No matching users.</div>`;
          } else {
            erUserDrop.innerHTML = list.map((u) => `
              <button type="button" class="search-dropdown-item" data-er-pick="${esc(u.id)}">
                <div>
                  <strong class="text-sm">${esc(u.name)}</strong>
                  <div class="text-xs muted">${esc(u.email)}</div>
                </div>
                <code class="chip">${esc(u.id)}</code>
              </button>`).join("");
            erUserDrop.querySelectorAll("[data-er-pick]").forEach((item) => {
              item.onclick = () => {
                erUserDrop.classList.add("hidden");
                runDiscover(item.dataset.erPick);
              };
            });
          }
          erUserDrop.classList.remove("hidden");
        } catch {
          erUserDrop.classList.add("hidden");
        }
      }, 200);
    });
    erUserInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        erUserDrop.classList.add("hidden");
        runDiscover();
      }
    });
    erUserInput.addEventListener("blur", () => {
      setTimeout(() => erUserDrop.classList.add("hidden"), 180);
    });
  }

  document.getElementById("er-loc-search")?.addEventListener("input", (e) => {
    state.erasureFilter.locationSearch = e.target.value;
    clearTimeout(window._erLocTimer);
    window._erLocTimer = setTimeout(() => {
      renderErasureWizardTab(container);
      const inp = document.getElementById("er-loc-search");
      if (inp) {
        inp.focus();
        inp.setSelectionRange(inp.value.length, inp.value.length);
      }
    }, 160);
  });
  document.getElementById("er-loc-clear")?.addEventListener("click", () => {
    state.erasureFilter.locationSearch = "";
    renderErasureWizardTab(container);
  });

  document.getElementById("er-reset-btn")?.addEventListener("click", () => {
    wz.step = 1;
    wz.discovery = null;
    wz.preview = null;
    wz.result = null;
    renderErasureWizardTab(container);
  });

  document.getElementById("er-open-cert-html")?.addEventListener("click", () => {
    openPrintableCertificate(wz.result?.certificate || window._lastVerdantCert);
  });
  document.getElementById("er-dl-cert-json")?.addEventListener("click", () => {
    const cert = wz.result?.certificate || window._lastVerdantCert;
    if (!cert) return;
    const blob = new Blob([JSON.stringify(cert, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${cert.certificate_id}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  document.getElementById("er-preview-btn")?.addEventListener("click", async () => {
    try {
      const prev = await api("/api/verdant/erasure/preview", {
        method: "POST",
        body: { user_id: wz.userId, reason: "Requested via VERDANT Data Erasure workflow" },
      });
      wz.preview = prev;
      wz.step = 3;
      toast(`Erasure plan created (${prev.request_ref}). Review carefully before confirming.`);
      renderErasureWizardTab(container);
    } catch (e) {
      toast(e.message, "error");
    }
  });

  document.getElementById("er-confirm-btn")?.addEventListener("click", () => {
    openModal(
      "Confirm Personal Data Deletion",
      `<div class="alert alert-danger mb-3"><div>This action modifies the live SQLite database, logs, cache, exports, and backup JSON files for <strong>${esc(wz.userId)}</strong>.</div></div>
       <p class="text-sm">Personal fields (name, email, phone numbers across all formats, address, DOB, ticket text) will be erased or anonymised. Non-personal order amounts and ticket metadata will stay intact to preserve database relationships.</p>
       <label class="flex items-center gap-2 mt-3" style="cursor:pointer">
         <input type="checkbox" id="er-confirm-check" />
         <span class="text-sm">I confirm I want to permanently erase personal data for <strong>${esc(wz.userId)}</strong>.</span>
       </label>`,
      [
        { label: "Cancel", cls: "btn-outline", onClick: closeModal },
        {
          label: "Execute Erasure",
          cls: "btn-danger",
          onClick: async () => {
            if (!document.getElementById("er-confirm-check").checked) {
              toast("Please tick the confirmation checkbox first.", "warn");
              return;
            }
            closeModal();
            try {
              const res = await api("/api/verdant/erasure/execute", {
                method: "POST",
                body: {
                  request_ref: wz.preview?.request_ref || null,
                  user_id: wz.userId,
                  confirmed: true,
                },
              });
              wz.result = res;
              wz.discovery = null;
              wz.step = 5;
              toast(`Erasure completed & verified! Certificate: ${res.certificate_id}`);
              renderErasureWizardTab(container);
            } catch (e) {
              toast(e.message, "error");
            }
          },
        },
      ]
    );
  });
}

function renderDiscoveryPanel(disc, preview) {
  const locQ = (state.erasureFilter.locationSearch || "").trim().toLowerCase();
  const filteredLocs = disc.locations.filter((loc) => {
    if (!locQ) return true;
    const hay = [loc.label, loc.note, loc.proposed_action, loc.business_data_preserved, ...(loc.fields_found || [])].join(" ").toLowerCase();
    return hay.includes(locQ);
  });

  return `
    <div class="card mb-3">
      <div class="card-header">
        <div>
          <h3 class="card-title">Discovered Storage Locations for ${esc(disc.display_name)} (<code>${esc(disc.user_id)}</code>)</h3>
          <p class="card-desc">Inspected ${disc.total_locations_inspected} storage locations &middot; Found modifiable personal data in ${disc.locations_with_modifiable_pii} location(s) (${disc.total_modifiable_records} record(s))</p>
        </div>
        <span class="badge ${disc.total_modifiable_records > 0 ? "badge-amber" : "badge-green"}">${disc.total_modifiable_records} modifiable hit(s)</span>
      </div>

      <div class="search-bar-row mb-3">
        <div class="search-bar-wrap" style="max-width:400px">
          <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id="er-loc-search" class="search-bar-input" type="text" value="${esc(state.erasureFilter.locationSearch)}" placeholder="Filter locations or fields (e.g. phone, log, cache)…" autocomplete="off" />
          ${state.erasureFilter.locationSearch ? `<button id="er-loc-clear" class="search-clear-btn" type="button" aria-label="Clear filter">&times;</button>` : ""}
        </div>
        <span class="text-xs muted">Showing ${filteredLocs.length} of ${disc.locations.length} locations</span>
      </div>

      ${disc.phone_formats_detected.length > 0 ? `
        <div class="alert alert-info mb-3">
          <div>
            <strong>Multiple phone formats matched via normalisation:</strong>
            <span class="chip-list mt-1">${disc.phone_formats_detected.map((f) => `<code class="chip">${esc(f)}</code>`).join("")}</span>
          </div>
        </div>` : ""}

      <div class="table-wrap">
        <table>
          <thead><tr><th>Storage Location</th><th>Records Found</th><th>Fields Identified</th><th>Proposed Action</th><th>Business Data Preserved</th></tr></thead>
          <tbody>
            ${filteredLocs.length === 0 ? `<tr><td colspan="5" class="empty-state">No storage locations matched &ldquo;${esc(state.erasureFilter.locationSearch)}&rdquo;.</td></tr>` :
              filteredLocs.map((loc) => `
              <tr>
                <td>
                  <strong>${esc(loc.label)}</strong>
                  <div class="text-xs muted mt-1">${esc(loc.note)}</div>
                </td>
                <td><span class="badge ${loc.record_count > 0 ? (loc.can_modify_safely ? "badge-amber" : "badge-info") : "badge-neutral"}">${loc.record_count}</span></td>
                <td>${loc.fields_found.length ? `<div class="chip-list">${loc.fields_found.map((f) => `<span class="chip">${esc(f)}</span>`).join("")}</div>` : `<span class="muted text-xs">None</span>`}</td>
                <td><span class="text-xs">${esc(loc.proposed_action.replace(/_/g, " "))}</span></td>
                <td class="text-xs muted">${esc(loc.business_data_preserved)}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>

      <div class="flex justify-between items-center flex-wrap gap-2 mt-3">
        <span class="text-xs muted">Access logs containing only pseudonymous user IDs are retained for security audit integrity and disclosed as a limitation.</span>
        <div class="flex gap-2">
          ${!preview && disc.total_modifiable_records > 0 ? `<button id="er-preview-btn" class="btn btn-primary">Generate Proposed Erasure Plan</button>` : ""}
          ${preview ? `<button id="er-confirm-btn" class="btn btn-danger">Confirm &amp; Execute Erasure (${esc(preview.request_ref)})</button>` : ""}
        </div>
      </div>
    </div>
  `;
}

function openPrintableCertificate(cert) {
  if (!cert) return toast("Certificate data unavailable.", "error");
  const ver = cert.verification_result || {};
  const passed = Boolean(ver.passed);
  const actions = cert.actions_summary || [];
  const limitations = cert.limitations || [];
  const cats = cert.categories_erased_or_anonymized || [];
  const html = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VERDANT Erasure Certificate — ${esc(cert.certificate_id)}</title>
<style>
  *{box-sizing:border-box}body{margin:0;padding:30px 16px;background:#E9DFC9;color:#30362D;font-family:'DM Sans',system-ui,-apple-system,sans-serif;line-height:1.5}
  .bar{max-width:860px;margin:0 auto 14px;display:flex;justify-content:flex-end;gap:8px}
  .btn{border:1px solid #C9C1AD;background:#F7F3E9;color:#30362D;padding:8px 15px;border-radius:8px;font-weight:500;cursor:pointer;font-size:13px}
  .btn-p{background:#344936;color:#F7F3E9;border-color:#344936}
  .cert{max-width:860px;margin:0 auto;background:#F7F3E9;border:2px solid #344936;border-radius:16px;padding:36px 40px}
  .head{display:flex;justify-content:space-between;align-items:center;gap:14px;padding-bottom:18px;border-bottom:2px solid #DED8C9;flex-wrap:wrap}
  .brand{display:flex;align-items:center;gap:12px}
  .logo{width:48px;height:48px;border-radius:12px;background:#344936;display:flex;align-items:center;justify-content:center}
  .stamp{padding:7px 14px;border-radius:999px;font-weight:600;font-size:12.5px;background:${passed ? "#DCE8D0" : "#F3E6CE"};color:${passed ? "#344936" : "#8A5B19"};border:1px solid ${passed ? "#9CB585" : "#DEC089"}}
  .notice{background:#F3E6CE;border:1px solid #E3CAA0;color:#6E4915;padding:10px 14px;border-radius:8px;font-size:12.5px;margin:14px 0 20px}
  .grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-bottom:20px}
  .box{background:#FFFDF8;border:1px solid #DED8C9;border-radius:8px;padding:10px 13px}
  .lbl{font-size:11px;color:#77796F;text-transform:uppercase;letter-spacing:.04em}.val{font-size:13.5px;font-weight:600;margin-top:2px;word-break:break-all}
  h2{font-size:15px;color:#344936;border-bottom:1px solid #DED8C9;padding-bottom:5px;margin:20px 0 10px}
  .chips{display:flex;flex-wrap:wrap;gap:6px}.chip{font-size:12px;padding:3px 9px;border-radius:6px;background:#DCE8D0;color:#344936;font-weight:500}
  .sum{background:${passed ? "#DCE8D0" : "#F3E6CE"};border:1px solid ${passed ? "#B5CA9F" : "#E3CAA0"};padding:12px 14px;border-radius:8px;font-size:13px}
  table{width:100%;border-collapse:collapse;font-size:12.5px;background:#FFFDF8;border:1px solid #DED8C9}
  th,td{padding:8px 10px;border-bottom:1px solid #EAE3D2;text-align:left;vertical-align:top}th{background:#F1EBD9;color:#55594E}
  .foot{margin-top:24px;padding-top:14px;border-top:1px solid #DED8C9;font-size:11.5px;color:#77796F;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
  @media print{body{background:#fff;padding:0}.bar{display:none}.cert{border-radius:0}}
  @media(max-width:640px){.cert{padding:20px 16px}.grid{grid-template-columns:1fr}}
</style></head><body>
<div class="bar"><button class="btn btn-p" onclick="window.print()">Print / Save as PDF</button><button class="btn" onclick="window.close()">Close</button></div>
<article class="cert">
  <div class="head">
    <div class="brand">
      <div class="logo"><svg width="28" height="28" viewBox="0 0 40 40" fill="none"><path d="M20 3.5L6.5 9.2v10.1c0 8.5 5.7 15.6 13.5 17.7 7.8-2.1 13.5-9.2 13.5-17.7V9.2L20 3.5z" fill="#78945B" fill-opacity="0.28" stroke="#DCE8D0" stroke-width="2"/><path d="M26.5 13.2c-6.8.2-11.2 4.1-11.9 10.6 5.9-.5 10.2-3.9 11.9-10.6z" fill="#DCE8D0"/></svg></div>
      <div><h1 style="margin:0;font-size:21px;color:#344936;letter-spacing:.04em">VERDANT</h1><div style="font-size:12.5px;color:#686C61">Privacy Governance Platform &middot; Your Data. Your Choice. Your Control.</div></div>
    </div>
    <div class="stamp">${passed ? "&#10003; Verified Complete" : "&#9888; Review Required"}</div>
  </div>
  <h1 style="margin:20px 0 4px;font-size:23px;color:#344936">Technical Erasure Record</h1>
  <div class="notice"><strong>${esc(cert.document_type || "Technical Erasure Record (NOT a legal compliance certification)")}.</strong> ${esc(cert.disclaimer || "")}</div>
  <div class="grid">
    <div class="box"><div class="lbl">Certificate ID</div><div class="val">${esc(cert.certificate_id)}</div></div>
    <div class="box"><div class="lbl">Request Reference</div><div class="val">${esc(cert.request_ref)}</div></div>
    <div class="box"><div class="lbl">User Reference</div><div class="val">${esc(cert.user_reference)}</div></div>
    <div class="box"><div class="lbl">Executed By</div><div class="val">${esc(cert.executed_by)}</div></div>
    <div class="box"><div class="lbl">Request Date (UTC)</div><div class="val">${esc(cert.requested_at)}</div></div>
    <div class="box"><div class="lbl">Completion Date (UTC)</div><div class="val">${esc(cert.completed_at)}</div></div>
    <div class="box"><div class="lbl">Storage Locations Inspected</div><div class="val">${esc(cert.storage_locations_inspected || actions.length)} locations</div></div>
    <div class="box"><div class="lbl">Verification Fingerprint</div><div class="val">${esc(cert.identifier_verification_fingerprint)}</div></div>
  </div>
  <h2>Verification Result</h2>
  <div class="sum"><strong>${esc(ver.summary || "")}</strong><div style="font-size:12px;color:#555;margin-top:3px">Remaining modifiable PII records: ${esc(ver.remaining_modifiable_pii_records ?? 0)}</div></div>
  <h2>Data Categories Erased or Anonymised</h2>
  <div class="chips">${cats.map((c) => `<span class="chip">${esc(c.replace(/_/g, " "))}</span>`).join("") || "None"}</div>
  <h2>Storage Locations Inspected (${actions.length})</h2>
  <table><thead><tr><th>Location</th><th>Action</th><th>Records</th><th>Status</th><th>Notes</th></tr></thead><tbody>
    ${actions.map((a) => `<tr><td><strong>${esc(a.location_label)}</strong></td><td>${esc(String(a.action_type || "").replace(/_/g, " "))}</td><td>${esc(a.records_affected)}</td><td>${esc(a.status)}</td><td>${esc(a.notes)}</td></tr>`).join("")}
  </tbody></table>
  <h2>Known Limitations &amp; Retained Records</h2>
  <ul style="font-size:12.5px;color:#55594E;padding-left:18px;margin:0">${limitations.map((l) => `<li style="margin-bottom:5px"><strong>${esc(l.area)}:</strong> ${esc(l.reason)}</li>`).join("")}</ul>
  <div class="foot"><span>Generated by VERDANT Privacy Governance Platform</span><span>Operational evidence only &mdash; not legal compliance certification</span></div>
</article></body></html>`;
  const w = window.open("", "_blank");
  if (w) {
    w.document.open();
    w.document.write(html);
    w.document.close();
  } else {
    const blob = new Blob([html], { type: "text/html" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${cert.certificate_id}.html`;
    a.click();
    URL.revokeObjectURL(a.href);
  }
}

function renderErasureResultPanel(res) {
  const cert = res.certificate;
  window._lastVerdantCert = cert;
  return `
    <div class="card">
      <div class="alert ${res.verification.passed ? "alert-green" : "alert-amber"} mb-3" style="flex-wrap:wrap">
        <div>
          <strong>${res.verification.passed ? "Erasure Verified Complete" : "Erasure Completed with Remaining Items"}</strong>
          <div class="text-sm mt-1">${esc(res.verification.summary)}</div>
        </div>
        <div class="flex gap-2 flex-wrap">
          <button type="button" class="btn btn-forest btn-sm" id="er-open-cert-html">View / Print Certificate (PDF)</button>
          <button type="button" class="btn btn-soft btn-sm" id="er-dl-cert-json">Download JSON</button>
        </div>
      </div>

      <div class="kv-grid mb-3">
        <div class="kv-item"><div class="kv-key">Certificate ID</div><div class="kv-val mono">${esc(cert.certificate_id)}</div></div>
        <div class="kv-item"><div class="kv-key">Request Reference</div><div class="kv-val mono">${esc(cert.request_ref)}</div></div>
        <div class="kv-item"><div class="kv-key">User Reference</div><div class="kv-val mono">${esc(cert.user_reference)}</div></div>
        <div class="kv-item"><div class="kv-key">Document Classification</div><div class="kv-val text-xs">${esc(cert.document_type)}</div></div>
      </div>

      <h4 class="mb-2" style="font-size:14.5px">Actions Performed Across Storage Layers</h4>
      <div class="table-wrap mb-3">
        <table>
          <thead><tr><th>Location</th><th>Action</th><th>Records Modified</th><th>Status</th><th>Details</th></tr></thead>
          <tbody>
            ${res.actions.map((a) => `
              <tr>
                <td><strong>${esc(a.location_label)}</strong></td>
                <td class="text-xs">${esc(a.action_type.replace(/_/g, " "))}</td>
                <td>${a.records_affected}</td>
                <td><span class="badge ${a.status === "completed" ? "badge-green" : a.status === "retained" ? "badge-info" : "badge-red"}">${esc(a.status)}</span></td>
                <td class="text-xs muted">${esc(a.notes)}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>

      <h4 class="mb-2" style="font-size:14.5px">Transparent Limitations</h4>
      <ul class="text-sm muted" style="margin:0;padding-left:18px">
        ${res.limitations.map((l) => `<li class="mb-1"><strong>${esc(l.area)}:</strong> ${esc(l.reason)}</li>`).join("")}
      </ul>
      <p class="text-xs muted mt-3">${esc(cert.disclaimer)}</p>
    </div>
  `;
}

function renderErasureHistoryTab(container, requests) {
  const q = (state.erasureFilter.requestSearch || "").trim().toLowerCase();
  const filtered = requests.filter((r) => {
    if (!q) return true;
    return [r.request_ref, r.user_id, r.status, r.requested_by, r.certificate_id].join(" ").toLowerCase().includes(q);
  });

  container.innerHTML = `
    <div class="card">
      <div class="search-bar-row mb-3">
        <div class="search-bar-wrap" style="max-width:380px">
          <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id="er-req-search" class="search-bar-input" type="text" value="${esc(state.erasureFilter.requestSearch)}" placeholder="Search request ref, user ID, status, certificate…" autocomplete="off" />
          ${state.erasureFilter.requestSearch ? `<button id="er-req-clear" class="search-clear-btn" type="button" aria-label="Clear search">&times;</button>` : ""}
        </div>
        <span class="text-xs muted">${filtered.length} of ${requests.length} request(s)</span>
      </div>
      ${!filtered.length ? `<div class="empty-state">${requests.length ? `No erasure requests matched &ldquo;${esc(state.erasureFilter.requestSearch)}&rdquo;.` : `No erasure requests recorded yet. Use the &ldquo;Delete My Personal Data&rdquo; tab to inspect a user.`}</div>` : `
      <div class="table-wrap">
        <table>
          <thead><tr><th>Request Ref</th><th>User</th><th>Status</th><th>Requested By</th><th>Requested At</th><th>Completed</th><th>Certificate</th></tr></thead>
          <tbody>
            ${filtered.map((r) => `
              <tr>
                <td class="mono text-xs">${esc(r.request_ref)}</td>
                <td><code class="text-xs">${esc(r.user_id)}</code></td>
                <td><span class="badge ${r.status === "completed" ? "badge-green" : r.status === "failed" ? "badge-red" : "badge-amber"}">${esc(r.status)}</span></td>
                <td class="text-xs">${esc(r.requested_by)}</td>
                <td class="text-xs muted">${esc(fmtDate(r.requested_at))}</td>
                <td class="text-xs muted">${esc(fmtDate(r.completed_at))}</td>
                <td>${r.certificate_id ? `<div class="flex gap-1 flex-wrap"><a class="btn btn-forest btn-sm" target="_blank" href="/api/verdant/erasure/certificate/${esc(r.certificate_id)}?format=html">View / Print</a><a class="btn btn-soft btn-sm" href="/api/verdant/erasure/certificate/${esc(r.certificate_id)}?format=download">JSON</a></div>` : `<span class="muted text-xs">—</span>`}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`}
    </div>
  `;

  document.getElementById("er-req-search")?.addEventListener("input", (e) => {
    state.erasureFilter.requestSearch = e.target.value;
    clearTimeout(window._erReqTimer);
    window._erReqTimer = setTimeout(() => {
      renderErasureHistoryTab(container, requests);
      const inp = document.getElementById("er-req-search");
      if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
    }, 160);
  });
  document.getElementById("er-req-clear")?.addEventListener("click", () => {
    state.erasureFilter.requestSearch = "";
    renderErasureHistoryTab(container, requests);
  });
}

async function renderRetentionTab(container) {
  const data = await api("/api/verdant/retention");
  container.innerHTML = `
    <div class="alert alert-info mb-3">
      <div><strong>Scheduled Retention Management</strong> — Evaluated against reference date <code>${esc(data.reference_date)}</code>. Advance notifications are explicitly labelled as <strong>simulated</strong>.</div>
    </div>
    <div class="card mb-3">
      <div class="table-wrap">
        <table>
          <thead><tr><th>Policy</th><th>Store</th><th>Retention Window</th><th>Approaching</th><th>Past Expiry</th><th>Actions</th></tr></thead>
          <tbody>
            ${data.policies.map((p) => `
              <tr>
                <td><strong>${esc(p.name)}</strong><div class="text-xs muted mt-1">${esc(p.description)}</div></td>
                <td class="mono text-xs">${esc(p.store_location)}</td>
                <td class="text-sm">${p.retention_days} days<div class="text-xs muted">Warn ${p.warning_days_before}d prior</div></td>
                <td><span class="badge ${p.expiring_soon_count > 0 ? "badge-amber" : "badge-neutral"}">${p.expiring_soon_count}</span></td>
                <td><span class="badge ${p.expired_count > 0 ? "badge-red" : "badge-green"}">${p.expired_count}</span></td>
                <td>
                  <div class="flex gap-1 flex-wrap">
                    <button class="btn btn-outline btn-sm" data-sim-ret="${esc(p.policy_key)}">Simulate Notice</button>
                    <button class="btn btn-soft btn-sm" data-run-ret="${esc(p.policy_key)}">Run Action</button>
                  </div>
                </td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3 class="card-title mb-2">Recent Retention Actions</h3>
      ${data.recent_actions.length === 0 ? `<div class="muted text-sm">No retention actions executed yet.</div>` : `
        <div class="timeline">
          ${data.recent_actions.map((a) => `
            <div class="timeline-item">
              <div class="timeline-dot ${a.is_simulated ? "warn" : ""}"></div>
              <div>
                <div class="flex justify-between gap-2">
                  <strong class="text-sm">${esc(a.policy_name || a.policy_id)} ${a.is_simulated ? `<span class="badge badge-amber">Simulated</span>` : ""}</strong>
                  <span class="text-xs muted">${esc(fmtDate(a.executed_at))}</span>
                </div>
                <div class="text-xs muted mt-1">${esc(a.notes)} (by ${esc(a.executed_by)})</div>
              </div>
            </div>`).join("")}
        </div>`}
    </div>
  `;

  container.querySelectorAll("[data-sim-ret]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const res = await api("/api/verdant/retention/simulate-notice", { method: "POST", body: { policy_key: btn.dataset.simRet } });
        toast(`Simulated advance notice created (${res.affected_count} record(s)).`, "warn");
        renderRetentionTab(container);
      } catch (e) { toast(e.message, "error"); }
    };
  });
  container.querySelectorAll("[data-run-ret]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const res = await api("/api/verdant/retention/execute", { method: "POST", body: { policy_key: btn.dataset.runRet } });
        toast(res.notes);
        renderRetentionTab(container);
      } catch (e) { toast(e.message, "error"); }
    };
  });
}

/* ==================== 5. PRIVACY BREACHES ==================== */
async function renderBreaches(root) {
  const data = await api("/api/verdant/breaches");
  root.innerHTML = `
    <div class="flex justify-between items-center flex-wrap gap-2 mb-3">
      <div class="tabs" style="margin-bottom:0;border-bottom:none">
        <button class="tab-btn ${state.breachTab === "incidents" ? "active" : ""}" data-br-tab="incidents">Detected Incidents (${data.incidents.length})</button>
        <button class="tab-btn ${state.breachTab === "rules" ? "active" : ""}" data-br-tab="rules">Detection Rules (${data.rules.length})</button>
      </div>
      <div class="flex gap-2 flex-wrap">
        <button id="br-scan-btn" class="btn btn-primary btn-sm">Scan Access Logs Now</button>
        <button id="br-sim-btn" class="btn btn-outline btn-sm" title="Explicitly labelled demo trigger">Simulate Suspicious Export (Demo)</button>
      </div>
    </div>
    <div id="breach-body"></div>
  `;

  root.querySelectorAll("[data-br-tab]").forEach((b) => {
    b.onclick = () => { state.breachTab = b.dataset.brTab; renderBreaches(root); };
  });

  document.getElementById("br-scan-btn").onclick = async () => {
    try {
      const res = await api("/api/verdant/breaches/scan", { method: "POST" });
      toast(`Analyzed ${res.log_lines_analyzed} log lines — ${res.new_incidents_created} new incident(s) detected.`);
      renderBreaches(root);
    } catch (e) { toast(e.message, "error"); }
  };

  document.getElementById("br-sim-btn").onclick = () => {
    openModal(
      "Simulate Suspicious Bulk Export (Demo)",
      `<p class="text-sm">This clearly labelled demo action appends a <code>[simulated=1]</code> bulk export line to <code>logs/access.log</code> (representing <code>staff_9</code> exporting the <code>users</code> table) and runs the real breach detection scanner.</p>
       <p class="text-xs muted mt-2">The resulting incident will be explicitly tagged <strong>Simulated</strong> so it is never confused with real access activity.</p>`,
      [
        { label: "Cancel", cls: "btn-outline", onClick: closeModal },
        {
          label: "Run Demo Simulation",
          cls: "btn-primary",
          onClick: async () => {
            closeModal();
            try {
              const res = await api("/api/verdant/breaches/simulate-export", { method: "POST", body: { table: "users" } });
              toast(`Simulated export detected! ${res.scan_result.new_incidents_created} incident(s) created.`, "warn");
              renderBreaches(root);
            } catch (e) { toast(e.message, "error"); }
          },
        },
      ]
    );
  };

  const body = document.getElementById("breach-body");
  if (state.breachTab === "rules") {
    renderDetectionRulesTab(body, data.rules);
    return;
  }

  if (state.selectedIncident) {
    await renderIncidentDetail(body, state.selectedIncident, () => { state.selectedIncident = null; renderBreaches(root); });
    return;
  }

  const bq = (state.breachSearch || "").trim().toLowerCase();
  const bsev = state.breachSeverity || "";
  const filteredInc = data.incidents.filter((inc) => {
    if (bsev && inc.severity !== bsev) return false;
    if (!bq) return true;
    const hay = [
      inc.incident_ref,
      inc.incident_type,
      inc.title,
      inc.plain_summary,
      inc.staff_account,
      inc.severity,
      inc.status,
      ...(inc.exposed_fields || []),
    ].join(" ").toLowerCase();
    return hay.includes(bq);
  });

  if (!data.incidents.length) {
    body.innerHTML = `<div class="card empty-state">No suspicious patterns detected with the current rules. Click &ldquo;Scan Access Logs Now&rdquo; or adjust thresholds in Detection Rules.</div>`;
    return;
  }

  body.innerHTML = `
    <div class="card">
      <div class="search-bar-row mb-3">
        <div class="search-bar-wrap" style="max-width:400px">
          <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id="br-search-input" class="search-bar-input" type="text" value="${esc(state.breachSearch)}" placeholder="Search incidents (ID, staff, type, field)…" autocomplete="off" />
          ${state.breachSearch ? `<button id="br-search-clear" class="search-clear-btn" type="button" aria-label="Clear search">&times;</button>` : ""}
        </div>
        <div class="pill-group">
          <button class="pill ${bsev === "" ? "active" : ""}" data-br-sev="">All (${data.incidents.length})</button>
          ${["critical", "high", "medium", "low"].map((sev) => `<button class="pill ${bsev === sev ? "active" : ""}" data-br-sev="${sev}" style="text-transform:capitalize">${sev}</button>`).join("")}
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Incident ID</th><th>Detected</th><th>Type &amp; Summary</th><th>Staff</th><th>Affected</th><th>Severity</th><th>Status</th><th></th></tr></thead>
          <tbody>
            ${filteredInc.length === 0 ? `<tr><td colspan="8" class="empty-state">No incidents matched your filter.</td></tr>` :
              filteredInc.map((inc) => {
              const sevCls = inc.severity === "critical" || inc.severity === "high" ? "badge-red" : inc.severity === "medium" ? "badge-amber" : "badge-info";
              const stCls = inc.status === "resolved" ? "badge-green" : inc.status === "open" ? "badge-amber" : "badge-neutral";
              return `
                <tr>
                  <td class="mono text-xs">${esc(inc.incident_ref)}${inc.is_simulated ? `<div class="badge badge-neutral" style="margin-top:4px;font-size:10px">Simulated</div>` : ""}</td>
                  <td class="text-xs muted">${esc(fmtDate(inc.detected_at))}</td>
                  <td><strong>${esc(inc.incident_type)}</strong><div class="text-xs muted mt-1">${esc(inc.title)}</div></td>
                  <td class="text-xs mono">${esc(inc.staff_account || "—")}</td>
                  <td class="text-sm">${inc.affected_count} user(s)</td>
                  <td><span class="badge ${sevCls}" style="text-transform:capitalize">${esc(inc.severity)}</span></td>
                  <td><span class="badge ${stCls}" style="text-transform:capitalize">${esc(inc.status)}</span></td>
                  <td><button class="btn btn-soft btn-sm" data-open-inc="${esc(inc.incident_ref)}">Investigate</button></td>
                </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>
      <div class="text-xs muted mt-2">Showing ${filteredInc.length} of ${data.incidents.length} detected incident(s).</div>
    </div>
  `;
  document.getElementById("br-search-input")?.addEventListener("input", (e) => {
    state.breachSearch = e.target.value;
    clearTimeout(window._brSearchTimer);
    window._brSearchTimer = setTimeout(() => {
      renderBreaches(root).then(() => {
        const inp = document.getElementById("br-search-input");
        if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
      });
    }, 160);
  });
  document.getElementById("br-search-clear")?.addEventListener("click", () => {
    state.breachSearch = "";
    renderBreaches(root);
  });
  body.querySelectorAll("[data-br-sev]").forEach((p) => {
    p.onclick = () => { state.breachSeverity = p.dataset.brSev; renderBreaches(root); };
  });
  body.querySelectorAll("[data-open-inc]").forEach((btn) => {
    btn.onclick = () => { state.selectedIncident = btn.dataset.openInc; renderBreaches(root); };
  });
}

async function renderIncidentDetail(container, ref, onBack) {
  const inc = await api(`/api/verdant/breaches/${encodeURIComponent(ref)}`);
  const draft = inc.regulatory_draft || {};
  container.innerHTML = `
    <div class="flex justify-between items-center flex-wrap gap-2 mb-3">
      <button class="btn btn-outline btn-sm" id="inc-back">&larr; Back to Incidents</button>
      <div class="flex gap-2 items-center">
        <select id="inc-status-sel">
          ${["open", "investigating", "contained", "resolved", "dismissed"].map((s) => `<option value="${s}" ${inc.status === s ? "selected" : ""}>${s}</option>`).join("")}
        </select>
        <button class="btn btn-primary btn-sm" id="inc-status-save">Update Status</button>
        <button class="btn btn-soft btn-sm" id="inc-download-draft">Download Report Draft</button>
      </div>
    </div>

    <div class="card mb-3">
      <div class="flex justify-between items-start gap-2 flex-wrap">
        <div>
          <div class="flex items-center gap-2 flex-wrap">
            <code class="chip">${esc(inc.incident_ref)}</code>
            <span class="badge ${inc.severity === "critical" || inc.severity === "high" ? "badge-red" : "badge-amber"}" style="text-transform:capitalize">${esc(inc.severity)} severity</span>
            ${inc.is_simulated ? `<span class="badge badge-neutral">Simulated Demo Event</span>` : ""}
          </div>
          <h3 class="card-title mt-2">${esc(inc.title)}</h3>
          <p class="text-sm muted mt-1">${esc(inc.plain_summary)}</p>
        </div>
      </div>

      <div class="kv-grid mt-3">
        <div class="kv-item"><div class="kv-key">Staff / actor involved</div><div class="kv-val mono">${esc(inc.staff_account || "—")}</div></div>
        <div class="kv-item"><div class="kv-key">Affected users (evidence-derived)</div><div class="kv-val">${inc.affected_count} user(s)</div></div>
        <div class="kv-item"><div class="kv-key">Detected at</div><div class="kv-val">${esc(fmtDate(inc.detected_at))}</div></div>
        <div class="kv-item"><div class="kv-key">Exposed data fields</div><div class="kv-val"><div class="chip-list">${inc.exposed_fields.length ? inc.exposed_fields.map((f) => `<span class="chip">${esc(f)}</span>`).join("") : "None (blocked before export)"}</div></div></div>
      </div>
    </div>

    <div class="grid-2 mb-3">
      <div class="card">
        <h3 class="card-title mb-2">Plain-Language User Notification</h3>
        <div class="alert alert-amber">
          <div>${esc(inc.notifications_generated?.[0]?.message || `Your personal information may have been accessed without authorisation. Reference: ${inc.incident_ref}. Our team is reviewing the incident.`)}</div>
        </div>
        <p class="text-xs muted mt-2">${inc.notifications_generated.length} notification record(s) generated in the database for affected accounts.</p>
        <h4 class="mt-3 mb-1" style="font-size:13.5px">Affected User Sample</h4>
        <div class="chip-list">${inc.affected_users.slice(0, 24).map((u) => `<code class="chip">${esc(u.user_id)}</code>`).join("") || `<span class="muted text-xs">No user records exposed.</span>`}</div>
        ${inc.affected_users.length > 24 ? `<div class="text-xs muted mt-1">…and ${inc.affected_users.length - 24} more affected user(s).</div>` : ""}
      </div>

      <div class="card">
        <h3 class="card-title mb-2">Evidence From Logs</h3>
        <details class="tech-box" open>
          <summary>${inc.evidence.length} evidence line(s)</summary>
          <pre>${esc(inc.evidence.join("\n"))}</pre>
        </details>
      </div>
    </div>

    <div class="card">
      <div class="alert alert-info mb-3">
        <div><strong>${esc(draft.document_label || "Regulatory Incident Report DRAFT — Guidance Only")}</strong></div>
      </div>
      <div class="grid-2">
        <div>
          <h4 class="text-sm mb-1">Containment Steps</h4>
          <ul class="text-sm muted" style="padding-left:18px;margin:0">${(draft.containment_steps || []).map((s) => `<li class="mb-1">${esc(s)}</li>`).join("")}</ul>
        </div>
        <div>
          <h4 class="text-sm mb-1">Recommended Next Actions</h4>
          <ul class="text-sm muted" style="padding-left:18px;margin:0">${(draft.recommended_next_actions || []).map((s) => `<li class="mb-1">${esc(s)}</li>`).join("")}</ul>
        </div>
      </div>
      <p class="text-xs muted mt-3">${esc(draft.disclaimer || "")}</p>
    </div>
  `;

  document.getElementById("inc-back").onclick = onBack;
  document.getElementById("inc-status-save").onclick = async () => {
    try {
      const st = document.getElementById("inc-status-sel").value;
      await api(`/api/verdant/breaches/${encodeURIComponent(ref)}/status`, { method: "POST", body: { status: st } });
      toast(`Incident marked as ${st}.`);
      renderIncidentDetail(container, ref, onBack);
    } catch (e) { toast(e.message, "error"); }
  };
  document.getElementById("inc-download-draft").onclick = () => {
    const blob = new Blob([JSON.stringify(draft, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${inc.incident_ref}_regulatory_draft.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
}

function renderDetectionRulesTab(container, rules) {
  const rq = (state.breachRuleSearch || "").trim().toLowerCase();
  const filteredRules = rules.filter((r) => {
    if (!rq) return true;
    return [r.rule_key, r.name, r.description, r.severity].join(" ").toLowerCase().includes(rq);
  });

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Configurable Detection Rules</h3>
          <p class="card-desc">Adjust thresholds to match your organisation's normal staff activity patterns.</p>
        </div>
      </div>
      <div class="search-bar-row mb-3">
        <div class="search-bar-wrap" style="max-width:380px">
          <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id="br-rule-search" class="search-bar-input" type="text" value="${esc(state.breachRuleSearch)}" placeholder="Search detection rules (e.g. export, burst)…" autocomplete="off" />
          ${state.breachRuleSearch ? `<button id="br-rule-clear" class="search-clear-btn" type="button" aria-label="Clear search">&times;</button>` : ""}
        </div>
        <span class="text-xs muted">${filteredRules.length} of ${rules.length} rule(s)</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Rule</th><th>Threshold</th><th>Window (min)</th><th>Severity</th><th>Enabled</th><th>Save</th></tr></thead>
          <tbody>
            ${filteredRules.length === 0 ? `<tr><td colspan="6" class="empty-state">No rules matched &ldquo;${esc(state.breachRuleSearch)}&rdquo;.</td></tr>` :
              filteredRules.map((r) => `
              <tr data-rule-row="${esc(r.rule_key)}">
                <td><strong>${esc(r.name)}</strong><div class="text-xs muted mt-1">${esc(r.description)}</div></td>
                <td><input type="number" min="1" value="${r.threshold}" style="width:82px" data-fld="threshold" /></td>
                <td><input type="number" min="1" value="${r.window_minutes}" style="width:92px" data-fld="window_minutes" /></td>
                <td>
                  <select data-fld="severity">
                    ${["low", "medium", "high", "critical"].map((s) => `<option value="${s}" ${r.severity === s ? "selected" : ""}>${s}</option>`).join("")}
                  </select>
                </td>
                <td><input type="checkbox" ${r.enabled ? "checked" : ""} data-fld="enabled" /></td>
                <td><button class="btn btn-soft btn-sm" data-save-rule="${esc(r.rule_key)}">Save</button></td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById("br-rule-search")?.addEventListener("input", (e) => {
    state.breachRuleSearch = e.target.value;
    clearTimeout(window._brRuleTimer);
    window._brRuleTimer = setTimeout(() => {
      renderDetectionRulesTab(container, rules);
      const inp = document.getElementById("br-rule-search");
      if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
    }, 160);
  });
  document.getElementById("br-rule-clear")?.addEventListener("click", () => {
    state.breachRuleSearch = "";
    renderDetectionRulesTab(container, rules);
  });

  container.querySelectorAll("[data-save-rule]").forEach((btn) => {
    btn.onclick = async () => {
      const rk = btn.dataset.saveRule;
      const row = container.querySelector(`[data-rule-row="${rk}"]`);
      try {
        await api(`/api/verdant/breaches/rules/${encodeURIComponent(rk)}`, {
          method: "PUT",
          body: {
            threshold: Number(row.querySelector('[data-fld="threshold"]').value),
            window_minutes: Number(row.querySelector('[data-fld="window_minutes"]').value),
            severity: row.querySelector('[data-fld="severity"]').value,
            enabled: row.querySelector('[data-fld="enabled"]').checked,
          },
        });
        toast(`Detection rule '${rk}' updated.`);
      } catch (e) { toast(e.message, "error"); }
    };
  });
}

/* ==================== 6. AUDIT TRAIL ==================== */
async function renderAudit(root) {
  const qs = new URLSearchParams({ limit: "200" });
  if (state.auditFilter.action) qs.set("action", state.auditFilter.action);
  if (state.auditFilter.search) qs.set("search", state.auditFilter.search);
  if (state.auditFilter.user_ref) qs.set("user_ref", state.auditFilter.user_ref);

  const data = await api(`/api/verdant/audit?${qs.toString()}`);
  const v = state.auditVerify;

  root.innerHTML = `
    ${v ? `
      <div class="alert ${v.valid ? "alert-green" : "alert-danger"} mb-3">
        <div>
          <strong>${v.valid ? "Audit Hash Chain Verified" : "Tampering or Broken Chain Detected"}</strong>
          <div class="text-sm mt-1">${esc(v.summary)}</div>
          <div class="text-xs mt-1" style="opacity:0.85">Head hash: <code>${esc(shortHash(v.head_hash))}</code> &middot; ${esc(v.limitation_note)}</div>
        </div>
      </div>` : ""}

    <div class="card mb-3">
      <div class="flex flex-wrap justify-between items-center gap-2">
        <div class="flex flex-wrap gap-2 items-center">
          <input id="aud-search" type="text" value="${esc(state.auditFilter.search)}" placeholder="Search event ID, user, actor…" style="width:240px" />
          <select id="aud-action">
            <option value="">All event types</option>
            ${Object.entries(ACTION_LABELS).map(([k, lbl]) => `<option value="${k}" ${state.auditFilter.action === k ? "selected" : ""}>${esc(lbl)}</option>`).join("")}
          </select>
          <button id="aud-filter-btn" class="btn btn-outline btn-sm">Filter</button>
        </div>
        ${isPrivileged() ? `<button id="aud-verify-btn" class="btn btn-primary btn-sm">Verify Hash Chain Integrity</button>` : ""}
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Tamper-Evident Activity Timeline (${data.events.length})</h3>
          <p class="card-desc">Every event links to the previous record using a SHA-256 hash chain.</p>
        </div>
      </div>
      ${data.events.length === 0 ? `<div class="empty-state">No matching audit events found.</div>` : `
        <div class="timeline">
          ${data.events.map((ev) => {
            const dotCls = ev.action.includes("withdrawn") || ev.action.includes("blocked") || ev.action.includes("breach") ? "danger"
              : ev.action.includes("erasure_requested") || ev.action.includes("retention") ? "warn"
              : ev.action.includes("access") || ev.action.includes("login") ? "info" : "";
            return `
              <div class="timeline-item">
                <div class="timeline-dot ${dotCls}"></div>
                <div>
                  <div class="flex justify-between items-center flex-wrap gap-2">
                    <div>
                      <strong class="text-sm">${esc(ACTION_LABELS[ev.action] || ev.action)}</strong>
                      <code class="chip" style="margin-left:6px">${esc(ev.event_id)}</code>
                    </div>
                    <span class="text-xs muted">${esc(fmtDate(ev.timestamp))}</span>
                  </div>
                  <div class="text-xs muted mt-1">
                    ${ev.user_ref ? `User: <code>${esc(ev.user_ref)}</code> &middot; ` : ""}Actor: <strong>${esc(ev.actor)}</strong>${ev.purpose ? ` &middot; Purpose: ${esc(ev.purpose.replace(/_/g, " "))}` : ""}
                  </div>
                  <details class="tech-box mt-1">
                    <summary>Hash chain &amp; technical details</summary>
                    <pre>prev_hash:   ${esc(ev.prev_hash)}
record_hash: ${esc(ev.record_hash)}
details:     ${esc(JSON.stringify(ev.details || {}, null, 2))}</pre>
                  </details>
                </div>
              </div>`;
          }).join("")}
        </div>`}
    </div>
  `;

  document.getElementById("aud-filter-btn").onclick = () => {
    state.auditFilter.search = document.getElementById("aud-search").value.trim();
    state.auditFilter.action = document.getElementById("aud-action").value;
    renderAudit(root);
  };
  document.getElementById("aud-verify-btn")?.addEventListener("click", async () => {
    try {
      state.auditVerify = await api("/api/verdant/audit/verify");
      toast(state.auditVerify.valid ? "Hash chain integrity verified!" : "Hash chain integrity issue detected!", state.auditVerify.valid ? "ok" : "error");
      renderAudit(root);
    } catch (e) { toast(e.message, "error"); }
  });
}

/* ==================== 7. REPORTS ==================== */
async function renderReports(root) {
  if (!isPrivileged()) {
    const err = new Error("Privacy Officer or Admin role required.");
    err.status = 403;
    throw err;
  }

  root.innerHTML = `
    <div class="alert alert-info mb-3">
      <div><strong>Operational Guidance Notice:</strong> All reports below pull directly from the live SQLite database. They are operational guidance records — <strong>not</strong> legal compliance certifications.</div>
    </div>

    <div class="card mb-3">
      <div class="flex flex-wrap items-end gap-3">
        <label class="field">
          <span>Report type</span>
          <select id="rep-type" style="min-width:220px">
            <option value="consent_activity" ${state.reportType === "consent_activity" ? "selected" : ""}>Consent Activity Report</option>
            <option value="consent_withdrawals" ${state.reportType === "consent_withdrawals" ? "selected" : ""}>Consent Withdrawal Report</option>
            <option value="erasure_activity" ${state.reportType === "erasure_activity" ? "selected" : ""}>Erasure Activity Report</option>
            <option value="privacy_incidents" ${state.reportType === "privacy_incidents" ? "selected" : ""}>Privacy Incident Report</option>
            <option value="audit_activity" ${state.reportType === "audit_activity" ? "selected" : ""}>Audit Activity Report</option>
          </select>
        </label>
        <label class="field">
          <span>From date</span>
          <input id="rep-from" type="date" />
        </label>
        <label class="field">
          <span>To date</span>
          <input id="rep-to" type="date" />
        </label>
        <label class="field">
          <span>Status / action</span>
          <input id="rep-status" type="text" placeholder="Optional filter" style="width:150px" />
        </label>
      </div>
      <div class="flex flex-wrap gap-2 mt-3">
        <button id="rep-run-btn" class="btn btn-primary btn-sm">Generate Preview</button>
        <button id="rep-csv-btn" class="btn btn-soft btn-sm">Download CSV</button>
        <button id="rep-json-btn" class="btn btn-outline btn-sm">Download JSON</button>
      </div>
    </div>
    <div id="rep-output"></div>
  `;

  const buildQs = (extraFormat) => {
    const rt = document.getElementById("rep-type").value;
    state.reportType = rt;
    const qs = new URLSearchParams();
    const f = document.getElementById("rep-from").value;
    const t = document.getElementById("rep-to").value;
    const s = document.getElementById("rep-status").value.trim();
    if (f) qs.set("date_from", f);
    if (t) qs.set("date_to", t);
    if (s) qs.set("status", s);
    if (extraFormat) qs.set("format", extraFormat);
    return { rt, qs: qs.toString() };
  };

  const renderReportTable = () => {
    const out = document.getElementById("rep-output");
    const rep = state.reportData;
    if (!rep) return;
    const rq = (state.reportSearch || "").trim().toLowerCase();
    const filteredRows = rep.rows.filter((r) => {
      if (!rq) return true;
      return rep.columns.some((c) => String(r[c] ?? "").toLowerCase().includes(rq));
    });
    out.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${esc(rep.title)}</h3>
            <p class="card-desc">Generated ${esc(fmtDate(rep.generated_at))} &middot; ${filteredRows.length} of ${rep.row_count} record(s)</p>
          </div>
        </div>
        <div class="search-bar-row mb-3">
          <div class="search-bar-wrap" style="max-width:400px">
            <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
            <input id="rep-search-input" class="search-bar-input" type="text" value="${esc(state.reportSearch)}" placeholder="Search report rows (user ID, status, actor, ref)…" autocomplete="off" />
            ${state.reportSearch ? `<button id="rep-search-clear" class="search-clear-btn" type="button" aria-label="Clear search">&times;</button>` : ""}
          </div>
        </div>
        ${filteredRows.length === 0 ? `<div class="empty-state">${rep.rows.length ? `No rows matched &ldquo;${esc(state.reportSearch)}&rdquo;.` : `No records matched these filters.`}</div>` : `
          <div class="table-wrap">
            <table>
              <thead><tr>${rep.columns.map((c) => `<th>${esc(c.replace(/_/g, " "))}</th>`).join("")}</tr></thead>
              <tbody>
                ${filteredRows.slice(0, 100).map((r) => `<tr>${rep.columns.map((c) => `<td class="text-xs">${esc(r[c] ?? "")}</td>`).join("")}</tr>`).join("")}
              </tbody>
            </table>
          </div>`}
        <p class="text-xs muted mt-3">${esc(rep.disclaimer)}</p>
      </div>`;
    document.getElementById("rep-search-input")?.addEventListener("input", (e) => {
      state.reportSearch = e.target.value;
      clearTimeout(window._repSearchTimer);
      window._repSearchTimer = setTimeout(() => {
        renderReportTable();
        const inp = document.getElementById("rep-search-input");
        if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
      }, 150);
    });
    document.getElementById("rep-search-clear")?.addEventListener("click", () => {
      state.reportSearch = "";
      renderReportTable();
    });
  };

  const loadPreview = async () => {
    const out = document.getElementById("rep-output");
    out.innerHTML = `<div class="loading-state">Generating report…</div>`;
    try {
      const { rt, qs } = buildQs();
      const rep = await api(`/api/verdant/reports/${rt}${qs ? `?${qs}` : ""}`);
      state.reportData = rep;
      renderReportTable();
    } catch (e) {
      out.innerHTML = `<div class="alert alert-danger">${esc(e.message)}</div>`;
    }
  };

  document.getElementById("rep-run-btn").onclick = loadPreview;
  document.getElementById("rep-csv-btn").onclick = () => {
    const { rt, qs } = buildQs("csv");
    window.location.href = `/api/verdant/reports/${rt}?${qs}`;
  };
  document.getElementById("rep-json-btn").onclick = () => {
    const { rt, qs } = buildQs("download");
    window.location.href = `/api/verdant/reports/${rt}?${qs}`;
  };
  loadPreview();
}

/* ==================== 8. SETTINGS ==================== */
async function renderSettings(root) {
  const data = await api("/api/verdant/settings");
  const drawSettings = () => {
    const sq = (state.settingsSearch || "").trim().toLowerCase();
    const fSettings = data.settings.filter((s) => !sq || `${s.key} ${s.value} ${s.description || ""}`.toLowerCase().includes(sq));
    const fLimits = data.limitations.filter((l) => !sq || l.toLowerCase().includes(sq));
    const fAccounts = (data.accounts || []).filter((a) => !sq || `${a.email} ${a.role} ${a.linked_user_id || ""}`.toLowerCase().includes(sq));

    root.innerHTML = `
      <div class="card mb-3">
        <div class="search-bar-row">
          <div class="search-bar-wrap" style="max-width:440px">
            <svg class="search-bar-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
            <input id="set-search-input" class="search-bar-input" type="text" value="${esc(state.settingsSearch)}" placeholder="Search settings, limitations, or accounts…" autocomplete="off" />
            ${state.settingsSearch ? `<button id="set-search-clear" class="search-clear-btn" type="button" aria-label="Clear search">&times;</button>` : ""}
          </div>
          <span class="text-xs muted">${fSettings.length} setting(s) &middot; ${fLimits.length} limitation(s)${data.accounts?.length ? ` &middot; ${fAccounts.length} account(s)` : ""}</span>
        </div>
      </div>

      <div class="grid-2 mb-3">
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Platform Configuration</h3>
              <p class="card-desc">Persisted in SQLite <code>app_settings</code> table</p>
            </div>
          </div>
          ${fSettings.length === 0 ? `<div class="empty-state">No settings matched &ldquo;${esc(state.settingsSearch)}&rdquo;.</div>` : `
          <form id="settings-form" style="display:flex;flex-direction:column;gap:12px">
            ${fSettings.map((s) => `
              <label class="field">
                <span>${esc(s.key.replace(/_/g, " "))}</span>
                <input type="text" name="${esc(s.key)}" value="${esc(s.value)}" />
                <span class="text-xs muted" style="font-weight:400">${esc(s.description || "")}</span>
              </label>`).join("")}
            <button type="submit" class="btn btn-primary" style="align-self:flex-start">Save Settings</button>
          </form>`}
        </div>

        <div class="flex" style="flex-direction:column;gap:18px">
          <div class="card">
            <h3 class="card-title mb-2">Database &amp; MySQL Export</h3>
            <p class="text-sm muted">
              Active database engine: <strong>SQLite</strong> (<code>shop.db</code> locally; ephemeral <code>/tmp</code> runtime copy on Vercel serverless).
            </p>
            <p class="text-xs muted mt-2">
              Download a MySQL 8.0 compatible schema and data script (<code>.sql</code>) containing all core and VERDANT governance tables for MySQL Workbench, phpMyAdmin, Aiven, or Railway MySQL. Password hashes and active session tokens are excluded for security.
            </p>
            <div class="flex flex-wrap gap-2 mt-3">
              <a class="btn btn-primary btn-sm" href="/api/verdant/database/export-mysql">Download MySQL Dump (.sql)</a>
              <a class="btn btn-outline btn-sm" href="/api/verdant/database/export-mysql?data=0">Schema Only (.sql)</a>
            </div>
          </div>

          <div class="card">
            <h3 class="card-title mb-2">Security &amp; Known Limitations</h3>
            ${fLimits.length === 0 ? `<div class="muted text-sm">No limitations matched &ldquo;${esc(state.settingsSearch)}&rdquo;.</div>` : `
            <ul class="text-sm muted" style="margin:0;padding-left:18px">
              ${fLimits.map((l) => `<li class="mb-2">${esc(l)}</li>`).join("")}
            </ul>`}
          </div>

          ${data.accounts && data.accounts.length ? `
            <div class="card">
              <h3 class="card-title mb-2">Configured Accounts (Admin View)</h3>
              ${fAccounts.length === 0 ? `<div class="muted text-sm">No accounts matched &ldquo;${esc(state.settingsSearch)}&rdquo;.</div>` : `
              <div class="table-wrap">
                <table>
                  <thead><tr><th>Email</th><th>Role</th><th>Linked User</th><th>Status</th></tr></thead>
                  <tbody>
                    ${fAccounts.map((a) => `
                      <tr>
                        <td class="text-xs">${esc(a.email)}</td>
                        <td><span class="badge badge-neutral">${esc(a.role)}</span></td>
                        <td class="mono text-xs">${esc(a.linked_user_id || "—")}</td>
                        <td><span class="badge ${a.is_active ? "badge-green" : "badge-red"}">${a.is_active ? "Active" : "Disabled"}</span></td>
                      </tr>`).join("")}
                  </tbody>
                </table>
              </div>`}
            </div>` : ""}
        </div>
      </div>
    `;

    document.getElementById("set-search-input")?.addEventListener("input", (e) => {
      state.settingsSearch = e.target.value;
      clearTimeout(window._setSearchTimer);
      window._setSearchTimer = setTimeout(() => {
        drawSettings();
        const inp = document.getElementById("set-search-input");
        if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
      }, 150);
    });
    document.getElementById("set-search-clear")?.addEventListener("click", () => {
      state.settingsSearch = "";
      drawSettings();
    });

    document.getElementById("settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const updates = {};
      for (const [k, v] of fd.entries()) updates[k] = v;
      try {
        await api("/api/verdant/settings", { method: "PUT", body: { settings: updates } });
        toast("Settings saved.");
      } catch (err) { toast(err.message, "error"); }
    });
  };
  drawSettings();
}

/* ==================== BOOTSTRAP & EVENTS ==================== */
function bindGlobalEvents() {
  document.querySelectorAll(".nav-item").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      navigate(a.dataset.route);
    });
  });

  document.getElementById("menu-toggle").onclick = () => {
    document.getElementById("sidebar").classList.add("open");
    document.getElementById("sidebar-backdrop").classList.remove("hidden");
  };
  const closeDrawerNav = () => {
    document.getElementById("sidebar").classList.remove("open");
    document.getElementById("sidebar-backdrop").classList.add("hidden");
  };
  document.getElementById("sidebar-close").onclick = closeDrawerNav;
  document.getElementById("sidebar-backdrop").onclick = closeDrawerNav;

  document.getElementById("quick-user402-btn").onclick = () => navigate("users", { openUserDetail: "user_402" });
  document.getElementById("notif-btn").onclick = openNotificationsDrawer;
  document.getElementById("notif-close").onclick = () => document.getElementById("notif-drawer").classList.add("hidden");

  document.getElementById("modal-close").onclick = closeModal;
  document.getElementById("modal-root").onclick = (e) => { if (e.target.id === "modal-root") closeModal(); };

  document.getElementById("logout-btn").onclick = async () => {
    await api("/api/verdant/auth/logout", { method: "POST" }).catch(() => {});
    state.account = null;
    showLoginScreen();
  };

  document.querySelectorAll(".demo-pill").forEach((pill) => {
    pill.onclick = () => {
      document.getElementById("login-email").value = pill.dataset.email;
      document.getElementById("login-password").value = pill.dataset.pwd;
    };
  });

  document.getElementById("login-form").onsubmit = async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("login-error");
    errBox.classList.add("hidden");
    try {
      const res = await api("/api/verdant/auth/login", {
        method: "POST",
        body: {
          email: document.getElementById("login-email").value.trim(),
          password: document.getElementById("login-password").value,
        },
      });
      state.account = res.account;
      showAppShell();
      const initialRoute = (location.hash || "#/overview").replace(/^#\/?/, "") || "overview";
      navigate(ROUTE_META[initialRoute] ? initialRoute : "overview");
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    }
  };

  window.addEventListener("hashchange", () => {
    if (!state.account) return;
    const r = (location.hash || "#/overview").replace(/^#\/?/, "");
    if (ROUTE_META[r] && r !== state.route) {
      state.route = r;
      renderCurrentRoute();
    }
  });
}

async function init() {
  bindGlobalEvents();
  try {
    const me = await api("/api/verdant/auth/me");
    if (me.authenticated && me.account) {
      state.account = me.account;
      showAppShell();
      const initialRoute = (location.hash || "#/overview").replace(/^#\/?/, "") || "overview";
      navigate(ROUTE_META[initialRoute] ? initialRoute : "overview");
      return;
    }
  } catch {
    // not signed in
  }
  showLoginScreen();
}

init();
