/* HookForge Authenticated Workspace Console — 3-Pane Live Inspector */

(() => {
  const state = {
    user: null,
    workspace: null,
    config: {},
    endpoints: [],
    events: [],
    selectedEndpointId: null,
    selectedEventId: null,
    selectedEventDetail: null,
    activeFilter: "all",
    searchQuery: "",
    activeTab: "payload",
    eventSource: null,
    testEndpointId: null,
  };

  // DOM refs
  const authView = document.getElementById("auth-view");
  const consoleView = document.getElementById("console-view");
  const tabLogin = document.getElementById("tab-login");
  const tabRegister = document.getElementById("tab-register");
  const loginForm = document.getElementById("login-form");
  const registerForm = document.getElementById("register-form");
  const authError = document.getElementById("auth-error");

  const wsNameEl = document.getElementById("ws-name");
  const wsPlanEl = document.getElementById("ws-plan");
  const sseIndicator = document.getElementById("sse-indicator");
  const sseText = document.getElementById("sse-text");
  const kpiTotal = document.getElementById("kpi-total");
  const kpiVerified = document.getElementById("kpi-verified");
  const kpiDelivered = document.getElementById("kpi-delivered");
  const kpiDlq = document.getElementById("kpi-dlq");
  const bulkDlqBtn = document.getElementById("bulk-dlq-btn");

  const endpointsListEl = document.getElementById("endpoints-list");
  const eventsListEl = document.getElementById("events-list");
  const eventSearchEl = document.getElementById("event-search");
  const statusFiltersEl = document.getElementById("status-filters");

  const inspectorEmpty = document.getElementById("inspector-empty");
  const inspectorContent = document.getElementById("inspector-content");
  const inspEventId = document.getElementById("insp-event-id");
  const inspStatusPill = document.getElementById("insp-status-pill");
  const inspProviderPill = document.getElementById("insp-provider-pill");
  const inspEndpointName = document.getElementById("insp-endpoint-name");
  const inspSourceIp = document.getElementById("insp-source-ip");
  const inspTimestamp = document.getElementById("insp-timestamp");
  const inspSigBanner = document.getElementById("insp-sig-banner");
  const inspSigDetail = document.getElementById("insp-sig-detail");
  const inspSigStatus = document.getElementById("insp-sig-status");
  const inspDelCount = document.getElementById("insp-del-count");
  const inspPayloadCode = document.getElementById("insp-payload-code");
  const inspHeadersTbody = document.getElementById("insp-headers-tbody");
  const inspWaterfallList = document.getElementById("insp-waterfall-list");

  const epModal = document.getElementById("endpoint-modal");
  const epModalTitle = document.getElementById("ep-modal-title");
  const epModalError = document.getElementById("ep-modal-error");
  const epForm = document.getElementById("ep-form");

  const testModal = document.getElementById("test-modal");
  const testModalEpName = document.getElementById("test-modal-ep-name");
  const testTamperCheckbox = document.getElementById("test-tamper-checkbox");

  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2600);
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function formatRelativeTime(ts) {
    if (!ts) return "";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    if (diff < 5) return "just now";
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return new Date(ts * 1000).toLocaleDateString();
  }

  function statusPillClass(status) {
    switch (status) {
      case "delivered": return "pill pill-emerald";
      case "retrying": return "pill pill-amber";
      case "dlq": return "pill pill-rose";
      case "received": return "pill pill-sky";
      default: return "pill pill-neutral";
    }
  }

  function renderSyntaxJson(container, rawText) {
    container.textContent = "";
    let pretty = rawText || "";
    try {
      pretty = JSON.stringify(JSON.parse(rawText), null, 2);
    } catch {
      container.textContent = rawText || "(empty body)";
      return;
    }
    const tokenRegex = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g;
    let lastIndex = 0;
    let match;
    while ((match = tokenRegex.exec(pretty)) !== null) {
      if (match.index > lastIndex) {
        container.appendChild(document.createTextNode(pretty.slice(lastIndex, match.index)));
      }
      const token = match[0];
      const span = document.createElement("span");
      if (token.startsWith('"')) {
        span.className = token.endsWith(":") ? "json-key" : "json-str";
      } else if (token === "true" || token === "false") {
        span.className = "json-bool";
      } else if (token === "null") {
        span.className = "json-null";
      } else {
        span.className = "json-num";
      }
      span.textContent = token;
      container.appendChild(span);
      lastIndex = tokenRegex.lastIndex;
    }
    if (lastIndex < pretty.length) {
      container.appendChild(document.createTextNode(pretty.slice(lastIndex)));
    }
  }

  // ------------------------------------------------------------------
  // Auth Mode Switching
  // ------------------------------------------------------------------
  function setAuthTab(mode) {
    authError.classList.add("hidden");
    if (mode === "register") {
      tabRegister.classList.add("active");
      tabLogin.classList.remove("active");
      registerForm.classList.remove("hidden");
      loginForm.classList.add("hidden");
    } else {
      tabLogin.classList.add("active");
      tabRegister.classList.remove("active");
      loginForm.classList.remove("hidden");
      registerForm.classList.add("hidden");
    }
  }

  tabLogin.addEventListener("click", () => setAuthTab("login"));
  tabRegister.addEventListener("click", () => setAuthTab("register"));

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    authError.classList.add("hidden");
    try {
      await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          email: document.getElementById("login-email").value,
          password: document.getElementById("login-password").value,
        }),
      });
      await bootstrap();
    } catch (err) {
      authError.textContent = err.message;
      authError.classList.remove("hidden");
    }
  });

  registerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    authError.classList.add("hidden");
    try {
      await apiFetch("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("reg-name").value,
          workspace_name: document.getElementById("reg-workspace").value,
          email: document.getElementById("reg-email").value,
          password: document.getElementById("reg-password").value,
        }),
      });
      await bootstrap();
      showToast("Workspace created! Ready to ingest webhooks.");
    } catch (err) {
      authError.textContent = err.message;
      authError.classList.remove("hidden");
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    await apiFetch("/api/auth/logout", { method: "POST" }).catch(() => {});
    state.user = null;
    state.workspace = null;
    consoleView.classList.add("hidden");
    authView.classList.remove("hidden");
  });

  // ------------------------------------------------------------------
  // Rendering: Endpoints Sidebar
  // ------------------------------------------------------------------
  function renderEndpoints() {
    endpointsListEl.textContent = "";

    // "All Endpoints" item
    const allItem = document.createElement("div");
    allItem.className = `ep-item${state.selectedEndpointId === null ? " active" : ""}`;
    const allRow = document.createElement("div");
    allRow.className = "ep-name-row";
    const allTitle = document.createElement("span");
    allTitle.className = "ep-name";
    allTitle.textContent = "All Endpoints";
    const allCount = document.createElement("span");
    allCount.className = "pill pill-neutral";
    allCount.textContent = `${state.endpoints.length}`;
    allRow.appendChild(allTitle);
    allRow.appendChild(allCount);
    allItem.appendChild(allRow);
    allItem.addEventListener("click", () => {
      state.selectedEndpointId = null;
      renderEndpoints();
      loadEvents();
    });
    endpointsListEl.appendChild(allItem);

    for (const ep of state.endpoints) {
      const card = document.createElement("div");
      card.className = `ep-item${state.selectedEndpointId === ep.id ? " active" : ""}`;

      const topRow = document.createElement("div");
      topRow.className = "ep-name-row";

      const nameEl = document.createElement("span");
      nameEl.className = "ep-name";
      nameEl.textContent = ep.name;

      const provPill = document.createElement("span");
      provPill.className = "pill pill-indigo";
      provPill.textContent = ep.provider;

      topRow.appendChild(nameEl);
      topRow.appendChild(provPill);

      const urlEl = document.createElement("div");
      urlEl.className = "ep-url";
      urlEl.textContent = ep.ingest_url || `/in/${ep.source_token}`;
      urlEl.title = ep.ingest_url || "";

      const actions = document.createElement("div");
      actions.className = "ep-actions";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-sm";
      copyBtn.textContent = "Copy URL";
      copyBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        navigator.clipboard.writeText(ep.ingest_url || "").then(() => showToast("Ingest URL copied!"));
      });

      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "btn btn-emerald btn-sm";
      testBtn.textContent = "Fire Test";
      testBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        openTestModal(ep);
      });

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-ghost btn-sm";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        openEndpointModal(ep);
      });

      actions.appendChild(copyBtn);
      actions.appendChild(testBtn);
      actions.appendChild(editBtn);

      if (ep.dlq_count > 0) {
        const dlqBadge = document.createElement("span");
        dlqBadge.className = "pill pill-rose";
        dlqBadge.style.marginLeft = "auto";
        dlqBadge.textContent = `${ep.dlq_count} DLQ`;
        actions.appendChild(dlqBadge);
      }

      card.appendChild(topRow);
      card.appendChild(urlEl);
      card.appendChild(actions);

      card.addEventListener("click", () => {
        state.selectedEndpointId = ep.id;
        renderEndpoints();
        loadEvents();
      });

      endpointsListEl.appendChild(card);
    }
  }

  // ------------------------------------------------------------------
  // Rendering: Event Feed
  // ------------------------------------------------------------------
  function renderEvents(animateFirst = false) {
    eventsListEl.textContent = "";
    if (!state.events.length) {
      const empty = document.createElement("div");
      empty.style.padding = "32px 18px";
      empty.style.textAlign = "center";
      empty.style.color = "var(--text-muted)";
      empty.style.fontSize = "13px";
      empty.textContent = "No webhook events yet. Click 'Fire Test' on an endpoint to see it stream in live.";
      eventsListEl.appendChild(empty);
      return;
    }

    state.events.forEach((ev, idx) => {
      const row = document.createElement("div");
      row.className = `event-row${state.selectedEventId === ev.id ? " active" : ""}${
        animateFirst && idx === 0 ? " animate-slide-in" : ""
      }`;

      const top = document.createElement("div");
      top.className = "event-row-top";

      const left = document.createElement("div");
      left.style.display = "flex";
      left.style.alignItems = "center";
      left.style.gap = "6px";

      const stPill = document.createElement("span");
      stPill.className = statusPillClass(ev.status);
      stPill.textContent = ev.last_http_status ? `${ev.last_http_status} ${ev.status}` : ev.status;

      const sigPill = document.createElement("span");
      sigPill.className =
        ev.signature_status === "verified"
          ? "pill pill-emerald"
          : ev.signature_status === "unconfigured"
          ? "pill pill-neutral"
          : "pill pill-rose";
      sigPill.textContent = ev.signature_status === "verified" ? "HMAC OK" : ev.signature_status;

      left.appendChild(stPill);
      left.appendChild(sigPill);

      const right = document.createElement("span");
      right.className = "mono";
      right.style.fontSize = "11px";
      right.style.color = "var(--text-muted)";
      right.textContent = ev.last_duration_ms ? `${ev.last_duration_ms}ms` : formatRelativeTime(ev.created_at);

      top.appendChild(left);
      top.appendChild(right);

      const meta = document.createElement("div");
      meta.className = "event-row-meta";

      const idSpan = document.createElement("span");
      idSpan.className = "mono";
      idSpan.style.color = "var(--text-secondary)";
      idSpan.textContent = `${ev.endpoint_name || ev.endpoint_provider} · ${ev.id}`;

      const timeSpan = document.createElement("span");
      timeSpan.textContent = formatRelativeTime(ev.created_at);

      meta.appendChild(idSpan);
      meta.appendChild(timeSpan);

      row.appendChild(top);
      row.appendChild(meta);

      row.addEventListener("click", () => selectEvent(ev.id));
      eventsListEl.appendChild(row);
    });
  }

  // ------------------------------------------------------------------
  // Rendering: Event Inspector
  // ------------------------------------------------------------------
  async function selectEvent(eventId) {
    state.selectedEventId = eventId;
    renderEvents();
    try {
      const detail = await apiFetch(`/api/events/${encodeURIComponent(eventId)}`);
      state.selectedEventDetail = detail;
      renderInspector();
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderInspector() {
    const detail = state.selectedEventDetail;
    if (!detail || !detail.event) {
      inspectorEmpty.classList.remove("hidden");
      inspectorContent.classList.add("hidden");
      return;
    }
    inspectorEmpty.classList.add("hidden");
    inspectorContent.classList.remove("hidden");

    const ev = detail.event;
    const deliveries = detail.deliveries || [];

    inspEventId.textContent = ev.id;
    inspStatusPill.className = statusPillClass(ev.status);
    inspStatusPill.textContent = ev.last_http_status ? `${ev.last_http_status} ${ev.status}` : ev.status;
    inspProviderPill.textContent = ev.endpoint_provider || "webhook";
    inspEndpointName.textContent = `Endpoint: ${ev.endpoint_name || ev.endpoint_id}`;
    inspSourceIp.textContent = `IP: ${ev.source_ip || "unknown"}`;
    inspTimestamp.textContent = new Date(ev.created_at * 1000).toLocaleString();

    inspSigBanner.className = `sig-banner ${ev.signature_status || "unconfigured"}`;
    inspSigDetail.textContent = ev.signature_detail || "No signature check performed.";
    inspSigStatus.textContent = (ev.signature_status || "unconfigured").toUpperCase();

    inspDelCount.textContent = String(deliveries.length);

    // Payload tab
    renderSyntaxJson(inspPayloadCode, ev.raw_body);

    // Headers tab
    inspHeadersTbody.textContent = "";
    const headers = ev.headers || {};
    const sigKeys = new Set([
      "stripe-signature",
      "x-hub-signature-256",
      "x-shopify-hmac-sha256",
      "webhook-signature",
      "x-hookforge-signature",
      "x-signature-256",
    ]);
    for (const [k, v] of Object.entries(headers)) {
      const tr = document.createElement("tr");
      if (sigKeys.has(k.toLowerCase())) tr.className = "kv-row-sig";
      const tdKey = document.createElement("td");
      tdKey.className = "kv-key";
      tdKey.textContent = k;
      const tdVal = document.createElement("td");
      tdVal.className = "kv-val";
      tdVal.textContent = String(v);
      tr.appendChild(tdKey);
      tr.appendChild(tdVal);
      inspHeadersTbody.appendChild(tr);
    }

    // Waterfall tab
    inspWaterfallList.textContent = "";
    if (!deliveries.length) {
      const p = document.createElement("div");
      p.style.color = "var(--text-muted)";
      p.style.fontSize = "13px";
      p.textContent = ev.endpoint_target_url
        ? "Delivery pending..."
        : "Endpoint is in inspect-only mode. Add a Target URL in Endpoint settings to enable forwarding & retries.";
      inspWaterfallList.appendChild(p);
    } else {
      const maxDur = Math.max(100, ...deliveries.map((d) => d.duration_ms || 1));
      for (const d of deliveries) {
        const card = document.createElement("div");
        card.className = "delivery-card";

        const top = document.createElement("div");
        top.className = "delivery-top";

        const left = document.createElement("div");
        left.style.display = "flex";
        left.style.alignItems = "center";
        left.style.gap = "8px";

        const num = document.createElement("strong");
        num.className = "mono";
        num.textContent = `Attempt #${d.attempt_number}`;

        const pill = document.createElement("span");
        pill.className =
          d.status === "success"
            ? "pill pill-emerald"
            : d.status === "blocked"
            ? "pill pill-rose"
            : "pill pill-amber";
        pill.textContent = d.http_status ? `HTTP ${d.http_status}` : d.status.toUpperCase();

        left.appendChild(num);
        left.appendChild(pill);

        const right = document.createElement("span");
        right.className = "mono";
        right.style.fontSize = "12px";
        right.style.color = "var(--text-secondary)";
        right.textContent = `${d.duration_ms}ms · ${new Date(d.created_at * 1000).toLocaleTimeString()}`;

        top.appendChild(left);
        top.appendChild(right);

        const urlDiv = document.createElement("div");
        urlDiv.className = "mono";
        urlDiv.style.fontSize = "11.5px";
        urlDiv.style.color = "var(--text-muted)";
        urlDiv.textContent = `POST ${d.target_url}`;

        const barTrack = document.createElement("div");
        barTrack.className = "latency-bar-track";
        const barFill = document.createElement("div");
        barFill.className = "latency-bar-fill";
        barFill.style.width = `${Math.min(100, Math.max(4, Math.round(((d.duration_ms || 1) / maxDur) * 100)))}%`;
        barTrack.appendChild(barFill);

        card.appendChild(top);
        card.appendChild(urlDiv);
        card.appendChild(barTrack);

        if (d.error_message) {
          const errDiv = document.createElement("div");
          errDiv.style.color = "#fda4af";
          errDiv.style.fontSize = "12px";
          errDiv.style.marginTop = "6px";
          errDiv.textContent = d.error_message;
          card.appendChild(errDiv);
        }

        if (d.response_body) {
          const pre = document.createElement("pre");
          pre.className = "code-block";
          pre.style.marginTop = "8px";
          pre.style.maxHeight = "120px";
          pre.textContent = d.response_body;
          card.appendChild(pre);
        }

        inspWaterfallList.appendChild(card);
      }
    }
  }

  // Inspector tabs
  document.getElementById("insp-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".insp-tab");
    if (!btn) return;
    const tab = btn.dataset.tab;
    state.activeTab = tab;
    document.querySelectorAll(".insp-tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.getElementById("tab-pane-payload").classList.toggle("hidden", tab !== "payload");
    document.getElementById("tab-pane-headers").classList.toggle("hidden", tab !== "headers");
    document.getElementById("tab-pane-waterfall").classList.toggle("hidden", tab !== "waterfall");
  });

  // Inspector actions
  document.getElementById("insp-replay-btn").addEventListener("click", async () => {
    if (!state.selectedEventId) return;
    try {
      const res = await apiFetch(`/api/events/${encodeURIComponent(state.selectedEventId)}/replay`, {
        method: "POST",
        body: "{}",
      });
      if (res.skipped) {
        showToast(res.reason || "No target URL configured for this endpoint.");
      } else {
        showToast(`Replayed! Status: ${res.event.status}`);
        await Promise.all([loadStats(), loadEvents(), selectEvent(state.selectedEventId)]);
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("insp-curl-btn").addEventListener("click", () => {
    const curl = state.selectedEventDetail && state.selectedEventDetail.curl;
    if (!curl) return;
    navigator.clipboard.writeText(curl).then(() => showToast("cURL command copied!"));
  });

  document.getElementById("insp-copy-json-btn").addEventListener("click", () => {
    const body = state.selectedEventDetail && state.selectedEventDetail.event && state.selectedEventDetail.event.raw_body;
    if (!body) return;
    navigator.clipboard.writeText(body).then(() => showToast("Payload JSON copied!"));
  });

  // ------------------------------------------------------------------
  // Bulk DLQ Replay
  // ------------------------------------------------------------------
  bulkDlqBtn.addEventListener("click", async () => {
    bulkDlqBtn.disabled = true;
    try {
      const res = await apiFetch("/api/dlq/replay", {
        method: "POST",
        body: JSON.stringify({ endpoint_id: state.selectedEndpointId }),
      });
      showToast(`Replayed ${res.replayed} DLQ event(s): ${res.succeeded} succeeded, ${res.failed} failed.`);
      await Promise.all([loadStats(), loadEndpoints(), loadEvents()]);
      if (state.selectedEventId) await selectEvent(state.selectedEventId);
    } catch (err) {
      showToast(err.message);
    } finally {
      bulkDlqBtn.disabled = false;
    }
  });

  // ------------------------------------------------------------------
  // Modals: Endpoint Create/Edit & Fire Test
  // ------------------------------------------------------------------
  function openEndpointModal(ep = null) {
    epModalError.classList.add("hidden");
    document.getElementById("ep-form-id").value = ep ? ep.id : "";
    document.getElementById("ep-form-name").value = ep ? ep.name : "";
    document.getElementById("ep-form-provider").value = ep ? ep.provider : "stripe";
    document.getElementById("ep-form-secret").value = ep ? ep.signing_secret : "";
    document.getElementById("ep-form-target").value = ep ? ep.target_url : "";
    document.getElementById("ep-form-retries").value = ep ? ep.max_retries : 3;
    epModalTitle.textContent = ep ? "Edit Webhook Endpoint" : "New Webhook Endpoint";
    epModal.classList.remove("hidden");
  }

  document.getElementById("new-endpoint-btn").addEventListener("click", () => openEndpointModal(null));
  document.getElementById("ep-modal-close").addEventListener("click", () => epModal.classList.add("hidden"));
  document.getElementById("ep-modal-cancel").addEventListener("click", () => epModal.classList.add("hidden"));

  epForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    epModalError.classList.add("hidden");
    const epId = document.getElementById("ep-form-id").value;
    const payload = {
      name: document.getElementById("ep-form-name").value,
      provider: document.getElementById("ep-form-provider").value,
      target_url: document.getElementById("ep-form-target").value,
      max_retries: Number(document.getElementById("ep-form-retries").value || 3),
    };
    const secretVal = document.getElementById("ep-form-secret").value.trim();
    if (secretVal || epId) payload.signing_secret = secretVal;

    try {
      if (epId) {
        await apiFetch(`/api/endpoints/${encodeURIComponent(epId)}`, {
          method: "PATCH",
          body: JSON.stringify(payload),
        });
        showToast("Endpoint updated.");
      } else {
        await apiFetch("/api/endpoints", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        showToast("Endpoint created!");
      }
      epModal.classList.add("hidden");
      await Promise.all([loadEndpoints(), loadStats()]);
    } catch (err) {
      epModalError.textContent = err.message;
      epModalError.classList.remove("hidden");
    }
  });

  function openTestModal(ep) {
    state.testEndpointId = ep.id;
    testModalEpName.textContent = `${ep.name} (${ep.provider})`;
    testTamperCheckbox.checked = false;
    testModal.classList.remove("hidden");
  }

  document.getElementById("test-modal-close").addEventListener("click", () => testModal.classList.add("hidden"));
  document.getElementById("test-modal-cancel").addEventListener("click", () => testModal.classList.add("hidden"));
  document.getElementById("test-modal-fire").addEventListener("click", async () => {
    if (!state.testEndpointId) return;
    const btn = document.getElementById("test-modal-fire");
    btn.disabled = true;
    try {
      const res = await apiFetch(`/api/endpoints/${encodeURIComponent(state.testEndpointId)}/test`, {
        method: "POST",
        body: JSON.stringify({ tamper: testTamperCheckbox.checked }),
      });
      testModal.classList.add("hidden");
      showToast(`Test webhook ingested (${res.event.signature_status})`);
      await Promise.all([loadStats(), loadEndpoints(), loadEvents()]);
      if (res.event && res.event.id) await selectEvent(res.event.id);
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  });

  // ------------------------------------------------------------------
  // Filters & Data Loading
  // ------------------------------------------------------------------
  statusFiltersEl.addEventListener("click", (e) => {
    const btn = e.target.closest(".filter-pill");
    if (!btn) return;
    statusFiltersEl.querySelectorAll(".filter-pill").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.activeFilter = btn.dataset.filter || "all";
    loadEvents();
  });

  let searchTimer = null;
  eventSearchEl.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.searchQuery = eventSearchEl.value.trim();
      loadEvents();
    }, 220);
  });

  document.getElementById("refresh-events-btn").addEventListener("click", () => {
    loadStats();
    loadEndpoints();
    loadEvents();
  });

  async function loadStats() {
    const stats = await apiFetch("/api/stats");
    kpiTotal.textContent = String(stats.total_events);
    kpiVerified.textContent = `${stats.verified_rate}%`;
    kpiDelivered.textContent = `${stats.delivery_rate}%`;
    kpiDlq.textContent = String(stats.dlq_count);
    bulkDlqBtn.classList.toggle("hidden", stats.dlq_count === 0);
  }

  async function loadEndpoints() {
    const data = await apiFetch("/api/endpoints");
    state.endpoints = data.endpoints || [];
    renderEndpoints();
  }

  async function loadEvents() {
    const params = new URLSearchParams();
    if (state.selectedEndpointId) params.set("endpoint_id", state.selectedEndpointId);
    if (state.activeFilter === "invalid_sig") {
      params.set("signature_status", "invalid");
    } else if (state.activeFilter !== "all") {
      params.set("status", state.activeFilter);
    }
    if (state.searchQuery) params.set("q", state.searchQuery);
    const data = await apiFetch(`/api/events?${params.toString()}`);
    state.events = data.events || [];
    renderEvents();
  }

  // ------------------------------------------------------------------
  // Live SSE Stream
  // ------------------------------------------------------------------
  function connectSSE() {
    if (state.eventSource) state.eventSource.close();
    const es = new EventSource("/api/stream");
    state.eventSource = es;

    es.addEventListener("connected", () => {
      sseIndicator.className = "pill pill-emerald";
      sseText.textContent = "Live";
    });

    es.addEventListener("event", (msg) => {
      try {
        const parsed = JSON.parse(msg.data);
        if (parsed.event) {
          if (!state.selectedEndpointId || state.selectedEndpointId === parsed.event.endpoint_id) {
            state.events = [parsed.event, ...state.events.filter((e) => e.id !== parsed.event.id)].slice(0, 80);
            renderEvents(true);
          }
          loadStats();
          loadEndpoints();
        }
      } catch {}
    });

    es.addEventListener("delivery", (msg) => {
      try {
        const parsed = JSON.parse(msg.data);
        if (parsed.event) {
          const idx = state.events.findIndex((e) => e.id === parsed.event.id);
          if (idx >= 0) {
            state.events[idx] = parsed.event;
            renderEvents();
          }
          if (state.selectedEventId === parsed.event.id) {
            selectEvent(parsed.event.id);
          }
          loadStats();
          loadEndpoints();
        }
      } catch {}
    });

    es.onerror = () => {
      sseIndicator.className = "pill pill-amber";
      sseText.textContent = "Reconnecting";
    };
  }

  // ------------------------------------------------------------------
  // Bootstrap
  // ------------------------------------------------------------------
  async function bootstrap() {
    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get("mode") === "register") {
      setAuthTab("register");
    }

    try {
      const me = await apiFetch("/api/auth/me");
      state.config = me.config || {};
      const proBtn = document.getElementById("app-upgrade-pro");
      if (proBtn && state.config.polar_pro_checkout_url) {
        proBtn.href = state.config.polar_pro_checkout_url;
      }

      if (!me.authenticated) {
        consoleView.classList.add("hidden");
        authView.classList.remove("hidden");
        return;
      }

      state.user = me.user;
      state.workspace = me.workspace;
      wsNameEl.textContent = me.workspace.name;
      wsPlanEl.textContent = me.workspace.plan;

      authView.classList.add("hidden");
      consoleView.classList.remove("hidden");

      await Promise.all([loadStats(), loadEndpoints(), loadEvents()]);
      connectSSE();
    } catch (err) {
      authView.classList.remove("hidden");
      consoleView.classList.add("hidden");
    }
  }

  bootstrap();
})();
