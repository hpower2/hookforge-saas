/* HookForge Landing Page — Live Interactive Webhook Simulator */

(() => {
  let selectedProvider = "stripe";

  const providerGroup = document.getElementById("sim-provider-group");
  const fireBtn = document.getElementById("sim-fire-btn");
  const tamperCheckbox = document.getElementById("sim-tamper");
  const retryCheckbox = document.getElementById("sim-retry");
  const statusPill = document.getElementById("sim-status-pill");
  const ingestUrlEl = document.getElementById("sim-ingest-url");
  const verifyMsEl = document.getElementById("sim-verify-ms");
  const sigBanner = document.getElementById("sim-sig-banner");
  const sigText = document.getElementById("sim-sig-text");
  const sigHeader = document.getElementById("sim-sig-header");
  const waterfallEl = document.getElementById("sim-waterfall");
  const payloadEl = document.getElementById("sim-payload");

  function renderSyntaxJson(container, obj) {
    container.textContent = "";
    const raw = JSON.stringify(obj, null, 2);
    const tokenRegex = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g;
    let lastIndex = 0;
    let match;
    while ((match = tokenRegex.exec(raw)) !== null) {
      if (match.index > lastIndex) {
        container.appendChild(document.createTextNode(raw.slice(lastIndex, match.index)));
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
    if (lastIndex < raw.length) {
      container.appendChild(document.createTextNode(raw.slice(lastIndex)));
    }
  }

  function renderWaterfall(steps) {
    waterfallEl.textContent = "";
    for (const step of steps) {
      const row = document.createElement("div");
      row.className = "waterfall-row animate-slide-in";

      const left = document.createElement("div");
      left.style.display = "flex";
      left.style.alignItems = "center";
      left.style.gap = "8px";

      const pill = document.createElement("span");
      pill.className =
        step.status === "success"
          ? "pill pill-emerald"
          : step.status === "failed"
          ? "pill pill-amber"
          : "pill pill-rose";
      pill.textContent = `HTTP ${step.http_status}`;

      const detail = document.createElement("span");
      detail.style.color = "var(--text-secondary)";
      detail.textContent = `Attempt #${step.attempt} — ${step.detail}`;

      left.appendChild(pill);
      left.appendChild(detail);

      const dur = document.createElement("span");
      dur.className = "mono";
      dur.style.color = "var(--text-muted)";
      dur.textContent = `${step.duration_ms}ms`;

      row.appendChild(left);
      row.appendChild(dur);
      waterfallEl.appendChild(row);
    }
  }

  async function fireSimulation() {
    fireBtn.disabled = true;
    fireBtn.textContent = "Verifying...";
    statusPill.className = "pill pill-indigo";
    statusPill.textContent = "Ingesting";

    try {
      const resp = await fetch("/api/demo/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: selectedProvider,
          tamper: tamperCheckbox.checked,
          simulate_retry: retryCheckbox.checked,
        }),
      });
      const data = await resp.json();
      ingestUrlEl.textContent = `POST ${data.ingest_url}`;
      verifyMsEl.textContent = `${data.verify_ms}ms HMAC`;

      const isVerified = data.signature_status === "verified";
      sigBanner.className = `sig-banner ${isVerified ? "verified" : "invalid"}`;
      sigText.textContent = data.signature_detail;
      sigHeader.textContent = data.header_used || "HMAC-SHA256";

      statusPill.className = isVerified ? "pill pill-emerald" : "pill pill-rose";
      statusPill.textContent = isVerified ? "202 Verified" : "401 Invalid Sig";

      renderWaterfall(data.waterfall || []);
      renderSyntaxJson(payloadEl, data.payload || {});
    } catch (err) {
      statusPill.className = "pill pill-rose";
      statusPill.textContent = "Error";
      sigText.textContent = "Failed to reach simulator endpoint.";
    } finally {
      fireBtn.disabled = false;
      fireBtn.textContent = "Fire Webhook";
    }
  }

  providerGroup.addEventListener("click", (e) => {
    const btn = e.target.closest(".seg-btn");
    if (!btn) return;
    providerGroup.querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    selectedProvider = btn.dataset.provider || "stripe";
    fireSimulation();
  });

  fireBtn.addEventListener("click", fireSimulation);
  tamperCheckbox.addEventListener("change", fireSimulation);
  retryCheckbox.addEventListener("change", fireSimulation);

  // Sync Polar checkout URLs from server config if overridden
  fetch("/api/config")
    .then((r) => r.json())
    .then((cfg) => {
      const proBtn = document.getElementById("polar-pro-btn");
      const teamBtn = document.getElementById("polar-team-btn");
      if (proBtn && cfg.polar_pro_checkout_url) proBtn.href = cfg.polar_pro_checkout_url;
      if (teamBtn && cfg.polar_team_checkout_url) teamBtn.href = cfg.polar_team_checkout_url;
    })
    .catch(() => {});

  // Run an initial live simulation on page load
  fireSimulation();
})();
