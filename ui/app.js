const invoke = window.__TAURI__?.core?.invoke;
let lastAuditId = null;

const PROVIDER_META = {
  gemini:    { model: "gemini-4-hydrogen",        link: "Get a key at aistudio.google.com/app/apikey" },
  groq:      { model: "llama-3.3-70b-versatile",  link: "Get a free key at console.groq.com" },
  openai:    { model: "gpt-4o-mini",              link: "Get a key at platform.openai.com/api-keys" },
  anthropic: { model: "claude-sonnet-4-6",        link: "Get a key at console.anthropic.com" },
};

const logEl = document.getElementById("log");
const portsEl = document.getElementById("m-ports");
const riskEl = document.getElementById("m-risk");
const idEl = document.getElementById("m-id");
const runBtn = document.getElementById("run-scan");
const exportBtn = document.getElementById("export-btn");
const historyList = document.getElementById("history-list");
const sidebarProvider = document.getElementById("sidebar-provider");

const cfgProvider = document.getElementById("cfg-provider");
const cfgModel = document.getElementById("cfg-model");
const cfgKey = document.getElementById("cfg-key");
const cfgHint = document.getElementById("cfg-hint");
const cfgLink = document.getElementById("cfg-link");
const cfgStatus = document.getElementById("cfg-status");

function appendLog(msg) {
  logEl.textContent += "\n" + msg;
  logEl.scrollTop = logEl.scrollHeight;
}

function setRisk(risk) {
  const val = (risk || "READY").toUpperCase();
  riskEl.textContent = val;
  riskEl.className = "val " + val.toLowerCase();
}

function updateProviderHints(provider, setModel = false) {
  const meta = PROVIDER_META[provider] || PROVIDER_META.gemini;
  cfgHint.textContent = "Default: " + meta.model;
  cfgLink.textContent = meta.link;
  if (setModel) cfgModel.value = meta.model;
}

function switchTab(name) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + name));
  if (name === "history") loadHistory();
  if (name === "settings") loadConfig();
}

async function loadConfig() {
  if (!invoke) return updateProviderHints(cfgProvider.value, !cfgModel.value);
  try {
    const cfg = await invoke("load_config");
    cfgProvider.value = cfg.provider || "gemini";
    cfgModel.value = cfg.model || (PROVIDER_META[cfgProvider.value]?.model ?? "");
    cfgKey.value = cfg.api_key || "";
    updateProviderHints(cfgProvider.value, false);
    sidebarProvider.textContent = cfg.api_key ? cfgProvider.value.toUpperCase() + " Connected" : "Offline Ready";
  } catch (err) {
    cfgStatus.className = "save-status err";
    cfgStatus.textContent = "Load failed: " + err;
  }
}

async function saveConfig(overrideKey) {
  const provider = cfgProvider.value;
  const model = cfgModel.value.trim() || PROVIDER_META[provider].model;
  const apiKey = overrideKey !== undefined ? overrideKey : cfgKey.value.trim();
  if (!invoke) {
    cfgStatus.className = "save-status err";
    cfgStatus.textContent = "Open inside the desktop app (cargo tauri dev) to save.";
    return;
  }
  try {
    await invoke("save_config", { provider, model, apiKey });
    cfgKey.value = apiKey;
    cfgStatus.className = "save-status";
    cfgStatus.textContent = apiKey ? "Saved " + provider.toUpperCase() + " settings." : "Switched to offline mode.";
    sidebarProvider.textContent = apiKey ? provider.toUpperCase() + " Connected" : "Offline Ready";
  } catch (err) {
    cfgStatus.className = "save-status err";
    cfgStatus.textContent = "Save failed: " + err;
  }
}

async function loadHistory() {
  if (!invoke) {
    historyList.innerHTML = '<div class="empty">Preview mode: open inside the desktop app to view saved checks.</div>';
    return;
  }
  try {
    const items = await invoke("list_audits", { limit: 30 });
    if (!items.length) {
      historyList.innerHTML = '<div class="empty">No checks saved yet.</div>';
      return;
    }
    historyList.innerHTML = "";
    items.forEach((row) => {
      const rClass = (row.risk || "low").toLowerCase();
      const el = document.createElement("div");
      el.className = "audit-item";
      el.innerHTML = `
        <div class="audit-meta">
          <div class="audit-title">
            <span>#${row.id} ${row.target}</span>
            <span class="badge ${rClass}">${row.risk}</span>
          </div>
          <div class="muted">${row.created_at} | ${row.ports_count} service(s)</div>
        </div>
        <button class="btn" data-export="${row.id}">Save Report</button>
      `;
      el.querySelector("button").onclick = () => exportAudit(row.id);
      historyList.appendChild(el);
    });
  } catch (err) {
    historyList.innerHTML = '<div class="empty">Failed to load checks: ' + err + "</div>";
  }
}

async function exportAudit(auditId) {
  if (!invoke) return appendLog("[preview] Open inside the desktop app to save reports.");
  try {
    const res = await invoke("export_audit", { auditId });
    appendLog(`[+] Saved report #${res.audit_id} to ${res.file_path}`);
  } catch (err) {
    appendLog("[!] Save failed: " + err);
  }
}

async function triggerScan() {
  const target = document.getElementById("target").value.trim();
  if (!target) return appendLog("[!] Enter a local device IP (e.g. 127.0.0.1).");
  if (!invoke) return appendLog("[preview] Open inside the desktop app (cargo tauri dev) to run checks.");

  runBtn.disabled = true;
  appendLog(`\n[*] Checking ${target}...`);
  try {
    const out = await invoke("run_scan_and_triage", { target });
    lastAuditId = out.id ?? null;
    portsEl.textContent = out.ports_count ?? 0;
    idEl.textContent = lastAuditId ? `#${lastAuditId}` : "--";
    setRisk(out.risk);
    appendLog(out.report);
  } catch (err) {
    appendLog("[!] Error: " + err);
  } finally {
    runBtn.disabled = false;
  }
}

document.querySelectorAll(".nav-btn").forEach((btn) => btn.onclick = () => switchTab(btn.dataset.tab));
document.getElementById("go-check").onclick = () => switchTab("recon");
document.getElementById("go-settings").onclick = () => switchTab("settings");
document.getElementById("clear-log").onclick = () => { logEl.textContent = "Cleared."; };
document.getElementById("refresh-history").onclick = loadHistory;
document.getElementById("preset-localhost").onclick = () => { document.getElementById("target").value = "127.0.0.1"; };
document.getElementById("target").addEventListener("keydown", (e) => { if (e.key === "Enter") triggerScan(); });
runBtn.onclick = triggerScan;
exportBtn.onclick = () => lastAuditId ? exportAudit(lastAuditId) : appendLog("[!] Run a check first to save a report.");

cfgProvider.onchange = () => updateProviderHints(cfgProvider.value, true);
document.getElementById("toggle-key").onclick = (e) => {
  const isPwd = cfgKey.type === "password";
  cfgKey.type = isPwd ? "text" : "password";
  e.target.textContent = isPwd ? "Hide" : "Show";
};
document.getElementById("save-cfg").onclick = () => saveConfig();
document.getElementById("clear-cfg").onclick = () => saveConfig("");

loadConfig();(async function initIdsStatus() {
  const invoke = window.__TAURI__?.core?.invoke;
  if (!invoke) return;
  try {
    const status = await invoke("get_ids_status");
    console.log("IDS contract status:", status);
    const el = document.getElementById("ids-status");
    if (el) {
      el.textContent = status.ready
        ? `IDS Ready (${status.feature_count}f / ${status.class_count}c, Bot >= ${status.bot_threshold ?? "n/a"})`
        : `IDS Degraded: ${status.error ?? "not loaded"}`;
    }
  } catch (err) {
    console.error("get_ids_status failed:", err);
  }
})();

async function runFixtureTriage(fixture) {
  const invoke = window.__TAURI__?.core?.invoke;
  const out = document.getElementById("ids-triage-output");
  if (!invoke || !out) return;

  const res = await invoke("score_flow", {
    req: {
      flow_id: `demo-${fixture}`,
      fixture,
      features: { "Flow Duration": 1200, "BadKey": Number.NaN }
    }
  });

  const badge = res.needs_triage_review ? "REVIEW REQUIRED" : "AUTO-TRIAGED";
  out.textContent =
    `[${badge}] ${res.flow_id} [${res.mode}] -> ${res.predicted_label} ` +
    `(P(Bot)=${res.bot_probability.toFixed(2)} vs ${res.bot_threshold.toFixed(2)}, ` +
    `aligned=${res.aligned_feature_count}, imputed=${res.non_finite_imputed})`;
}

document.querySelectorAll("#ids-triage-card [data-fixture]").forEach((btn) => {
  btn.addEventListener("click", () => runFixtureTriage(btn.dataset.fixture));
});