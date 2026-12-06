(() => {
  "use strict";

  let token = "";
  let policies = [];
  let selectedPolicy = "";
  let restartRequired = false;

  const byId = (id) => document.getElementById(id);
  const statusNode = byId("connection-state");

  function message(id, text, kind = "") {
    const node = byId(id);
    node.textContent = text;
    node.className = `message ${kind}`.trim();
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("Authorization", `Bearer ${token}`);
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    const response = await fetch(path, { ...options, headers, cache: "no-store" });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = payload.message || `HTTP ${response.status}`;
      throw new Error(detail);
    }
    return payload;
  }

  function addStatusCard(grid, key, value) {
    const card = document.createElement("div");
    card.className = "status-card";
    const keyNode = document.createElement("div");
    keyNode.className = "key";
    keyNode.textContent = key;
    const valueNode = document.createElement("div");
    valueNode.className = "value";
    valueNode.textContent = value === true ? "Enabled" : value === false ? "Disabled" : String(value ?? "—");
    card.append(keyNode, valueNode);
    grid.append(card);
  }

  async function loadStatus() {
    const data = await api("/api/v1/status");
    const grid = byId("status-grid");
    grid.replaceChildren();
    addStatusCard(grid, "Application", `${data.application.name} · ${data.application.environment}`);
    addStatusCard(grid, "Version", `${data.application.version} · ${data.application.commit}`);
    addStatusCard(grid, "Uptime", data.application.uptime);
    addStatusCard(grid, "Upstream", data.dns.upstream_url);
    addStatusCard(grid, "DNS UDP", data.dns.udp_address);
    addStatusCard(grid, "DNS TCP", data.dns.tcp_address);
    addStatusCard(grid, "DNS over TLS", data.dns.dot_enabled ? data.dns.dot_address : "Disabled");
    addStatusCard(grid, "EDNS", data.policies.edns);
    addStatusCard(grid, "ECS", data.policies.ecs);
    addStatusCard(grid, "Domain overrides", data.policies.overrides);
    addStatusCard(grid, "IPv6 filtering", data.policies.ipv6_filter);
    addStatusCard(grid, "Cloudflare preferred IP", data.policies.cloudflare_preferred);
    addStatusCard(grid, "Cloudflare all-domain mode", data.policies.cloudflare_all_domains);
  }

  async function loadLogs() {
    const data = await api("/api/v1/logs?limit=120");
    const lines = data.lines || [];
    byId("log-output").textContent = lines.length ? lines.join("\n") : "No log entries are available yet.";
  }

  async function loadPolicyList() {
    const data = await api("/api/v1/policies");
    policies = data.policies || [];
    restartRequired = Boolean(data.restart_required_after_save);
    const select = byId("policy-select");
    select.replaceChildren();
    for (const policy of policies) {
      const option = document.createElement("option");
      option.value = policy.id;
      option.textContent = `${policy.id} (${policy.format})`;
      select.append(option);
    }
    select.disabled = policies.length === 0;
    byId("load-policy").disabled = policies.length === 0;
    if (policies.length) {
      selectedPolicy = policies[0].id;
      select.value = selectedPolicy;
      await loadPolicy();
    }
  }

  async function loadPolicy() {
    selectedPolicy = byId("policy-select").value;
    if (!selectedPolicy) return;
    const data = await api(`/api/v1/policies/${encodeURIComponent(selectedPolicy)}`);
    byId("policy-content").value = data.content;
    byId("policy-content").disabled = false;
    byId("save-policy").disabled = false;
    const info = policies.find((item) => item.id === selectedPolicy);
    byId("policy-description").textContent = info ? info.description : "";
    message("policy-message", `Loaded ${selectedPolicy}. Saving requires an application restart.`, "success");
  }

  function setConnected(connected) {
    statusNode.textContent = connected ? "Connected" : "Not connected";
    statusNode.className = connected ? "pill pill-ok" : "pill pill-muted";
    byId("refresh-status").disabled = !connected;
    byId("refresh-logs").disabled = !connected;
    byId("disconnect").disabled = !connected;
    byId("policy-select").disabled = !connected || policies.length === 0;
    byId("load-policy").disabled = !connected || policies.length === 0;
    if (!connected) {
      policies = [];
      selectedPolicy = "";
      byId("policy-select").replaceChildren();
      byId("policy-content").value = "";
      byId("policy-content").disabled = true;
      byId("save-policy").disabled = true;
      byId("status-grid").textContent = "Connect to load runtime status.";
      byId("log-output").textContent = "Connect to view recent logs.";
      byId("policy-description").textContent = "";
    }
  }

  byId("auth-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    token = byId("token").value.trim();
    try {
      await loadStatus();
      await loadPolicyList();
      await loadLogs();
      setConnected(true);
      message("auth-message", "Connected successfully. The token remains in memory only.", "success");
    } catch (error) {
      token = "";
      setConnected(false);
      message("auth-message", error.message, "error");
    }
  });

  byId("disconnect").addEventListener("click", () => {
    token = "";
    byId("token").value = "";
    setConnected(false);
    message("auth-message", "Disconnected.");
  });

  byId("refresh-status").addEventListener("click", async () => {
    try { await loadStatus(); message("auth-message", "Status refreshed.", "success"); }
    catch (error) { message("auth-message", error.message, "error"); }
  });

  byId("refresh-logs").addEventListener("click", async () => {
    try { await loadLogs(); }
    catch (error) { message("auth-message", error.message, "error"); }
  });

  byId("policy-select").addEventListener("change", () => loadPolicy().catch((error) => message("policy-message", error.message, "error")));
  byId("load-policy").addEventListener("click", () => loadPolicy().catch((error) => message("policy-message", error.message, "error")));

  byId("save-policy").addEventListener("click", async () => {
    if (!selectedPolicy || !restartRequired) return;
    if (!window.confirm(`Validate and save ${selectedPolicy}? DNS Proxy must be restarted before this change takes effect.`)) return;
    try {
      const result = await api(`/api/v1/policies/${encodeURIComponent(selectedPolicy)}`, {
        method: "PUT",
        body: JSON.stringify({ content: byId("policy-content").value })
      });
      message("policy-message", `${result.policy} saved and validated. Restart DNS Proxy to activate it.`, "success");
    } catch (error) {
      message("policy-message", error.message, "error");
    }
  });
})();
