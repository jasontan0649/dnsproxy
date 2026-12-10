(() => {
  "use strict";

  let token = "";
  let policies = [];
  let selectedPolicy = "";
  let currentDocument = "";
  let editorState = null;
  let dirty = false;
  let lastPolicyResponse = null;
  let policyCleanupPending = false;

  const byId = (id) => document.getElementById(id);
  const statusNode = byId("connection-state");
  const policyDescriptions = {
    overrides: "Map exact DNS hostnames to IPv4 addresses for A-record queries.",
    "ecs-profiles": "Create named ECS Profiles, each containing one static IPv4 or IPv6 source address.",
    "ecs-optimization-profiles": "Create optional ECS Optimized Profiles that reference an ECS Profile and apply IPv4 or IPv6 prefix lengths.",
    "domain-ecs-profiles": "Assign ECS Profiles only to domains that should send EDNS Client Subnet. Unmapped domains send no ECS.",
    "ipv6-filter": "Manage IPv4, IPv6 and CNAME rules used when filtering AAAA responses.",
    "cloudflare-candidates": "Manage your tested Cloudflare IPv4 candidates. The displayed order is retained in the file.",
    "cloudflare-domains": "Choose the exact hostnames eligible for Cloudflare preferred IPv4 substitution."
  };

  function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  }

  function button(text, className, action, title = "") {
    const element = node("button", className, text);
    element.type = "button";
    element.dataset.action = action;
    if (title) element.title = title;
    return element;
  }

  function setMessage(id, text, kind = "") {
    const target = byId(id);
    target.textContent = text;
    target.className = `message ${kind}`.trim();
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("Authorization", `Bearer ${token}`);
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    const response = await fetch(path, { ...options, headers, cache: "no-store" });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(payload.message || `HTTP ${response.status}`);
      error.status = response.status;
      throw error;
    }
    return payload;
  }

  function setConnected(connected) {
    statusNode.innerHTML = connected ? '<span class="status-dot"></span> Connected' : '<span class="status-dot"></span> Not connected';
    statusNode.className = connected ? "pill pill-ok" : "pill pill-muted";
    byId("workspace").hidden = !connected;
    byId("auth-panel").hidden = connected;
    byId("disconnect").disabled = !connected;
    byId("refresh-status").disabled = !connected;
    byId("refresh-logs").disabled = !connected;
    if (!connected) {
      policies = [];
      selectedPolicy = "";
      currentDocument = "";
      editorState = null;
      dirty = false;
      policyCleanupPending = false;
      byId("policy-nav").replaceChildren(node("p", "nav-hint", "Connect to load policy editors."));
      byId("status-grid").replaceChildren(node("div", "empty-state", "Connect to load runtime status."));
      byId("service-grid").replaceChildren();
      byId("log-output").textContent = "Connect to view recent logs.";
      byId("policy-editor").replaceChildren(node("div", "empty-state", "No policy selected."));
      updateEditorActions();
    }
  }

  function addStatusCard(grid, label, value, detail = "") {
    const card = node("article", "status-card");
    card.append(node("span", "status-label", label));
    card.append(node("strong", "status-value", value === true ? "Enabled" : value === false ? "Disabled" : String(value ?? "—")));
    if (detail) card.append(node("span", "status-detail", detail));
    grid.append(card);
  }

  async function loadStatus() {
    const data = await api("/api/v1/status");
    const grid = byId("status-grid");
    const services = byId("service-grid");
    grid.replaceChildren();
    services.replaceChildren();
    addStatusCard(grid, "Application", `${data.application.name} · ${data.application.environment}`, `Version ${data.application.version}`);
    addStatusCard(grid, "DNS UDP", data.dns.udp_address, "Inbound DNS transport");
    addStatusCard(grid, "DNS TCP", data.dns.tcp_address, "Inbound DNS transport");
    addStatusCard(grid, "DNS over TLS", data.dns.dot_enabled ? data.dns.dot_address : "Disabled", "Encrypted inbound DNS");
    addStatusCard(grid, "Upstream resolver", data.dns.upstream_url, "Outbound DNS over HTTPS");
    addStatusCard(grid, "Uptime", data.application.uptime, `Commit ${data.application.commit}`);
    addStatusCard(services, "UDP listener", data.dns.udp_address, "DNS over UDP");
    addStatusCard(services, "TCP listener", data.dns.tcp_address, "DNS over TCP");
    addStatusCard(services, "DoT listener", data.dns.dot_enabled ? "Enabled" : "Disabled", data.dns.dot_address || "No TLS listener configured");
    addStatusCard(services, "Google DoH", data.dns.upstream_url, "Configured upstream");
    addStatusCard(services, "EDNS(0)", data.policies.edns);
    addStatusCard(services, "ECS", data.policies.ecs);
    addStatusCard(services, "Domain overrides", data.policies.overrides);
    addStatusCard(services, "IPv6 filtering", data.policies.ipv6_filter);
    addStatusCard(services, "Cloudflare preferred IP", data.policies.cloudflare_preferred, data.policies.cloudflare_all_domains ? "All-domain mode" : "Allowlist mode");
  }

  async function loadLogs() {
    const data = await api("/api/v1/logs?limit=160");
    const lines = data.lines || [];
    byId("log-output").textContent = lines.length ? lines.join("\n") : "No log entries are available yet.";
  }

  function buildPolicyNavigation() {
    const nav = byId("policy-nav");
    nav.replaceChildren();
    for (const policy of policies) {
      const item = button("", "policy-nav-item", "open-policy");
      item.dataset.policy = policy.id;
      item.append(node("span", "policy-nav-icon", iconForPolicy(policy.id)));
      const copy = node("span", "policy-nav-copy");
      copy.append(node("strong", "", humanize(policy.id)), node("small", "", policy.format.toUpperCase()));
      item.append(copy);
      nav.append(item);
    }
  }

  function iconForPolicy(id) {
    return ({ overrides: "↗", "ecs-profiles": "◎", "ecs-optimization-profiles": "⌁", "domain-ecs-profiles": "⌘", "ipv6-filter": "⊘", "cloudflare-candidates": "⇄", "cloudflare-domains": "◇" })[id] || "•";
  }

  function humanize(value) {
    return value.split("-").map((part) => part ? part[0].toUpperCase() + part.slice(1) : "").join(" ");
  }

  async function loadPolicyList() {
    const data = await api("/api/v1/policies");
    policies = data.policies || [];
    buildPolicyNavigation();
    if (policies.length) await openPolicy(policies[0].id, true);
  }

  async function openPolicy(id, force = false) {
    if (dirty && !force && !window.confirm("Discard unsaved changes and open another policy?")) return;
    selectedPolicy = id;
    const info = policies.find((item) => item.id === id);
    if (!info) throw new Error("Unknown policy document.");
    const [data, referenceOptions] = await Promise.all([
      api(`/api/v1/policies/${encodeURIComponent(id)}`),
      loadECSReferenceOptions(id)
    ]);
    currentDocument = data.content;
    lastPolicyResponse = data;
    policyCleanupPending = false;
    editorState = parsePolicy(id, data.content, referenceOptions);
    dirty = policyCleanupPending;
    byId("policy-heading").textContent = humanize(id);
    byId("policy-description").textContent = policyDescriptions[id] || info.description;
    byId("editor-title").textContent = humanize(id);
    byId("editor-format").textContent = info.format.toUpperCase();
    byId("editor-help").textContent = `${info.description} Use the fields below to manage this policy. The generated ${info.format.toUpperCase()} document is validated by the server when saved.`;
    renderEditor(id, editorState, referenceOptions);
    document.querySelectorAll(".policy-nav-item").forEach((item) => item.classList.toggle("is-active", item.dataset.policy === id));
    byId("document-preview").hidden = true;
    byId("preview-policy").disabled = false;
    showView("policy");
    setMessage(
      "policy-message",
      dirty
        ? "Legacy defaults and peer-derived entries were excluded. Validate & save to remove them from this policy document."
        : "Policy loaded. No unsaved changes. Unmapped domains will not send ECS.",
      dirty ? "" : "success"
    );
    updateEditorActions();
  }

  async function loadECSReferenceOptions(policyID) {
    const documentIDs = policyID === "ecs-optimization-profiles"
      ? ["ecs-profiles"]
      : policyID === "domain-ecs-profiles"
        ? ["ecs-profiles", "ecs-optimization-profiles"]
        : [];
    const references = { ecsProfiles: [], ecsSourceProfiles: [], ecsOptimizedProfiles: [] };
    if (!documentIDs.length) return references;

    const documents = await Promise.all(documentIDs.map(async (id) => {
      const response = await api(`/api/v1/policies/${encodeURIComponent(id)}`);
      let parsed;
      try { parsed = JSON.parse(response.content); }
      catch { throw new Error(`The ${humanize(id)} document is not valid JSON; profile dropdowns cannot be loaded.`); }
      return { id, profiles: parsed.profiles || {} };
    }));

    const ecsDocument = documents.find((document) => document.id === "ecs-profiles");
    if (ecsDocument) {
      const staticNames = Object.entries(ecsDocument.profiles)
        .filter(([name, profile]) => name.toLowerCase() !== "default" && typeof profile.ecs_ip === "string" && profile.ecs_ip.trim())
        .map(([name]) => name)
        .sort((a, b) => a.localeCompare(b));
      references.ecsProfiles = staticNames;
      references.ecsSourceProfiles = staticNames;
    }

    const sourceNames = new Set(references.ecsSourceProfiles.map((name) => name.toLowerCase()));
    const optimizedDocument = documents.find((document) => document.id === "ecs-optimization-profiles");
    if (optimizedDocument) {
      references.ecsOptimizedProfiles = Object.entries(optimizedDocument.profiles)
        .filter(([name, profile]) => !["default", "balanced"].includes(name.toLowerCase()) &&
          typeof profile.ecs_profile === "string" && sourceNames.has(profile.ecs_profile.toLowerCase()))
        .map(([name]) => name)
        .sort((a, b) => a.localeCompare(b));
    }
    return references;
  }

  function parsePolicy(id, content, referenceOptions = { ecsProfiles: [], ecsSourceProfiles: [], ecsOptimizedProfiles: [] }) {
    if (id === "cloudflare-candidates") {
      return content.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
    }
    const data = JSON.parse(content);
    if (id === "overrides") return Object.entries(data.overrides || {}).map(([domain, address]) => ({ domain, address }));
    if (id === "ecs-profiles") {
      const entries = Object.entries(data.profiles || {});
      const staticEntries = entries.filter(([name, value]) => name.toLowerCase() !== "default" && typeof value.ecs_ip === "string" && value.ecs_ip.trim());
      if (staticEntries.length !== entries.length || staticEntries.some(([, value]) => value.optimization_profile)) policyCleanupPending = true;
      return staticEntries.map(([name, value]) => ({ name, ecs_ip: value.ecs_ip, source_scope: 0 }));
    }
    if (id === "ecs-optimization-profiles") {
      const entries = Object.entries(data.profiles || {});
      const staticSourceNames = new Set((referenceOptions.ecsSourceProfiles || []).map((name) => name.toLowerCase()));
      const staticEntries = entries.filter(([name, value]) =>
        !["default", "balanced"].includes(name.toLowerCase()) &&
        typeof value.ecs_profile === "string" && staticSourceNames.has(value.ecs_profile.toLowerCase())
      );
      if (staticEntries.length !== entries.length) policyCleanupPending = true;
      return staticEntries.map(([name, value]) => ({ name, ecs_profile: value.ecs_profile, ipv4_prefix: value.ipv4_prefix ?? 32, ipv6_prefix: value.ipv6_prefix ?? 128 }));
    }
    if (id === "domain-ecs-profiles") return (data.rules || []).flatMap((rule) => {
      // Legacy rules without a target type depended on peer-derived/default
      // profiles. They are no longer part of the static ECS hierarchy.
      if (!rule.profile_type) {
        policyCleanupPending = true;
        return [];
      }
      const profileName = String(rule.profile || "").toLowerCase();
      const isLegacyDefault = rule.profile_type === "ecs_profile"
        ? profileName === "default"
        : rule.profile_type === "ecs_optimized_profile" && ["default", "balanced"].includes(profileName);
      if (isLegacyDefault) {
        policyCleanupPending = true;
        return [];
      }
      return [rule];
    });
    if (id === "ipv6-filter") return {
      ipv4: (data.ipv4 || []).slice(), ipv6: (data.ipv6 || []).slice(),
      cname: (data.cname || []).map((rule) => ({ ...rule }))
    };
    if (id === "cloudflare-domains") return (data.domains || []).slice();
    throw new Error(`No graphical editor is registered for ${id}.`);
  }

  function renderEditor(id, model, referenceOptions = { ecsProfiles: [], ecsOptimizedProfiles: [] }) {
    const root = byId("policy-editor");
    root.replaceChildren();
    const collectors = [];
    if (id === "overrides") {
      collectors.push(renderTable(root, "IPv4 mappings", "A queries for these exact hostnames receive the configured IPv4 address.", [
        { key: "domain", label: "Domain", placeholder: "service.example.com" },
        { key: "address", label: "IPv4 address", placeholder: "192.0.2.10" }
      ], model, "Add mapping"));
    } else if (id === "ecs-profiles") {
      collectors.push(renderTable(root, "ECS Profiles", "Each ECS Profile contains exactly one IPv4 or IPv6 source address. Profiles are used only by explicit domain mappings.", [
        { key: "name", label: "ECS profile name", placeholder: "TM-Unifi" },
        { key: "ecs_ip", label: "ECS source IP", placeholder: "159.1.1.1" }
      ], model, "Add ECS profile"));
    } else if (id === "ecs-optimization-profiles") {
      collectors.push(renderTable(root, "ECS Optimized Profiles", "Create these only when a mapped domain needs a shorter advertised prefix. Each profile references one static ECS Profile.", [
        { key: "name", label: "Optimized profile name", placeholder: "TM-Unifi-Optimized" },
        { key: "ecs_profile", label: "ECS profile reference", type: "select", options: referenceOptions.ecsSourceProfiles, placeholder: "Select a static ECS Profile" },
        { key: "ipv4_prefix", label: "IPv4 prefix", type: "number", min: 1, max: 32, defaultValue: 32 },
        { key: "ipv6_prefix", label: "IPv6 prefix", type: "number", min: 1, max: 128, defaultValue: 128 }
      ], model, "Add optimized profile"));
    } else if (id === "domain-ecs-profiles") {
      collectors.push(renderTable(root, "Domain ECS mappings", "Only domains listed here send ECS. Unmapped domains have incoming ECS removed and no ECS is added. Use *.example.com with suffix matching for the apex and all subdomains.", [
        { key: "domain", label: "Domain or wildcard", placeholder: "*.txrjy.com" },
        { key: "match", label: "Matching", type: "select", options: ["suffix", "exact"] },
        { key: "profile_type", label: "Target type", type: "select", defaultValue: "ecs_profile", options: [
          { value: "ecs_profile", label: "ECS Profile" },
          { value: "ecs_optimized_profile", label: "ECS Optimized Profile" }
        ] },
        { key: "profile", label: "Target profile name", type: "select", placeholder: "Select a target profile", dependsOn: "profile_type", optionsForRow: (row) => row.profile_type === "ecs_optimized_profile" ? referenceOptions.ecsOptimizedProfiles : referenceOptions.ecsProfiles }
      ], model, "Add domain mapping"));
    } else if (id === "ipv6-filter") {
      collectors.push(renderList(root, "Blocked IPv4 addresses", "Enter an IPv4 address or CIDR prefix per row.", model.ipv4, "Add IPv4 rule", "192.0.2.0/24"));
      collectors.push(renderList(root, "Blocked IPv6 addresses", "Enter an IPv6 address or CIDR prefix per row.", model.ipv6, "Add IPv6 rule", "2001:db8::/48"));
      collectors.push(renderTable(root, "Blocked CNAME targets", "Exact or suffix matching is applied to canonical CNAME targets.", [
        { key: "domain", label: "CNAME target", placeholder: "blocked.example" },
        { key: "match", label: "Matching", type: "select", options: ["exact", "suffix"] }
      ], model.cname, "Add CNAME rule"));
    } else if (id === "cloudflare-candidates") {
      collectors.push(renderList(root, "Candidate IPv4 addresses", "Candidates are checked against Cloudflare's configured IPv4 ranges. The file order is preserved for administration; the current rendezvous-hash selector treats eligible candidates equally.", model, "Add candidate", "104.16.0.1", true));
    } else if (id === "cloudflare-domains") {
      collectors.push(renderList(root, "Eligible hostnames", "Exact hostname matches only. Add each subdomain separately when needed.", model, "Add domain", "www.example.com"));
    }
    editorState = { collectors };
    for (const control of root.querySelectorAll("input, select")) control.addEventListener("input", markDirty);
    for (const control of root.querySelectorAll("input, select")) control.addEventListener("change", markDirty);
  }

  function renderSection(root, title, description) {
    const section = node("section", "editor-section");
    const heading = node("div", "section-heading");
    heading.append(node("div", "section-title", title), node("p", "section-description", description));
    section.append(heading);
    root.append(section);
    return section;
  }

  function renderTable(root, title, description, columns, rows, addLabel) {
    const section = renderSection(root, title, description);
    const scroller = node("div", "table-scroll");
    const table = node("table", "policy-table");
    const thead = node("thead");
    const headingRow = node("tr");
    for (const column of columns) headingRow.append(node("th", "", column.label));
    headingRow.append(node("th", "actions-heading", "Actions"));
    thead.append(headingRow);
    const tbody = node("tbody");
    table.append(thead, tbody);
    scroller.append(table);
    section.append(scroller);

    function optionEntries(column, rowValues) {
      const configured = typeof column.optionsForRow === "function"
        ? column.optionsForRow(rowValues)
        : (column.options || []);
      return configured.map((item) => typeof item === "string"
        ? { value: item, label: item }
        : { value: String(item.value), label: String(item.label ?? item.value) });
    }

    function populateSelect(select, column, rowValues, selectedValue) {
      const entries = optionEntries(column, rowValues);
      select.replaceChildren();
      if (column.placeholder) {
        const placeholder = node("option", "", column.placeholder);
        placeholder.value = "";
        select.append(placeholder);
      }
      for (const entry of entries) {
        const option = node("option", "", entry.label);
        option.value = entry.value;
        select.append(option);
      }
      const selected = String(selectedValue ?? "");
      select.value = entries.some((entry) => entry.value === selected) ? selected : "";
    }

    function valuesForRow(tr) {
      const result = {};
      for (const input of tr.querySelectorAll("[data-field]")) {
        result[input.dataset.field] = input.type === "number" ? Number(input.value) : input.value;
      }
      return result;
    }

    function refreshDependentSelects(tr) {
      const rowValues = valuesForRow(tr);
      for (const column of columns) {
        if (typeof column.optionsForRow !== "function") continue;
        const select = tr.querySelector(`[data-field="${column.key}"]`);
        if (!select) continue;
        populateSelect(select, column, rowValues, select.value);
      }
    }

    function addRow(values = {}) {
      const tr = node("tr");
      const rowValues = { ...values };
      for (const column of columns) {
        const td = node("td");
        let input;
        if (column.type === "select") {
          input = node("select", "table-input");
          const initialOptions = optionEntries(column, rowValues);
          const initialValue = rowValues[column.key] ?? column.defaultValue ?? (column.placeholder ? "" : (initialOptions[0]?.value ?? ""));
          populateSelect(input, column, rowValues, initialValue);
          if (rowValues[column.key] === undefined) rowValues[column.key] = input.value;
        } else {
          input = node("input", "table-input");
          input.type = column.type || "text";
          if (column.placeholder) input.placeholder = column.placeholder;
          if (column.min !== undefined) input.min = String(column.min);
          if (column.max !== undefined) input.max = String(column.max);
          if (column.type === "number") input.step = "1";
          const initialValue = rowValues[column.key] === undefined
            ? (column.type === "number" ? String(column.defaultValue ?? column.min ?? 0) : "")
            : String(rowValues[column.key]);
          input.value = initialValue;
          rowValues[column.key] = column.type === "number" ? Number(initialValue) : initialValue;
        }
        input.dataset.field = column.key;
        input.setAttribute("aria-label", column.label);
        if (column.key === "source_scope") {
          input.readOnly = true;
          input.title = "ECS source scope is required to be zero.";
          input.classList.add("read-only-input");
        }
        td.append(input);
        tr.append(td);
      }
      const actions = node("td", "row-actions");
      actions.append(button("↑", "mini-button", "move-up", "Move row up"), button("↓", "mini-button", "move-down", "Move row down"), button("Remove", "mini-button danger-button", "remove-row", "Remove row"));
      tr.append(actions);
      const dependentFields = columns.filter((column) => typeof column.optionsForRow === "function");
      if (dependentFields.length) {
        const drivers = columns.filter((column) => columns.some((candidate) => candidate.optionsForRow && candidate.dependsOn === column.key));
        for (const driver of drivers) {
          const control = tr.querySelector(`[data-field="${driver.key}"]`);
          if (control) control.addEventListener("change", () => refreshDependentSelects(tr));
        }
      }
      tbody.append(tr);
    }
    rows.forEach(addRow);
    const footer = node("div", "section-footer");
    footer.append(button(`+ ${addLabel}`, "button-secondary add-row-button", "add-row"));
    const count = node("span", "row-count", `${rows.length} item${rows.length === 1 ? "" : "s"}`);
    footer.append(count);
    section.append(footer);
    return {
      type: "table",
      section,
      read: () => Array.from(tbody.rows).map((tr) => {
        const result = {};
        for (const input of tr.querySelectorAll("[data-field]")) result[input.dataset.field] = input.type === "number" ? Number(input.value) : input.value.trim();
        return result;
      }),
      addRow: () => addRow({}),
      updateCount: () => { count.textContent = `${tbody.rows.length} item${tbody.rows.length === 1 ? "" : "s"}`; }
    };
  }

  function renderList(root, title, description, values, addLabel, placeholder, ordered = false) {
    const section = renderSection(root, title, description);
    const list = node("div", ordered ? "value-list ordered-list" : "value-list");
    section.append(list);
    function addItem(value = "") {
      const row = node("div", "value-row");
      const input = node("input", "table-input");
      input.type = "text";
      input.value = value;
      input.placeholder = placeholder;
      input.dataset.value = "true";
      input.setAttribute("aria-label", title);
      row.append(input);
      const actions = node("div", "row-actions");
      if (ordered) actions.append(button("↑", "mini-button", "move-up", "Move candidate up"), button("↓", "mini-button", "move-down", "Move candidate down"));
      actions.append(button("Remove", "mini-button danger-button", "remove-row", "Remove entry"));
      row.append(actions);
      list.append(row);
    }
    values.forEach(addItem);
    const footer = node("div", "section-footer");
    footer.append(button(`+ ${addLabel}`, "button-secondary add-row-button", "add-row"), node("span", "row-count", `${values.length} item${values.length === 1 ? "" : "s"}`));
    section.append(footer);
    return {
      type: "list",
      section,
      read: () => Array.from(list.querySelectorAll("input[data-value]")).map((input) => input.value.trim()).filter(Boolean),
      addRow: () => addItem(""),
      updateCount: () => { footer.querySelector(".row-count").textContent = `${list.children.length} item${list.children.length === 1 ? "" : "s"}`; }
    };
  }

  function handleEditorAction(event) {
    const actionButton = event.target.closest("button[data-action]");
    if (!actionButton) return;
    const action = actionButton.dataset.action;
    const section = actionButton.closest(".editor-section");
    if (!section) return;
    const control = editorState.collectors.find((item) => item.section === section);
    if (!control) return;
    if (action === "add-row") {
      control.addRow();
      control.updateCount();
    } else {
      const row = actionButton.closest("tr, .value-row");
      if (!row) return;
      if (action === "remove-row") row.remove();
      if (action === "move-up" && row.previousElementSibling) row.parentElement.insertBefore(row, row.previousElementSibling);
      if (action === "move-down" && row.nextElementSibling) row.parentElement.insertBefore(row.nextElementSibling, row);
      control.updateCount();
    }
    markDirty();
  }

  function collectDocument() {
    const values = editorState.collectors.map((collector) => collector.read());
    let documentValue;
    switch (selectedPolicy) {
      case "overrides": {
        const overrides = {};
        for (const row of values[0]) {
          if (!row.domain && !row.address) continue;
          if (!row.domain || !row.address) throw new Error("Each override requires both a domain and an IPv4 address.");
          if (Object.hasOwn(overrides, row.domain.toLowerCase())) throw new Error(`Duplicate domain: ${row.domain}`);
          overrides[row.domain] = row.address;
        }
        documentValue = { overrides };
        break;
      }
      case "ecs-profiles": {
        const profiles = {};
        for (const row of values[0]) {
          if (!row.name && !row.ecs_ip) continue;
          if (!row.name) throw new Error("Each ECS Profile requires a name.");
          if (row.name.toLowerCase() === "default") throw new Error("A default ECS Profile is not supported. Assign ECS only through explicit domain mappings.");
          if (Object.hasOwn(profiles, row.name.toLowerCase())) throw new Error(`Duplicate ECS Profile: ${row.name}`);
          if (!row.ecs_ip) throw new Error(`ECS Profile ${row.name} requires one ECS source IP address.`);
          profiles[row.name] = { ecs_ip: row.ecs_ip, source_scope: 0 };
        }
        documentValue = { profiles };
        break;
      }
      case "ecs-optimization-profiles": {
        const profiles = {};
        for (const row of values[0]) {
          if (!row.name && !row.ecs_profile) continue;
          if (!row.name) throw new Error("Each ECS Optimized Profile requires a name.");
          if (["default", "balanced"].includes(row.name.toLowerCase())) throw new Error("A default ECS Optimized Profile is not supported. Create profiles only when a mapped domain needs a different prefix.");
          if (Object.hasOwn(profiles, row.name.toLowerCase())) throw new Error(`Duplicate ECS Optimized Profile: ${row.name}`);
          if (!row.ecs_profile) throw new Error(`ECS Optimized Profile ${row.name} must reference an ECS Profile.`);
          if (!Number.isInteger(row.ipv4_prefix) || row.ipv4_prefix < 1 || row.ipv4_prefix > 32) throw new Error(`IPv4 prefix for ${row.name} must be between 1 and 32.`);
          if (!Number.isInteger(row.ipv6_prefix) || row.ipv6_prefix < 1 || row.ipv6_prefix > 128) throw new Error(`IPv6 prefix for ${row.name} must be between 1 and 128.`);
          profiles[row.name] = { ecs_profile: row.ecs_profile, ipv4_prefix: row.ipv4_prefix, ipv6_prefix: row.ipv6_prefix };
        }
        documentValue = { profiles };
        break;
      }
      case "domain-ecs-profiles":
        documentValue = { rules: values[0].filter((row) => row.domain || row.profile).map((row) => ({ domain: row.domain, match: row.match, profile_type: row.profile_type, profile: row.profile })) };
        if (documentValue.rules.some((row) => !row.domain || !row.profile)) throw new Error("Each domain mapping requires a domain and a target profile.");
        if (documentValue.rules.some((row) => !["ecs_profile", "ecs_optimized_profile"].includes(row.profile_type))) throw new Error("Each domain mapping must target an ECS Profile or ECS Optimized Profile.");
        if (documentValue.rules.some((row) => row.domain.includes("*") && (row.match !== "suffix" || !row.domain.startsWith("*.")))) throw new Error("Wildcard domains must use a leading *. with suffix matching.");
        break;
      case "ipv6-filter":
        documentValue = {
          ipv4: values[0],
          ipv6: values[1],
          cname: values[2].filter((row) => row.domain).map((row) => ({ domain: row.domain, match: row.match }))
        };
        break;
      case "cloudflare-candidates":
        return values[0].join("\n") + (values[0].length ? "\n" : "");
      case "cloudflare-domains":
        documentValue = { domains: values[0] };
        break;
      default:
        throw new Error("No editor is available for this policy.");
    }
    return `${JSON.stringify(documentValue, null, 2)}\n`;
  }

  function markDirty() {
    if (!selectedPolicy || !editorState) return;
    dirty = true;
    updateEditorActions();
    setMessage("policy-message", "Unsaved changes. Validate before saving.");
  }

  function updateEditorActions() {
    byId("dirty-indicator").classList.toggle("is-dirty", dirty);
    byId("dirty-indicator").textContent = dirty ? "Unsaved changes" : "All changes saved";
    byId("save-policy").disabled = !selectedPolicy || !dirty;
    byId("discard-policy").disabled = !selectedPolicy || !dirty;
    byId("preview-policy").disabled = !selectedPolicy || !editorState;
  }

  async function savePolicy() {
    let content;
    try { content = collectDocument(); }
    catch (error) { setMessage("policy-message", error.message, "error"); return; }
    if (!window.confirm(`Validate and save ${selectedPolicy}? DNS Proxy must be restarted before this change takes effect.`)) return;
    byId("save-policy").disabled = true;
    try {
      const result = await api(`/api/v1/policies/${encodeURIComponent(selectedPolicy)}`, {
        method: "PUT", body: JSON.stringify({ content })
      });
      currentDocument = content;
      dirty = false;
      policyCleanupPending = false;
      updateEditorActions();
      byId("document-preview").hidden = true;
      setMessage("policy-message", `${result.policy} was validated and saved. Restart DNS Proxy to activate it.`, "success");
    } catch (error) {
      setMessage("policy-message", error.message, "error");
      byId("save-policy").disabled = false;
    }
  }

  function showPreview() {
    try {
      const content = collectDocument();
      byId("preview-content").textContent = content;
      byId("document-preview").hidden = false;
      byId("document-preview").open = true;
    } catch (error) {
      setMessage("policy-message", error.message, "error");
    }
  }

  async function discardChanges() {
    if (!window.confirm("Discard all unsaved changes in this editor?")) return;
    try { await openPolicy(selectedPolicy, true); }
    catch (error) { setMessage("policy-message", error.message, "error"); }
  }

  function showView(name) {
    for (const view of document.querySelectorAll(".view")) view.hidden = view.id !== `view-${name}`;
    document.querySelectorAll(".nav-item[data-view]").forEach((item) => item.classList.toggle("is-active", item.dataset.view === name));
  }

  async function connect() {
    token = byId("token").value.trim();
    if (!token) return;
    try {
      await loadStatus();
      await loadPolicyList();
      await loadLogs();
      setConnected(true);
      showView("overview");
      setMessage("auth-message", "Connected successfully. The token remains in memory only.", "success");
    } catch (error) {
      token = "";
      setConnected(false);
      setMessage("auth-message", error.message, "error");
    }
  }

  byId("auth-form").addEventListener("submit", (event) => { event.preventDefault(); connect(); });
  byId("toggle-token").addEventListener("click", () => {
    const input = byId("token");
    const reveal = input.type === "password";
    input.type = reveal ? "text" : "password";
    byId("toggle-token").textContent = reveal ? "Hide" : "Show";
    byId("toggle-token").setAttribute("aria-label", reveal ? "Hide token" : "Show token");
  });
  byId("disconnect").addEventListener("click", () => {
    token = "";
    byId("token").value = "";
    setConnected(false);
    setMessage("auth-message", "Disconnected.");
  });
  byId("refresh-status").addEventListener("click", () => loadStatus().catch((error) => setMessage("auth-message", error.message, "error")));
  document.querySelectorAll("[data-refresh-status]").forEach((item) => item.addEventListener("click", () => loadStatus().catch((error) => setMessage("auth-message", error.message, "error"))));
  byId("refresh-logs").addEventListener("click", () => loadLogs().catch((error) => setMessage("auth-message", error.message, "error")));
  byId("policy-editor").addEventListener("click", handleEditorAction);
  byId("save-policy").addEventListener("click", savePolicy);
  byId("preview-policy").addEventListener("click", showPreview);
  byId("discard-policy").addEventListener("click", discardChanges);

  document.addEventListener("click", async (event) => {
    const viewButton = event.target.closest("[data-view]");
    if (viewButton) {
      if (dirty && !window.confirm("You have unsaved changes. Leave this policy editor?")) return;
      if (viewButton.dataset.view === "logs") await loadLogs().catch((error) => setMessage("auth-message", error.message, "error"));
      if (viewButton.dataset.view === "overview" || viewButton.dataset.view === "services") await loadStatus().catch((error) => setMessage("auth-message", error.message, "error"));
      showView(viewButton.dataset.view);
      return;
    }
    const policyButton = event.target.closest("button[data-policy]");
    if (policyButton) {
      try { await openPolicy(policyButton.dataset.policy); }
      catch (error) { setMessage("policy-message", error.message, "error"); }
    }
  });

  window.addEventListener("beforeunload", (event) => {
    if (dirty) { event.preventDefault(); event.returnValue = ""; }
  });
})();
