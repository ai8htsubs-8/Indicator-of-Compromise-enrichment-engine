"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const ui = {
    form: $("analysis-form"), input: $("indicators"), count: $("input-count"), clear: $("clear-button"),
    examples: $("examples-button"), file: $("import-file"), providers: $("provider-list"),
    providerHelp: $("provider-help"), refresh: $("refresh-button"), analyze: $("analyze-button"),
    analyzeLabel: $("analyze-label"), arrow: $("analyze-arrow"), spinner: $("analyze-spinner"),
    error: $("global-error"), announcement: $("announcement"), connection: $("connection-status"),
    connectionLabel: $("connection-label"), region: $("analysis-region"), empty: $("empty-state"),
    emptyTitle: $("empty-title"), emptyCopy: $("empty-copy"), results: $("result-list"),
    subtitle: $("results-subtitle"), mode: $("mode-badge"), types: $("type-breakdown"),
    warnings: $("results-warnings"), json: $("export-json"), markdown: $("export-markdown"),
  };
  const state = { providers: [], selected: new Set(), max: 25, busy: false, refreshing: false, revision: 0, report: null, loaded: false };
  const typeNames = { ip: "IP address", domain: "Domain", url: "URL", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", hash: "File hash", unknown: "Unknown" };
  const lookupNames = { ok: "Data returned", no_data: "No data returned", not_configured: "Not checked · no API key", unsupported: "Not checked · unsupported", error: "Lookup failed" };

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function lines() { return [...new Set(ui.input.value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean))]; }
  function providerName(id) { return state.providers.find((provider) => provider.id === id)?.label || id; }
  function typeName(type) { return typeNames[type] || type || "Unknown"; }
  function announce(message) { ui.announcement.textContent = message; }
  function setError(message = "") { ui.error.textContent = message; ui.error.hidden = !message; }

  function syncControls() {
    const count = lines().length;
    ui.count.textContent = `${count} / ${state.max} unique indicators`;
    ui.count.parentElement.classList.toggle("over-limit", count > state.max);
    ui.analyze.disabled = state.busy || state.refreshing || !count || count > state.max;
    ui.clear.disabled = state.busy || !ui.input.value;
    ui.input.disabled = state.busy;
    ui.examples.disabled = state.busy;
    ui.file.disabled = state.busy;
    ui.refresh.disabled = state.busy || state.refreshing;
    ui.providers.querySelectorAll("input").forEach((input) => {
      input.disabled = state.busy || state.refreshing || !state.providers.find((provider) => provider.id === input.value)?.configured;
    });
    ui.json.disabled = !state.report || state.busy;
    ui.markdown.disabled = !state.report || state.busy;
    ui.analyze.classList.toggle("is-loading", state.busy);
    ui.analyzeLabel.textContent = state.busy ? "Analyzing indicators…" : "Analyze indicators";
    ui.arrow.hidden = state.busy;
    ui.spinner.hidden = !state.busy;
    ui.region.setAttribute("aria-busy", String(state.busy));
  }

  function invalidateResults() {
    const hadResults = Boolean(state.report);
    state.revision += 1;
    state.report = null;
    ui.results.replaceChildren();
    ui.results.hidden = true;
    ui.empty.hidden = false;
    ui.types.hidden = true;
    ui.warnings.hidden = true;
    ui.mode.hidden = true;
    ui.subtitle.textContent = "Your next investigation starts here.";
    if (hadResults) {
      ui.emptyTitle.textContent = "Ready for your next analysis.";
      ui.emptyCopy.textContent = "Your inputs have changed. Run an analysis to generate updated results and downloads.";
    }
    $("summary-total").textContent = "—";
    $("summary-types").textContent = "—";
    $("summary-responses").textContent = "—";
    $("summary-total-caption").textContent = "Awaiting analysis";
    $("summary-types-caption").textContent = "IP, domain, URL & hash";
    $("summary-responses-caption").textContent = "Intelligence returned";
    syncControls();
  }

  async function api(path, options = {}) {
    const response = await fetch(path, { cache: "no-store", ...options });
    let body;
    try { body = await response.json(); }
    catch { throw new Error("The local engine returned an unreadable response. Check the server and try again."); }
    if (!response.ok) throw new Error(body.error || `The request failed (${response.status}).`);
    return body;
  }

  function renderProviders() {
    ui.providers.replaceChildren();
    for (const provider of state.providers) {
      const row = element("label", "provider-row");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = provider.id;
      checkbox.checked = state.selected.has(provider.id);
      checkbox.disabled = !provider.configured;
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) state.selected.add(provider.id);
        else state.selected.delete(provider.id);
        setError();
        invalidateResults();
      });
      const info = element("span", "provider-info");
      info.append(element("span", "provider-name", provider.label));
      info.append(element("span", "provider-support", (provider.supported || []).map(typeName).join(" · ")));
      row.append(checkbox, info, element("span", `provider-status${provider.configured ? " ready" : ""}`, provider.configured ? "Configured" : "No API key"));
      ui.providers.append(row);
    }
    const configured = state.providers.filter((provider) => provider.configured).length;
    ui.providerHelp.replaceChildren();
    ui.providerHelp.append(document.createTextNode(configured ? `${configured} provider${configured === 1 ? " is" : "s are"} available. To connect more, add API keys to the ignored ` : "Classification works without API keys. For live enrichment, add keys to the ignored "));
    ui.providerHelp.append(element("code", "", "config.toml"));
    ui.providerHelp.append(document.createTextNode(" file, then refresh providers. Keys stay on the server."));
  }

  async function refreshProviders() {
    state.refreshing = true;
    syncControls();
    try {
      const status = await api("/api/status");
      const previous = state.providers;
      state.providers = Array.isArray(status.providers) ? status.providers : [];
      state.max = Number.isInteger(status.max_indicators) && status.max_indicators > 0 ? status.max_indicators : 25;
      state.selected = new Set(state.providers.filter((provider) => provider.configured && (!state.loaded || state.selected.has(provider.id) || !previous.find((old) => old.id === provider.id)?.configured)).map((provider) => provider.id));
      if (state.loaded && JSON.stringify(previous) !== JSON.stringify(state.providers)) invalidateResults();
      state.loaded = true;
      renderProviders();
      ui.connection.className = "connection-status connected";
      ui.connectionLabel.textContent = "Local engine connected";
      announce("Provider configuration refreshed.");
      setError();
    } catch (error) {
      ui.connection.className = "connection-status disconnected";
      ui.connectionLabel.textContent = "Local engine unavailable";
      if (!state.loaded) {
        ui.providers.replaceChildren(element("p", "muted loading-copy", "Provider configuration is unavailable."));
        ui.providerHelp.textContent = "Start the local server, then refresh providers to connect.";
      }
      setError(`Could not load providers. ${error.message}`);
    } finally {
      state.refreshing = false;
      syncControls();
    }
  }

  function renderReport(report) {
    const enrichments = Array.isArray(report.enrichments) ? report.enrichments : [];
    const types = Object.entries(report.by_type || {}).filter(([, count]) => count > 0);
    const responses = enrichments.reduce((total, item) => total + (item.lookups || []).filter((lookup) => lookup.status === "ok").length, 0);
    const attempts = enrichments.reduce((total, item) => total + (item.lookups || []).filter((lookup) => ["ok", "no_data", "error"].includes(lookup.status)).length, 0);
    $("summary-total").textContent = String(report.total ?? enrichments.length);
    $("summary-types").textContent = String(types.length);
    $("summary-responses").textContent = String(responses);
    $("summary-total-caption").textContent = "Indicators processed";
    $("summary-types-caption").textContent = types.map(([type]) => typeName(type)).join(" · ") || "No types detected";
    $("summary-responses-caption").textContent = attempts ? `Across ${attempts} provider lookup${attempts === 1 ? "" : "s"}` : "No live lookups performed";
    ui.mode.textContent = report.mode === "enrichment" ? "Enrichment" : "Classification";
    ui.mode.hidden = false;
    const timestamp = new Date(report.generated_at);
    ui.subtitle.textContent = `Completed${Number.isNaN(timestamp.getTime()) ? "" : ` at ${timestamp.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`} · Expand an indicator for details.`;
    ui.types.replaceChildren(...types.map(([type, count]) => element("span", "type-chip", `${typeName(type)} · ${count}`)));
    ui.types.hidden = !types.length;
    ui.warnings.replaceChildren(...(report.warnings || []).map((warning) => element("p", "", warning)));
    ui.warnings.hidden = !ui.warnings.childElementCount;
    ui.results.replaceChildren();

    enrichments.forEach((item) => {
      const card = element("article", "result-card");
      const heading = element("div", "result-card-header");
      heading.append(element("h3", "indicator-value", item.indicator), element("span", "ioc-type", typeName(item.ioc_type)));
      const chips = element("div", "lookup-list");
      const lookups = Array.isArray(item.lookups) ? item.lookups : [];
      if (!lookups.length) chips.append(element("span", "lookup-chip", "Not checked · classification only"));
      lookups.forEach((lookup) => {
        const status = Object.hasOwn(lookupNames, lookup.status) ? lookup.status : "unknown";
        const chip = element("span", `lookup-chip status-${status}`, `${providerName(lookup.provider)}: ${lookupNames[lookup.status] || "Not checked"}`);
        if (lookup.message) chip.title = lookup.message;
        chips.append(chip);
      });
      card.append(heading, chips);
      const findings = Array.isArray(item.findings) ? item.findings : [];
      if (lookups.length || findings.length || item.tags?.length) {
        const details = element("details", "result-details");
        details.append(element("summary", "", "View provider details"));
        const content = element("div", "details-content");
        lookups.forEach((lookup) => {
          const line = element("p", "lookup-detail");
          line.append(element("strong", "", `${providerName(lookup.provider)}: `), document.createTextNode(lookup.message || lookupNames[lookup.status] || "Not checked"));
          content.append(line);
        });
        findings.forEach((finding) => {
          const block = element("section", "finding-block");
          block.append(element("h4", "", `${providerName(finding.provider)} · response data`));
          const metadata = [];
          if (finding.reputation !== null && finding.reputation !== undefined) metadata.push(`Reputation: ${String(finding.reputation)}`);
          if (finding.score !== null && finding.score !== undefined) metadata.push(`Score: ${String(finding.score)}`);
          if (metadata.length) block.append(element("p", "finding-metadata", metadata.join(" · ")));
          block.append(element("pre", "raw-data", JSON.stringify(finding.raw ?? {}, null, 2)));
          content.append(block);
        });
        if (Array.isArray(item.tags) && item.tags.length) {
          const tags = element("div", "result-tags");
          tags.append(...item.tags.map((tag) => element("span", "result-tag", tag)));
          content.append(tags);
        }
        details.append(content);
        card.append(details);
      }
      ui.results.append(card);
    });
    ui.empty.hidden = enrichments.length > 0;
    ui.results.hidden = !enrichments.length;
    if (!enrichments.length) {
      ui.emptyTitle.textContent = "No indicators returned.";
      ui.emptyCopy.textContent = "Check your input and run the analysis again.";
    }
    announce(`Analysis complete. ${report.total ?? enrichments.length} indicators processed. ${responses} provider responses returned.`);
  }

  async function analyze(event) {
    event.preventDefault();
    if (state.busy || state.refreshing) return;
    const indicators = lines();
    if (!indicators.length) { setError("Add at least one indicator before running an analysis."); return; }
    if (indicators.length > state.max) { setError(`Analyze up to ${state.max} unique indicators at a time. Remove some lines and try again.`); return; }
    setError();
    state.busy = true;
    state.report = null;
    syncControls();
    announce("Analysis started. Waiting for the local engine.");
    try {
      const report = await api("/api/analyze", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicators, providers: [...state.selected] }),
      });
      state.report = report;
      renderReport(report);
    } catch (error) {
      invalidateResults();
      setError(`Analysis could not finish. ${error.message}`);
      announce("Analysis failed. Review the error message and try again.");
    } finally {
      state.busy = false;
      syncControls();
    }
  }

  function parseCsv(text) {
    const rows = [];
    let row = [], value = "", quoted = false, closedQuote = false;
    text = text.replace(/^\uFEFF/, "");
    for (let index = 0; index < text.length; index += 1) {
      const char = text[index];
      if (quoted) {
        if (char === '"' && text[index + 1] === '"') { value += '"'; index += 1; }
        else if (char === '"') { quoted = false; closedQuote = true; }
        else value += char;
      } else if (char === '"' && !value.trim() && !closedQuote) { quoted = true; value = ""; }
      else if (char === ",") { row.push(value.trim()); value = ""; closedQuote = false; }
      else if (char === "\n" || char === "\r") {
        if (char === "\r" && text[index + 1] === "\n") index += 1;
        row.push(value.trim());
        if (row.some(Boolean)) rows.push(row);
        row = []; value = ""; closedQuote = false;
      } else {
        if (closedQuote && char.trim()) throw new Error("The CSV contains text after a closing quote.");
        if (char === '"') throw new Error("The CSV contains an unexpected quote.");
        value += char;
      }
    }
    if (quoted) throw new Error("The CSV contains an unclosed quote.");
    row.push(value.trim());
    if (row.some(Boolean)) rows.push(row);
    if (rows[0]?.length === 1 && /^(indicator|ioc)$/i.test(rows[0][0])) rows.shift();
    if (rows.some((entry) => entry.length !== 1)) throw new Error("Use one indicator per CSV row, with an optional indicator or ioc header.");
    return rows.map((entry) => entry[0]);
  }

  function parseImport(text, name) {
    let indicators;
    if (/\.json$/i.test(name)) {
      let data;
      try { data = JSON.parse(text.replace(/^\uFEFF/, "")); }
      catch { throw new Error("The JSON file is not valid JSON."); }
      indicators = Array.isArray(data) ? data : data?.indicators;
      if (!Array.isArray(indicators) || indicators.some((indicator) => typeof indicator !== "string")) {
        throw new Error('Use a JSON array of strings, or an object with an "indicators" array of strings.');
      }
    } else if (/\.csv$/i.test(name)) indicators = parseCsv(text);
    else throw new Error("Choose a .csv or .json file.");
    indicators = [...new Set(indicators.map((indicator) => indicator.trim()).filter(Boolean))];
    if (!indicators.length) throw new Error("The file does not contain any indicators.");
    if (indicators.some((indicator) => /[\r\n]/.test(indicator))) throw new Error("Each indicator must fit on one line.");
    if (indicators.length > state.max) throw new Error(`The file has ${indicators.length} unique indicators. Import up to ${state.max} at a time.`);
    return indicators;
  }

  async function importFile() {
    const file = ui.file.files?.[0];
    if (!file || state.busy) return;
    const revision = state.revision;
    try {
      if (file.size > 1024 * 1024) throw new Error("Choose a file smaller than 1 MB.");
      const imported = parseImport(await file.text(), file.name);
      if (state.busy || revision !== state.revision) return;
      ui.input.value = imported.join("\n");
      invalidateResults();
      setError();
      announce(`Imported ${imported.length} indicators from ${file.name}.`);
    } catch (error) { setError(`Could not import the file. ${error.message}`); }
    finally { ui.file.value = ""; }
  }

  async function loadExamples() {
    const revision = state.revision;
    ui.examples.disabled = true;
    try {
      const data = await api("/api/examples");
      if (state.busy || revision !== state.revision) return;
      ui.input.value = (data.indicators || []).join("\n");
      invalidateResults();
      setError();
      announce("Example indicators loaded. Select Analyze indicators to run.");
    } catch (error) { setError(`Could not load examples. ${error.message}`); }
    finally { syncControls(); }
  }

  function download(format) {
    if (!state.report) return;
    const content = format === "json" ? JSON.stringify(state.report, null, 2) : state.report.markdown || "";
    const blob = new Blob([content], { type: format === "json" ? "application/json;charset=utf-8" : "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `ioc-analysis-${new Date().toISOString().slice(0, 10)}.${format === "json" ? "json" : "md"}`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    announce(`${format === "json" ? "JSON" : "Markdown"} report downloaded.`);
  }

  ui.input.addEventListener("input", () => { setError(); invalidateResults(); });
  ui.clear.addEventListener("click", () => { ui.input.value = ""; setError(); invalidateResults(); ui.input.focus(); });
  ui.form.addEventListener("submit", analyze);
  ui.examples.addEventListener("click", loadExamples);
  ui.refresh.addEventListener("click", refreshProviders);
  ui.file.addEventListener("change", importFile);
  ui.json.addEventListener("click", () => download("json"));
  ui.markdown.addEventListener("click", () => download("markdown"));
  syncControls();
  refreshProviders();
})();
