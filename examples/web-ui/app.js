const byId = id => document.getElementById(id);
const form = byId("scan-form");
const fields = byId("scan-fields");
const status = byId("status");
const cancel = byId("cancel");
const error = byId("error");
const empty = byId("empty");
const metrics = byId("metrics");
const progress = byId("progress");
const findings = byId("findings");
const rows = byId("rows");
const hostDetails = byId("host-details");
const hosts = byId("hosts");
const number = new Intl.NumberFormat();
const decimal = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
const states = { running: "Scanning…", completed: "Complete", cancelled: "Cancelled", failed: "Failed" };
let active = null;
let cancelling = false;
let renderedFindings = "";
let renderedHosts = "";

function showStatus(state, label = states[state]) {
    status.dataset.state = state;
    if (status.textContent !== label) status.textContent = label;
}

function showError(message = "") {
    error.textContent = message;
    error.hidden = !message;
}

async function request(path, options) {
    const wait = options?.method === "POST" ? 62000 : 7000;
    const response = await fetch(path, { ...options, signal: AbortSignal.timeout(wait) });
    if (!response.ok) {
        const type = response.headers.get("content-type") || "";
        const message = type.includes("application/json") ? (await response.json()).message : await response.text();
        throw new Error(message || `Request failed (${response.status}).`);
    }
    if (options?.method !== "DELETE") return response.json();
}

function duration(micros) {
    if (micros == null) return "—";
    if (micros < 1000) return `${number.format(micros)} µs`;
    if (micros < 1000000) return `${decimal.format(micros / 1000)} ms`;
    return `${decimal.format(micros / 1000000)} s`;
}

function bytes(value) {
    const units = ["B", "KiB", "MiB", "GiB"];
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
        value /= 1024;
        unit += 1;
    }
    return `${decimal.format(value)} ${units[unit]}`;
}

function addText(parent, tag, value) {
    const element = document.createElement(tag);
    element.textContent = value;
    parent.append(element);
    return element;
}

function detailList(parent, entries) {
    const list = document.createElement("dl");
    list.className = "detail-list";
    for (const [label, value] of entries) {
        if (value == null || value === "") continue;
        const group = document.createElement("div");
        addText(group, "dt", label);
        addText(group, "dd", typeof value === "boolean" ? (value ? "Yes" : "No") : value);
        list.append(group);
    }
    if (list.childElementCount) parent.append(list);
}

function addPortDetails(body, row, finding, timing, key, expanded, index) {
    const service = finding.service;
    const fingerprint = service?.fingerprint;
    const detail = document.createElement("tr");
    detail.className = "detail-row";
    detail.id = `port-details-${index}`;
    const button = addText(row.insertCell(), "button", "Details");
    button.type = "button";
    button.className = "detail-toggle";
    button.dataset.endpoint = key;
    button.setAttribute("aria-controls", detail.id);
    button.setAttribute("aria-label", `Details for ${finding.port}/${finding.protocol} on ${finding.address}`);
    const setExpanded = open => {
        detail.hidden = !open;
        button.setAttribute("aria-expanded", String(open));
    };
    setExpanded(expanded);
    button.addEventListener("click", () => setExpanded(detail.hidden));

    const cell = detail.insertCell();
    cell.colSpan = row.cells.length;
    detailList(cell, [
        ["State", finding.state],
        ["Probe result", finding.reason],
        ["Attempts", timing?.attempts],
        ["Service", service?.name],
        ["Identification", service?.confidence],
        ["Evidence", service?.evidence],
        ["Server header", fingerprint?.http_server],
        ["Page title", fingerprint?.http_title],
        ["Fingerprint info", fingerprint?.info],
        ["Hostname", fingerprint?.hostname],
        ["Service OS", fingerprint?.os],
        ["Device", fingerprint?.device],
        ["CPEs", fingerprint?.cpes?.join("\n")],
    ]);
    for (const [name, script] of Object.entries(fingerprint?.scripts ?? {})) {
        addText(cell, "h4", name).className = "detail-heading";
        detailList(cell, [
            ["HTTP status", script.status],
            ["Title", script.title],
            ["Redirect", script.redirect_url],
            ["Output", script.text],
            ["Error", script.error],
        ]);
    }
    body.append(row, detail);
}

function renderHosts(diagnostics = []) {
    hostDetails.hidden = diagnostics.length === 0;
    const snapshot = JSON.stringify(diagnostics);
    if (snapshot === renderedHosts) return;
    renderedHosts = snapshot;
    const expanded = new Set(Array.from(hosts.querySelectorAll("details[open]"), node => node.dataset.address));
    const body = document.createDocumentFragment();
    for (const { address, os, nmap_os_reference: reference, tcp_fingerprint: tcp, route } of diagnostics) {
        const panel = document.createElement("details");
        panel.dataset.address = address;
        panel.open = expanded.has(address);
        addText(panel, "summary", address);
        detailList(panel, [
            ["OS inference", os?.family],
            ["OS evidence", os?.evidence],
            ["Nmap reference family", reference?.family],
            ["Reference vendors", reference?.vendors?.join(", ")],
            ["Reference device types", reference?.device_types?.join(", ")],
            ["TCP sample port", tcp?.port],
            ["TCP send MSS", tcp ? `${tcp.send_mss} B` : null],
            ["TCP timestamps", tcp?.timestamps],
            ["TCP SACK", tcp?.sack],
            ["TCP window scale", tcp?.window_scale],
        ]);
        if (route) {
            addText(panel, "h4", "Route").className = "detail-heading";
            if (route.notice) addText(panel, "p", route.notice);
            if (route.hops.length) {
                const hops = document.createElement("ol");
                hops.className = "route-hops";
                for (const hop of route.hops) {
                    const rtt = hop.rtt_ms == null ? "" : ` · ${decimal.format(hop.rtt_ms)} ms`;
                    addText(hops, "li", `${hop.address ?? "No reply"}${rtt}`).value = hop.number;
                }
                panel.append(hops);
            }
        }
        body.append(panel);
    }
    hosts.replaceChildren(body);
}

function render({ report, stats, port_timings = [] }) {
    const open = report.findings.filter(finding => finding.state === "open");
    const { completed, total } = report.coverage;
    showStatus(report.status, report.status === "running" && cancelling ? "Cancelling…" : undefined);
    if (report.error?.message) showError(report.error.message);
    metrics.hidden = false;
    byId("coverage").textContent = `${number.format(completed)} / ${number.format(total)}`;
    byId("open-count").textContent = number.format(open.length);
    byId("elapsed").textContent = duration(stats?.elapsed_us ?? report.elapsed_ms * 1000);
    byId("resources").hidden = !stats;
    const phases = byId("phases");
    phases.hidden = true;
    if (stats) {
        byId("closed-count").textContent = number.format(stats.outcomes.closed);
        byId("uncertain-count").textContent = number.format(stats.outcomes.uncertain);
        byId("scan-rate").textContent = `${number.format(Math.round(stats.discovery_ports_per_second))} ports/s`;
        byId("cpu-time").textContent = duration(stats.process_cpu_us);
        byId("peak-ram").textContent = stats.process_peak_rss_bytes == null ? "—" : bytes(stats.process_peak_rss_bytes);
        byId("traffic").textContent = `${bytes(stats.probe_bytes_sent + stats.probe_bytes_received)}`;
        byId("traffic").title = `Sent ${bytes(stats.probe_bytes_sent)} · Received ${bytes(stats.probe_bytes_received)}`;
        byId("probe-rate").textContent = `${bytes(stats.probe_bytes_per_second)}/s`;
        const times = [
            ["Discovery", stats.discovery_us],
            ["Services", stats.service_us],
            ["Diagnostics", stats.diagnostics_us],
        ].filter(([, value]) => value != null);
        phases.hidden = times.length === 0;
        phases.textContent = times.map(([label, value]) => `${label} ${duration(value)}`).join(" · ");
    }
    progress.max = total || 1;
    progress.value = completed;
    findings.hidden = open.length === 0;
    empty.hidden = open.length !== 0;
    empty.textContent = report.status === "running" ? "Waiting for open ports…" : "No open ports confirmed.";
    renderHosts(report.host_diagnostics);

    const snapshot = JSON.stringify([open, port_timings]);
    if (snapshot === renderedFindings) return;
    renderedFindings = snapshot;
    const timings = new Map(port_timings.map(timing => [`${timing.protocol}/${timing.endpoint}`, timing]));
    const expanded = new Set(Array.from(rows.querySelectorAll('[aria-expanded="true"]'), node => node.dataset.endpoint));
    const body = document.createDocumentFragment();
    for (const [index, finding] of open.entries()) {
        const row = document.createElement("tr");
        const service = finding.service;
        const values = [
            `${finding.port}/${finding.protocol}`,
            finding.address,
            service?.product || service?.name || "Unidentified",
            service?.version || "—",
        ];
        for (const value of values) row.insertCell().textContent = value;
        if (service?.fingerprint?.http_server) {
            addText(row.cells[2], "small", `Server: ${service.fingerprint.http_server}`).className = "service-header";
        }
        const address = finding.address.includes(":") ? `[${finding.address}]` : finding.address;
        const key = `${finding.protocol}/${address}:${finding.port}`;
        const timing = timings.get(key);
        const cell = row.insertCell();
        cell.className = "port-timing";
        cell.textContent = duration(timing?.discovery_us);
        if (timing) {
            cell.title = `Discovery · ${timing.attempts} ${timing.attempts === 1 ? "attempt" : "attempts"}`;
            if (timing.service_us != null) {
                const serviceTime = document.createElement("small");
                serviceTime.textContent = `ID ${duration(timing.service_us)}`;
                cell.append(serviceTime);
            }
        }
        addPortDetails(body, row, finding, timing, key, expanded.has(key), index);
    }
    rows.replaceChildren(body);
}

async function watch(snapshot) {
    let failures = 0;
    render(snapshot);
    while (snapshot.report.status === "running") {
        cancel.hidden = false;
        await new Promise(resolve => setTimeout(resolve, 350));
        try {
            snapshot = await request(`/api/scans/${snapshot.id}`);
            failures = 0;
        } catch (problem) {
            if (++failures === 3) throw problem;
            showStatus("running", "Reconnecting…");
            await new Promise(resolve => setTimeout(resolve, 500));
            continue;
        }
        render(snapshot);
    }
}

form.addEventListener("submit", async event => {
    event.preventDefault();
    if (fields.disabled) return;
    const input = new FormData(form);
    const target = input.get("target").trim();
    const ports = input.get("ports").trim();
    const protocol = input.get("protocol");
    if (!target) {
        showError("Enter a target IP address or hostname.");
        byId("target").focus();
        return;
    }
    const flags = ["-A", "--version-all", "--open"];
    if (protocol !== "udp") flags.push("-sT");
    if (protocol !== "tcp") flags.push("-sU");
    if (target.includes(":")) flags.push("-6");
    if (ports) flags.push("-p", ports);
    else flags.push("-p-");
    const submission = { target, flags };
    if (input.has("ignore_cache")) submission.ignore_cache = true;

    fields.disabled = true;
    showError();
    metrics.hidden = findings.hidden = hostDetails.hidden = true;
    rows.replaceChildren();
    hosts.replaceChildren();
    renderedFindings = renderedHosts = "";
    empty.hidden = false;
    empty.textContent = "Submitting scan…";
    showStatus("running", "Starting…");
    try {
        const snapshot = await request("/api/scans", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(submission),
        });
        active = snapshot.id;
        await watch(snapshot);
    } catch (problem) {
        showStatus("failed");
        showError(problem.message);
        if (metrics.hidden) empty.hidden = true;
    } finally {
        active = null;
        cancelling = false;
        cancel.hidden = true;
        cancel.disabled = false;
        fields.disabled = false;
    }
});

cancel.addEventListener("click", async () => {
    const id = active;
    if (!id) return;
    cancelling = true;
    cancel.disabled = true;
    showStatus("running", "Cancelling…");
    try {
        await request(`/api/scans/${id}`, { method: "DELETE" });
    } catch (problem) {
        if (active !== id) return;
        cancelling = false;
        cancel.disabled = false;
        showError(problem.message);
    }
});
