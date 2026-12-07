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
const number = new Intl.NumberFormat();
const decimal = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
const states = { running: "Scanning…", completed: "Complete", cancelled: "Cancelled", failed: "Failed" };
let active = null;
let cancelling = false;
let renderedFindings = "";

function showStatus(state, label = states[state]) {
    status.dataset.state = state;
    if (status.textContent !== label) status.textContent = label;
}

function showError(message = "") {
    error.textContent = message;
    error.hidden = !message;
}

async function request(path, options) {
    const response = await fetch(path, { ...options, signal: AbortSignal.timeout(7000) });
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

    const snapshot = JSON.stringify([open, port_timings]);
    if (snapshot === renderedFindings) return;
    renderedFindings = snapshot;
    const timings = new Map(port_timings.map(timing => [`${timing.protocol}/${timing.endpoint}`, timing]));
    const body = document.createDocumentFragment();
    for (const finding of open) {
        const row = document.createElement("tr");
        const service = finding.service;
        const values = [
            `${finding.port}/${finding.protocol}`,
            finding.address,
            service?.product || service?.name || "—",
            service?.version || "—",
        ];
        for (const value of values) row.insertCell().textContent = value;
        const address = finding.address.includes(":") ? `[${finding.address}]` : finding.address;
        const timing = timings.get(`${finding.protocol}/${address}:${finding.port}`);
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
        body.append(row);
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
    const flags = ["-sV", "--open"];
    if (protocol !== "udp") flags.push("-sT");
    if (protocol !== "tcp") flags.push("-sU");
    if (target.includes(":")) flags.push("-6");
    if (ports) flags.push("-p", ports);

    fields.disabled = true;
    showError();
    metrics.hidden = findings.hidden = true;
    empty.hidden = false;
    empty.textContent = "Submitting scan…";
    showStatus("running", "Starting…");
    try {
        const snapshot = await request("/api/scans", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target, flags }),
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
