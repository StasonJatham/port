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

function render(report) {
    const open = report.findings.filter(finding => finding.state === "open");
    const { completed, total } = report.coverage;
    showStatus(report.status, report.status === "running" && cancelling ? "Cancelling…" : undefined);
    if (report.error?.message) showError(report.error.message);
    metrics.hidden = false;
    byId("coverage").textContent = `${number.format(completed)} / ${number.format(total)}`;
    byId("open-count").textContent = number.format(open.length);
    byId("elapsed").textContent = report.elapsed_ms < 1000
        ? `${number.format(report.elapsed_ms)} ms`
        : `${(report.elapsed_ms / 1000).toFixed(1)} s`;
    progress.max = total || 1;
    progress.value = completed;
    findings.hidden = open.length === 0;
    empty.hidden = open.length !== 0;
    empty.textContent = report.status === "running" ? "Waiting for open ports…" : "No open ports confirmed.";

    const snapshot = JSON.stringify(open);
    if (snapshot === renderedFindings) return;
    renderedFindings = snapshot;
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
        body.append(row);
    }
    rows.replaceChildren(body);
}

async function watch(snapshot) {
    let failures = 0;
    render(snapshot.report);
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
        render(snapshot.report);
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
