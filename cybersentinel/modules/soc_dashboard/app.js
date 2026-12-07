// Copyright 2026 The CyberSentinel contributors
// SPDX-License-Identifier: Apache-2.0
"use strict";

let token = "";
let refreshing = false;

const element = id => document.getElementById(id);

async function request(path) {

    const response = await fetch(path, {
        headers: {
            Authorization: "Bearer " + token
        },
        cache: "no-store"
    });

    if (!response.ok) {
        throw new Error("Request failed: " + response.status);
    }

    return response;
}

function renderBars(id, rows, field) {

    const target = element(id);

    target.replaceChildren();

    const maximum = Math.max(
        1, ...rows.map(row => row.total)
    );

    if (!rows.length) {
        target.textContent = "No records available";
        return;
    }

    for (const row of rows) {

        const label = document.createElement("p");

        label.textContent =
            row[field] + ": " + row.total.toLocaleString();

        const bar = document.createElement("progress");

        bar.max = maximum;
        bar.value = row.total;

        target.append(label, bar);
    }
}

function renderTable(id, rows, fields) {

    const target = element(id);

    target.replaceChildren();

    if (!rows.length) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = fields.length;
        cell.textContent = "No records available";

        row.append(cell);
        target.append(row);

        return;
    }

    for (const item of rows) {

        const row = document.createElement("tr");

        for (const field of fields) {

            const cell = document.createElement("td");

            cell.textContent = item[field] ?? "";

            row.append(cell);
        }

        target.append(row);
    }
}

async function refresh() {

    if (!token || refreshing) return;

    refreshing = true;

    try {

        const summary = await (
            await request("/api/summary")
        ).json();

        for (const key of [
            "events", "findings", "cursors", "runs"
        ]) {
            element(key).textContent =
                summary[key].toLocaleString();
        }

        renderBars("sources", summary.sources, "channel");
        renderBars("severity", summary.severity, "severity");
        renderBars("eventtypes", summary.event_types, "event_id");

        renderTable("runrows", summary.recent_runs, [
            "executed_at", "received", "accepted",
            "duplicates", "findings"
        ]);

        const severity = element("filter").value;

        const findings = await (
            await request(
                "/api/findings?severity=" +
                encodeURIComponent(severity)
            )
        ).json();

        renderTable("findingrows", findings, [
            "rule_id", "title", "severity",
            "risk_score", "mitre", "status"
        ]);

        const health = await (
            await request("/api/health")
        ).json();

        element("health").textContent = JSON.stringify({
            timestamp: health.timestamp,
            collection: health.collection,
            processing: health.processing
        }, null, 2);

        element("dashboard").hidden = false;
        element("login").hidden = true;

        element("message").textContent =
            "Last refreshed: " + new Date().toLocaleString();

    } catch (error) {

        element("message").textContent = error.message;

    } finally {

        refreshing = false;
    }
}

async function download(format) {

    try {

        const response = await request(
            "/api/report." + format
        );

        const blob = await response.blob();

        const url = URL.createObjectURL(blob);

        const link = document.createElement("a");

        link.href = url;
        link.download = "cybersentinel-report." + format;

        link.click();

        setTimeout(() => URL.revokeObjectURL(url), 1000);

    } catch (error) {

        element("message").textContent = error.message;
    }
}

element("connect").addEventListener("click", () => {

    token = element("token").value.trim();

    element("token").value = "";

    refresh();
});

element("refresh").addEventListener("click", refresh);
element("filter").addEventListener("change", refresh);

element("json").addEventListener("click", () => download("json"));
element("csv").addEventListener("click", () => download("csv"));

setInterval(refresh, 30000);
