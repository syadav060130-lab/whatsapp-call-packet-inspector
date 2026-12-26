/* ============================================================
   app.js -- frontend logic for Call Packet Inspector.
   Talks to Python only via pywebview.api.* (see app.py). The packets
   table is refreshed by lightweight polling of get_snapshot() while
   capturing (every 1s) rather than incremental DOM patching from the
   raw per-packet push -- simpler, and the backend's own display
   filtering (packet_matches_display) stays the single source of truth
   instead of being duplicated in JS.
   ============================================================ */

const state = {
    ifaceLabel: "",
    appChoice: "Auto (any of the below)",
    bindingOnly: false,
    search: "",
    sniffing: false,
    pollTimer: null,
    selectedIndex: null,
    charts: { proto: null, callType: null },
    map: null,
    mapMarkers: [],
    activePage: "dashboard",
};

// ---------------- utility ----------------
function $(sel) { return document.querySelector(sel); }
function $all(sel) { return Array.from(document.querySelectorAll(sel)); }
function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function toast(msg, kind) {
    const host = $("#toastHost");
    const el = document.createElement("div");
    el.className = "toast" + (kind ? " " + kind : "");
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => el.remove(), 4200);
}

// Global safety net: if ANY click handler or async call throws (most
// commonly because the pywebview bridge wasn't ready yet), surface it as
// a toast instead of failing completely silently -- a packaged/frozen
// exe has no visible console, so without this every button would just
// appear to do nothing with zero feedback.
window.addEventListener("unhandledrejection", (event) => {
    console.error("Unhandled error:", event.reason);
    const msg = (event.reason && event.reason.message) ? event.reason.message : String(event.reason);
    toast("Something went wrong: " + msg, "error");
});
window.addEventListener("error", (event) => {
    console.error("Script error:", event.error || event.message);
});

function bridgeReady() {
    // Checking that window.pywebview.api merely EXISTS isn't enough --
    // pywebview can create that object a moment before it finishes
    // attaching the actual exposed methods to it, so an early call can
    // find the object present but a specific method still missing,
    // producing exactly the "api(...).list_interfaces is not a
    // function" error seen in testing. Require a real method to exist.
    return !!(window.pywebview && window.pywebview.api &&
              typeof window.pywebview.api.get_stats === "function");
}

function api() {
    if (!bridgeReady()) {
        throw new Error("App engine isn't connected yet -- wait a moment and try again.");
    }
    return window.pywebview.api;
}

// ---------------- page navigation ----------------
function showPage(name) {
    state.activePage = name;
    $all(".page").forEach(p => p.classList.remove("active"));
    $("#page-" + name).classList.add("active");
    $all(".sidebar-nav a").forEach(a => a.classList.toggle("active", a.dataset.page === name));
    const titles = {
        dashboard: "Dashboard", capture: "Live Capture", sessions: "Call Sessions",
        map: "IP Map", reports: "Reports",
    };
    $("#pageTitle").textContent = titles[name] || name;

    if (name === "sessions") refreshSessions();
    if (name === "map") { initMapIfNeeded(); refreshMap(); }
}

function wireNav() {
    $all(".sidebar-nav a").forEach(a => {
        a.addEventListener("click", e => {
            e.preventDefault();
            showPage(a.dataset.page);
        });
    });
}

// ---------------- controls (interface / app / toggle / search) ----------------
let _ifaceListenerAttached = false;

async function populateInterfaceOptions() {
    const res = await api().list_interfaces();
    const sel = $("#ifaceSelect");
    sel.innerHTML = "";
    res.labels.forEach(label => {
        const opt = document.createElement("option");
        opt.value = label;
        opt.textContent = label;
        if (label === res.default) opt.selected = true;
        sel.appendChild(opt);
    });
    state.ifaceLabel = res.default || (res.labels[0] || "");
    if (state.ifaceLabel) {
        const ipRes = await api().get_my_ip(state.ifaceLabel);
        $("#statMyIp").textContent = ipRes.my_ip || "\u2014";
    }
    return { count: res.labels.length, error: res.error };
}

async function loadInterfaces() {
    // Npcap can occasionally still be settling in the first moment after
    // the app starts, which used to leave this dropdown permanently
    // empty with no way to recover short of restarting the app. Retry a
    // few times before giving up, and wire a visible refresh button too.
    let { count, error } = await populateInterfaceOptions();
    let attempts = 0;
    while (count === 0 && attempts < 5) {
        await new Promise(r => setTimeout(r, 1000));
        ({ count, error } = await populateInterfaceOptions());
        attempts++;
    }
    if (count === 0) {
        toast("No network interfaces detected" + (error ? ": " + error : ".") +
              " Click the \u21bb refresh button next to Interface once you've fixed this.", "error");
    }

    if (!_ifaceListenerAttached) {
        _ifaceListenerAttached = true;
        $("#ifaceSelect").addEventListener("change", async (e) => {
            state.ifaceLabel = e.target.value;
            const ipRes = await api().get_my_ip(state.ifaceLabel);
            $("#statMyIp").textContent = ipRes.my_ip || "\u2014";
        });
        $("#refreshIfaceBtn").addEventListener("click", async () => {
            const r = await populateInterfaceOptions();
            if (r.count) toast(`Found ${r.count} interface(s).`, "success");
            else toast("Still no interfaces found" + (r.error ? ": " + r.error : "."), "error");
        });
    }
}

function forceRefreshTable() {
    _lastTableSignature = "";  // invalidate the cheap skip-check below
    return refreshTable();
}

function wireAppChips() {
    $all("#appChips .chip").forEach(chip => {
        chip.addEventListener("click", () => {
            $all("#appChips .chip").forEach(c => c.classList.remove("active"));
            chip.classList.add("active");
            state.appChoice = chip.dataset.app;
            forceRefreshTable();
        });
    });
}

function wireToggleAndSearch() {
    $("#bindingOnlyToggle").addEventListener("change", e => {
        state.bindingOnly = e.target.checked;
        forceRefreshTable();
    });
    let searchDebounce = null;
    $("#searchBox").addEventListener("input", e => {
        clearTimeout(searchDebounce);
        searchDebounce = setTimeout(() => {
            state.search = e.target.value;
            forceRefreshTable();
        }, 250);
    });
    $("#clearSearchBtn").addEventListener("click", () => {
        $("#searchBox").value = "";
        state.search = "";
        forceRefreshTable();
    });
}

// ---------------- capture control ----------------
function setReadyBanner(mode) {
    const el = $("#readyBanner");
    el.className = "ready-banner show " + mode;
    if (mode === "warming") {
        el.innerHTML = "&#9203; Starting capture engine &mdash; wait for the green ready message before making your call.";
    } else if (mode === "ready") {
        el.innerHTML = "&#9989; Capture engine ready &mdash; safe to start/answer your call now.";
    } else {
        el.classList.remove("show");
    }
}

function setTopStatus(text, cls) {
    $("#topStatusText").textContent = text;
    $("#topStatusDot").className = "status-dot" + (cls ? " " + cls : "");
}

async function startCapture() {
    if (!state.ifaceLabel) { toast("Select an interface first.", "error"); return; }
    $("#startBtn").disabled = true;
    $("#stopBtn").disabled = false;
    setReadyBanner("warming");
    setTopStatus("Capturing...", "warn");
    state.sniffing = true;
    const res = await api().start_capture(state.ifaceLabel, state.appChoice);
    if (res.my_ip) $("#statMyIp").textContent = res.my_ip;
    startPolling();
}

async function stopCapture() {
    $("#startBtn").disabled = false;
    $("#stopBtn").disabled = true;
    state.sniffing = false;
    setTopStatus("Stopped", "");
    setReadyBanner("hide");
    await api().stop_capture();
    stopPolling();
    refreshTable();
    refreshStats();
}

async function clearAll() {
    if (!confirm("Clear all retained packets from this session? This cannot be undone.")) return;
    await api().clear_all();
    toast("Cleared.", "info");
    forceRefreshTable();
    refreshStats();
    refreshSessions();
    refreshMap();
}

function wireCaptureButtons() {
    $("#startBtn").addEventListener("click", startCapture);
    $("#stopBtn").addEventListener("click", stopCapture);
    $("#clearBtn").addEventListener("click", clearAll);
}

// ---------------- polling loop ----------------
function startPolling() {
    stopPolling();
    state.pollTimer = setInterval(async () => {
        await refreshStats();
        if (state.activePage === "capture" || state.activePage === "dashboard") {
            await refreshTable();
        }
        if (state.activePage === "sessions") await refreshSessions();
        if (state.activePage === "map") await refreshMap();
    }, 1200);
}
function stopPolling() {
    if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
}

// ---------------- stats + charts ----------------
function fmtDuration(sec) {
    sec = Math.round(sec || 0);
    if (sec < 60) return sec + "s";
    const m = Math.floor(sec / 60), s = sec % 60;
    if (m < 60) return `${m}m ${s}s`;
    const h = Math.floor(m / 60);
    return `${h}h ${m % 60}m`;
}

async function refreshStats() {
    const stats = await api().get_stats();
    $("#statTotal").textContent = stats.total_packets;
    $("#statStun").textContent = stats.stun_packets;
    $("#statCalls").textContent = stats.calls_detected;
    $("#statDuration").textContent = fmtDuration(stats.duration_sec);
    if (stats.my_ip) $("#statMyIp").textContent = stats.my_ip;

    if (stats.sniffing) {
        if (stats.capture_ready) { setReadyBanner("ready"); setTopStatus("Capturing \u2022 live", "live"); }
        else { setReadyBanner("warming"); setTopStatus("Starting...", "warn"); }
    }

    updateCharts(stats);
    return stats;
}

function ensureCharts() {
    if (!state.charts.proto) {
        state.charts.proto = new Chart($("#chartProto"), {
            type: "doughnut",
            data: { labels: [], datasets: [{ data: [], backgroundColor: ["#405189", "#3577f1", "#0ab39c", "#f7b84b", "#f06548"] }] },
            options: { plugins: { legend: { position: "bottom", labels: { boxWidth: 10, font: { size: 11 } } } }, cutout: "65%" },
        });
    }
    if (!state.charts.callType) {
        state.charts.callType = new Chart($("#chartCallType"), {
            type: "doughnut",
            data: { labels: ["Direct / P2P", "Relayed via TURN"], datasets: [{ data: [0, 0], backgroundColor: ["#0ab39c", "#f06548"] }] },
            options: { plugins: { legend: { position: "bottom", labels: { boxWidth: 10, font: { size: 11 } } } }, cutout: "65%" },
        });
    }
}

let lastCallTypeCounts = null;
function updateCharts(stats) {
    ensureCharts();
    const proto = stats.proto_counts || {};
    state.charts.proto.data.labels = Object.keys(proto);
    state.charts.proto.data.datasets[0].data = Object.values(proto);
    state.charts.proto.update("none");
    // call-type breakdown is derived from call sessions, refreshed lazily
    if (lastCallTypeCounts) {
        state.charts.callType.data.datasets[0].data = [lastCallTypeCounts.direct, lastCallTypeCounts.relay];
        state.charts.callType.update("none");
    }
}

// ---------------- packets table ----------------
function badgeForTag(tag) {
    if (!tag) return "";
    if (tag.startsWith("STUN:")) return `<span class="badge badge-stun">${esc(tag.replace("STUN: ", ""))}</span>`;
    return esc(tag);
}

let _lastTableSignature = "";
async function refreshTable() {
    const rows = await api().get_snapshot(state.bindingOnly, state.search);
    // Skip the DOM rebuild entirely if nothing actually changed since
    // the last poll tick (same row count + same last row's geo text) --
    // rebuilding the whole table from scratch every ~1s regardless of
    // whether anything changed was a real source of growing lag as a
    // capture accumulated more packets.
    const last = rows[rows.length - 1];
    const signature = rows.length + "|" + (last ? last.index + ":" + (last.geo_text || "") : "");
    if (signature === _lastTableSignature) return;
    _lastTableSignature = signature;

    renderPacketsTable(rows);
    renderDashboardRecent(rows);
    $("#packetCountLabel").textContent = rows.length + " shown";
}

function renderPacketsTable(rows) {
    const tbody = $("#packetsTable tbody");
    tbody.innerHTML = "";
    if (!rows.length) {
        tbody.innerHTML = `<tr><td colspan="9"><div class="empty-state"><div class="empty-icon">&#128225;</div>No packets match the current view yet.</div></td></tr>`;
        return;
    }
    const frag = document.createDocumentFragment();
    rows.forEach(r => {
        const tr = document.createElement("tr");
        tr.dataset.index = r.index;
        if (r.index === state.selectedIndex) tr.classList.add("selected");
        tr.innerHTML = `
            <td>${esc(r.time)}</td>
            <td>${esc(r.proto)}</td>
            <td>${esc(r.src)}</td>
            <td>${esc(r.sport)}</td>
            <td>${esc(r.dst)}</td>
            <td>${esc(r.dport)}</td>
            <td>${esc(r.length)}</td>
            <td>${badgeForTag(r.tag)}</td>
            <td class="geo-cell">${esc(r.geo_text || "")}</td>`;
        tr.addEventListener("click", () => selectPacket(r.index));
        frag.appendChild(tr);
    });
    tbody.appendChild(frag);
}

function renderDashboardRecent(rows) {
    const bsr = rows.filter(r => r.tag && r.tag.includes("Binding Success Response")).slice(-8).reverse();
    const tbody = $("#dashboardRecentTable tbody");
    tbody.innerHTML = "";
    if (!bsr.length) {
        tbody.innerHTML = `<tr><td colspan="4"><div class="empty-state">No Binding Success Response packets yet.</div></td></tr>`;
        return;
    }
    bsr.forEach(r => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>${esc(r.time)}</td><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td class="geo-cell">${esc(r.geo_text || "")}</td>`;
        tbody.appendChild(tr);
    });
}

// ---------------- packet detail ----------------
async function selectPacket(index) {
    state.selectedIndex = index;
    $all("#packetsTable tbody tr").forEach(tr => tr.classList.toggle("selected", Number(tr.dataset.index) === index));
    const d = await api().get_packet_detail(index);
    if (!d) return;
    renderDetail(d);

    const srcBtn = $("#verifySrcBtn"), dstBtn = $("#verifyDstBtn");
    srcBtn.disabled = !d.src_public;
    dstBtn.disabled = !d.dst_public;
    srcBtn.onclick = () => api().open_ip_lookup(d.src);
    dstBtn.onclick = () => api().open_ip_lookup(d.dst);
}

function fmtGeoBlock(label, ip, isYou, geo, isPublic) {
    if (!isPublic) return `    ${label} (${ip}): private/local network address -- no public IP lookup possible\n`;
    if (!geo) return `    ${label} (${ip}): looking up IP ownership/location/hostname...\n`;
    if (geo.error) return `    ${label} (${ip}): lookup failed (${geo.error})\n`;
    let out = `    ${label} (${ip}):\n`;
    const loc = [geo.city, geo.regionName, geo.country].filter(Boolean).join(", ");
    if (loc) out += `        Location: ${loc}\n`;
    if (geo.isp) out += `        ISP: ${geo.isp}\n`;
    if (geo.org && geo.org !== geo.isp) out += `        Organisation: ${geo.org}\n`;
    if (geo.as) out += `        AS: ${geo.as}\n`;
    out += `        Hostname (reverse DNS): ${geo.hostname || "(no PTR record)"}\n`;
    return out;
}

function renderDetail(d) {
    let lines = [];
    lines.push(`Frame: ${d.length} bytes on wire, captured at ${d.time} (UTC ${d.utc_iso})`);
    if (d.eth_src) lines.push(`Ethernet II, Src: ${d.eth_src}, Dst: ${d.eth_dst}`);
    lines.push(`Internet Protocol, Src: ${d.src}, Dst: ${d.dst}`);
    if (d.proto === "ICMP") {
        lines.push(`ICMP: ${d.tag}`);
    } else {
        lines.push(`${d.proto}, Src Port: ${d.sport}, Dst Port: ${d.dport}` + (d.tcp_flags ? `, Flags: ${d.tcp_flags}` : ""));
    }
    lines.push("");

    if (d.stun) {
        const s = d.stun;
        lines.push("Session Traversal Utilities for NAT (STUN)");
        lines.push(`    Message Type: ${s.msg_type} (0x${s.msg_type_raw.toString(16).padStart(4, "0")})`);
        lines.push(`    Message Length: ${s.msg_len}`);
        lines.push(`    Magic Cookie: 0x2112a442`);
        lines.push(`    Transaction ID: ${s.transaction_id}`);
        if (s.attributes && s.attributes.length) {
            lines.push("    Attributes:");
            s.attributes.forEach(a => {
                lines.push(`        ${a.type} (0x${a.raw_type.toString(16).padStart(4, "0")}), Length: ${a.length}`);
                lines.push(`            Value: ${a.value}`);
                if (a.type === "XOR-MAPPED-ADDRESS") {
                    lines.push(`            >>> Public (reflexive) address as seen by STUN server: ${a.value}`);
                }
            });
        } else {
            lines.push("    Attributes: (none)");
        }
        lines.push("");
        const srcLabel = d.src_is_you ? "Source -- Your IP" : "Source";
        const dstLabel = d.dst_is_you ? "Destination -- Your IP" : "Destination (usually the call server, not the other caller)";
        lines.push("IP Ownership / Location Lookup:");
        lines.push(fmtGeoBlock(srcLabel, d.src, d.src_is_you, d.src_geo, d.src_public).trimEnd());
        lines.push(fmtGeoBlock(dstLabel, d.dst, d.dst_is_you, d.dst_geo, d.dst_public).trimEnd());
        lines.push("");
    }

    if (d.hex_dump) {
        lines.push("Hex dump:");
        lines.push(d.hex_dump);
    }

    $("#detailPane").textContent = lines.join("\n");
}

// ---------------- call sessions page ----------------
async function refreshSessions() {
    const sessions = await api().get_call_sessions();
    const direct = sessions.filter(s => s.call_type === "Direct / P2P").length;
    const relay = sessions.filter(s => s.call_type === "Relayed via TURN").length;
    lastCallTypeCounts = { direct, relay };
    if (state.charts.callType) {
        state.charts.callType.data.datasets[0].data = [direct, relay];
        state.charts.callType.update("none");
    }

    const host = $("#sessionsList");
    host.innerHTML = "";
    if (!sessions.length) {
        host.innerHTML = `<div class="panel"><div class="panel-body"><div class="empty-state"><div class="empty-icon">&#9742;</div>No calls detected yet. Start a capture and make a call.</div></div></div>`;
        return;
    }
    sessions.slice().reverse().forEach(s => {
        const badgeCls = s.call_type === "Relayed via TURN" ? "badge-relay" : "badge-direct";
        const card = document.createElement("div");
        card.className = "session-card";
        card.innerHTML = `
            <div class="session-index">#${s.index}</div>
            <div class="session-main">
                <div class="t">${esc(s.start)} &ndash; ${esc(s.end)} &middot; ${s.duration.toFixed(0)}s &middot; ${s.packet_count} packets</div>
                <div class="s">Primary IP: ${esc(s.primary_dst)} ${s.geo_text ? "&middot; " + esc(s.geo_text) : ""}</div>
            </div>
            <span class="badge ${badgeCls}">${esc(s.call_type)}${s.relay_addr ? " (" + esc(s.relay_addr) + ")" : ""}</span>`;
        host.appendChild(card);
    });
}

// ---------------- map page ----------------
// Geoapify raster tiles -- crisper, more reliable rendering for an
// embedded desktop app than raw OSM tiles (which actively 403-block
// local/embedded requests) or CARTO's lighter/less detailed basemap.
const GEOAPIFY_API_KEY = "e7ee106ddd634b4dabf58889c273ccde";

function initMapIfNeeded() {
    if (state.map) return;
    state.map = L.map("leafletMap").setView([20, 0], 2);
    L.tileLayer(
        `https://maps.geoapify.com/v1/tile/osm-bright/{z}/{x}/{y}.png?apiKey=${GEOAPIFY_API_KEY}`,
        {
            attribution: '&copy; OpenStreetMap contributors &copy; <a href="https://www.geoapify.com/">Geoapify</a>',
            maxZoom: 20,
        }
    ).addTo(state.map);
}

async function refreshMap() {
    initMapIfNeeded();
    const points = await api().get_map_points();
    state.mapMarkers.forEach(m => state.map.removeLayer(m));
    state.mapMarkers = [];
    if (!points.length) return;
    points.forEach(p => {
        const marker = L.marker([p.lat, p.lon]).addTo(state.map);
        marker.bindPopup(`<b>${esc(p.ip)}</b><br>${esc(p.who)}<br>${esc(p.summary)}`);
        state.mapMarkers.push(marker);
    });
    const group = L.featureGroup(state.mapMarkers);
    state.map.fitBounds(group.getBounds().pad(0.3));
}

// ---------------- export buttons ----------------
function wireExportButtons() {
    $("#saveFullPcapBtn").addEventListener("click", async () => {
        const r = await api().save_pcap_full();
        if (r.ok) toast(`Saved ${r.count} packets. SHA-256: ${r.sha256.slice(0, 16)}...`, "success");
        else if (r.error !== "cancelled") toast("Error: " + r.error, "error");
    });
    $("#saveFilteredPcapBtn").addEventListener("click", async () => {
        const r = await api().save_pcap_filtered(state.bindingOnly, state.search);
        if (r.ok) toast(`Saved ${r.count} packets (filtered). SHA-256: ${r.sha256.slice(0, 16)}...`, "success");
        else if (r.error !== "cancelled") toast("Error: " + r.error, "error");
    });
    $("#saveReportBtn").addEventListener("click", async () => {
        const r = await api().save_session_report();
        if (r.ok) { $("#reportPreview").textContent = r.text; toast("Report saved.", "success"); }
        else if (r.error !== "cancelled") toast("Error: " + r.error, "error");
    });
    $("#exportPdfBtn").addEventListener("click", async () => {
        const r = await api().export_pdf_report();
        if (r.ok) toast("PDF report saved to " + r.path, "success");
        else if (r.error !== "cancelled") toast("Error: " + r.error, "error");
    });
}

// ---------------- Python -> JS push callbacks ----------------
window.onEnginePacket = function (row) {
    // Live push fires for every packet (any protocol); the table itself
    // is refreshed by polling get_snapshot() so Python's own filtering
    // logic stays the single source of truth. This hook just keeps the
    // topbar feeling responsive between poll ticks.
    setTopStatus("Capturing \u2022 live", "live");
};

window.onEngineGeo = function (ip, geo) {
    // Next poll tick will pick up the updated geo_text automatically.
};

window.onEngineStatus = function (status) {
    if (status && status.error) {
        toast("Capture error: " + status.error, "error");
        state.sniffing = false;
        $("#startBtn").disabled = false;
        $("#stopBtn").disabled = true;
        stopPolling();
        setTopStatus("Error", "error");
    }
};

// ---------------- boot ----------------
let _booted = false;
function boot() {
    if (_booted) return;   // guard against double-boot if both the event
    _booted = true;        // AND the polling fallback below both fire
    hideBridgeWarning();
    wireNav();
    wireAppChips();
    wireToggleAndSearch();
    wireCaptureButtons();
    wireExportButtons();
    loadInterfaces();
    ensureCharts();
    refreshStats();
    refreshTable();
}

function showBridgeWarning() {
    let el = document.getElementById("bridgeWarning");
    if (!el) {
        el = document.createElement("div");
        el.id = "bridgeWarning";
        el.style.cssText = "position:fixed;top:0;left:0;right:0;background:#f06548;color:#fff;" +
            "padding:10px 16px;font-size:13px;font-weight:600;text-align:center;z-index:9999;";
        el.textContent = "Still connecting to the app engine... if this doesn't go away in a few " +
            "seconds, close and reopen the app (right-click \u2192 Run as Administrator).";
        document.body.appendChild(el);
    }
}
function hideBridgeWarning() {
    const el = document.getElementById("bridgeWarning");
    if (el) el.remove();
}

// pywebview's own "pywebviewready" event is the documented signal, but on
// some Windows/WebView2 setups it can fire before this listener attaches,
// or even before window.pywebview.api's methods are fully attached yet
// (or, rarely, not at all) -- so we ALSO poll bridgeReady() directly as
// a fallback, and re-verify readiness even when the event does fire.
// Whichever notices readiness first wins; the _booted guard stops
// double-booting.
window.addEventListener("pywebviewready", () => {
    if (bridgeReady()) boot();
});

if (bridgeReady()) {
    boot();
} else {
    let tries = 0;
    const poll = setInterval(() => {
        tries++;
        if (bridgeReady()) {
            clearInterval(poll);
            boot();
        } else if (tries === 20) {          // ~4s with no readiness yet
            showBridgeWarning();
        } else if (tries > 150) {           // ~30s -- give up polling
            clearInterval(poll);
        }
    }, 200);
}
