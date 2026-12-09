/**
 * CISO Toolbox — Pilot App
 * Dashboard, module portal, measures roadmap, user admin.
 */
(function () {
    "use strict";
    window.CT_CONFIG = {
        edition: "suite",
        module: "pilot",
        deployed: ["risk", "compliance", "audit", "vendor", "asset", "pilot", "appsec", "surface", "access", "watch"],
    };
    var _panel = "dashboard";
    var _dashData = null;
    var _measures = [];
    var _groups = []; // FEAT-11 meta-measures
    var _evidences = []; // FEAT-08 consolidated evidence registry
    var _evidenceSyncStatus = "";
    var _evidenceFilter = { module: "", search: "" };
    var _users = [];
    var _modules = [];
    var _projects = [];
    var _editingProject = null;
    var BASE = "api";
    async function _fetch(url, opts) {
        opts = opts || {};
        opts.credentials = "same-origin";
        if (opts.body && typeof opts.body === "object") {
            opts.headers = opts.headers || {};
            opts.headers["Content-Type"] = "application/json";
            opts.body = JSON.stringify(opts.body);
        }
        var resp = await fetch(BASE + url, opts);
        if (resp.status === 401) {
            window.location.href = "/login.html";
            throw new Error("Not authenticated");
        }
        if (resp.status === 204)
            return null;
        if (!resp.ok) {
            // Keep the server's own message: a relayed module refusal (409, 422)
            // is meant to be read by the user.
            var body = "";
            try {
                body = await resp.text();
            }
            catch (e) { }
            throw new Error("API " + resp.status + (body ? ": " + body.substring(0, 300) : ""));
        }
        return resp.json();
    }
    // Expose for sibling panel modules (Pilot_kpis.js etc.)
    window._fetch = _fetch;
    // ═══════════════════════════════════════════════════════════════
    // AUTH
    // ═══════════════════════════════════════════════════════════════
    // Pilot badges — two natures, two primitives (spec §2).
    //
    // A module's IDENTITY is a reference, not an alert: .ct-ref, with the identity
    // colours the core already defines per module. The old local table gave
    // critical-tint to access, surface AND risk — three modules displayed in red,
    // so three modules that read like an incident.
    //
    // A STATE maps onto a closed set of semantic tones, never onto a per-value
    // class: that is what allows adding a status without adding CSS.
    var _PILOT_TONES = {
        completed: "low", termine: "low",
        in_progress: "info", en_cours: "info",
        planned: "medium", planifie: "medium",
        overdue: "critical", critical: "critical", high: "critical",
        on_hold: "neutral", medium: "medium", low: "low",
    };
    function _pilotTone(v) {
        return _PILOT_TONES[(v || "").toString()] || "neutral";
    }
    function _pilotModuleRef(mod) {
        var m = (mod || "").toString();
        return '<span class="ct-ref" data-module="' + esc(m) + '">' + esc(m) + '</span>';
    }
    function _initAuth() {
        fetch("/auth/providers").then(function (r) { return r.json(); }).then(function (data) {
            if (!data.auth_enabled) {
                _boot();
                return;
            }
            fetch("/auth/me", { credentials: "same-origin" }).then(function (r) {
                if (!r.ok) {
                    window.location.href = "/login.html";
                    return;
                }
                return r.json();
            }).then(function (user) {
                if (!user)
                    return;
                window._currentUser = user;
                var right = document.getElementById("toolbar-right");
                if (right) {
                    right.innerHTML = _userPillHTML(user, '<button class="ct-text-label ct-muted ct-bg-none ct-no-border ct-clickable ct-py-1 ct-px-2" data-click="_openNotifPrefs" title="' + esc(t("notif.title")) + '">' + _icon("bell", 15) + '</button>');
                }
                _boot();
            });
        }).catch(function () { _boot(); });
    }
    window._logout = function () {
        fetch("/auth/logout", { method: "POST", credentials: "same-origin" }).then(function () { window.location.href = "/login.html"; });
    };
    // FEAT-34/35 — notification preferences: shared ct_notifprefs modal
    window._openNotifPrefs = function () {
        if (!window.ct_notifprefs)
            return;
        var isAdmin = !!(window._currentUser && window._currentUser.role === "admin");
        window.ct_notifprefs.open({
            fetchPrefs: function () { return _fetch("/me/notification-prefs"); },
            savePrefs: function (prefs) { return _fetch("/me/notification-prefs", { method: "PUT", body: prefs }); },
            sendTest: function () { return _fetch("/me/notification-prefs/test", { method: "POST" }); },
            isAdmin: isAdmin,
            modules: _modules.map(function (m) { return m.id; })
        });
    };
    // ═══════════════════════════════════════════════════════════════
    // NAVIGATION
    // ═══════════════════════════════════════════════════════════════
    var _refreshTimer = null;
    window.selectPanel = function (id) {
        _panel = id;
        document.querySelectorAll(".ct-rail-item").forEach(function (el) {
            var args = el.getAttribute("data-args");
            if (args)
                try {
                    if (JSON.parse(args)[0] === id)
                        el.setAttribute("aria-current", "page");
                    else
                        el.removeAttribute("aria-current");
                }
                catch (e) { }
        });
        _renderPanel();
        // Auto-refresh dashboard every 30s when visible
        if (_refreshTimer)
            clearInterval(_refreshTimer);
        if (id === "dashboard") {
            _refreshTimer = setInterval(function () {
                _loadDashboard().then(function () { if (_panel === "dashboard")
                    _renderPanel(); });
            }, 30000);
        }
        // Sync measures on entry into the measures panel so freshly created module measures appear immediately
        if (id === "measures") {
            _syncMeasuresBackground().then(function () { if (_panel === "measures")
                _renderPanel(); });
        }
        if (id === "evidences") {
            _syncEvidencesBackground().then(function () { if (_panel === "evidences")
                _renderPanel(); });
        }
        if (id === "backups") {
            // The activity journal must reflect what just happened in the
            // modules — refetch on every entry into the panel.
            _rstJournal = null;
        }
    };
    // Re-render the current panel — invoked by switchLang() (header toggle +
    // settings drawer) so the in-page content, built in JS via t(), refreshes
    // into the new language (data-i18n rail labels are handled separately by
    // _applyStaticTranslations).
    window.renderAll = function () { _renderPanel(); };
    function _renderPanel() {
        var c = document.getElementById("content");
        switch (_panel) {
            case "dashboard":
                _renderDashboard(c);
                break;
            case "projets":
                _renderProjects(c);
                break;
            case "measures":
                _renderMeasures(c);
                break;
            case "evidences":
                _renderEvidences(c);
                break;
            case "nonconformities":
                _renderNonconformities(c);
                break;
            case "kpis":
                _renderKpis(c);
                break;
            case "directory":
                _renderDirectory(c);
                break;
            case "users":
                _renderUsers(c);
                break;
            case "backups":
                _renderBackups(c);
                break;
            case "restore":
                _panel = "backups";
                _bkTab = "restore";
                _renderBackups(c);
                break;
            case "connectors":
                window._renderConnectors(c);
                break;
            case "settings":
                _renderSettings(c);
                break;
            default: _renderDashboard(c);
        }
    }
    // ═══════════════════════════════════════════════════════════════
    // DASHBOARD
    // ═══════════════════════════════════════════════════════════════
    /** A text a module writes for the dashboard: English under `key`, French
     *  under `key + "_fr"` when the module provides it. Read at render time, so a
     *  language switch redraws it. */
    function _dashText(o, key) {
        return (_locale === "fr" && o[key + "_fr"]) || o[key] || "";
    }
    /** The breakdown with its labels in the language of the interface. */
    function _dashBreakdown(b) {
        if (_locale !== "fr" || !b.data)
            return b;
        var data = Object.assign({}, b.data);
        var relabel = function (s) { return Object.assign({}, s, { label: _dashText(s, "label") }); };
        if (data.segments)
            data.segments = data.segments.map(relabel);
        if (data.buckets)
            data.buckets = data.buckets.map(relabel);
        return { type: b.type, data: data };
    }
    function _renderDashboard(c) {
        if (!_dashData) {
            c.innerHTML = '<div class="ct-ta-c ct-p-8 ct-muted">' + t("pilot.common.loading") + '</div>';
            return;
        }
        var d = _dashData;
        var kpis = d.kpis || {};
        var h = '<h2 class="ct-mb-4">' + t("pilot.dashboard.title") + '</h2>';
        // ── Zone 2: consolidated KPIs ──
        h += '<div class="ct-kpigrid">';
        // Global posture (gauge) — ct-kpi shell holds the SVG gauge in the value
        // slot; the local .dash-kpi-gauge wrapper is kept purely to centre the SVG.
        var postureVal = kpis.posture_global;
        // Label computed from the score frontend-side (translated, re-renders on
        // language switch) rather than consuming the backend's posture label, which
        // exists in English only.
        var postureLabel = _postureLabel(postureVal);
        // Conditional tone from the score itself (mirrors _postureColor's bands):
        // >=70 green (low), 40-69 amber (high), <40 red (critical), null → neutral.
        var postureTone = _kpiTone(postureVal, { dir: "up", amber: 70, red: 40 });
        h += '<div class="ct-kpi"' + (postureTone ? ' data-tone="' + postureTone + '"' : '') + '><div class="ct-kpi-tone"></div><div class="ct-kpi-body">';
        h += '<div class="ct-kpi-label">' + esc(t("pilot.dashboard.global_posture")) + '</div>';
        if (postureVal != null) {
            h += '<div class="dash-kpi-gauge">' + _svgGauge(postureVal, 100, { size: 128, sublabel: postureLabel }) + '</div>';
        }
        else {
            h += '<div class="dash-kpi-empty">' + esc(t("pilot.common.no_data")) + '</div>';
        }
        h += '</div></div>';
        // Measures — neutral value, coloured pills for overdue/done
        h += '<div class="ct-kpi"><div class="ct-kpi-tone"></div><div class="ct-kpi-body">';
        h += '<div class="ct-kpi-label">' + esc(t("pilot.dashboard.measures")) + '</div>';
        h += '<div class="ct-kpi-value">' + (kpis.measures_total || 0) + '</div>';
        h += '<div class="ct-kpi-split">';
        if ((kpis.measures_overdue || 0) > 0) {
            h += '<span class="ct-badge" data-tone="critical">' + esc(t("pilot.dashboard.overdue_n", { n: kpis.measures_overdue || 0 })) + '</span>';
        }
        if ((kpis.measures_done_last_30d || 0) > 0) {
            h += '<span class="ct-badge" data-tone="low">' + esc(t("pilot.dashboard.done_30d", { n: kpis.measures_done_last_30d || 0 })) + '</span>';
        }
        h += '</div>';
        h += '</div></div>';
        // Critical items — value-based tone: 0 reads green (low), >0 red (critical).
        var critCount = kpis.critical_count || 0;
        var critTone = _kpiTone(critCount, { bad: 1 });
        h += '<div class="ct-kpi"' + (critTone ? ' data-emphasis="value" data-tone="' + critTone + '"' : '') + '><div class="ct-kpi-tone"></div><div class="ct-kpi-body">';
        h += '<div class="ct-kpi-label">' + esc(t("pilot.dashboard.critical_items")) + '</div>';
        h += '<div class="ct-kpi-value">' + critCount + '</div>';
        var cbreak = kpis.critical_breakdown || {};
        h += '<div class="ct-kpi-split">';
        Object.keys(cbreak).sort().forEach(function (k) {
            h += '<span class="ct-badge" data-tone="neutral">' + esc(k) + ' ' + cbreak[k] + '</span>';
        });
        h += '</div>';
        h += '</div></div>';
        // FEAT-45 — under derogation, across the modules that keep a register.
        var ncs = kpis.nonconformities || {};
        var derogated = ncs.derogated || 0;
        var toQualify = ncs.to_qualify || 0;
        h += '<div class="ct-kpi ct-clickable"' + (derogated ? ' data-emphasis="value" data-tone="neutral"' : '') + ' data-click="selectPanel" data-args=\'["nonconformities"]\'><div class="ct-kpi-tone"></div><div class="ct-kpi-body">';
        h += '<div class="ct-kpi-label">' + esc(t("pilot.dashboard.derogated")) + '</div>';
        h += '<div class="ct-kpi-value">' + derogated + '</div>';
        h += '<div class="ct-kpi-split">';
        Object.keys(ncs.modules || {}).sort().forEach(function (k) {
            h += '<span class="ct-badge" data-tone="neutral">' + esc(k) + ' ' + ncs.modules[k] + '</span>';
        });
        if (toQualify > 0)
            h += '<span class="ct-badge" data-tone="medium">' + esc(t("pilot.dashboard.to_qualify_n", { n: toQualify })) + '</span>';
        h += '</div>';
        h += '</div></div>';
        // FEAT-08 — cross-module evidence expiry (EvidenceCache); the legacy
        // compliance-only proofs_expired_10d feeds the badge detail.
        var evx = kpis.evidences || {};
        var proofsExp = evx.expired || 0;
        var proofsSoon = evx.expiring_soon || 0;
        var proofsTone = _kpiTone(proofsExp, { bad: 1 });
        h += '<div class="ct-kpi"' + (proofsTone ? ' data-emphasis="value" data-tone="' + proofsTone + '"' : '') + '><div class="ct-kpi-tone"></div><div class="ct-kpi-body">';
        h += '<div class="ct-kpi-label">' + esc(t("pilot.dashboard.expired_proofs")) + '</div>';
        h += '<div class="ct-kpi-value">' + proofsExp + '</div>';
        h += '<div class="ct-kpi-split">';
        if (proofsSoon > 0) {
            h += '<span class="ct-badge" data-tone="medium">' + proofsSoon + ' ' + esc(t("pilot.dashboard.expiring_soon")) + '</span>';
        }
        if (proofsExp > 0) {
            h += '<span class="ct-badge" data-tone="critical">' + esc(t("pilot.dashboard.all_modules_badge")) + '</span>';
        }
        h += '</div>';
        h += '</div></div>';
        // ── Backup health (FEAT-30 phase 3) — compact tile ──
        var bk = d.backups;
        if (bk) {
            var bkStale = (bk.stanzas_stale || []).length;
            var bkFailed = (bk.restore_test_failed || []).length;
            var bkTone = (bkStale + bkFailed) > 0 ? "critical" : "low";
            h += '<div class="ct-kpi" data-emphasis="value" data-tone="' + bkTone + '"><div class="ct-kpi-tone"></div><div class="ct-kpi-body">';
            h += '<div class="ct-kpi-label">' + esc(t("pilot.dashboard.backups")) + '</div>';
            h += '<div class="ct-kpi-value">' + ((bk.stanzas_total || 0) - bkStale) + '/' + (bk.stanzas_total || 0) + '</div>';
            h += '<div class="ct-kpi-split">';
            // Compact badges (the KPI tile is narrow): the detail — module names,
            // last test date — lives in the tooltip.
            if (bkStale > 0) {
                h += '<span class="ct-badge" data-tone="critical" title="' + esc(bk.stanzas_stale.join(", ")) + '">' + esc(t("pilot.dashboard.backups_stale_n", { n: bkStale })) + '</span>';
            }
            if (bkFailed > 0) {
                h += '<span class="ct-badge" data-tone="critical" title="' + esc(bk.restore_test_failed.join(", ")) + '">' + esc(t("pilot.dashboard.restore_test_failed_n", { n: bkFailed })) + '</span>';
            }
            else if (bk.restore_test_at) {
                h += '<span class="ct-badge" data-tone="low" title="' + esc(new Date(bk.restore_test_at).toLocaleString()) + '">' + esc(t("pilot.dashboard.restore_test_ok_short")) + '</span>';
            }
            h += '</div></div></div>';
        }
        h += '</div>'; // /ct-kpigrid
        // Upcoming deadlines — titled list card (socle .ct-card, NOT a ct-kpi tile:
        // it holds a list of items, not a scalar value, so a KPI tile is too small).
        var upcoming = d.upcoming || [];
        h += '<div class="ct-card ct-mt-4">';
        h += '<div class="ct-card-head"><div class="ct-card-title">' + esc(t("pilot.dashboard.upcoming_deadlines")) + '</div></div>';
        h += '<div class="ct-card-body">';
        if (!upcoming.length) {
            h += '<div class="dash-kpi-empty">' + esc(t("pilot.dashboard.no_deadline")) + '</div>';
        }
        else {
            h += '<ul class="dash-upcoming">';
            upcoming.forEach(function (u) {
                var daysLabel = u.days_left != null ? (u.days_left === 0 ? t("pilot.common.today") : t("pilot.common.days_short", { n: u.days_left })) : u.date;
                var cls = (u.days_left != null && u.days_left <= 7) ? 'dash-upcoming-soon' : '';
                h += '<li class="' + cls + '"><span class="dash-upcoming-days">' + esc(daysLabel) + '</span> ' + esc(u.label) + '</li>';
            });
            h += '</ul>';
        }
        h += '</div></div>';
        // ── Zone 3: rich module grid ──
        var MODULE_ORDER = ["risk", "vendor", "compliance", "access", "surface", "asset", "appsec", "watch", "audit"];
        var sortedModules = (d.modules || []).slice().sort(function (a, b) {
            var ia = MODULE_ORDER.indexOf(a.id), ib = MODULE_ORDER.indexOf(b.id);
            if (ia < 0)
                ia = 99;
            if (ib < 0)
                ib = 99;
            return ia - ib;
        });
        h += '<h3 class="dash-section-title">' + t("pilot.modules.title") + '</h3>';
        h += '<div class="dash-modules">';
        sortedModules.forEach(function (m) {
            h += _renderModuleCard(m);
        });
        h += '</div>';
        // ── Zone 4: Activity feed ──
        h += '<h3 class="dash-section-title">' + t("pilot.dashboard.recent_activity") + '</h3>';
        h += '<div class="dash-activity">';
        var activity = d.activity || [];
        if (!activity.length) {
            h += '<div class="dash-kpi-empty">' + t("pilot.dashboard.no_activity") + '</div>';
        }
        else {
            h += '<ul class="dash-activity-list">';
            activity.forEach(function (ev) {
                var when = (ev.date || "").replace("T", " ").substring(0, 16);
                h += '<li>';
                h += '<span class="ct-ref" data-module="' + esc(ev.module || '') + '">' + esc(ev.module || '') + '</span>';
                h += '<span class="dash-activity-label">' + esc(_dashText(ev, "label")) + '</span>';
                h += '<span class="dash-activity-date">' + esc(when) + '</span>';
                h += '</li>';
            });
            h += '</ul>';
        }
        h += '</div>';
        c.innerHTML = h;
    }
    function _renderModuleCard(m) {
        var stats = m.stats || {};
        var measures = stats.measures || {};
        var alerts = stats.alerts || [];
        var linkAttr = m.url ? ' data-click="_openModule" data-args=\'' + _da(m.url) + '\' class="ct-clickable"' : '';
        var h = '<div class="dash-module-card"' + linkAttr + '>';
        // ── 1. Header: icon + name (clickable) + status chip ──
        h += '<div class="dash-module-header">';
        h += '<span class="pilot-card-icon">' + _moduleIcon(m.id) + '</span>';
        h += '<span class="dash-module-name">' + esc(m.name) + '</span>';
        h += '<span class="pilot-card-status ' + esc(m.status || '') + '">' + esc(m.status || '') + '</span>';
        h += '</div>';
        // Inactive module — show placeholder and stop here
        if (m.status !== "active" || !stats || !stats.breakdown) {
            h += '<div class="dash-module-empty">';
            h += (m.status === "external" ? t("pilot.module.external") : (m.status === "unreachable" ? t("pilot.module.unreachable") : t("pilot.common.no_data")));
            h += '</div>';
            h += '</div>';
            return h;
        }
        // ── 2. Legend (entity count + label) above the chart ──
        h += '<div class="dash-module-legend">';
        h += '<strong>' + (stats.entity_count || 0) + '</strong> ' + esc(_dashText(stats, "entity_label")).toLowerCase();
        h += '</div>';
        // ── 3. Chart (donut or bar) centred ──
        h += '<div class="dash-module-viz">';
        h += _svgBreakdown(_dashBreakdown(stats.breakdown), { width: 260 });
        h += '</div>';
        // ── 4+5. Footer: alerts + measures, pushed to card bottom ──
        h += '<div class="dash-module-footer">';
        if (alerts.length) {
            h += '<div class="dash-module-alerts">';
            alerts.forEach(function (a) {
                h += '<div class="dash-alert dash-alert--' + esc(a.level || 'info') + '">' + esc(_dashText(a, "text")) + '</div>';
            });
            h += '</div>';
        }
        h += '<div class="dash-module-measures">';
        if ((measures.total || 0) > 0) {
            var pct = measures.progress_pct || 0;
            h += '<div class="dash-measures-label">' + t("pilot.module.measures_progress", { completed: measures.completed || 0, total: measures.total || 0, pct: pct }) + '</div>';
            h += '<div class="dash-measures-bar"><div class="dash-measures-fill" style="width:' + pct + '%"></div></div>';
        }
        else {
            h += '<div class="dash-measures-label dash-measures-none">' + t("pilot.module.no_measures") + '</div>';
        }
        h += '</div>';
        h += '</div>'; // /dash-module-footer
        h += '</div>';
        return h;
    }
    function _openModule(url) {
        // Navigation sink — guarded because evidence URLs are user-entered
        // (a proof's `url` from any compliance user flows into the Pilot registry).
        if (!url)
            return;
        // Same-origin app deep-links (e.g. "/risk/#measures") navigate in place;
        // reject protocol-relative "//host" AND "/\host": browsers fold that
        // backslash to a slash, so it left this guard as a same-origin path and
        // arrived at the network layer as "//host" — off-site navigation.
        if (url.charAt(0) === "/" && url.charAt(1) !== "/" && url.charAt(1) !== "\\") {
            window.location.href = url;
            return;
        }
        // External links must be http(s) and open in a new tab with no opener.
        if (/^https?:\/\//i.test(url)) {
            window.open(url, "_blank", "noopener,noreferrer");
            return;
        }
        // Anything else (javascript:, data:, protocol-relative, …) is refused.
    }
    window._openModule = _openModule;
    function _moduleIcon(id) {
        return '<img src="img/modules/' + esc(id) + '.svg" alt="" style="width:24px;height:24px;vertical-align:middle">';
    }
    // ═══════════════════════════════════════════════════════════════
    // MODULES
    // ═══════════════════════════════════════════════════════════════
    window._healthCheck = function () {
        _fetch("/modules/health-check", { method: "POST" }).then(function (r) {
            showStatus(t("pilot.modules.health_ok"));
            _loadModules().then(function () { _renderPanel(); });
        }).catch(function (e) { showStatus(t("pilot.modules.health_error", { msg: e.message || e }), true); });
    };
    // ═══════════════════════════════════════════════════════════════
    // MEASURES
    // ═══════════════════════════════════════════════════════════════
    // FEAT-13 — deep-link to the exact measure in its source module. The module
    // reads ?entity/?measure (shared ct_handleMeasureDeepLink) and opens its
    // native editor; #measures keeps the hash-based panel selection working.
    function _moduleMeasureUrl(em) {
        return _moduleUrl(em.module) + "?entity=" + encodeURIComponent(em.entity_id || "")
            + "&measure=" + encodeURIComponent(em.source_id || "") + "#measures";
    }
    function _moduleUrl(modId) {
        for (var i = 0; i < _modules.length; i++) {
            if (_modules[i].id === modId)
                return _modules[i].external_url;
        }
        return "";
    }
    // Status order used by both views (list status select, kanban columns,
    // drop-zone whitelist). Keep this single source of truth in sync with the
    // backend Literal in src/routes/measures.py::MeasureUpdate.
    // « cancelled » comes from the modules: a measure we give up on carrying out
    // (labelled « Abandonne » on the Vendor side). It stays visible and filterable
    // here — without this entry it would show up with a status that has no label.
    var _MEASURE_STATUSES = ["backlog", "planned", "in_progress", "completed", "cancelled"];
    var _measureView = (function () {
        try {
            return localStorage.getItem("pilot_measures_view") || "list";
        }
        catch (e) {
            return "list";
        }
    })();
    if (_measureView !== "list" && _measureView !== "kanban")
        _measureView = "list";
    function _renderMeasures(c) {
        var today = new Date().toISOString().split("T")[0];
        var h = '<div class="ct-flex ct-items-center ct-gap-3 ct-row-wrap"><h2 class="ct-m-0">' + t("pilot.measures.title") + '</h2>';
        h += '<button class="ct-btn mt-8" data-write data-click="_syncMeasuresNow">&#x21bb; ' + t("pilot.action.sync") + '</button>';
        h += '<button class="ct-btn btn-ai mt-8" data-write data-click="_aiSuggestGroups" title="' + t("pilot.ai.groups_tooltip") + '">' + t("pilot.ai.groups_btn") + '</button>';
        h += '<button class="ct-btn mt-8" data-write data-variant="primary" data-click="_showNewMeasureForm">+ ' + t("pilot.measures.new") + '</button>';
        // View toggle (Liste / Kanban). Persisted in localStorage so the user
        // lands on their preferred view after a page reload.
        h += '<div class="pilot-view-toggle">';
        h += '<button class="pilot-view-btn' + (_measureView === "list" ? " active" : "") + '" data-click="_setMeasureView" data-args=\'' + _da("list") + '\'>' + t("pilot.view.list") + '</button>';
        h += '<button class="pilot-view-btn' + (_measureView === "kanban" ? " active" : "") + '" data-click="_setMeasureView" data-args=\'' + _da("kanban") + '\'>' + t("pilot.view.kanban") + '</button>';
        h += '</div>';
        h += '</div>';
        if (_syncStatus)
            h += '<div style="font-size:var(--ct-text-label);color:var(--ct-ink-2);margin:var(--ct-s2) 0 var(--ct-s3)">' + esc(_syncStatus) + '</div>';
        if (!_measures.length) {
            h += '<div class="ct-ta-c ct-p-8 ct-muted">' + t("pilot.measures.empty") + '</div>';
            c.innerHTML = h;
            return;
        }
        // ── Filter bar (shared between Liste and Kanban) ──────────────
        h += '<div class="pilot-actions ct-row-wrap ct-gap-2">';
        h += '<input type="text" id="filter-search" placeholder="' + t("pilot.common.search") + '" value="' + esc(_measureFilter.search || '') + '" data-input="_filterMeasures" data-pass-value class="ct-py-1 ct-px-2 ct-bordered ct-r-sm ct-text-meta ct-minw-180">';
        h += '<select id="filter-module" data-change="_filterMeasures" data-pass-value class="ct-filter"><option value="">' + t("pilot.filter.all_modules") + '</option>';
        var seenMods = {};
        _measures.forEach(function (m) { seenMods[m.module] = true; });
        Object.keys(seenMods).sort().forEach(function (mod) {
            h += '<option value="' + esc(mod) + '"' + (_measureFilter.module === mod ? ' selected' : '') + '>' + esc(mod) + '</option>';
        });
        h += '</select>';
        // Project dropdown — fed by _projects plus the special values
        // "" = all projects, "__none__" = unattached actions.
        h += '<select id="filter-project" data-change="_filterMeasures" data-pass-value class="ct-filter">';
        h += '<option value="">' + t("pilot.filter.all_projects") + '</option>';
        h += '<option value="__none__"' + (_measureFilter.project === "__none__" ? ' selected' : '') + '>' + t("pilot.filter.no_project") + '</option>';
        (_projects || []).slice().sort(function (a, b) {
            return (a.name || "").localeCompare(b.name || "");
        }).forEach(function (p) {
            h += '<option value="' + esc(p.id) + '"' + (_measureFilter.project === p.id ? ' selected' : '') + '>' + esc(p.name || "") + '</option>';
        });
        h += '</select>';
        // Status filter is only meaningful in list view — Kanban exposes the
        // 4 statuses as columns so re-hiding rows by status would be confusing.
        if (_measureView === "list") {
            h += '<select id="filter-status" data-change="_filterMeasures" data-pass-value class="ct-filter"><option value="">' + t("pilot.filter.all_statuses") + '</option>';
            _MEASURE_STATUSES.forEach(function (s) {
                h += '<option value="' + s + '"' + (_measureFilter.status === s ? ' selected' : '') + '>' + esc(t("pilot.measure.status." + s)) + '</option>';
            });
            h += '</select>';
            h += '<label class="ct-text-meta ct-flex ct-items-center ct-gap-1"><input type="checkbox" id="filter-overdue"' + (_measureFilter.overdue ? ' checked' : '') + ' data-change="_filterMeasures" data-pass-value> ' + t("pilot.filter.overdue_only") + '</label>';
        }
        h += '</div>';
        // Build assigned set + measure→project map (needed by both views and
        // by the orphan filter / project filter).
        var assigned = {};
        var measureProject = {};
        (_projects || []).forEach(function (p) {
            (p.measures || []).forEach(function (pm) {
                assigned[pm.id] = true;
                measureProject[pm.id] = p;
            });
        });
        var q = (_measureFilter.search || "").toLowerCase();
        var filtered = _measures.filter(function (m) {
            if (_measureFilter.module && m.module !== _measureFilter.module)
                return false;
            if (_measureView === "list" && _measureFilter.status && m.status !== _measureFilter.status)
                return false;
            if (_measureView === "list" && _measureFilter.overdue) {
                if (!(m.due_date && m.due_date < today && m.status !== "completed"))
                    return false;
            }
            // Orphan checkbox is list-only; in Kanban use the project dropdown
            // (__none__ option) to filter to "Sans projet".
            if (_measureView === "list" && _measureFilter.orphan && assigned[m.id])
                return false;
            if (_measureFilter.project) {
                var p = measureProject[m.id];
                if (_measureFilter.project === "__none__") {
                    if (p)
                        return false;
                }
                else if (!p || p.id !== _measureFilter.project) {
                    return false;
                }
            }
            if (q) {
                var haystack = ((m.title || "") + " " + (m.source_id || "") + " " + _ownerName(m.assignee) + " " + (m.entity_name || "")).toLowerCase();
                if (haystack.indexOf(q) < 0)
                    return false;
            }
            return true;
        });
        // FEAT-11 — measures linked in a meta-measure leave the individual
        // list/kanban; the group renders as ONE consolidated row/card.
        var memberOf = {};
        _groups.forEach(function (g) { (g.members || []).forEach(function (mm) { memberOf[mm.id] = g; }); });
        // A group goes through the same filters as the measures: it was only
        // subject to the module one, so a search with no result displayed
        // « 0 / 90 » in the counter while the group rows stayed in the
        // table. A group is kept as soon as one of its members matches —
        // that is what one expects from a consolidated row.
        var groupsShown = _groups.filter(function (g) {
            var membres = g.members || [];
            if (_measureFilter.module
                && !membres.some(function (mm) { return mm.module === _measureFilter.module; }))
                return false;
            if (_measureView === "list" && _measureFilter.status && g.status !== _measureFilter.status)
                return false;
            if (_measureView === "list" && _measureFilter.overdue
                && !(g.due_date && g.due_date < today && g.status !== "completed"))
                return false;
            if (_measureFilter.project) {
                var lie = membres.some(function (mm) {
                    var pr = measureProject[mm.id];
                    return _measureFilter.project === "__none__" ? !pr : (pr && pr.id === _measureFilter.project);
                });
                if (!lie)
                    return false;
            }
            if (_measureView === "list" && _measureFilter.orphan
                && membres.some(function (mm) { return assigned[mm.id]; }))
                return false;
            if (q) {
                var foin = (g.title || "") + " " + (g.ref || "") + " " + _ownerName(g.responsible) + " "
                    + membres.map(function (mm) { return (mm.title || "") + " " + (mm.source_id || ""); }).join(" ");
                if (foin.toLowerCase().indexOf(q) < 0)
                    return false;
            }
            return true;
        });
        filtered = filtered.filter(function (m) { return !memberOf[m.id]; });
        // The counter speaks of ACTIONS, not of rows: one group row stands for
        // several of them. Without this carry-over it announced « 79 / 90 » while
        // no filter was set at all — the 11 group members were missing.
        var shownCount = filtered.length
            + groupsShown.reduce(function (n, g) { return n + (g.members || []).length; }, 0);
        var orphanCount = filtered.filter(function (m) { return !measureProject[m.id]; }).length
            + groupsShown.reduce(function (n, g) {
                return n + (g.members || []).filter(function (mm) { return !measureProject[mm.id]; }).length;
            }, 0);
        h += '<div class="ct-text-label ct-muted ct-mb-2">' + t("pilot.measures.count", { shown: shownCount, total: _measures.length });
        if (orphanCount)
            h += ' &mdash; <span class="ct-text-high ct-strong">' + t("pilot.measures.orphan_count", { n: orphanCount }) + '</span>';
        h += '</div>';
        if (_measureView === "list") {
            // Filter: show orphans only (list view only)
            h += '<label class="ct-text-meta ct-flex ct-items-center ct-gap-1 ct-mb-2"><input type="checkbox" id="filter-orphan"' + (_measureFilter.orphan ? ' checked' : '') + ' data-change="_filterMeasures" data-pass-value> ' + t("pilot.filter.orphan_only") + '</label>';
            h += _renderMeasuresList(_groupRows(groupsShown).concat(filtered), measureProject, today);
            c.innerHTML = h;
            ct_bulkbar.attach({
                scope: "pilot-measures",
                label: t("pilot.measures.bulk_selected"),
                actions: [
                    { id: "link", icon: "link", label: t("pilot.groups.link_action"),
                        onClick: "_linkSelectedMeasures" },
                    { id: "delete", icon: "trash", label: t("pilot.action.delete"), danger: true,
                        onClick: "_bulkPilotMeasuresDelete",
                        confirm: { title: t("pilot.measures.bulk_delete_title"),
                            message: t("pilot.measures.bulk_delete_msg") } }
                ]
            });
            ct_bulkbar.update("pilot-measures");
        }
        else {
            h += _renderMeasuresKanban(filtered, groupsShown, measureProject, today);
            c.innerHTML = h;
            _wireKanbanDnD();
        }
    }
    function _renderMeasuresList(filtered, measureProject, today) {
        return ct_table.render({
            rows: filtered,
            rowKey: "id",
            onRowClick: "_openMeasureRow",
            bulk: { scope: "pilot-measures" },
            rowClass: function (m) {
                return (m.due_date && m.due_date < today && m.status !== "completed") ? "row-overdue" : "";
            },
            columns: [
                { key: "module", label: t("pilot.col.module"), width: "110px",
                    render: function (m) {
                        var mods = m.__modules || [m.module];
                        return mods.map(function (mod) {
                            return '<span class="ct-ref" data-module="' + esc(mod) + '">' + esc(mod) + '</span>';
                        }).join(" ");
                    } },
                { key: "source_id", label: t("pilot.col.ref"), width: "120px",
                    render: function (m) {
                        var r = m;
                        if (r.__group_id)
                            return '<span class="ct-badge" data-size="sm" data-tone="info" title="' + r.__member_count + ' ' + esc(t("pilot.groups.members_word")) + '">' + _icon("link", 10) + ' ' + esc(r.__ref || String(r.__member_count)) + '</span>';
                        return '<span class="ct-mono ct-text-meta">' + esc(m.source_id) + '</span>';
                    } },
                { key: "title", label: t("pilot.col.measure"),
                    render: function (m) {
                        var r = m;
                        var h2 = esc(m.title || "");
                        if (r.__diverged)
                            h2 += ' <span class="ct-badge" data-size="sm" data-tone="medium" title="' + esc(t("pilot.groups.diverged_hint")) + '">' + esc(t("pilot.groups.diverged")) + '</span>';
                        return h2;
                    } },
                { key: "entity", label: t("pilot.col.entity"), width: "160px",
                    render: function (m) {
                        var e = m.entity_name || m.vendor_name || "";
                        if (!e)
                            return '<span class="text-muted">—</span>';
                        var short = e.length > 22 ? e.slice(0, 20) + "…" : e;
                        return '<span title="' + esc(e) + '" class="ct-text-label">' + esc(short) + '</span>';
                    } },
                { key: "project", label: t("pilot.col.project"), width: "140px",
                    render: function (m) {
                        if (m.__group_id)
                            return '<span class="text-muted">&mdash;</span>';
                        var p = measureProject[m.id];
                        if (p)
                            return '<span class="ct-badge" data-tone="info" title="'
                                + esc(p.name) + '">' + esc(p.name.length > 20 ? p.name.slice(0, 18) + '…' : p.name) + '</span>';
                        return '<span class="ct-badge" data-tone="medium">' + t("pilot.measures.no_project_badge") + '</span>';
                    } },
                { key: "status", label: t("pilot.col.status"), width: "130px",
                    render: function (m) {
                        var overdue = m.due_date && m.due_date < today && m.status !== "completed";
                        return '<span class="ct-badge" data-tone="' + _pilotTone(m.status) + (overdue ? ' overdue' : '') + '">'
                            + esc(t("pilot.measure.status." + m.status)) + (overdue ? ' \u26A0' : '') + '</span>';
                    } },
                { key: "assignee", label: t("pilot.col.owner"),
                    render: function (m) { return esc(_ownerName(m.assignee)); } },
                { key: "due_date", label: t("pilot.col.due_date"), width: "130px",
                    render: function (m) {
                        var overdue = m.due_date && m.due_date < today && m.status !== "completed";
                        if (!m.due_date)
                            return "";
                        return overdue
                            ? '<span class="ct-text-critical ct-strong">' + esc(m.due_date) + '</span>'
                            : esc(m.due_date);
                    } }
            ]
        });
    }
    // Kanban view: 4 columns mapped to the canonical statuses. Each card is
    // draggable; dropping it on another column triggers a PATCH on the
    // measure's status with optimistic update + rollback on error.
    function _renderMeasuresKanban(filtered, groupsShown, measureProject, today) {
        // Bucket measures by status; sort each bucket by due_date asc
        // (overdue first, then upcoming, finally no-date).
        var buckets = {};
        _MEASURE_STATUSES.forEach(function (s) { buckets[s] = []; });
        filtered.forEach(function (m) {
            var s = _MEASURE_STATUSES.indexOf(m.status) >= 0 ? m.status : "planned";
            buckets[s].push(m);
        });
        Object.keys(buckets).forEach(function (s) {
            buckets[s].sort(function (a, b) {
                // null/empty due_date sinks to the bottom
                var da = a.due_date || "9999-12-31";
                var db = b.due_date || "9999-12-31";
                if (da < db)
                    return -1;
                if (da > db)
                    return 1;
                return (a.title || "").localeCompare(b.title || "");
            });
        });
        var h = '<div class="pilot-kanban">';
        _MEASURE_STATUSES.forEach(function (s) {
            var rows = buckets[s];
            h += '<div class="pilot-kanban-col" data-status="' + esc(s) + '">';
            h += '<div class="pilot-kanban-col-head ' + esc(s) + '">'
                + '<span class="pilot-kanban-col-title">' + esc(t("pilot.measure.status." + s)) + '</span>'
                + '<span class="pilot-kanban-col-count">' + rows.length + '</span>'
                + '</div>';
            h += '<div class="pilot-kanban-col-body" data-status="' + esc(s) + '">';
            // Meta-measures obey the same filters as individual actions (module,
            // project, search) — use the already-filtered groupsShown, not the raw
            // _groups, or a meta-measure unrelated to the selected module stays in
            // the Kanban.
            groupsShown.forEach(function (g) {
                if ((g.status || "planned") !== s)
                    return;
                h += _renderGroupCard(g, today);
            });
            rows.forEach(function (m) {
                var overdue = m.due_date && m.due_date < today && m.status !== "completed";
                var p = measureProject[m.id];
                h += '<div class="pilot-kanban-card' + (overdue ? ' overdue' : '') + '" draggable="true" data-measure-id="' + esc(m.id) + '" data-click="_openMeasureRow" data-args=\'' + _da({ id: m.id, module: m.module, source_id: m.source_id }) + '\'>';
                h += '<div class="pilot-kanban-card-top">';
                h += '<span class="ct-ref" data-size="sm" data-module="' + esc(m.module) + '">' + esc(m.module) + '</span>';
                h += '<span class="pilot-kanban-card-ref">' + esc(m.source_id || "") + '</span>';
                h += '</div>';
                h += '<div class="pilot-kanban-card-title">' + esc(m.title || t("pilot.common.untitled")) + '</div>';
                if (m.entity_name || m.vendor_name) {
                    var e = m.entity_name || m.vendor_name || "";
                    h += '<div class="pilot-kanban-card-entity" title="' + esc(e) + '">' + esc(e.length > 28 ? e.slice(0, 26) + "…" : e) + '</div>';
                }
                h += '<div class="pilot-kanban-card-foot">';
                if (p) {
                    h += '<span class="ct-badge" data-size="sm" data-tone="info" title="' + esc(p.name) + '">'
                        + esc(p.name.length > 18 ? p.name.slice(0, 16) + "…" : p.name) + '</span>';
                }
                else {
                    h += '<span class="ct-badge" data-size="sm" data-tone="medium">' + t("pilot.measures.no_project_badge") + '</span>';
                }
                if (m.due_date) {
                    h += '<span class="pilot-kanban-card-due' + (overdue ? ' overdue' : '') + '">'
                        + esc(m.due_date) + (overdue ? ' \u26A0' : '') + '</span>';
                }
                h += '</div>';
                if (m.assignee) {
                    h += '<div class="pilot-kanban-card-assignee">' + esc(_ownerName(m.assignee)) + '</div>';
                }
                h += '</div>';
            });
            if (!rows.length) {
                h += '<div class="pilot-kanban-empty">—</div>';
            }
            h += '</div></div>';
        });
        h += '</div>';
        return h;
    }
    // HTML5 native drag-and-drop. Cards carry their id on dragstart; columns
    // accept a drop and trigger an optimistic PATCH (rolled back on error).
    function _wireKanbanDnD() {
        var cards = document.querySelectorAll(".pilot-kanban-card[draggable=\"true\"]");
        cards.forEach(function (card) {
            card.addEventListener("dragstart", function (e) {
                e.dataTransfer.effectAllowed = "move";
                // A measure carries its id, a consolidated group "group:<id>".
                var gid = card.getAttribute("data-group-id");
                e.dataTransfer.setData("text/plain", gid ? "group:" + gid : card.getAttribute("data-measure-id"));
                card.classList.add("dragging");
            });
            card.addEventListener("dragend", function () {
                card.classList.remove("dragging");
            });
        });
        var cols = document.querySelectorAll(".pilot-kanban-col-body[data-status]");
        cols.forEach(function (col) {
            col.addEventListener("dragover", function (e) {
                e.preventDefault();
                e.dataTransfer.dropEffect = "move";
                col.classList.add("drop-target");
            });
            col.addEventListener("dragleave", function () {
                col.classList.remove("drop-target");
            });
            col.addEventListener("drop", function (e) {
                e.preventDefault();
                col.classList.remove("drop-target");
                var id = e.dataTransfer.getData("text/plain");
                var newStatus = col.getAttribute("data-status");
                if (!id || !newStatus)
                    return;
                if (id.indexOf("group:") === 0)
                    _moveGroupStatus(id.slice(6), newStatus);
                else
                    _moveMeasureStatus(id, newStatus);
            });
        });
    }
    // Optimistic status update: mutate local state and re-render first, then
    // PATCH the server. On failure, restore the previous status and re-render.
    function _moveMeasureStatus(measureId, newStatus) {
        var m = _measures.find(function (x) { return x.id === measureId; });
        if (!m)
            return;
        if (m.status === newStatus)
            return; // no-op drop on the same column
        var prevStatus = m.status;
        m.status = newStatus;
        _renderPanel();
        _fetch("/measures/" + encodeURIComponent(measureId), {
            method: "PATCH", body: { status: newStatus }
        }).then(function () {
            showStatus(t("pilot.measures.status_set", { status: t("pilot.measure.status." + newStatus) }));
        }).catch(function (err) {
            m.status = prevStatus;
            _renderPanel();
            showStatus(t("pilot.common.error_msg", { msg: err.message || err }), true);
        });
    }
    // Same optimistic move for a consolidated group. The server propagates the
    // status to the members, so on success the measures are reloaded (as the
    // group modal does) rather than left with a stale local state; a member
    // whose write-back failed is reported, as in the modal.
    function _moveGroupStatus(groupId, newStatus) {
        var g = _groups.find(function (x) { return x.id === groupId; });
        if (!g)
            return;
        if (g.status === newStatus)
            return;
        if (newStatus === "cancelled") {
            // A group is never cancelled as a whole; its members are, one by one.
            showStatus(t("pilot.groups.no_cancel"), true);
            return;
        }
        var prevStatus = g.status;
        g.status = newStatus;
        _renderPanel();
        _fetch("/measure-groups/" + encodeURIComponent(groupId), {
            method: "PATCH", body: { status: newStatus }
        }).then(function (updated) {
            var errs = (updated && updated.propagation_errors) || [];
            showStatus(errs.length ? t("pilot.groups.saved_with_errors", { n: errs.length })
                : t("pilot.measures.status_set", { status: t("pilot.measure.status." + newStatus) }), !!errs.length);
            return _loadMeasures().then(_renderPanel);
        }).catch(function (err) {
            g.status = prevStatus;
            _renderPanel();
            showStatus(t("pilot.common.error_msg", { msg: err.message || err }), true);
        });
    }
    window._setMeasureView = function (view) {
        if (view !== "list" && view !== "kanban")
            return;
        _measureView = view;
        try {
            localStorage.setItem("pilot_measures_view", view);
        }
        catch (e) { }
        _renderPanel();
    };
    // ct_table passes the row object; open the edit modal via the existing
    // module+source_id pair.
    // ═══════════════════════════════════════════════════════════════
    // FEAT-11 — meta-measures (measure groups)
    // ═══════════════════════════════════════════════════════════════
    function _groupDiverged(g, mm) {
        return (mm.status || "") !== (g.status || "")
            || (mm.due_date || "") !== (g.due_date || "")
            || _ownerName(mm.assignee) !== _ownerName(g.responsible); // a module without references holds the email
    }
    function _groupModulesBadge(g) {
        var mods = [];
        (g.members || []).forEach(function (mm) { if (mods.indexOf(mm.module) < 0)
            mods.push(mm.module); });
        return mods.join(" + ");
    }
    // Group rows blend into the measures table: same columns, canonical values,
    // the module cell showing every member module (FEAT-11 UX rework).
    function _groupRows(groups) {
        return groups.map(function (g) {
            var mods = [];
            (g.members || []).forEach(function (mm) { if (mods.indexOf(mm.module) < 0)
                mods.push(mm.module); });
            var diverged = (g.members || []).some(function (mm) { return _groupDiverged(g, mm); });
            return {
                id: "grp:" + g.id, __group_id: g.id, __modules: mods,
                __member_count: (g.members || []).length, __diverged: diverged,
                __ref: g.ref || "",
                module: mods.join("+"), source_id: g.ref || "",
                title: g.title || "", status: g.status || "planned",
                assignee: g.responsible || "", due_date: g.due_date || "",
                entity_name: "", vendor_name: ""
            };
        });
    }
    function _renderGroupCard(g, today) {
        var overdue = g.due_date && g.due_date < today && g.status !== "completed";
        var h = '<div class="pilot-kanban-card' + (overdue ? ' overdue' : '') + '" draggable="true" data-group-id="' + esc(g.id) + '" data-click="_openGroupRow" data-args=\'' + _da(g.id) + '\'>';
        h += '<div class="pilot-kanban-card-top"><span class="ct-badge" data-size="sm" data-tone="info">' + _icon("link", 10) + ' ' + esc(_groupModulesBadge(g)) + '</span>' + (g.ref ? ' <span class="ct-mono ct-text-meta ct-muted">' + esc(g.ref) + '</span>' : '') + '</div>';
        h += '<div class="pilot-kanban-card-title">' + esc(g.title || t("pilot.common.untitled")) + '</div>';
        h += '<div class="pilot-kanban-card-foot">';
        if (g.due_date)
            h += '<span class="ct-text-meta">' + esc(g.due_date) + '</span>';
        if (g.responsible)
            h += '<span class="ct-text-meta">' + esc(_ownerName(g.responsible)) + '</span>';
        h += '</div></div>';
        return h;
    }
    window._openGroupMemberModule = function (gid, mid) {
        var g = _groups.find(function (x) { return x.id === gid; });
        var mm = g && (g.members || []).find(function (x) { return x.id === mid; });
        if (mm)
            window.open(_moduleMeasureUrl(mm), "_blank");
    };
    window._openGroupRow = function (gid) {
        var g0 = _groups.find(function (x) { return x.id === gid; });
        if (!g0 || !window.ct_measure_modal)
            return;
        var g = g0;
        var diverged = (g.members || []).some(function (mm) { return _groupDiverged(g, mm); });
        var mh = '<div class="ct-bordered ct-r-sm ct-p-2 ct-mb-2">';
        (g.members || []).forEach(function (mm) {
            var d = _groupDiverged(g, mm);
            mh += '<div class="ct-flex ct-items-center ct-gap-2 ct-mb-1">';
            mh += '<span class="ct-ref" data-size="sm" data-module="' + esc(mm.module) + '">' + esc(mm.module) + '</span>';
            mh += '<span class="ct-flex-1 ct-text-label">' + esc(mm.title || "") + '</span>';
            if (d)
                mh += '<span title="' + esc(t("pilot.groups.diverged_hint")) + '">\u26A0</span>';
            mh += '<button class="ct-btn" data-size="xs" data-stop data-click="_openGroupMemberModule" data-args=\'' + _da(g.id, mm.id) + '\'>\u2197</button>';
            mh += '<button class="ct-btn" data-size="xs" data-variant="danger" data-stop data-click="_detachGroupMember" data-args=\'' + _da(g.id, mm.id) + '\'>' + esc(t("pilot.groups.detach")) + '</button>';
            mh += '</div>';
        });
        mh += '</div>';
        var extra = [
            { id: "dissolve", label: t("pilot.groups.dissolve"), danger: true,
                result: function () { return { __dissolve: true }; } }
        ];
        if (diverged)
            extra.unshift({ id: "resync", label: t("pilot.groups.resync"),
                result: function () { return { __resync: true }; } });
        ct_measure_modal.open({ title: g.title, statut: g.status, responsable: g.responsible, echeance: g.due_date }, {
            title: t("pilot.groups.modal_title") + (g.ref ? " \u00b7 " + g.ref : ""),
            headerHtml: mh,
            fieldMap: { statut: "status", responsable: "responsible", echeance: "due_date" },
            hideFields: ["type", "description"],
            journalReadOnly: true,
            statusOptions: [
                { value: "planned", label: t("pilot.measure.status.planned") },
                { value: "in_progress", label: t("pilot.measure.status.in_progress") },
                { value: "completed", label: t("pilot.measure.status.completed") },
                { value: "backlog", label: t("pilot.measure.status.backlog") }
            ],
            defaultStatus: g.status || "planned",
            ownerPicker: { pickerId: "pilot-group-owner", directoryUrl: "api/directory", sourceUrl: null, refs: true, functionsUrl: "api/functions" },
            extraButtons: extra
        }).then(function (result) {
            if (!result)
                return;
            if (result.__resync) {
                window._resyncGroup(g.id);
                return;
            }
            if (result.__dissolve) {
                if (!confirm(t("pilot.groups.dissolve_confirm")))
                    return;
                _fetch("/measure-groups/" + g.id, { method: "DELETE" }).then(function () {
                    showStatus(t("pilot.groups.dissolved"));
                    _loadMeasures().then(function () { _renderPanel(); });
                }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true); });
                return;
            }
            _fetch("/measure-groups/" + g.id, { method: "PATCH", body: {
                    title: result.title, status: result.status,
                    due_date: result.due_date || "", responsible: result.responsible || ""
                } }).then(function (updated) {
                var errs = (updated && updated.propagation_errors) || [];
                showStatus(errs.length ? t("pilot.groups.saved_with_errors", { n: errs.length }) : t("pilot.groups.saved"));
                _loadMeasures().then(function () { _renderPanel(); });
            }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true); });
        });
    };
    window._linkSelectedMeasures = function (scope) {
        var ids = Array.from(ct_bulkbar.getSelection(scope)).filter(function (id) { return id.indexOf("grp:") !== 0; });
        if (ids.length < 2) {
            showStatus(t("pilot.groups.need_two"), true);
            return;
        }
        var sel = _measures.filter(function (m) { return ids.indexOf(m.id) >= 0; });
        var defTitle = (sel[0] && sel[0].title) || "";
        var title = prompt(t("pilot.groups.title_prompt"), defTitle);
        if (title === null)
            return;
        _fetch("/measure-groups", { method: "POST", body: { measure_ids: ids, title: title } })
            .then(function (g) {
            ct_bulkbar.clear(scope);
            var errs = (g && g.propagation_errors) || [];
            showStatus(errs.length ? t("pilot.groups.saved_with_errors", { n: errs.length }) : t("pilot.groups.created"));
            _loadMeasures().then(function () { _renderPanel(); });
        })
            .catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true); });
    };
    window._detachGroupMember = function (gid, mid) {
        if (window.ct_modal && typeof window.ct_modal.close === "function")
            window.ct_modal.close();
        _fetch("/measure-groups/" + gid + "/members/" + mid, { method: "DELETE" }).then(function (r) {
            showStatus(r && r.dissolved ? t("pilot.groups.dissolved") : t("pilot.groups.detached"));
            _loadMeasures().then(function () { _renderPanel(); });
        }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true); });
    };
    window._resyncGroup = function (gid) {
        _fetch("/measure-groups/" + gid + "/resync", { method: "POST" }).then(function (g) {
            var errs = (g && g.propagation_errors) || [];
            showStatus(errs.length ? t("pilot.groups.saved_with_errors", { n: errs.length }) : t("pilot.groups.resynced"));
            _loadMeasures().then(function () { _renderPanel(); });
        }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true); });
    };
    // FEAT-11 phase 2 — AI-suggested measure groupings (same measure raised by
    // several modules). Mirrors _aiSuggestProjects: same panel, same _aiCall.
    var _aiSuggestedGroups = [];
    window._aiSuggestGroups = function () {
        if (!_measures.length) {
            _aiShowError(t("pilot.ai.groups_title"), t("pilot.ai.no_measures_sync"));
            return;
        }
        // Only ungrouped measures are candidates (one group per measure).
        var grouped = {};
        _groups.forEach(function (g) { (g.members || []).forEach(function (mm) { grouped[mm.id] = true; }); });
        var candidates = _measures.filter(function (m) { return !grouped[m.id]; });
        if (candidates.length < 2) {
            _aiShowError(t("pilot.ai.groups_title"), t("pilot.ai.groups_not_enough"));
            return;
        }
        _aiShowLoading(t("pilot.ai.groups_title"), t("pilot.ai.groups_analyzing", { n: candidates.length }));
        var system = "You are a CISO assistant. You are given the list of remediation actions reported by the modules of a security governance suite (Risk, Compliance, Vendor, Surface, AppSec, Access, Asset, Audit, Watch). " +
            "ONE real action often exists twice: reported by a Risk module AND by a Compliance module for instance (close titles, same security objective, sometimes the same owner or the same entity). " +
            "Your task: suggest GROUPS of actions that stand for the same real action, so that they are steered from one place.\n" +
            "STRICT RULES:\n" +
            "  - Group only actions that are VERY likely the same thing (same concrete objective, not merely the same general theme).\n" +
            "  - Each group holds at least 2 actions; an action appears in at most one group.\n" +
            "  - Prefer duplicates ACROSS modules (different modules); suggest a duplicate within one module only when it is obvious.\n" +
            "  - Give each group a short title that describes the common action.\n" +
            "  - Justify each group in ONE sentence that quotes the references grouped.\n" +
            "  - If no plausible duplicate exists, respond with an empty list.\n" +
            "Write the titles and the reasons in " + _aiAnswerLanguage() + ".\n" +
            "Respond STRICTLY in valid JSON, with no text around it, in this format:\n" +
            "{ \"groups\": [{\"title\": \"<short title>\", \"measure_ids\": [\"<id1>\", \"<id2>\"], \"reason\": \"<sentence>\"}] }";
        var user = "ACTIONS (id | module | reference | title | entity | owner | status)\n" +
            candidates.map(function (m) {
                return m.id + " | " + m.module + " | " + m.source_id + " | " + (m.title || "") +
                    " | " + (m.entity_name || "") + " | " + _ownerName(m.assignee) + " | " + (m.status || "");
            }).join("\n");
        _aiCall(system, user).then(function (parsed) {
            _aiSuggestedGroups = (parsed && parsed.groups) || [];
            _aiRenderSuggestedGroups();
        }).catch(function (e) {
            _aiShowError(t("pilot.ai.groups_title"), t("pilot.ai.error", { msg: esc(e.message || String(e)) }));
        });
    };
    function _aiRenderSuggestedGroups() {
        var p = _aiEnsurePanel();
        p.title.textContent = t("pilot.ai.groups_proposed");
        var measureById = {};
        _measures.forEach(function (m) { measureById[m.id] = m; });
        var valid = (_aiSuggestedGroups || []).map(function (g) {
            var ids = (g.measure_ids || []).filter(function (id) { return measureById[id]; });
            return { title: g.title || "", measure_ids: ids, reason: g.reason || "" };
        }).filter(function (g) { return g.measure_ids.length >= 2; });
        _aiSuggestedGroups = valid;
        if (!valid.length) {
            p.body.innerHTML = '<div class="ai-empty">' + t("pilot.ai.groups_none") + '</div>';
            p.footer.innerHTML = '<button class="ct-btn" data-click="_aiClosePanel">' + t("pilot.action.close") + '</button>';
            return;
        }
        var h = '<div class="ct-text-meta ct-muted ct-mb-3">' + t("pilot.ai.groups_summary", { n: valid.length }) + '</div>';
        valid.forEach(function (g, i) {
            h += '<div class="ai-card"><div class="ai-card-row">';
            h += '<input type="checkbox" class="ai-card-cb ai-group-cb" checked value="' + i + '">';
            h += '<div class="ai-card-content">';
            h += '<div class="ai-card-title">' + _icon("link", 12) + ' ' + esc(g.title || t("pilot.common.untitled")) + '</div>';
            h += '<div class="ai-card-badges">';
            g.measure_ids.forEach(function (id) {
                var m = measureById[id];
                h += '<span class="ct-ref" data-module="' + esc(m.module) + '" title="' + esc(m.title || "") + '">' + esc(m.module) + ' ' + esc(m.source_id) + '</span>';
            });
            h += '</div>';
            if (g.reason)
                h += '<div class="ai-card-reason ct-mt-1">' + esc(g.reason) + '</div>';
            h += '</div></div></div>';
        });
        p.body.innerHTML = h;
        p.footer.innerHTML = '<button class="ct-btn" data-click="_aiClosePanel">' + t("pilot.action.cancel") + '</button>'
            + '<button class="ct-btn" data-variant="primary" data-click="_aiCreateSuggestedGroups">' + t("pilot.ai.groups_create") + '</button>';
    }
    window._aiCreateSuggestedGroups = function () {
        var checked = [];
        document.querySelectorAll(".ai-group-cb:checked").forEach(function (cb) {
            checked.push(parseInt(cb.value, 10));
        });
        if (!checked.length) {
            _aiClosePanel();
            return;
        }
        var todo = checked.map(function (i) { return _aiSuggestedGroups[i]; }).filter(Boolean);
        var done = 0, errors = 0, propErrors = 0;
        function next() {
            var g = todo.shift();
            if (!g) {
                _aiClosePanel();
                var msg = errors ? t("pilot.ai.groups_created_errors", { n: done, e: errors })
                    : t("pilot.ai.groups_created", { n: done });
                if (propErrors)
                    msg += " — " + t("pilot.groups.saved_with_errors", { n: propErrors });
                showStatus(msg, errors > 0 || propErrors > 0);
                _loadMeasures().then(function () { _renderPanel(); });
                return;
            }
            _fetch("/measure-groups", { method: "POST", body: { measure_ids: g.measure_ids, title: g.title } })
                .then(function (created) { done++; propErrors += ((created && created.propagation_errors) || []).length; next(); })
                .catch(function () { errors++; next(); });
        }
        next();
    };
    window._openMeasureRow = function (row) {
        var gid = row.__group_id;
        if (gid) {
            window._openGroupRow(gid);
            return;
        }
        if (row)
            window._openMeasure(row.module, row.source_id);
    };
    window._bulkPilotMeasuresDelete = function (scope) {
        var ids = Array.from(ct_bulkbar.getSelection(scope)).filter(function (id) { return id.indexOf("grp:") !== 0; });
        if (!ids.length)
            return;
        Promise.all(ids.map(function (id) {
            return _fetch("/measures/" + id, { method: "DELETE" });
        })).then(function () {
            showStatus(t("pilot.measures.deleted_n", { n: ids.length }));
            ct_bulkbar.clear(scope);
            _measures = _measures.filter(function (m) { return ids.indexOf(m.id) < 0; });
            _renderPanel();
        }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true); });
    };
    function _showMeasureModal(em) {
        var isNative = em.module === "pilot";
        var headerHtml = '<div class="ct-flex ct-items-center ct-gap-2 ct-mb-3">'
            + '<span class="ct-ref" data-module="' + esc(em.module) + '">' + esc(em.module) + '</span>'
            + '<span class="ct-mono ct-text-label ct-muted">' + esc(em.source_id) + '</span>'
            + '</div>'
            + (em.entity_name
                ? '<div class="ct-text-meta ct-muted ct-mb-3">' + t("pilot.measures.entity_prefix") + esc(em.entity_name) + '</div>'
                : '');
        var extraButtons = [];
        if (!isNative) {
            extraButtons.push({
                id: "open_mod",
                label: t("pilot.measures.open_in", { module: em.module }) + " \u2197",
                result: function () { return { __open_module: true }; }
            });
        }
        // Build the project picker. Compute the current association from
        // _projects so the existing assignment is pre-selected and so the diff
        // logic in _saveMeasureEditFromValues can act on it.
        var currentProjectId = "";
        (_projects || []).forEach(function (p) {
            (p.measures || []).forEach(function (pm) {
                if (pm.id === em.id)
                    currentProjectId = p.id || "";
            });
        });
        em.__project_id = currentProjectId; // stash to diff later
        // ct_measure_modal injects an empty "—" option for selects, which
        // serves as "Sans projet" here. Just feed it the existing projects.
        var projectOpts = (_projects || []).slice().sort(function (a, b) {
            return (a.name || "").localeCompare(b.name || "");
        }).map(function (p) {
            return { value: p.id, label: p.name || t("pilot.common.unnamed") };
        });
        ct_measure_modal.open(em, {
            title: isNative ? t("pilot.measures.edit_title") : em.source_id,
            hideFields: ["type"],
            onAddNote: function (_entry, fullLog) {
                em.progress_log = fullLog;
                var orig = _measures.find(function (x) { return x.id === em.id; });
                if (orig)
                    orig.progress_log = fullLog;
                return _fetch("/measures/" + em.id, { method: "PATCH", body: { progress_log: fullLog } });
            },
            fieldMap: { statut: "status", responsable: "assignee", echeance: "due_date" },
            statusOptions: [
                { value: "planned", label: t("pilot.measure.status.planned") },
                { value: "in_progress", label: t("pilot.measure.status.in_progress") },
                { value: "completed", label: t("pilot.measure.status.completed") },
                { value: "backlog", label: t("pilot.measure.status.backlog") }
            ],
            defaultStatus: "planned",
            titleReadOnly: !isNative,
            headerHtml: headerHtml,
            ownerPicker: { pickerId: "pilot-measure-owner", directoryUrl: "api/directory", sourceUrl: null,
                refs: _REF_MODULES.indexOf(em.module) >= 0, functionsUrl: "api/functions" },
            extraFields: [
                { key: "project_id", label: t("pilot.col.project"), type: "select",
                    value: currentProjectId, options: projectOpts }
            ],
            extraButtons: extraButtons,
            onDelete: function () { _deleteMeasureEdit(em); }
        }).then(function (result) {
            _editingMeasure = null;
            if (!result)
                return;
            if (result.__deleted)
                return; // onDelete already invoked
            if (result.__open_module) {
                window.open(_moduleMeasureUrl(em), "_blank");
                return;
            }
            _saveMeasureEditFromValues(em, result);
        });
    }
    function _saveMeasureEditFromValues(m, values) {
        if (!m || _savingMeasure)
            return;
        var patch = {};
        if (values.title != null && values.title !== (m.title || ""))
            patch.title = values.title;
        if (values.description != null && values.description !== (m.description || ""))
            patch.description = values.description;
        if (values.status != null && values.status !== m.status)
            patch.status = values.status;
        if (values.assignee != null && values.assignee !== (m.assignee || ""))
            patch.assignee = values.assignee;
        if (values.due_date != null && values.due_date !== (m.due_date || ""))
            patch.due_date = values.due_date;
        // Project association diff: handled out-of-band via project endpoints.
        var oldPid = m.__project_id || "";
        var newPid = (values.project_id != null ? String(values.project_id) : oldPid);
        var projectChanged = newPid !== oldPid;
        if (!Object.keys(patch).length && !projectChanged) {
            showStatus(t("pilot.common.no_changes"));
            return;
        }
        _savingMeasure = true;
        function _applyProjectDiff() {
            if (!projectChanged)
                return Promise.resolve();
            // 1) unlink from old project if any (best-effort: 404 = already gone)
            var p1 = oldPid
                ? _fetch("/projects/" + encodeURIComponent(oldPid) + "/measures/" + encodeURIComponent(m.id), { method: "DELETE" }).catch(function () { })
                : Promise.resolve();
            // 2) link to new project if any
            return p1.then(function () {
                if (!newPid)
                    return;
                return _fetch("/projects/" + encodeURIComponent(newPid) + "/measures", { method: "POST", body: { measure_ids: [m.id] } });
            });
        }
        var patchPromise = Object.keys(patch).length
            ? _fetch("/measures/" + m.id, { method: "PATCH", body: patch })
            : Promise.resolve();
        patchPromise.then(_applyProjectDiff).then(function () {
            _savingMeasure = false;
            showStatus(t("pilot.measures.updated") + (projectChanged ? t("pilot.measures.project_included") : ""));
            Object.assign(m, patch);
            var orig = _measures.find(function (x) { return x.id === m.id; });
            if (orig)
                Object.assign(orig, patch);
            // Refresh _projects so the kanban project badge + project filter
            // dropdown reflect the new association immediately.
            var refresh = projectChanged ? _loadProjects() : Promise.resolve();
            refresh.then(function () { _renderPanel(); });
        }).catch(function (e) {
            _savingMeasure = false;
            showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true);
        });
    }
    function _deleteMeasureEdit(em) {
        if (!em)
            return;
        var msg = em.module === "pilot"
            ? t("pilot.measures.delete_confirm")
            : t("pilot.measures.delete_confirm_module", { module: em.module });
        ct_modal.confirm({ title: t("pilot.action.delete"), message: msg, danger: true }).then(function (ok) {
            if (!ok)
                return;
            _fetch("/measures/" + em.id, { method: "DELETE" }).then(function () {
                showStatus(t("pilot.measures.deleted"));
                _measures = _measures.filter(function (x) { return x.id !== em.id; });
                _editingMeasure = null;
                _renderPanel();
            }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true); });
        });
    }
    var _measureFilter = { module: "", status: "", overdue: false, orphan: false, search: "", project: "" };
    var _syncStatus = "";
    window._filterMeasures = function () {
        var searchEl = document.getElementById("filter-search");
        var modSel = document.getElementById("filter-module");
        var projSel = document.getElementById("filter-project");
        var stSel = document.getElementById("filter-status");
        var odCb = document.getElementById("filter-overdue");
        var orphanCb = document.getElementById("filter-orphan");
        _measureFilter.search = searchEl ? searchEl.value.toLowerCase() : "";
        _measureFilter.module = modSel ? modSel.value : "";
        _measureFilter.project = projSel ? projSel.value : "";
        _measureFilter.status = stSel ? stSel.value : "";
        _measureFilter.overdue = odCb ? odCb.checked : false;
        _measureFilter.orphan = orphanCb ? orphanCb.checked : false;
        var hadFocus = searchEl && document.activeElement === searchEl;
        var caretPos = searchEl ? searchEl.selectionStart : null;
        _renderPanel();
        if (hadFocus) {
            var newSearchEl = document.getElementById("filter-search");
            if (newSearchEl) {
                newSearchEl.focus();
                try {
                    newSearchEl.setSelectionRange(caretPos, caretPos);
                }
                catch (e) { }
            }
        }
    };
    window._syncMeasuresNow = function () {
        _syncMeasuresBackground().then(function () { _renderPanel(); });
    };
    var _editingMeasure = null;
    var _savingMeasure = false;
    window._openMeasure = function (modId, sourceId) {
        var m = _measures.find(function (x) { return x.module === modId && x.source_id === sourceId; });
        if (!m)
            return;
        _editingMeasure = Object.assign({}, m);
        _showMeasureModal(_editingMeasure);
    };
    window._showNewMeasureForm = function () {
        // A native Pilot measure must belong to a remediation project — it stays a
        // TRANSVERSE measure, not a domain measure (spec reconciliation, decision B).
        var projectOpts = (_projects || []).slice().sort(function (a, b) {
            return (a.name || "").localeCompare(b.name || "");
        }).map(function (p) { return { value: p.id, label: p.name || t("pilot.common.unnamed") }; });
        if (!projectOpts.length) {
            showStatus(t("pilot.measures.need_project"), true);
            return;
        }
        ct_measure_modal.open(null, {
            title: t("pilot.measures.new_title"),
            saveLabel: t("pilot.action.create"),
            hideFields: ["type"],
            journalReadOnly: true,
            fieldMap: { statut: "status", responsable: "assignee", echeance: "due_date" },
            statusOptions: [
                { value: "planned", label: t("pilot.measure.status.planned") },
                { value: "in_progress", label: t("pilot.measure.status.in_progress") },
                { value: "completed", label: t("pilot.measure.status.completed") },
                { value: "backlog", label: t("pilot.measure.status.backlog") }
            ],
            defaultStatus: "planned",
            // Default to the first project: an empty selection used to close the
            // modal, drop the user's input and only flash a 3-second toast.
            extraFields: [{ key: "project_id", label: t("pilot.measures.remediation_project_required"), type: "refselect", value: projectOpts[0].value, options: projectOpts, placeholder: t("pilot.measures.search_project") }],
            ownerPicker: { pickerId: "pilot-new-measure-owner", directoryUrl: "api/directory", sourceUrl: null, refs: true, functionsUrl: "api/functions" }
        }).then(function (result) {
            if (!result || result.__deleted)
                return;
            if (!result.project_id) {
                showStatus(t("pilot.measures.must_attach_project"), true);
                return;
            }
            _fetch("/measures", { method: "POST", body: result }).then(function (created) {
                showStatus(t("pilot.measures.created", { ref: created.source_id }));
                _loadMeasures().then(function () { _renderPanel(); });
            }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message || e }), true); });
        });
    };
    function _syncMeasuresBackground() {
        _syncStatus = t("pilot.sync.in_progress");
        return _fetch("/measures/sync", { method: "POST" }).then(function (report) {
            var parts = [];
            for (var mod in report) {
                var r = report[mod];
                if (r.error)
                    parts.push(t("pilot.sync.module_error", { mod: mod }));
                else
                    parts.push(t("pilot.sync.module_measures", { mod: mod, n: r.added + r.updated }));
            }
            _syncStatus = t("pilot.sync.last_prefix") + new Date().toLocaleTimeString() + " (" + parts.join(", ") + ")";
        }).catch(function () {
            // Syncing is admin-only; a non-admin gets 403 here. That's expected —
            // don't surface it as an error, the cached measures still load below.
            _syncStatus = "";
        }).then(function () {
            // ALWAYS load the cached measures afterwards, whether or not the sync
            // ran. Otherwise a non-admin (403 on /sync) never reached _loadMeasures
            // and saw an empty list even when the cache was populated.
            return _loadMeasures();
        });
    }
    // ═══════════════════════════════════════════════════════════════
    // PROJETS
    // ═══════════════════════════════════════════════════════════════
    function _renderProjects(c) {
        if (_editingProject) {
            _renderProjectEdit(c);
            return;
        }
        var h = '<h2>' + t("pilot.projects.title") + '</h2>';
        h += '<div class="pilot-actions">';
        h += '<button class="ct-btn" data-variant="primary" data-click="_newProject">+ ' + t("pilot.projects.new") + '</button>';
        h += '<button class="ct-btn btn-ai" data-click="_aiSuggestProjects" title="' + t("pilot.projects.ai_plan_tooltip") + '">' + t("pilot.projects.ai_plan") + '</button>';
        h += '</div>';
        if (!_projects.length) {
            h += '<div class="ct-ta-c ct-p-8 ct-muted">' + t("pilot.projects.empty") + '</div>';
            c.innerHTML = h;
            return;
        }
        _projects.forEach(function (p) {
            var statusCls = p.status === "completed" ? "completed" : p.status === "in_progress" ? "in_progress" : "planned";
            var prioCls = p.priority === "critical" ? "critical" : p.priority === "high" ? "high" : "";
            h += '<div class="pilot-card ct-clickable" data-click="_editProject" data-args=\'' + _da(p.id) + '\'>';
            h += '<div class="pilot-card-header">';
            h += '<span class="pilot-card-title ct-flex-1">' + esc(p.name) + '</span>';
            if (prioCls)
                h += '<span class="ct-badge" data-tone="' + _pilotTone(prioCls) + '" style="margin-right:var(--ct-s1)">' + tEsc("pilot.project.priority." + p.priority) + '</span>';
            h += '<span class="ct-badge" data-tone="' + _pilotTone(statusCls) + '">' + tEsc("pilot.project.status." + p.status) + '</span>';
            // Inline delete: ghost icon button that turns critical on hover.
            // It was already the right design, under a local name — the primitive carries it.
            h += '<button class="ct-btn" data-variant="danger" data-icon data-size="sm" title="' + t("pilot.action.delete") + '" data-click="_deleteProject" data-args=\'' + _da(p.id) + '\' data-stop>' + _icon("trash", 14) + '</button>';
            h += '</div>';
            if (p.responsible || p.due_date) {
                h += '<div class="ct-text-label ct-muted ct-mb-2">';
                if (p.responsible)
                    h += esc(_ownerName(p.responsible));
                if (p.responsible && p.due_date)
                    h += ' &mdash; ';
                if (p.due_date)
                    h += t("pilot.projects.due_prefix") + esc(p.due_date);
                h += '</div>';
            }
            if ((p.measures_total || 0) > 0) {
                h += '<div class="ct-mb-1">';
                h += '<div class="ct-bg-line ct-r-sm ct-h-8 ct-overflow-hidden">';
                h += '<div style="background:var(--ct-low);height:100%;width:' + p.progress + '%;transition:width 0.3s"></div>';
                h += '</div>';
                h += '<div class="ct-text-label ct-muted ct-mt-1">' + t("pilot.projects.measures_progress", { completed: p.measures_completed || 0, total: p.measures_total || 0, pct: p.progress || 0 }) + '</div>';
                h += '</div>';
            }
            if (p.measures && p.measures.length) {
                h += '<div class="ct-text-label ct-muted">';
                p.measures.forEach(function (m) {
                    h += '<span class="ct-ref" data-module="' + esc(m.module) + '" style="margin-right:var(--ct-s1);margin-bottom:var(--ct-s1)">' + esc(m.source_id) + '</span>';
                });
                h += '</div>';
            }
            h += '</div>';
        });
        c.innerHTML = h;
    }
    function _renderProjectEdit(c) {
        var p = _editingProject;
        var h = '<div class="ct-flex ct-items-center ct-gap-3 ct-mb-4">';
        h += '<button class="ct-btn" data-variant="ghost" data-size="sm" data-click="_backToProjects">&larr; ' + t("pilot.action.back") + '</button>';
        h += '<h2 class="ct-m-0">' + (p.id ? esc(p.name) : t("pilot.projects.new")) + '</h2>';
        // Destructive action: the core danger variant — tinted at rest, solid red
        // on hover. As .btn + inline color it announced nothing and did not follow
        // the theme.
        if (p.id)
            h += '<button class="ct-btn ct-ml-auto" data-variant="danger" data-click="_deleteProject" data-args=\'' + _da(p.id) + '\'>' + t("pilot.action.delete") + '</button>';
        h += '</div>';
        // Form
        h += '<div class="ct-form-grid ct-mb-5">';
        h += '<div><label class="pilot-label">' + t("pilot.projects.name_label") + '</label><input type="text" id="pj-name" class="ct-input" value="' + esc(p.name || '') + '"></div>';
        h += '<div><label class="pilot-label">' + t("pilot.col.owner") + '</label><div id="pj-responsible-slot"></div></div>';
        h += '<div><label class="pilot-label">' + t("pilot.col.status") + '</label><select id="pj-status" class="ct-select">';
        ["planned", "in_progress", "completed", "on_hold"].forEach(function (s) {
            h += '<option value="' + s + '"' + (p.status === s ? ' selected' : '') + '>' + t("pilot.project.status." + s) + '</option>';
        });
        h += '</select></div>';
        h += '<div><label class="pilot-label">' + t("pilot.projects.priority_label") + '</label><select id="pj-priority" class="ct-select">';
        ["low", "medium", "high", "critical"].forEach(function (s) {
            h += '<option value="' + s + '"' + (p.priority === s ? ' selected' : '') + '>' + t("pilot.project.priority." + s) + '</option>';
        });
        h += '</select></div>';
        h += '<div><label class="pilot-label">' + t("pilot.projects.start_date") + '</label><input type="date" id="pj-start" class="ct-input" value="' + esc(p.start_date || '') + '"></div>';
        h += '<div><label class="pilot-label">' + t("pilot.col.due_date") + '</label><input type="date" id="pj-due" class="ct-input" value="' + esc(p.due_date || '') + '"></div>';
        h += '</div>';
        h += '<div class="ct-mb-4"><label class="pilot-label">' + t("pilot.common.description") + '</label><textarea id="pj-desc" class="ct-textarea ct-w-full" rows="6">' + esc(p.description || '') + '</textarea></div>';
        h += '<div class="ct-flex ct-gap-2 ct-mb-6">';
        h += '<button class="ct-btn" data-variant="primary" data-click="_saveProject">' + t("pilot.action.save") + '</button>';
        var cascadeLabel = p.id ? '<label class="ct-text-meta ct-flex ct-items-center ct-gap-1"><input type="checkbox" id="pj-cascade"> ' + t("pilot.projects.cascade_status") + '</label>' : '';
        h += cascadeLabel;
        h += '</div>';
        // Measures section
        if (p.id) {
            h += '<h3>' + t("pilot.projects.linked_measures", { n: (p.measures || []).length }) + '</h3>';
            if (p.measures && p.measures.length) {
                h += '<table class="ct-table"><thead><tr><th>' + t("pilot.col.module") + '</th><th>' + t("pilot.col.ref") + '</th><th>' + t("pilot.col.measure") + '</th><th>' + t("pilot.col.status") + '</th><th></th></tr></thead><tbody>';
                p.measures.forEach(function (m) {
                    h += '<tr>';
                    h += '<td><span class="ct-ref" data-module="' + esc(m.module) + '">' + esc(m.module) + '</span></td>';
                    h += '<td class="ct-mono ct-text-meta">' + esc(m.source_id) + '</td>';
                    h += '<td class="ct-clickable ct-text-accent" data-click="_openMeasure" data-args=\'' + _da(m.module, m.source_id) + '\'>' + esc(m.title) + '</td>';
                    h += '<td><span class="ct-badge" data-tone="' + _pilotTone(m.status) + '">' + esc(t("pilot.measure.status." + m.status)) + '</span></td>';
                    h += '<td><button class="ct-btn" data-variant="ghost" data-icon data-size="xs" data-click="_removeMeasure" data-args=\'' + _da(p.id, m.id) + '\'>' + _icon("trash", 14) + '</button></td>';
                    h += '</tr>';
                });
                h += '</tbody></table>';
            }
            // Add measures picker
            h += '<div class="ct-mt-3">';
            h += '<h4 class="ct-text-meta ct-mb-2">' + t("pilot.projects.add_measures") + '</h4>';
            h += '<div class="ct-flex ct-gap-1 ct-mb-2 ct-items-center">';
            h += '<input type="text" id="pj-measure-search" placeholder="' + t("pilot.measures.search_measure") + '" class="ct-input ct-flex-1" data-input="_searchMeasuresToAdd" data-pass-value data-stop>';
            h += '<button class="ct-btn btn-ai" data-click="_aiSuggestMeasures" data-args=\'' + _da(p.id) + '\' title="' + t("pilot.projects.ai_suggest_tooltip") + '">' + t("pilot.projects.ai_suggest") + '</button>';
            h += '</div>';
            h += '<div id="pj-measure-results"></div>';
            h += '</div>';
        }
        c.innerHTML = h;
        // Responsable — shared ct_userpicker search field (mounted on the slot).
        setTimeout(function () {
            if (typeof ct_userpicker === "undefined" || !ct_userpicker.mount)
                return;
            ct_userpicker.mount({
                slotId: "pj-responsible-slot", pickerId: "pj-responsible",
                value: p.responsible || "", placeholder: t("pilot.common.search"),
                directoryUrl: "api/directory", sourceUrl: null, refs: true, functionsUrl: "api/functions",
            });
        }, 0);
    }
    window._newProject = function () {
        _editingProject = { name: "", status: "planned", priority: "medium", measures: [] };
        _renderPanel();
    };
    window._editProject = function (id) {
        _fetch("/projects/" + id).then(function (p) {
            _editingProject = p;
            _renderPanel();
        }).catch(function (e) { showStatus(t("pilot.projects.open_error", { msg: e.message || e }), true); });
    };
    window._backToProjects = function () {
        _editingProject = null;
        _loadProjects().then(function () { _renderPanel(); });
    };
    window._saveProject = function () {
        if (ct_datepicker.invalid(document.getElementById("pj-start").closest(".ct-form-grid")))
            return; // a refused date
        var nameVal = (document.getElementById("pj-name").value || "").trim();
        if (!nameVal) {
            showStatus(t("pilot.projects.name_required"), true);
            var nm = document.getElementById("pj-name");
            if (nm) {
                nm.focus();
                nm.style.borderColor = "var(--ct-critical)";
            }
            return;
        }
        var data = {
            name: nameVal,
            description: document.getElementById("pj-desc").value,
            status: document.getElementById("pj-status").value,
            priority: document.getElementById("pj-priority").value,
            responsible: (typeof ct_userpicker !== "undefined" && ct_userpicker.getRef) ? ct_userpicker.getRef("pj-responsible") : "",
            start_date: document.getElementById("pj-start").value || null,
            due_date: document.getElementById("pj-due").value || null,
        };
        var cascadeEl = document.getElementById("pj-cascade");
        if (cascadeEl && cascadeEl.checked)
            data.cascade = true;
        var promise;
        if (_editingProject.id) {
            promise = _fetch("/projects/" + _editingProject.id, { method: "PUT", body: data });
        }
        else {
            promise = _fetch("/projects", { method: "POST", body: data });
        }
        promise.then(function (p) {
            _editingProject = p;
            showStatus(p && p.cascade_skipped
                ? t("pilot.projects.saved_cascade_skipped", { n: p.cascade_skipped })
                : t("pilot.projects.saved"));
            _loadProjects().then(function () { _renderPanel(); });
        }).catch(function (e) { showStatus(t("pilot.common.save_error", { msg: e.message || e }), true); });
    };
    window._deleteProject = function (id) {
        if (!confirm(t("pilot.projects.delete_confirm")))
            return;
        _fetch("/projects/" + id, { method: "DELETE" }).then(function () {
            _editingProject = null;
            showStatus(t("pilot.projects.deleted"));
            _loadProjects().then(function () { _renderPanel(); });
        });
    };
    window._removeMeasure = function (projectId, measureId) {
        _fetch("/projects/" + projectId + "/measures/" + measureId, { method: "DELETE" }).then(function () {
            _fetch("/projects/" + projectId).then(function (p) {
                _editingProject = p;
                _renderPanel();
            });
        });
    };
    function memberOfGroup(measureId) {
        return _groups.some(function (g) {
            return (g.members || []).some(function (mm) { return mm.id === measureId; });
        });
    }
    window._searchMeasuresToAdd = function (val) {
        var q = (val || "").toLowerCase();
        var el = document.getElementById("pj-measure-results");
        if (!el)
            return;
        var existingIds = (_editingProject.measures || []).map(function (m) { return m.id; });
        // Groups first. On the action plan they appear as ONE consolidated
        // row, so they were being looked for here under their group title —
        // in vain, the list only offered individual measures. Adding a group
        // attaches its members: the model links a project to measures
        // (ProjectMeasure), a group is not an attachable entity.
        var groupResults = _groups.filter(function (g) {
            var membres = (g.members || []).filter(function (mm) { return existingIds.indexOf(mm.id) < 0; });
            if (!membres.length)
                return false;
            if (!q)
                return true;
            var foin = (g.title || "") + " " + (g.ref || "") + " "
                + membres.map(function (mm) { return (mm.title || "") + " " + (mm.source_id || ""); }).join(" ");
            return foin.toLowerCase().indexOf(q) >= 0;
        });
        var results = _measures.filter(function (m) {
            if (existingIds.indexOf(m.id) >= 0)
                return false;
            // A group member is added along with its group, never on its own:
            // offering it twice would let half a group be attached.
            if (memberOfGroup(m.id))
                return false;
            if (!q)
                return true;
            return ((m.title || "") + " " + (m.source_id || "") + " " + (m.module || "") + " " + (m.entity_name || "")).toLowerCase().indexOf(q) >= 0;
        });
        if (!results.length && !groupResults.length) {
            el.innerHTML = '<div class="ct-muted ct-text-meta">' + t("pilot.common.no_results") + '</div>';
            return;
        }
        var h = '<div class="ct-mb-2"><button class="ct-btn ct-text-label" data-variant="primary" data-size="xs" data-click="_addSelectedMeasures">' + t("pilot.action.add_selection") + '</button></div>';
        h += '<table class="ct-table ct-text-label"><tbody>';
        groupResults.slice(0, 15).forEach(function (g) {
            var membres = (g.members || []).filter(function (mm) { return existingIds.indexOf(mm.id) < 0; });
            h += '<tr>';
            h += '<td class="ct-w-30"><input type="checkbox" class="pj-measure-cb" value="' + esc(membres.map(function (mm) { return mm.id; }).join(",")) + '" data-module="' + esc(t("pilot.groups.linked_badge")) + '" data-ref="' + esc(g.ref || "") + '" data-title="' + esc(g.title || "") + '"></td>';
            h += '<td><span class="ct-badge" data-tone="neutral">' + esc(t("pilot.groups.linked_badge")) + '</span></td>';
            h += '<td class="ct-mono ct-text-data">' + esc(g.ref || "") + '</td>';
            h += '<td>' + esc(g.title || "") + ' <span class="ct-muted ct-text-meta">(' + membres.length + ')</span></td>';
            h += '</tr>';
        });
        results.slice(0, 30).forEach(function (m) {
            h += '<tr>';
            h += '<td class="ct-w-30"><input type="checkbox" class="pj-measure-cb" value="' + esc(m.id) + '" data-title="' + esc(m.title) + '" data-ref="' + esc(m.source_id) + '" data-module="' + esc(m.module) + '"></td>';
            h += '<td><span class="ct-ref" data-module="' + esc(m.module) + '">' + esc(m.module) + '</span></td>';
            h += '<td class="ct-mono ct-text-data">' + esc(m.source_id) + '</td>';
            h += '<td>' + esc(m.title) + '</td>';
            h += '</tr>';
        });
        h += '</tbody></table>';
        el.innerHTML = h;
    };
    window._addSelectedMeasures = function () {
        if (!_editingProject || !_editingProject.id)
            return;
        var cbs = document.querySelectorAll(".pj-measure-cb:checked");
        if (!cbs.length) {
            showStatus(t("pilot.measures.none_selected"));
            return;
        }
        var ids = [];
        var lines = [];
        cbs.forEach(function (cb) {
            // A group checkbox carries the ids of all its members.
            cb.value.split(",").forEach(function (id) { if (id)
                ids.push(id); });
            lines.push("[" + cb.getAttribute("data-module") + "] " + cb.getAttribute("data-ref") + " — " + cb.getAttribute("data-title"));
        });
        _fetch("/projects/" + _editingProject.id + "/measures", { method: "POST", body: { measure_ids: ids } }).then(function (p) {
            _editingProject = p;
            // Append measure titles to description
            var descEl = document.getElementById("pj-desc");
            var currentDesc = descEl ? descEl.value : (p.description || "");
            var addition = lines.join("\n");
            var newDesc = currentDesc ? currentDesc + "\n\n" + addition : addition;
            // Save description
            return _fetch("/projects/" + p.id, { method: "PUT", body: { description: newDesc } });
        }).then(function (p) {
            _editingProject = p;
            showStatus(t("pilot.measures.added_n", { n: ids.length }));
            _loadProjects().then(function () { _renderPanel(); });
        });
    };
    // ═══════════════════════════════════════════════════════════════
    // AI ASSISTANT
    // ═══════════════════════════════════════════════════════════════
    // The language a model is asked to answer in: the one of the interface.
    function _aiAnswerLanguage() {
        return _locale === "fr" ? "French" : "English";
    }
    function _aiCall(systemPrompt, userPrompt) {
        return _fetch("/ai/complete", {
            method: "POST",
            body: { system: systemPrompt, user: userPrompt,
                provider: (window._aiRuntime && window._aiRuntime.provider) || "anthropic",
                model: (window._aiRuntime && window._aiRuntime.model) || "claude-sonnet-4-6" }
        }).then(function (r) {
            var text = (r && r.text) || "";
            var match = text.match(/```(?:json)?\s*([\s\S]*?)```/);
            if (match)
                text = match[1];
            try {
                return JSON.parse(text);
            }
            catch (e) {
                var first = text.indexOf("{");
                var last = text.lastIndexOf("}");
                if (first >= 0 && last > first) {
                    try {
                        return JSON.parse(text.substring(first, last + 1));
                    }
                    catch (e2) { }
                }
                throw new Error(t("pilot.ai.invalid_response"));
            }
        });
    }
    var _aiSuggestedMeasures = [];
    var _aiSuggestedProjects = [];
    var _aiSuggestProjectId = null;
    window._aiSuggestMeasures = function (projectId) {
        if (!_editingProject)
            return;
        var nameEl = document.getElementById("pj-name");
        var descEl = document.getElementById("pj-desc");
        var name = nameEl ? nameEl.value.trim() : _editingProject.name;
        var desc = descEl ? descEl.value.trim() : (_editingProject.description || "");
        if (!name && !desc) {
            alert(t("pilot.projects.ai_need_name"));
            return;
        }
        var existingIds = (_editingProject.measures || []).map(function (m) { return m.id; });
        var available = _measures.filter(function (m) { return existingIds.indexOf(m.id) < 0; });
        if (!available.length) {
            _aiShowError(t("pilot.ai.suggested_measures"), t("pilot.ai.no_measures_available"));
            return;
        }
        _aiSuggestProjectId = projectId;
        _aiShowLoading(t("pilot.ai.suggested_for", { name: name }), t("pilot.ai.analyzing_project"));
        var system = "You are a CISO assistant who helps organise a security action plan into thematic projects. " +
            "You are given a project (name + description) and a list of candidate actions coming from several modules (Risk, Compliance, Vendor, Asset, Access, Audit). " +
            "Select the actions that fit the project best, going by their content and their context. " +
            "Write the reasons in " + _aiAnswerLanguage() + ". " +
            "Respond STRICTLY in valid JSON, with no text around it and no markdown block, in this format: " +
            "{\"measures\": [{\"id\": \"<action id>\", \"reason\": \"<short sentence explaining the link>\"}]}. " +
            "Pick between 3 and 15 relevant actions at most. If no action fits, return {\"measures\": []}.";
        var user = "PROJECT\nName: " + name + "\nDescription: " + (desc || "(none)") + "\n\n" +
            "AVAILABLE ACTIONS (id | module | reference | title)\n" +
            available.map(function (m) {
                return m.id + " | " + m.module + " | " + m.source_id + " | " + (m.title || "");
            }).join("\n");
        _aiCall(system, user).then(function (parsed) {
            var picks = (parsed && parsed.measures) || [];
            var byId = {};
            available.forEach(function (m) { byId[m.id] = m; });
            var rows = picks.map(function (p) {
                var m = byId[p.id];
                if (!m)
                    return null;
                return { measure: m, reason: p.reason || "" };
            }).filter(Boolean);
            _aiSuggestedMeasures = rows;
            _aiRenderSuggestedMeasures(name);
        }).catch(function (e) {
            _aiShowError(t("pilot.ai.suggested_measures"), t("pilot.ai.error", { msg: esc(e.message || String(e)) }));
        });
    };
    function _aiRenderSuggestedMeasures(projectName) {
        var p = _aiEnsurePanel();
        p.title.textContent = t("pilot.ai.suggested_for", { name: projectName });
        if (!_aiSuggestedMeasures.length) {
            p.body.innerHTML = '<div class="ai-empty">' + t("pilot.ai.no_measures_proposed") + '</div>';
            p.footer.innerHTML = '<button class="ct-btn" data-click="_aiClosePanel">' + t("pilot.action.close") + '</button>';
            return;
        }
        var h = '<div class="ct-text-meta ct-muted ct-mb-3">';
        h += t("pilot.ai.suggested_count", { n: _aiSuggestedMeasures.length });
        h += ' <button class="ct-btn" data-variant="ghost" data-size="sm" data-click="_aiToggleAllMeasures">' + t("pilot.ai.toggle_all") + '</button>';
        h += '</div>';
        _aiSuggestedMeasures.forEach(function (r, i) {
            var m = r.measure;
            h += '<div class="ai-card">';
            h += '<div class="ai-card-row">';
            h += '<input type="checkbox" class="ai-card-cb ai-meas-cb" checked value="' + esc(m.id) + '" data-idx="' + i + '">';
            h += '<div class="ai-card-content">';
            h += '<div class="ai-card-title">' + esc(m.title) + '</div>';
            h += '<div class="ai-card-meta"><span class="ct-ref" data-module="' + esc(m.module) + '">' + esc(m.module) + '</span> ' +
                '<span class="ct-mono">' + esc(m.source_id) + '</span>';
            if (m.entity_name && m.entity_name !== m.title)
                h += ' &middot; ' + esc(m.entity_name);
            h += '</div>';
            if (r.reason)
                h += '<div class="ai-card-reason">' + esc(r.reason) + '</div>';
            h += '</div></div></div>';
        });
        p.body.innerHTML = h;
        p.footer.innerHTML =
            '<button class="ct-btn" data-click="_aiClosePanel">' + t("pilot.action.cancel") + '</button>' +
                '<button class="ct-btn" data-variant="primary" data-click="_aiAddSuggestedMeasures">' + t("pilot.action.add_selection") + '</button>';
    }
    window._aiToggleAllMeasures = function () {
        var cbs = document.querySelectorAll(".ai-meas-cb");
        var anyUnchecked = false;
        cbs.forEach(function (cb) { if (!cb.checked)
            anyUnchecked = true; });
        cbs.forEach(function (cb) { cb.checked = anyUnchecked; });
    };
    window._aiAddSuggestedMeasures = function () {
        if (!_aiSuggestProjectId)
            return;
        var cbs = document.querySelectorAll(".ai-meas-cb:checked");
        if (!cbs.length) {
            showStatus(t("pilot.measures.none_selected"));
            return;
        }
        var ids = [];
        cbs.forEach(function (cb) { ids.push(cb.value); });
        _fetch("/projects/" + _aiSuggestProjectId + "/measures", { method: "POST", body: { measure_ids: ids } }).then(function (p) {
            _editingProject = p;
            _aiClosePanel();
            showStatus(t("pilot.measures.added_n", { n: ids.length }));
            _loadProjects().then(function () { _renderPanel(); });
        }).catch(function (e) {
            _aiShowError(t("pilot.ai.suggested_measures"), t("pilot.ai.add_error", { msg: esc(e.message || String(e)) }));
        });
    };
    var _aiSuggestedAdditions = [];
    window._aiSuggestProjects = function () {
        if (!_measures.length) {
            _aiShowError(t("pilot.ai.action_plan"), t("pilot.ai.no_measures_sync"));
            return;
        }
        // Compute orphan measures (not yet linked to any project)
        var assigned = {};
        _projects.forEach(function (p) {
            (p.measures || []).forEach(function (m) { assigned[m.id] = true; });
        });
        var orphans = _measures.filter(function (m) { return !assigned[m.id]; });
        if (!orphans.length) {
            _aiShowError(t("pilot.ai.action_plan"), t("pilot.ai.all_attached"));
            return;
        }
        // Prompt for custom instructions before calling the AI
        var customInstruction = prompt(t("pilot.ai.custom_instructions_prompt"));
        if (customInstruction === null)
            return; // cancelled
        _aiShowLoading(t("pilot.ai.action_plan"), t("pilot.ai.analyzing_orphans", { n: orphans.length }));
        var system = "You are a CISO assistant who helps structure an action plan into thematic projects. " +
            "You are given: (1) the list of EXISTING PROJECTS with their description AND the actions they already hold (which reveals the real theme of the project), (2) the list of ORPHAN ACTIONS (actions attached to NO project so far). " +
            "To decide whether an orphan action joins an existing project, rely MAINLY on the thematic similarity between the orphan action and the actions already in the project (same module? same entity? same kind of action? same security objective?). The description of the project comes second — the actions it already holds are the truth. " +
            "For EACH orphan action, decide:\n" +
            "  - EITHER to attach it to an existing project that already holds actions of the same theme (strongly prefer this option);\n" +
            "  - OR to suggest a NEW thematic project, only if NO existing project holds an action of the same theme.\n" +
            "STRICT RULES:\n" +
            "  - NEVER suggest a new project whose theme is already present in an existing project (even partly). Use the addition.\n" +
            "  - Each orphan action appears in at most one recommendation.\n" +
            "  - Justify each attachment in ONE sentence that explicitly quotes the existing action of the project sharing the theme (e.g. 'Like action RSK-012 already there, this action deals with privileged access management').\n" +
            "  - If an orphan action really fits nowhere, ignore it (put it in no output).\n" +
            "  - At most 5 new projects, at least 2 actions each.\n" +
            "Write the names, descriptions and reasons in " + _aiAnswerLanguage() + ".\n" +
            "Respond STRICTLY in valid JSON, with no text around it and no markdown block, in this format:\n" +
            "{\n" +
            "  \"additions\": [{\"project_id\": \"<id>\", \"measure_ids\": [\"<id1>\"], \"reason\": \"<sentence quoting an existing action of the project>\"}],\n" +
            "  \"new_projects\": [{\"name\": \"<short name>\", \"description\": \"<2-3 sentences>\", \"priority\": \"low|medium|high|critical\", \"measure_ids\": [\"<id1>\", \"<id2>\"]}]\n" +
            "}";
        var user = "EXISTING PROJECTS\n";
        if (_projects.length) {
            _projects.forEach(function (p) {
                user += "\n--- Project " + p.id + " ---\n";
                user += "Name: " + (p.name || "") + "\n";
                user += "Description: " + ((p.description || "(no description)").replace(/\n/g, " ")) + "\n";
                user += "Status: " + (p.status || "?") + " | Priority: " + (p.priority || "?") + "\n";
                var pms = p.measures || [];
                user += "Actions already attached (" + pms.length + "):\n";
                if (!pms.length) {
                    user += "  (no action yet — rely on the name and the description only)\n";
                }
                else {
                    pms.slice(0, 25).forEach(function (m) {
                        user += "  - [" + m.module + "] " + m.source_id + " | " + (m.title || "") +
                            (m.entity_name && m.entity_name !== m.title ? " (" + m.entity_name + ")" : "") + "\n";
                    });
                    if (pms.length > 25)
                        user += "  ... and " + (pms.length - 25) + " more\n";
                }
            });
        }
        else {
            user += "(no existing project)\n";
        }
        user += "\n\nORPHAN ACTIONS (id | module | reference | title | entity | status)\n" +
            orphans.map(function (m) {
                return m.id + " | " + m.module + " | " + m.source_id + " | " + (m.title || "") +
                    " | " + (m.entity_name || "") + " | " + (m.status || "");
            }).join("\n");
        if (customInstruction && customInstruction.trim()) {
            user += "\n\nADDITIONAL INSTRUCTION FROM THE USER:\n" + customInstruction.trim();
        }
        _aiCall(system, user).then(function (parsed) {
            _aiSuggestedAdditions = (parsed && parsed.additions) || [];
            _aiSuggestedProjects = (parsed && parsed.new_projects) || [];
            _aiRenderSuggestedPlan();
        }).catch(function (e) {
            _aiShowError(t("pilot.ai.action_plan"), t("pilot.ai.error", { msg: esc(e.message || String(e)) }));
        });
    };
    function _aiRenderSuggestedPlan() {
        var p = _aiEnsurePanel();
        p.title.textContent = t("pilot.ai.action_plan_proposed");
        var measureById = {};
        _measures.forEach(function (m) { measureById[m.id] = m; });
        var projectById = {};
        _projects.forEach(function (pr) { projectById[pr.id] = pr; });
        // Filter additions and new_projects to only valid measures
        var validAdditions = (_aiSuggestedAdditions || []).map(function (a) {
            var ids = (a.measure_ids || []).filter(function (id) { return measureById[id]; });
            return { project_id: a.project_id, measure_ids: ids, reason: a.reason || "", project: projectById[a.project_id] };
        }).filter(function (a) { return a.project && a.measure_ids.length > 0; });
        var validNewProjects = (_aiSuggestedProjects || []).map(function (np) {
            var ids = (np.measure_ids || []).filter(function (id) { return measureById[id]; });
            return { name: np.name, description: np.description, priority: np.priority, measure_ids: ids };
        }).filter(function (np) { return np.measure_ids.length > 0; });
        if (!validAdditions.length && !validNewProjects.length) {
            p.body.innerHTML = '<div class="ai-empty">' + t("pilot.ai.no_action_proposed") + '</div>';
            p.footer.innerHTML = '<button class="ct-btn" data-click="_aiClosePanel">' + t("pilot.action.close") + '</button>';
            return;
        }
        _aiSuggestedAdditions = validAdditions;
        _aiSuggestedProjects = validNewProjects;
        var totalMeasures = 0;
        validAdditions.forEach(function (a) { totalMeasures += a.measure_ids.length; });
        validNewProjects.forEach(function (np) { totalMeasures += np.measure_ids.length; });
        var h = '<div class="ct-text-meta ct-muted ct-mb-3">';
        h += t("pilot.ai.plan_summary", { total: totalMeasures, adds: validAdditions.length, news: validNewProjects.length });
        h += '</div>';
        if (validAdditions.length) {
            h += '<h4 style="font-size:var(--ct-text-meta);margin:var(--ct-s3) 0 var(--ct-s2);color:var(--ct-info-ink)">' + t("pilot.ai.additions_heading") + '</h4>';
            validAdditions.forEach(function (a, i) {
                h += '<div class="ai-card">';
                h += '<div class="ai-card-row">';
                h += '<input type="checkbox" class="ai-card-cb ai-add-cb" checked value="' + i + '">';
                h += '<div class="ai-card-content">';
                h += '<div class="ai-card-title">&rarr; ' + esc(a.project.name) + '</div>';
                h += '<div class="ai-card-meta">' + t("pilot.ai.measures_to_add", { n: a.measure_ids.length }) + '</div>';
                h += '<div class="ai-card-badges">';
                a.measure_ids.forEach(function (id) {
                    var m = measureById[id];
                    h += '<span class="ct-ref" data-module="' + esc(m.module) + '" title="' + esc(m.title) + '">' + esc(m.source_id) + '</span>';
                });
                h += '</div>';
                if (a.reason)
                    h += '<div class="ai-card-reason ct-mt-1">' + esc(a.reason) + '</div>';
                h += '</div></div></div>';
            });
        }
        if (validNewProjects.length) {
            h += '<h4 style="font-size:var(--ct-text-meta);margin:var(--ct-s4) 0 var(--ct-s2);color:var(--ct-info-ink)">' + t("pilot.ai.new_projects_heading") + '</h4>';
            validNewProjects.forEach(function (np, i) {
                h += '<div class="ai-card">';
                h += '<div class="ai-card-row">';
                h += '<input type="checkbox" class="ai-card-cb ai-newproj-cb" checked value="' + i + '">';
                h += '<div class="ai-card-content">';
                h += '<div class="ai-card-title">' + (np.name ? esc(np.name) : t("pilot.common.unnamed"));
                if (np.priority)
                    h += ' <span class="ct-badge ct-ml-1" data-tone="' + _pilotTone(np.priority) + '">' + tEsc("pilot.project.priority." + np.priority) + '</span>';
                h += '</div>';
                if (np.description)
                    h += '<div class="ai-card-reason" style="font-style:normal;margin-bottom:var(--ct-s1)">' + esc(np.description) + '</div>';
                h += '<div class="ai-card-meta">' + t("pilot.ai.measures_count_colon", { n: np.measure_ids.length }) + '</div>';
                h += '<div class="ai-card-badges">';
                np.measure_ids.forEach(function (id) {
                    var m = measureById[id];
                    h += '<span class="ct-ref" data-module="' + esc(m.module) + '" title="' + esc(m.title) + '">' + esc(m.source_id) + '</span>';
                });
                h += '</div></div></div></div>';
            });
        }
        p.body.innerHTML = h;
        p.footer.innerHTML =
            '<button class="ct-btn" data-click="_aiClosePanel">' + t("pilot.action.cancel") + '</button>' +
                '<button class="ct-btn" data-variant="primary" data-click="_aiApplySuggestedPlan">' + t("pilot.ai.apply_selection") + '</button>';
    }
    window._aiApplySuggestedPlan = function () {
        var addCbs = document.querySelectorAll(".ai-add-cb:checked");
        var newCbs = document.querySelectorAll(".ai-newproj-cb:checked");
        if (!addCbs.length && !newCbs.length) {
            showStatus(t("pilot.ai.no_action_selected"));
            return;
        }
        var pickedAdditions = [];
        addCbs.forEach(function (cb) {
            var idx = parseInt(cb.value);
            if (_aiSuggestedAdditions[idx])
                pickedAdditions.push(_aiSuggestedAdditions[idx]);
        });
        var pickedNew = [];
        newCbs.forEach(function (cb) {
            var idx = parseInt(cb.value);
            if (_aiSuggestedProjects[idx])
                pickedNew.push(_aiSuggestedProjects[idx]);
        });
        _aiShowLoading(t("pilot.ai.action_plan"), t("pilot.ai.applying", { n: pickedAdditions.length + pickedNew.length }));
        var chain = Promise.resolve();
        var addedCount = 0;
        var createdCount = 0;
        pickedAdditions.forEach(function (a) {
            chain = chain.then(function () {
                return _fetch("/projects/" + a.project_id + "/measures", { method: "POST", body: { measure_ids: a.measure_ids } })
                    .then(function () { addedCount += a.measure_ids.length; });
            });
        });
        pickedNew.forEach(function (np) {
            chain = chain.then(function () {
                return _fetch("/projects", { method: "POST", body: {
                        name: (np.name || t("pilot.ai.default_project_name")).trim(),
                        description: np.description || "",
                        status: "planned",
                        priority: np.priority || "medium",
                    } }).then(function (proj) {
                    if (!np.measure_ids.length)
                        return;
                    return _fetch("/projects/" + proj.id + "/measures", { method: "POST", body: { measure_ids: np.measure_ids } });
                }).then(function () { createdCount++; });
            });
        });
        chain.then(function () {
            _aiClosePanel();
            var msg = [];
            if (addedCount)
                msg.push(t("pilot.measures.added_n", { n: addedCount }));
            if (createdCount)
                msg.push(t("pilot.projects.created_n", { n: createdCount }));
            showStatus(msg.join(", ") || t("pilot.ai.plan_applied"));
            _loadProjects().then(function () { _renderPanel(); });
        }).catch(function (e) {
            _aiShowError(t("pilot.ai.action_plan"), t("pilot.common.error_msg", { msg: esc(e.message || String(e)) }));
        });
    };
    // ═══════════════════════════════════════════════════════════════
    // DIRECTORY (Personnel)
    // ═══════════════════════════════════════════════════════════════
    var _directory = [];
    // _editPerson state removed — person editing is driven by ct_modal now.
    function _loadDirectory() {
        return _fetch("/directory").then(function (data) { _directory = data || []; });
    }
    function _renderDirectory(c) {
        Promise.all([_loadDirectory(), _loadFunctions()]).then(function () { _doRenderDirectory(c); }).catch(function () { _doRenderDirectory(c); });
    }
    /** People or functions (FEAT-76): the two tabs of the directory. */
    var _dirView = "people";
    function _dirTabs() {
        var tab = function (view, label, n) {
            return '<button type="button" class="ct-tab" role="tab" aria-selected="' + (_dirView === view) + '" data-click="_dirSetView" data-args=\'' + _da(view) + '\'>'
                + esc(label) + ' <span class="ct-count">' + n + '</span></button>';
        };
        return '<div class="ct-tabs ct-mb-3" role="tablist">' + tab("people", t("pilot.directory.tab_people"), _directory.length)
            + tab("functions", t("pilot.functions.tab"), _functions.length) + '</div>';
    }
    window._dirSetView = function (view) { _dirView = view === "functions" ? "functions" : "people"; _renderPanel(); };
    /** People and functions are edited by every account that writes (admin and
     *  user); a viewer reads them. The server holds the same rule. */
    function _dirCanWrite() { var u = window._currentUser; return !u || u.role !== "viewer"; }
    function _dirIsAdmin() { var u = window._currentUser; return !u || u.role === "admin"; }
    // The People search: rows are shown or hidden in place, so the field keeps its
    // focus and caret while typing; the query survives a re-render, as typed.
    var _dirQueryTyped = "";
    var _dirQuery = "";
    function _dirFold(v) { return String(v || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, ""); }
    function _dirMatches(p, q) {
        if (!q)
            return true;
        var hay = [p.nom, p.prenom, p.email, _personFunctions(p), p.departement, p.site,
            t("pilot.directory.status." + p.statut), p.type_contrat ? t("pilot.directory.contract." + p.type_contrat) : ""].join(" ");
        return _dirFold(hay).indexOf(q) >= 0;
    }
    function _dirRowClass(names) {
        var cls = names.filter(Boolean).join(" ");
        return cls ? ' class="' + cls + '"' : "";
    }
    window._dirFilter = function (val) {
        _dirQueryTyped = String(val || "");
        _dirQuery = _dirFold(_dirQueryTyped.trim());
        var shown = 0;
        document.querySelectorAll("tr[data-dir-row]").forEach(function (row) {
            var p = _directory[parseInt(row.dataset.dirRow || "", 10)];
            var ok = !!p && _dirMatches(p, _dirQuery);
            row.classList.toggle("ct-hidden", !ok);
            if (ok)
                shown++;
        });
        var none = document.getElementById("dir-no-match");
        if (none)
            none.classList.toggle("ct-hidden", shown > 0);
    };
    function _doRenderDirectory(c) {
        if (_dirView === "functions") {
            c.innerHTML = _dirTabs() + _functionsHtml();
            return;
        }
        var h = _dirTabs() + '<div class="ct-row ct-row-between ct-mb-3">';
        h += '<h2>' + t("pilot.directory.title", { n: _directory.length }) + '</h2>';
        h += '<div class="ct-flex ct-gap-1">';
        var canWrite = _dirCanWrite();
        if (canWrite)
            h += '<button class="ct-btn" data-variant="primary" data-click="_dirAddPerson">' + t("pilot.action.add") + '</button>';
        if (_dirIsAdmin()) {
            h += '<button class="ct-btn" data-click="_dirImportCsv">' + t("pilot.directory.import_csv") + '</button>';
            h += '<button class="ct-btn" data-click="_dirCsvTemplate" title="' + t("pilot.directory.csv_template_tooltip") + '">' + t("pilot.directory.csv_template") + '</button>';
        }
        h += '<button class="ct-btn" data-click="_dirExportForAccess" title="' + t("pilot.directory.export_access_tooltip") + '">' + t("pilot.directory.export_access") + '</button>';
        h += '</div></div>';
        if (!_directory.length) {
            h += '<div class="ct-muted ct-p-5 ct-ta-c">' + t("pilot.directory.empty") + '</div>';
            c.innerHTML = h;
            return;
        }
        h += '<div class="ct-mb-3"><input type="search" id="dir-search" class="ct-input ct-maxw-300" autocomplete="off" placeholder="'
            + esc(t("pilot.directory.search")) + '" value="' + esc(_dirQueryTyped) + '" data-input="_dirFilter" data-pass-value></div>';
        var shown = 0;
        h += '<table class="ct-table"><thead><tr>';
        h += '<th>' + t("pilot.directory.col_lastname") + '</th><th>' + t("pilot.directory.col_firstname") + '</th><th>' + t("pilot.directory.col_email") + '</th><th>' + t("pilot.directory.col_function") + '</th><th>' + t("pilot.directory.col_department") + '</th><th>' + t("pilot.col.status") + '</th><th>' + t("pilot.directory.col_contract") + '</th><th>' + t("pilot.directory.col_site") + '</th>';
        h += '</tr></thead><tbody>';
        _directory.forEach(function (p, i) {
            var cls = p.statut === "inactif" ? ' style="opacity:0.5"' : '';
            var locked = p.sync_source === "access";
            var match = _dirMatches(p, _dirQuery);
            if (match)
                shown++;
            h += '<tr' + cls + ' data-dir-row="' + i + '"' + (canWrite ? ' data-click="_dirEditPerson" data-args=\'' + _da(i) + '\'' : '')
                + _dirRowClass([canWrite ? "ct-clickable" : "", match ? "" : "ct-hidden"]) + '>';
            h += '<td class="ct-strong">' + esc(p.nom)
                + (locked ? ' <span class="ct-badge" data-tone="medium" title="' + t("pilot.directory.hr_managed_tooltip") + '">' + t("pilot.directory.hr_badge") + '</span>' : '')
                + '</td>';
            h += '<td>' + esc(p.prenom) + '</td>';
            h += '<td class="ct-text-meta">' + esc(p.email) + '</td>';
            h += '<td class="ct-text-meta">' + esc(_personFunctions(p)) + '</td>';
            h += '<td class="ct-text-meta">' + esc(p.departement) + '</td>';
            h += '<td><span class="ct-badge" data-tone="' + _pilotTone(p.statut) + '">' + esc(t("pilot.directory.status." + p.statut)) + '</span></td>';
            h += '<td class="ct-text-meta">' + (p.type_contrat ? esc(t("pilot.directory.contract." + p.type_contrat)) : "—") + '</td>';
            h += '<td class="ct-text-meta">' + esc(p.site) + '</td>';
            h += '</tr>';
        });
        h += '</tbody></table>';
        h += '<div id="dir-no-match" class="ct-muted ct-p-5 ct-ta-c' + (shown ? ' ct-hidden' : '') + '">' + t("pilot.directory.no_match") + '</div>';
        c.innerHTML = h;
    }
    // ── Functions of the organisation (FEAT-76) ─────────────────────
    /** The modules whose owner and responsible fields store references (same
     *  list as REF_MODULES in src/routes/functions.py). Another module's measure
     *  is given a name, as before. */
    var _REF_MODULES = ["pilot", "asset", "access", "compliance", "risk"];
    /** The name an owner or responsible value stands for: a person or a
     *  function of the directory, else the value as stored. */
    function _ownerName(value) {
        return typeof ct_userpicker !== "undefined" && ct_userpicker && ct_userpicker.refLabel ? ct_userpicker.refLabel(value, _directory, _functions) : (value || "");
    }
    // A function ("CISO") is held by people of the directory; the modules use it as
    // an owner or a responsible (`fn:<id>`) and notify each of its active holders.
    var _functions = [];
    function _loadFunctions() {
        return _fetch("/functions").then(function (data) { _functions = data || []; });
    }
    function _personName(p) {
        return ((p.prenom || "") + " " + (p.nom || "")).trim() || p.email || "";
    }
    /** A holder counts while they are with the organisation (not left, not yet
     *  arrived): only they are notified. */
    function _isActiveHolder(p) {
        return !!p && p.statut !== "inactif" && p.statut !== "recrutement";
    }
    /** The names of the functions a person holds; the older free-text title
     *  (HR import, before the functions) when they hold none. */
    function _personFunctions(p) {
        var held = _functions.filter(function (f) { return !!p.id && f.members.indexOf(p.id) >= 0; }).map(function (f) { return f.nom; });
        return held.length ? held.join(", ") : (p.fonction || "");
    }
    /** The person window's Functions field: the organisation's functions to tick. */
    function _dirFunctionsField(p) {
        var h = '<div class="ct-form-row"><span class="ct-label">' + esc(t("pilot.directory.col_function")) + '</span>'
            + ct_userpicker.renderMulti({ id: "pdm-functions", empty: t("pilot.directory.no_function"),
                items: _functions.map(function (f) { return { value: f.id, label: f.nom, meta: f.description }; }),
                selected: _functions.filter(function (f) { return !!p.id && f.members.indexOf(p.id) >= 0; }).map(function (f) { return f.id; }) });
        var held = _functions.some(function (f) { return !!p.id && f.members.indexOf(p.id) >= 0; });
        if (p.fonction && !held)
            h += '<span class="ct-hint">' + esc(t("pilot.directory.legacy_title", { title: p.fonction })) + '</span>';
        return h + '</div>';
    }
    function _functionsHtml() {
        var h = '<div class="ct-row ct-row-between ct-mb-3"><h2>' + esc(t("pilot.functions.title", { n: _functions.length })) + '</h2>'
            + (_dirCanWrite() ? '<button class="ct-btn" data-variant="primary" data-click="_fnAdd">' + esc(t("pilot.action.add")) + '</button>' : '') + '</div>'
            + '<p class="ct-text-meta ct-muted ct-mb-3">' + esc(t("pilot.functions.intro")) + '</p>';
        if (!_functions.length)
            return h + '<div class="ct-muted ct-p-5 ct-ta-c">' + esc(t("pilot.functions.empty")) + '</div>';
        h += '<table class="ct-table"><thead><tr><th>' + esc(t("pilot.functions.col_name")) + '</th><th>' + esc(t("pilot.functions.col_holders"))
            + '</th><th>' + esc(t("pilot.functions.col_description")) + '</th></tr></thead><tbody>';
        _functions.forEach(function (f, i) {
            var holders = f.members.map(function (id) { return _directory.find(function (p) { return p.id === id; }); });
            var active = holders.filter(_isActiveHolder);
            h += '<tr' + (_dirCanWrite() ? ' class="ct-clickable" data-click="_fnEdit" data-args=\'' + _da(i) + '\'' : '') + ' data-function="' + esc(f.nom) + '">'
                + '<td class="ct-strong">' + esc(f.nom) + '</td><td>'
                + (active.length ? esc(active.map(function (p) { return _personName(p); }).join(", "))
                    : '<span class="ct-badge" data-tone="high">' + esc(t("pilot.functions.no_holder")) + '</span>')
                + '</td><td class="ct-text-meta">' + esc(f.description) + '</td></tr>';
        });
        return h + '</tbody></table>';
    }
    function _fnOpenModal(idx) {
        var isNew = idx === null;
        var f = isNew ? { id: "", nom: "", description: "", members: [] } : _functions[idx];
        // The people who can hold it; a member who left stays listed (and ticked) so saving does not drop them silently.
        var people = _directory.filter(function (p) { return p.statut !== "inactif" || f.members.indexOf(p.id || "") >= 0; });
        var body = '<div class="ct-form">'
            + '<div class="ct-field"><label class="ct-label" for="fnm-nom">' + esc(t("pilot.functions.col_name")) + '</label>'
            + '<input type="text" class="ct-input" id="fnm-nom" maxlength="255" value="' + esc(f.nom) + '" placeholder="' + esc(t("pilot.functions.name_placeholder")) + '"></div>'
            + '<div class="ct-field"><label class="ct-label" for="fnm-description">' + esc(t("pilot.functions.col_description")) + '</label>'
            + '<textarea class="ct-textarea" id="fnm-description" rows="2">' + esc(f.description) + '</textarea></div>'
            + '<div class="ct-field"><span class="ct-label">' + esc(t("pilot.functions.col_holders")) + '</span>'
            + ct_userpicker.renderMulti({ id: "fnm-members", selected: f.members, empty: t("pilot.directory.empty"),
                items: people.map(function (p) {
                    return { value: p.id || "", label: _personName(p), meta: _isActiveHolder(p) ? (p.departement || "") : t("pilot.directory.status." + p.statut) };
                }) })
            + '<span class="ct-hint">' + esc(t("pilot.functions.holders_hint")) + '</span></div></div>';
        var buttons = [];
        if (!isNew) {
            buttons.push({
                id: "delete", label: t("pilot.action.delete"), danger: true,
                result: function () {
                    setTimeout(function () {
                        ct_modal.confirm({ title: t("pilot.functions.delete_title"), message: t("pilot.functions.delete_msg", { name: f.nom }), danger: true })
                            .then(function (ok) {
                            if (!ok)
                                return;
                            _fetch("/functions/" + f.id, { method: "DELETE" }).then(function () {
                                showStatus(t("pilot.functions.deleted"));
                                _loadFunctions().then(function () { _renderPanel(); });
                            }).catch(function (e) { showStatus(e.message, true); });
                        });
                    }, 0);
                    return { __deleted: true };
                }
            });
        }
        buttons.push({ id: "cancel", label: t("pilot.action.cancel") });
        buttons.push({
            id: "save", label: t("pilot.action.save"), primary: true,
            result: function () {
                var nom = _dirInputValue("fnm-nom");
                if (!nom) {
                    showStatus(t("pilot.functions.name_required"), true);
                    return false;
                }
                var desc = document.getElementById("fnm-description");
                return { nom: nom, description: desc ? desc.value.trim() : "", members: ct_userpicker.getValues("fnm-members") };
            }
        });
        ct_modal.open({ title: isNew ? t("pilot.functions.new") : f.nom, body: body, size: "md", buttons: buttons }).then(function (result) {
            if (!result || result.__deleted)
                return;
            (isNew ? _fetch("/functions", { method: "POST", body: result }) : _fetch("/functions/" + f.id, { method: "PATCH", body: result }))
                .then(function () {
                showStatus(t(isNew ? "pilot.functions.created" : "pilot.functions.updated"));
                _loadFunctions().then(function () { _renderPanel(); });
            }).catch(function (e) { showStatus(e.message, true); });
        });
    }
    window._fnAdd = function () { _fnOpenModal(null); };
    window._fnEdit = function (idx) { _fnOpenModal(parseInt(idx)); };
    var _dirAccounts = [];
    /** The perimeters to pick from: GitHub (Compliance's GH-04 looks for it under
     *  that exact name), then those already given to an account of the directory. */
    function _dirPerimeters() {
        var seen = { github: "GitHub" };
        _directory.concat([{ comptes: _dirAccounts }]).forEach(function (x) {
            (x.comptes || []).forEach(function (a) { if (a && a.perimetre && !seen[a.perimetre.toLowerCase()])
                seen[a.perimetre.toLowerCase()] = a.perimetre; });
        });
        return Object.keys(seen).sort().map(function (k) { return seen[k]; });
    }
    function _dirAccountsTable() {
        if (!_dirAccounts.length)
            return '<p class="fs-xs text-muted">' + esc(t("pilot.directory.no_account")) + '</p>';
        return '<table class="fs-xs"><thead><tr><th>' + esc(t("pilot.directory.col_perimeter")) + '</th><th>' + esc(t("pilot.directory.col_account"))
            + '</th><th>' + esc(t("pilot.directory.col_account_role")) + '</th><th></th></tr></thead><tbody>'
            + _dirAccounts.map(function (a, i) {
                return '<tr data-account="' + esc(a.perimetre + "/" + a.compte) + '"><td class="fw-600">' + esc(a.perimetre) + '</td><td class="ct-mono">' + esc(a.compte)
                    + '</td><td>' + esc(a.role || "—") + '</td><td><button type="button" class="ct-btn" data-variant="danger" data-size="xs" data-icon title="'
                    + esc(t("pilot.directory.remove_account")) + '" aria-label="' + esc(t("pilot.directory.remove_account")) + '" data-click="_dirAccountRemove" data-args=\'' + _da(i) + '\'>'
                    + _icon("trash", 14) + '</button></td></tr>';
            }).join("")
            + '</tbody></table>';
    }
    /** The accounts part of the window: the list, then a line to add one. */
    function _dirAccountsHtml() {
        return '<h4 class="ct-mt-3">' + esc(t("pilot.directory.accounts")) + '</h4>'
            + '<div id="pdm-accounts">' + _dirAccountsTable() + '</div>'
            + '<div class="ct-form-grid ct-mt-2">'
            + '<div class="ct-form-row"><label for="pdm-acc-perimetre">' + esc(t("pilot.directory.col_perimeter")) + '</label>'
            + '<input type="text" id="pdm-acc-perimetre" list="pdm-perimeters" autocomplete="off"><datalist id="pdm-perimeters">'
            + _dirPerimeters().map(function (x) { return '<option value="' + esc(x) + '"></option>'; }).join("") + '</datalist></div>'
            + '<div class="ct-form-row"><label for="pdm-acc-compte">' + esc(t("pilot.directory.col_account")) + '</label>'
            + '<input type="text" id="pdm-acc-compte" class="ct-mono" autocomplete="off" autocapitalize="off" spellcheck="false"></div>'
            + '<div class="ct-form-row"><label for="pdm-acc-role">' + esc(t("pilot.directory.col_account_role")) + '</label>'
            + '<input type="text" id="pdm-acc-role" autocomplete="off"></div>'
            + '<div class="ct-form-row ct-flex ct-justify-end"><button type="button" class="ct-btn" data-size="sm" data-click="_dirAccountAdd">'
            + esc(t("pilot.directory.add_account")) + '</button></div>'
            + '</div><div id="pdm-acc-error" class="fs-xs ct-text-critical" role="alert"></div>';
    }
    function _dirInputValue(id) {
        var el = document.getElementById(id);
        return el ? el.value.trim() : "";
    }
    /** The add line joins the list and empties; false, with the reason, when it
     *  cannot. An empty line is fine. */
    function _dirAccountAdd() {
        var acc = { perimetre: _dirInputValue("pdm-acc-perimetre"), compte: _dirInputValue("pdm-acc-compte"), role: _dirInputValue("pdm-acc-role") };
        var slot = document.getElementById("pdm-acc-error");
        var say = function (key) { if (slot)
            slot.textContent = key ? t(key) : ""; return !key; };
        if (!acc.perimetre && !acc.compte && !acc.role)
            return say("");
        if (!acc.perimetre || !acc.compte)
            return say("pilot.directory.account_required");
        if (acc.perimetre.indexOf(",") >= 0 || acc.perimetre.indexOf(" - ") >= 0)
            return say("pilot.directory.perimeter_chars");
        // the same name in another case is the existing perimeter
        var same = _dirPerimeters().find(function (x) { return x.toLowerCase() === acc.perimetre.toLowerCase(); });
        if (same)
            acc.perimetre = same;
        if (_dirAccounts.some(function (a) { return a.perimetre.toLowerCase() === acc.perimetre.toLowerCase() && a.compte.toLowerCase() === acc.compte.toLowerCase(); }))
            return say("pilot.directory.account_twice");
        _dirAccounts.push(acc);
        ["pdm-acc-perimetre", "pdm-acc-compte", "pdm-acc-role"].forEach(function (id) { var el = document.getElementById(id); if (el)
            el.value = ""; });
        var list = document.getElementById("pdm-accounts");
        if (list)
            list.innerHTML = _dirAccountsTable();
        return say("");
    }
    window._dirAccountAdd = function () { _dirAccountAdd(); };
    window._dirAccountRemove = function (i) {
        _dirAccounts.splice(parseInt(i), 1);
        var list = document.getElementById("pdm-accounts");
        if (list)
            list.innerHTML = _dirAccountsTable();
    };
    function _dirOpenPersonModal(idx) {
        var isNew = (idx === null || idx === undefined);
        var p = isNew ? { nom: "", prenom: "", email: "", fonction: "", departement: "", statut: "actif", type_contrat: "", date_depart: "", telephone: "", site: "", manager_email: "", comptes: [] } : (_directory[idx] || {});
        var title = isNew ? t("pilot.directory.new_person") : ((p.prenom + " " + p.nom).trim() || p.email || t("pilot.directory.person"));
        // Read-only when fed from Access (HR connector). Identities flow
        // Access → Pilot only; editing/deleting here is disabled.
        var locked = !isNew && p.sync_source === "access";
        _dirAccounts = (p.comptes || []).map(function (a) { return { perimetre: a.perimetre, compte: a.compte, role: a.role || "" }; });
        var body = '<div class="ct-tprm-form" style="border:none;padding:0">';
        if (locked) {
            body += '<div style="background:var(--ct-medium-tint);color:var(--ct-medium-ink);border-radius:var(--ct-r-md);padding:var(--ct-s2) var(--ct-s3);margin-bottom:var(--ct-s3);font-size:var(--ct-text-meta)">'
                + t("pilot.directory.access_locked_banner") + '</div>';
        }
        body += '<div class="ct-form-grid">';
        body += _dirModalField("nom", t("pilot.directory.field_lastname"), p.nom, "text", locked);
        body += _dirModalField("prenom", t("pilot.directory.field_firstname"), p.prenom, "text", locked);
        body += '</div><div class="ct-form-grid">';
        // Every module sends a person's notices to this address: moving it is an administrator's.
        body += _dirModalField("email", t("pilot.directory.field_email"), p.email, "email", locked || (!isNew && !_dirIsAdmin()));
        body += _dirModalField("departement", t("pilot.directory.col_department"), p.departement, "text", locked);
        body += '</div>';
        // The functions the person holds (FEAT-76): the organisation's functions,
        // not HR's, so editable even for a person fed by Access.
        body += _dirFunctionsField(p);
        body += '<div class="ct-form-grid">';
        body += _dirModalSelect("statut", t("pilot.col.status"), ["recrutement", "actif", "inactif"], p.statut || "actif", locked, function (o) { return t("pilot.directory.status." + o); });
        body += _dirModalField("site", t("pilot.directory.col_site"), p.site, "text", locked);
        body += '</div><div class="ct-form-grid">';
        body += _dirModalField("telephone", t("pilot.directory.field_phone"), p.telephone, "tel", locked);
        body += '</div><div class="ct-form-grid">';
        // Kept only for a person who left (inactif); the modules read it from here.
        // "" = not said here yet: the modules keep the contract they know.
        body += _dirModalSelect("type_contrat", t("pilot.directory.col_contract"), ["", "interne", "externe", "alternant", "stagiaire"], p.type_contrat || "", locked, function (o) { return o ? t("pilot.directory.contract." + o) : t("pilot.directory.contract.none"); });
        body += _dirModalField("date_depart", t("pilot.directory.field_departure"), p.date_depart, "date", locked);
        body += '</div>';
        if (locked) {
            body += _dirModalUserSelect("manager_email", t("pilot.directory.field_manager"), p.manager_email, p.email, true);
        }
        else {
            body += '<div class="ct-form-row"><label for="pdm-manager">' + esc(t("pilot.directory.field_manager")) + '</label><div id="pdm-manager-slot"></div></div>';
        }
        // The accounts are not HR's: entered here, even for a person fed by Access.
        body += _dirAccountsHtml();
        body += '</div>';
        var buttons = [];
        if (!isNew && !locked) {
            buttons.push({
                id: "delete", label: t("pilot.action.delete"), danger: true,
                result: function () {
                    setTimeout(function () {
                        ct_modal.confirm({
                            title: t("pilot.directory.delete_title"),
                            message: t("pilot.directory.delete_msg"),
                            danger: true
                        }).then(function (ok) {
                            if (!ok)
                                return;
                            _fetch("/directory/" + p.id, { method: "DELETE" }).then(function () {
                                showStatus(t("pilot.directory.person_deleted"));
                                _loadDirectory().then(function () { _renderPanel(); });
                            }).catch(function (e) { showStatus(e.message, true); });
                        });
                    }, 0);
                    return { __deleted: true };
                }
            });
        }
        buttons.push({ id: "cancel", label: t("pilot.action.cancel") });
        buttons.push({
            id: "save", label: t("pilot.action.save"), primary: true,
            result: function () {
                // An account left on the add line is saved with the person, not dropped.
                if (!_dirAccountAdd())
                    return false;
                var held = ct_userpicker.getValues("pdm-functions");
                if (locked)
                    return { comptes: _dirAccounts, functions: held }; // the identity is Access's
                var data = { functions: held };
                ["nom", "prenom", "email", "departement", "statut", "type_contrat", "date_depart", "telephone", "site"].forEach(function (k) {
                    var el = document.getElementById("pdm-" + k);
                    data[k] = el ? (el.value || "") : "";
                });
                if (!data.nom.trim() || !data.prenom.trim() || !data.email.trim()) {
                    showStatus(t("pilot.directory.required_fields"), true);
                    return false;
                }
                // Manager: ct_userpicker returns a label; resolve it to an email
                // against the directory (a person cannot be their own manager).
                var mgrLabel = (typeof ct_userpicker !== "undefined" && ct_userpicker.getValue) ? (ct_userpicker.getValue("pdm-manager") || "").trim() : "";
                var mgrPerson = _directory.find(function (x) {
                    return x.email !== p.email && (((x.prenom + " " + x.nom).trim() === mgrLabel) || (!!x.email && String(x.email).toLowerCase() === mgrLabel.toLowerCase()));
                });
                data.manager_email = mgrPerson ? (mgrPerson.email || "") : mgrLabel;
                data.comptes = _dirAccounts;
                return data;
            }
        });
        ct_modal.open({
            title: title,
            body: body,
            size: "md",
            buttons: buttons,
            onOpen: function () {
                if (locked || typeof ct_userpicker === "undefined" || !ct_userpicker.mount)
                    return;
                var mgr = _directory.find(function (x) { return !!x.email && !!p.manager_email && String(x.email).toLowerCase() === String(p.manager_email).toLowerCase(); });
                var lbl = mgr ? ((mgr.prenom + " " + mgr.nom).trim() || mgr.email || "") : (p.manager_email || "");
                ct_userpicker.mount({ slotId: "pdm-manager-slot", pickerId: "pdm-manager", value: lbl, placeholder: t("pilot.common.search"), directoryUrl: "api/directory", sourceUrl: null });
            }
        }).then(function (result) {
            if (!result || result.__deleted)
                return;
            var promise = isNew
                ? _fetch("/directory", { method: "POST", body: result })
                : _fetch("/directory/" + p.id, { method: "PATCH", body: result });
            promise.then(function () {
                showStatus(isNew ? t("pilot.directory.person_created") : t("pilot.directory.person_updated"));
                Promise.all([_loadDirectory(), _loadFunctions()]).then(function () { _renderPanel(); });
            }).catch(function (e) { showStatus(e.message, true); });
        });
    }
    function _dirModalField(name, label, val, type, disabled) {
        return '<div class="ct-form-row"><label for="pdm-' + name + '">' + esc(label) + '</label>'
            + '<input type="' + (type || "text") + '" id="pdm-' + name + '" value="' + esc(String(val || "")) + '"' + (disabled ? " disabled" : "") + '></div>';
    }
    function _dirModalSelect(name, label, opts, val, disabled, labelFn) {
        var h = '<div class="ct-form-row"><label for="pdm-' + name + '">' + esc(label) + '</label>'
            + '<select id="pdm-' + name + '"' + (disabled ? " disabled" : "") + '>';
        opts.forEach(function (o) {
            h += '<option value="' + esc(o) + '"' + (val === o ? " selected" : "") + '>' + esc(labelFn ? labelFn(o) : o) + '</option>';
        });
        return h + '</select></div>';
    }
    function _dirModalUserSelect(name, label, current, excludeEmail, disabled) {
        var h = '<div class="ct-form-row"><label for="pdm-' + name + '">' + esc(label) + '</label>'
            + '<select id="pdm-' + name + '"' + (disabled ? " disabled" : "") + '>';
        h += '<option value=""' + (!current ? " selected" : "") + '>—</option>';
        var found = false;
        _directory.forEach(function (person) {
            if (excludeEmail && person.email === excludeEmail)
                return; // a person cannot be their own manager
            if (!person.email)
                return;
            var lbl = (person.prenom + " " + person.nom).trim() || person.email;
            var fn = _personFunctions(person);
            if (fn)
                lbl += " (" + fn + ")";
            var sel = (current === person.email);
            if (sel)
                found = true;
            h += '<option value="' + esc(person.email) + '"' + (sel ? " selected" : "") + '>' + esc(lbl) + '</option>';
        });
        // Retro-compat: a manager email not (yet) in the directory keeps its value.
        if (current && !found) {
            h += '<option value="' + esc(current) + '" selected>' + esc(current) + '</option>';
        }
        return h + '</select></div>';
    }
    window._dirAddPerson = function () { _dirOpenPersonModal(null); };
    window._dirEditPerson = function (idx) { _dirOpenPersonModal(parseInt(idx)); };
    // _dirDeletePerson + _editPerson state removed — deletion is now
    // handled inline by the person modal's Supprimer button (ct_modal.confirm).
    // The people kept without the departure date their line gave: the first
    // few lines named with what they read, so the file can be corrected.
    function _dirIgnoredDates(ignored) {
        if (!ignored.length)
            return "";
        var lines = ignored.slice(0, 5).map(function (d) { return t("pilot.directory.import_date_line", { line: d.line, value: d.value }); }).join(", ");
        return " — " + t("pilot.directory.import_ignored_dates", { n: ignored.length, lines: lines + (ignored.length > 5 ? ", …" : "") });
    }
    window._dirImportCsv = function () {
        var el = document.getElementById("csv-import-input");
        if (!el)
            return;
        el.value = "";
        el.onchange = function () {
            if (!el.files || !el.files[0])
                return;
            var fd = new FormData();
            fd.append("file", el.files[0]);
            fetch(BASE + "/directory/import-csv", { method: "POST", body: fd, credentials: "same-origin" })
                .then(function (r) { return r.json(); })
                .then(function (result) {
                showStatus(t("pilot.directory.imported_n", { n: result.imported })
                    + (result.accounts ? " — " + t("pilot.directory.import_accounts", { n: result.accounts }) : "")
                    + (result.dated ? " — " + t("pilot.directory.import_dated", { n: result.dated }) : "")
                    + (result.unreadable ? " — " + t("pilot.directory.import_unreadable", { n: result.unreadable }) : "")
                    + _dirIgnoredDates(result.ignored_dates || []), !!(result.ignored_dates && result.ignored_dates.length)); // stays long enough to note the lines
                _renderPanel();
            }).catch(function (e) { showStatus(e.message, true); });
        };
        el.click();
    };
    // A ready-to-fill file for the import: every column it reads, and example
    // lines — a person with no account, a person with two accounts (one line per
    // account), a person who left. Status and contract take the import's words.
    window._dirCsvTemplate = function () {
        var lines = [
            "nom;prenom;email;fonction;departement;statut;type_contrat;date_depart;telephone;site;manager_email;perimetre;compte;role_compte",
            "Dubois;Claire;claire.dubois@medsecure.example;CISO;Security;actif;interne;;01 23 45 67 89;Lyon;;;;",
            "Martin;Lucas;lucas.martin@medsecure.example;Developer;IT;actif;externe;;;Lyon;claire.dubois@medsecure.example;GitHub;lmartin;maintainer",
            "Martin;Lucas;lucas.martin@medsecure.example;Developer;IT;actif;externe;;;Lyon;claire.dubois@medsecure.example;Active Directory;l.martin;",
            "Petit;Julie;julie.petit@medsecure.example;SOC analyst;Security;inactif;stagiaire;2026-08-31;;Paris;claire.dubois@medsecure.example;;;"
        ];
        _downloadCSV("pilot-directory-template.csv", lines[0], lines.slice(1));
    };
    // Export the Pilot directory in a CSV format directly importable into an Access review.
    // Format: type_compte;email;roles;groups
    //   - type_compte = personnel for HR users, service for accounts whose email looks like a service account
    //   - email       = directory email
    //   - roles       = function (best proxy — Pilot doesn't store per-app rights)
    //   - groups      = department (best proxy)
    window._dirExportForAccess = function () {
        if (!_directory.length) {
            showStatus(t("pilot.directory.empty_export"), true);
            return;
        }
        function csvEscape(v) {
            var s = String(v == null ? "" : v);
            if (s.indexOf(";") >= 0 || s.indexOf('"') >= 0 || s.indexOf("\n") >= 0) {
                return '"' + s.replace(/"/g, '""') + '"';
            }
            return s;
        }
        var lines = ["type_compte;email;roles;groups"];
        var skipped = 0;
        _directory.forEach(function (p) {
            if (!p.email) {
                skipped++;
                return;
            }
            var typeCompte = "personnel";
            // Heuristic: emails like svc-*, svc.*, *@*.local, *service*, administrator → service account
            var em = (p.email || "").toLowerCase();
            if (/^svc[-._]/.test(em) || /service/.test(em) || /@[^@]*\.local$/.test(em) || em === "administrator") {
                typeCompte = "service";
            }
            lines.push([
                csvEscape(typeCompte),
                csvEscape(p.email),
                csvEscape(_personFunctions(p)),
                csvEscape(p.departement || "")
            ].join(";"));
        });
        var csv = lines.join("\n") + "\n";
        var blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        var today = new Date().toISOString().slice(0, 10);
        a.href = url;
        a.download = "pilot-directory-for-access-" + today + ".csv";
        document.body.appendChild(a);
        a.click();
        setTimeout(function () {
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }, 100);
        showStatus(t("pilot.directory.exported_n", { n: _directory.length - skipped }) + (skipped ? t("pilot.directory.skipped_n", { n: skipped }) : ""));
    };
    // ═══════════════════════════════════════════════════════════════
    // USERS
    // ═══════════════════════════════════════════════════════════════
    function _renderUsers(c) {
        Promise.all([_loadUsers(), _loadSuiteRoles()]).then(function () { _doRenderUsers(c); }).catch(function () { _doRenderUsers(c); });
    }
    /** Suite roles (FEAT-80): a right per module defined once, held by users. */
    var _suiteRoles = [];
    // The list could not be read: an account window would show no role ticked
    // and its save would withdraw them all, so it does not open.
    var _suiteRolesFailed = false;
    function _loadSuiteRoles() {
        if (!window._currentUser || window._currentUser.role !== "admin") {
            _suiteRoles = [];
            return Promise.resolve();
        }
        return _fetch("/suite-roles").then(function (r) { _suiteRoles = r || []; _suiteRolesFailed = false; })
            .catch(function () { _suiteRoles = []; _suiteRolesFailed = true; });
    }
    /** Accounts or suite roles: the two tabs of the permissions screen. */
    var _usrView = "users";
    function _usrTabs() {
        var tab = function (view, label, n) {
            return '<button type="button" class="ct-tab" role="tab" aria-selected="' + (_usrView === view) + '" data-click="_usrSetView" data-args=\'' + _da(view) + '\'>'
                + esc(label) + ' <span class="ct-count">' + n + '</span></button>';
        };
        return '<div class="ct-tabs ct-mb-3" role="tablist">' + tab("users", t("pilot.users.tab_users"), _users.length)
            + tab("roles", t("pilot.roles.tab"), _suiteRoles.length) + '</div>';
    }
    window._usrSetView = function (view) { _usrView = view === "roles" ? "roles" : "users"; _renderPanel(); };
    function _modRoleLabel(r) { return r ? t("pilot.users.modrole." + r) : t("pilot.roles.no_access"); }
    // Per-module role definitions
    var _MODULE_ROLES = {
        risk: ["", "viewer", "editor", "admin"],
        vendor: ["", "viewer", "manager", "control", "admin"],
        compliance: ["", "viewer", "editor", "admin"],
        audit: ["", "viewer", "editor", "admin"],
        asset: ["", "viewer", "contributor", "admin"],
        access: ["", "viewer", "manager", "control", "admin"],
        surface: ["", "viewer", "triager", "admin"],
        appsec: ["", "viewer", "triager", "admin"],
        watch: ["", "viewer", "editor", "admin"]
    };
    // Pilot's own right (the account's role, src/suite_roles.py PILOT_LADDER):
    // set by roles and overrides like a module's; an approved account with none
    // is a reader, so a user's cell offers no "no access".
    var _PILOT_LADDER = ["", "viewer", "user", "admin"];
    var _PILOT_DEFAULT = "viewer";
    /** Every right a role or an override sets: Pilot first, then the modules. */
    var _RIGHT_KEYS = ["pilot"].concat(Object.keys(_MODULE_ROLES));
    function _rightLadder(key) { return key === "pilot" ? _PILOT_LADDER : (_MODULE_ROLES[key] || []); }
    var _MODULE_LABELS = { pilot: "Pilot", risk: "Risk", vendor: "Vendor", compliance: "Compliance", audit: "Audit", asset: "Asset", access: "Access", surface: "Surface", appsec: "AppSec", watch: "Watch" };
    function _doRenderUsers(c) {
        var h = '<h2>' + t("pilot.users.title") + '</h2>';
        if (!window._currentUser || window._currentUser.role !== "admin") {
            h += '<div class="ct-p-5 ct-muted">' + t("pilot.common.admin_only") + '</div>';
            c.innerHTML = h;
            return;
        }
        h += _usrTabs();
        if (_usrView === "roles") {
            c.innerHTML = h + _rolesHtml();
            return;
        }
        h += '<p class="ct-text-meta ct-muted ct-mb-3">' + esc(t("pilot.users.intro")) + '</p>';
        h += '<div class="ct-scroll-x"><table class="ct-table">';
        h += '<thead><tr><th>' + t("pilot.users.col_user") + '</th><th>' + t("pilot.directory.col_email") + '</th><th>' + t("pilot.users.col_status") + '</th>'
            + '<th>' + esc(t("pilot.users.col_roles")) + '</th><th class="ct-ta-c">' + t("pilot.users.col_ai") + '</th>'
            + '<th class="ct-text-label">' + t("pilot.users.col_login") + '</th><th></th></tr></thead><tbody>';
        _users.forEach(function (u) {
            if (u.deletion_requested_at) {
                h += _deletionPendingRow(u);
                return;
            }
            h += '<tr data-user="' + esc(u.email) + '">';
            h += '<td><button type="button" class="ct-btn ct-flex ct-items-center ct-gap-1" data-variant="ghost" data-size="sm" data-click="_usrOpen" data-args=\'' + _da(u.id) + '\''
                + ' title="' + esc(t("pilot.users.edit")) + '">';
            // The avatar comes from the identity provider. The CSP blocks it, so
            // the image never actually displayed: all that was left was a request
            // to the IdP from the administrator's browser on every render of this
            // table. We only render what the suite serves itself.
            if (u.picture && /^(\/|data:)/.test(u.picture)) {
                h += '<img src="' + esc(u.picture) + '" class="ct-avatar" alt="">';
            }
            h += '<span class="ct-strong">' + esc(u.name || "-") + '</span></button></td>';
            h += '<td class="ct-text-meta ct-muted">' + esc(u.email) + '</td>';
            h += '<td>' + (u.role === "pending"
                ? '<span class="ct-badge" data-tone="medium">' + esc(t("pilot.users.status.pending")) + '</span>'
                : '<span class="ct-badge" data-tone="low">' + esc(t("pilot.users.status.active")) + '</span>') + '</td>';
            var held = (u.suite_roles || []).map(function (id) { return _suiteRoles.find(function (r) { return r.id === id; }); }).filter(Boolean);
            var nOverrides = Object.keys(u.permission_overrides || {}).length;
            h += '<td><div class="ct-flex ct-items-center ct-gap-1 pilot-user-roles">'
                + (held.length ? held.map(function (r) { return '<span class="ct-badge" data-tone="neutral">' + esc(r.name) + '</span>'; }).join("")
                    : '<span class="ct-muted">—</span>')
                + (nOverrides ? '<span class="ct-badge" data-tone="info" title="' + esc(_usrOverridesTitle(u)) + '">' + esc(t("pilot.users.n_overrides", { n: nOverrides })) + '</span>' : '')
                + '</div></td>';
            h += '<td class="ct-ta-c">' + (u.ai_enabled === "true" ? _icon("check", 14) : '<span class="ct-muted">—</span>') + '</td>';
            h += '<td class="ct-text-label ct-muted">' + (u.last_login ? u.last_login.split("T")[0] : "-") + '</td>';
            h += '<td class="ct-ta-c ct-nowrap"><button class="ct-btn" data-variant="ghost" data-icon data-click="_usrOpen" data-args=\'' + _da(u.id) + '\''
                + ' title="' + esc(t("pilot.users.edit")) + '" aria-label="' + esc(t("pilot.users.edit")) + '">' + _icon("pencil", 16) + '</button>'
                + '<button class="ct-btn" data-variant="ghost" data-icon title="' + t("pilot.users.delete") + '" aria-label="' + t("pilot.users.delete") + '"'
                + ' data-click="_deleteUser" data-args=\'["' + u.id + '","' + esc(u.email) + '"]\'>' + _icon("trash", 16) + '</button></td>';
            h += '</tr>';
        });
        h += '</tbody></table></div>';
        c.innerHTML = h;
    }
    /** "Risk: Admin, Audit: no access" — the overrides an account carries. */
    function _usrOverridesTitle(u) {
        var o = u.permission_overrides || {};
        return _RIGHT_KEYS.filter(function (k) { return k in o; })
            .map(function (k) { return _MODULE_LABELS[k] + " : " + _modRoleLabel(o[k]); }).join(", ");
    }
    /** The suite roles: one row per role, a right per module, its holders. */
    function _rolesHtml() {
        var h = '<div class="ct-row ct-row-between ct-mb-3"><h3>' + esc(t("pilot.roles.title", { n: _suiteRoles.length })) + '</h3>'
            + '<button class="ct-btn" data-variant="primary" data-click="_roleAdd">' + esc(t("pilot.action.add")) + '</button></div>'
            + '<p class="ct-text-meta ct-muted ct-mb-3">' + esc(t("pilot.roles.intro")) + '</p>';
        if (!_suiteRoles.length)
            return h + '<div class="ct-muted ct-p-5 ct-ta-c">' + esc(t("pilot.roles.empty")) + '</div>';
        h += '<div class="ct-scroll-x"><table class="ct-table"><thead><tr><th>' + esc(t("pilot.roles.col_name")) + '</th>';
        _RIGHT_KEYS.forEach(function (m) { h += '<th class="ct-ta-c ct-text-label">' + esc(_MODULE_LABELS[m]) + '</th>'; });
        h += '<th class="ct-ta-c">' + esc(t("pilot.roles.col_holders")) + '</th><th></th></tr></thead><tbody>';
        _suiteRoles.forEach(function (r) {
            h += '<tr data-role="' + esc(r.name) + '"><td><button type="button" class="ct-btn" data-variant="ghost" data-size="sm" data-click="_roleEdit" data-args=\'' + _da(r.id) + '\''
                + ' title="' + esc(t("pilot.roles.rename")) + '"><span class="ct-strong">' + esc(r.name) + '</span></button>'
                + (r.description ? '<div class="ct-text-meta ct-muted">' + esc(r.description) + '</div>' : '') + '</td>';
            _RIGHT_KEYS.forEach(function (m) {
                var current = r.permissions[m] || "";
                var label = r.name + " — " + _MODULE_LABELS[m];
                h += '<td class="ct-ta-c pilot-perm" data-module="' + m + '"><select class="ct-select" data-size="xs" data-change="_roleSetPerm" data-args=\'' + _da(r.id, m) + '\' data-pass-value'
                    + ' title="' + esc(label) + '" aria-label="' + esc(label) + '">';
                _rightLadder(m).forEach(function (v) {
                    h += '<option value="' + esc(v) + '"' + (current === v ? ' selected' : '') + '>' + esc(v ? t("pilot.users.modrole." + v) : "—") + '</option>';
                });
                h += '</select></td>';
            });
            h += '<td class="ct-ta-c">' + r.holders.length + '</td>'
                + '<td class="ct-ta-c"><button class="ct-btn" data-variant="ghost" data-click="_roleDelete" data-args=\'' + _da(r.id) + '\''
                + ' title="' + esc(t("pilot.roles.delete")) + '" aria-label="' + esc(t("pilot.roles.delete")) + '">' + _icon("trash", 16) + '</button></td></tr>';
        });
        return h + '</tbody></table></div>';
    }
    function _roleModal(r) {
        var body = '<div class="ct-form">'
            + '<div class="ct-field"><label class="ct-label" for="srm-name">' + esc(t("pilot.roles.col_name")) + '</label>'
            + '<input type="text" class="ct-input" id="srm-name" maxlength="255" value="' + esc(r ? r.name : "") + '" placeholder="' + esc(t("pilot.roles.name_placeholder")) + '"></div>'
            + '<div class="ct-field"><label class="ct-label" for="srm-description">' + esc(t("pilot.roles.col_description")) + '</label>'
            + '<textarea class="ct-textarea" id="srm-description" rows="2">' + esc(r ? r.description : "") + '</textarea></div></div>';
        ct_modal.open({
            title: r ? r.name : t("pilot.roles.new"), body: body, size: "md",
            buttons: [
                { id: "cancel", label: t("pilot.action.cancel") },
                { id: "save", label: t("pilot.action.save"), primary: true, result: function () {
                        var name = _dirInputValue("srm-name");
                        if (!name) {
                            showStatus(t("pilot.roles.name_required"), true);
                            return false;
                        }
                        var desc = document.getElementById("srm-description");
                        return { name: name, description: desc ? desc.value.trim() : "" };
                    } }
            ]
        }).then(function (result) {
            if (!result)
                return;
            (r ? _fetch("/suite-roles/" + r.id, { method: "PUT", body: result }) : _fetch("/suite-roles", { method: "POST", body: result }))
                .then(function () {
                showStatus(t(r ? "pilot.roles.updated" : "pilot.roles.created"));
                _loadSuiteRoles().then(function () { _renderPanel(); });
            }).catch(function (e) { showStatus(e.message, true); });
        });
    }
    window._roleAdd = function () { _roleModal(null); };
    window._roleEdit = function (id) {
        var r = _suiteRoles.find(function (x) { return x.id === id; });
        if (r)
            _roleModal(r);
    };
    /** A role's right on one module: every holder's effective right follows,
     *  except on the modules they have an override for. */
    window._roleSetPerm = function (id, mod, value) {
        var r = _suiteRoles.find(function (x) { return x.id === id; });
        if (!r)
            return;
        // This cell only, merged by the server: another administrator editing
        // another cell of the same role meanwhile keeps theirs.
        var cell = {};
        cell[mod] = value || "";
        _fetch("/suite-roles/" + id, { method: "PUT", body: { permissions_set: cell } }).then(function () {
            showStatus(t("pilot.roles.perm_updated", { role: r.name, mod: _MODULE_LABELS[mod] || mod, n: r.holders.length }));
            Promise.all([_loadSuiteRoles(), _loadUsers()]).then(function () { if (_panel === "users")
                _renderPanel(); });
        }).catch(function (e) { showStatus(e.message, true); _renderPanel(); });
    };
    window._roleDelete = function (id) {
        var r = _suiteRoles.find(function (x) { return x.id === id; });
        if (!r)
            return;
        ct_modal.confirm({ title: t("pilot.roles.delete_title"), message: t("pilot.roles.delete_msg", { name: r.name, n: r.holders.length }), danger: true })
            .then(function (ok) {
            if (!ok)
                return;
            _fetch("/suite-roles/" + id, { method: "DELETE" }).then(function () {
                showStatus(t("pilot.roles.deleted", { name: r.name }));
                Promise.all([_loadSuiteRoles(), _loadUsers()]).then(function () { _renderPanel(); });
            }).catch(function (e) { showStatus(e.message, true); });
        });
    };
    /** What the roles ticked in the account window give on `key`. */
    function _usrDlgRoleRight(key) {
        var ladder = _rightLadder(key);
        var best = "";
        document.querySelectorAll('input[data-usr-role]:checked').forEach(function (box) {
            var r = _suiteRoles.find(function (x) { return x.id === box.value; });
            var v = r ? (r.permissions[key] || "") : "";
            if (ladder.indexOf(v) > ladder.indexOf(best))
                best = v;
        });
        return best || (key === "pilot" ? _PILOT_DEFAULT : "");
    }
    /** Keep the account window true to its choices: what the roles ticked give,
     *  and which rights are overridden. */
    window._usrDlgRefresh = function () {
        document.querySelectorAll('select[data-usr-right]').forEach(function (sel) {
            var key = sel.getAttribute("data-usr-right") || "";
            var opt = sel.querySelector('option[value="__role__"]');
            if (opt)
                opt.textContent = t("pilot.users.from_roles", { role: _modRoleLabel(_usrDlgRoleRight(key)) });
            var row = sel.closest("tr");
            if (row)
                row.classList.toggle("pilot-perm-override", sel.value !== "__role__");
        });
    };
    /** One account in a window: its status, its suite roles, its right on Pilot
     *  and on each module — what the roles give, or an override of its own — and
     *  the AI assistant. Saved at once. */
    window._usrOpen = function (uid) {
        var u = _users.find(function (x) { return x.id === uid; });
        if (!u)
            return;
        if (_suiteRolesFailed) {
            showStatus(t("pilot.users.roles_unavailable"), true);
            return;
        }
        var overrides = u.permission_overrides || {};
        var status = u.role === "pending" ? "pending" : "active";
        var body = '<div class="ct-form">';
        body += '<div class="ct-form-2col">'
            + '<div class="ct-field"><label class="ct-label" for="usr-status">' + esc(t("pilot.users.col_status")) + '</label>'
            + '<select class="ct-select" id="usr-status">'
            + ["active", "pending"].map(function (st) { return '<option value="' + st + '"' + (status === st ? ' selected' : '') + '>' + esc(t("pilot.users.status." + st)) + '</option>'; }).join("")
            + '</select></div>'
            + '<div class="ct-field"><span class="ct-label">' + esc(t("pilot.users.col_ai")) + '</span>'
            + '<label class="ct-check"><input type="checkbox" id="usr-ai"' + (u.ai_enabled === "true" ? ' checked' : '') + '>'
            + '<span class="ct-check-box">' + _icon("check", 12) + '</span>' + esc(t("pilot.users.ai_label")) + '</label></div></div>';
        body += '<div class="ct-field"><span class="ct-label">' + esc(t("pilot.users.col_roles")) + '</span>';
        if (_suiteRoles.length) {
            body += '<div class="ct-flex ct-gap-3 pilot-user-roles">' + _suiteRoles.map(function (r) {
                return '<label class="ct-check"><input type="checkbox" data-usr-role value="' + esc(r.id) + '" data-change="_usrDlgRefresh"'
                    + ((u.suite_roles || []).indexOf(r.id) >= 0 ? ' checked' : '') + '>'
                    + '<span class="ct-check-box">' + _icon("check", 12) + '</span>' + esc(r.name) + '</label>';
            }).join("") + '</div>';
        }
        else {
            body += '<span class="ct-hint">' + esc(t("pilot.users.no_roles_yet")) + '</span>';
        }
        body += '</div>';
        body += '<div class="ct-field"><span class="ct-label">' + esc(t("pilot.users.dlg_rights")) + '</span>'
            + '<span class="ct-hint">' + esc(t("pilot.users.dlg_rights_hint")) + '</span>'
            + '<table class="ct-table pilot-rights"><tbody>';
        _RIGHT_KEYS.forEach(function (k) {
            var ladder = k === "pilot" ? _PILOT_LADDER.slice(1) : _rightLadder(k);
            var current = k in overrides ? overrides[k] : "__role__";
            body += '<tr data-module="' + k + '"><td>' + esc(_MODULE_LABELS[k]) + '</td><td>'
                + '<select class="ct-select" data-size="sm" data-usr-right="' + k + '" data-change="_usrDlgRefresh" aria-label="' + esc(_MODULE_LABELS[k]) + '">'
                + '<option value="__role__"' + (current === "__role__" ? ' selected' : '') + '></option>'
                + ladder.map(function (v) { return '<option value="' + esc(v) + '"' + (current === v ? ' selected' : '') + '>' + esc(_modRoleLabel(v)) + '</option>'; }).join("")
                + '</select></td></tr>';
        });
        body += '</tbody></table></div></div>';
        ct_modal.open({
            title: u.name || u.email, body: body, size: "md",
            buttons: [
                { id: "cancel", label: t("pilot.action.cancel") },
                { id: "save", label: t("pilot.action.save"), primary: true, result: function () {
                        var next = {};
                        document.querySelectorAll('select[data-usr-right]').forEach(function (sel) {
                            if (sel.value !== "__role__")
                                next[sel.getAttribute("data-usr-right") || ""] = sel.value;
                        });
                        var roles = [];
                        document.querySelectorAll('input[data-usr-role]:checked').forEach(function (b) { roles.push(b.value); });
                        var st = document.getElementById("usr-status").value;
                        var ai = document.getElementById("usr-ai").checked ? "true" : "false";
                        // Only what changed: an untouched list would still be
                        // recomputed and journaled as a change.
                        var out = {};
                        var same = function (a, b) { return a.slice().sort().join(",") === b.slice().sort().join(","); };
                        if (!same(roles, u.suite_roles || []))
                            out.suite_roles = roles;
                        var pairs = function (o) { return Object.keys(o).map(function (k) { return k + "=" + o[k]; }); };
                        if (!same(pairs(next), pairs(overrides)))
                            out.overrides = next;
                        if (st !== status) {
                            // Approving or suspending reaches the whole suite: said and confirmed.
                            if (!confirm(t("pilot.users.status_confirm." + st, { email: u.email })))
                                return false;
                            out.status = st;
                        }
                        if (ai !== (u.ai_enabled === "true" ? "true" : "false"))
                            out.ai_enabled = ai;
                        return out;
                    } }
            ]
        }).then(function (result) {
            if (!result || !Object.keys(result).length)
                return;
            _usrPut(uid, result, t("pilot.users.saved"));
        });
        window._usrDlgRefresh();
    };
    function _usrPut(uid, body, done) {
        _fetch("/users/" + uid, { method: "PUT", body: body }).then(function () {
            showStatus(done);
            Promise.all([_loadUsers(), _loadSuiteRoles()]).then(function () { if (_panel === "users")
                _renderPanel(); });
        }).catch(function (e) { showStatus(e.message, true); _renderPanel(); });
    }
    // Modules whose answer settles a deletion (see _DELETION_CONFIRMED in
    // src/routes/users.py): any other answer keeps the account pending.
    var _DELETION_CONFIRMED = ["deleted", "absent", "skipped"];
    function _deletionPendingModules(u) {
        var report = u.deletion_report || {};
        return Object.keys(report).filter(function (m) { return _DELETION_CONFIRMED.indexOf(report[m]) < 0; }).sort();
    }
    // An account whose deletion a module has not confirmed: no role to edit, the
    // modules still holding it, and a retry. `unsupported` is told apart: that
    // module runs an image without the deletion route, retrying alone will not do.
    function _deletionPendingRow(u) {
        var report = u.deletion_report || {};
        var waiting = _deletionPendingModules(u).map(function (m) {
            var why = report[m] === "unsupported" ? t("pilot.users.deletion_unsupported") : t("pilot.users.deletion_no_answer");
            return esc((_MODULE_LABELS[m] || m) + " (" + why + ")");
        });
        var h = '<tr class="ct-muted">';
        h += '<td>' + esc(u.name || "-") + '</td>';
        h += '<td class="ct-text-meta">' + esc(u.email) + '</td>';
        h += '<td><span class="ct-bg-high-tint ct-text-high-ink ct-text-label ct-py-1 ct-px-1 ct-r-sm ct-nowrap">' + esc(t("pilot.users.deletion_pending")) + '</span></td>';
        h += '<td colspan="' + 3 + '" class="ct-text-label">'
            + esc(t("pilot.users.deletion_waiting")) + ' ' + (waiting.length ? waiting.join(", ") : "-") + '</td>';
        h += '<td class="ct-ta-c"><button class="ct-btn" data-variant="ghost" data-click="_deleteUser" data-args=\'' + _da(u.id, u.email, true) + '\'>'
            + esc(t("pilot.users.deletion_retry")) + '</button></td>';
        h += '</tr>';
        return h;
    }
    // `retry`: the account is already pending deletion, the call only asks the
    // modules that have not confirmed again — no new confirmation.
    window._deleteUser = function (uid, email, retry) {
        if (!retry && !confirm(t("pilot.users.delete_confirm", { email: email })))
            return;
        showStatus(t("pilot.users.deleting"));
        _fetch("/users/" + uid, { method: "DELETE" }).then(function (resp) {
            // A module that did not confirm keeps its row, and the account stays
            // listed as pending deletion: say so rather than reporting a clean one.
            var failed = (resp && resp.failed) || [];
            showStatus(failed.length
                ? t("pilot.users.deleted_partial", { modules: failed.join(", ") })
                : t("pilot.users.deleted", { email: email }));
            _loadUsers().then(function () { _renderPanel(); });
        }).catch(function (e) {
            var msg = e.message || "";
            showStatus(t("pilot.common.error_msg", { msg: msg }));
        });
    };
    // ═══════════════════════════════════════════════════════════════
    // BACKUPS
    // ═══════════════════════════════════════════════════════════════
    var _backupConfig = null;
    var _backupList = null;
    var _bkTab = "backups";
    var _bkFilter = "all";
    // Keys ticked in the history table. Kept out of the DOM so a re-render
    // (filter change, refresh after an action) does not silently drop a
    // selection the user still sees on screen.
    var _bkSelected = {};
    function _bkSelectedKeys() {
        return Object.keys(_bkSelected).filter(function (k) { return _bkSelected[k]; });
    }
    function _bkFilterChanged(val) {
        _bkFilter = val;
        _renderPanel();
    }
    function _bkSelectTab(tab) {
        _bkTab = tab;
        _renderPanel();
    }
    function _renderBackups(c) {
        if (!window._currentUser || window._currentUser.role !== "admin") {
            c.innerHTML = '<h2>' + t("pilot.backups.title") + '</h2><div class="ct-p-5 ct-muted">' + t("pilot.common.admin_only") + '</div>';
            return;
        }
        // A single "Sauvegardes" entry: two internal tabs.
        var h = '<h2>' + t("pilot.backups.title") + '</h2>';
        h += '<div class="ct-btngroup ct-mb-4">';
        h += '<button class="ct-btn"' + (_bkTab === "backups" ? ' data-variant="primary"' : '') + ' data-click="_bkSelectTab" data-args=\'' + _da("backups") + '\'>' + t("pilot.backups.tab_backups") + '</button>';
        h += '<button class="ct-btn"' + (_bkTab === "restore" ? ' data-variant="primary"' : '') + ' data-click="_bkSelectTab" data-args=\'' + _da("restore") + '\'>' + t("pilot.nav.restore") + '</button>';
        h += '</div><div id="bk-tab-content"></div>';
        c.innerHTML = h;
        var inner = document.getElementById("bk-tab-content");
        if (_bkTab === "restore")
            _rstRender(inner);
        else
            _renderBackupsInner(inner);
    }
    function _renderBackupsInner(c) {
        // Both caches, not just the config: every action that invalidates the
        // history sets `_backupList = null` while leaving `_backupConfig` in
        // place. Guarding on the config alone skipped the refetch and rendered a
        // null list as "no backups" — the history vanished after a delete and
        // only a full page reload brought it back.
        if (!_backupConfig || !_backupList) {
            c.innerHTML = '<div class="ct-ta-c ct-p-8 ct-muted">' + t("pilot.common.loading") + '</div>';
            Promise.all([
                _fetch("/backups/config").then(function (d) { _backupConfig = d; }),
                _fetch("/backups/list").then(function (d) { _backupList = d; })
            ]).then(function () { _renderBackupsInner(c); });
            return;
        }
        var h = "";
        // Config per module
        h += '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">';
        h += '<h3 class="ct-text-data ct-mb-3">' + t("pilot.backups.config_per_module") + '</h3>';
        h += '<table class="ct-table"><thead><tr><th>' + t("pilot.col.module") + '</th><th class="ct-ta-c">' + t("pilot.backups.col_active") + '</th><th>' + t("pilot.backups.col_frequency") + '</th><th>' + t("pilot.backups.col_retention") + '</th><th></th></tr></thead><tbody>';
        var moduleNames = {
            pilot: t("pilot.backups.module_pilot"),
            risk: "Risk (EBIOS RM)",
            vendor: "Vendor (TPRM)",
            compliance: "Compliance",
            audit: "Audit",
            asset: "Asset",
            access: "Access",
            surface: "Surface",
            appsec: "AppSec",
            watch: "Watch"
        };
        // Pilot first so users see that self-backup is supported. Keep this
        // list in sync with _saveBackupConfig() below and with
        // VALID_MODULES in pilot/src/routes/backups.py.
        ["pilot", "risk", "vendor", "compliance", "audit", "asset", "access", "surface", "appsec", "watch"].forEach(function (mod) {
            var cfg = _backupConfig[mod] || { enabled: false, frequency_hours: 24, retention_daily: 7, retention_weekly: 4, retention_monthly: 12 };
            h += '<tr>';
            h += '<td><span class="ct-ref" data-module="' + mod + '">' + (moduleNames[mod] || mod) + '</span></td>';
            h += '<td class="ct-ta-c"><input type="checkbox" id="bk-' + mod + '-enabled"' + (cfg.enabled ? ' checked' : '') + '></td>';
            h += '<td><select id="bk-' + mod + '-freq" class="ct-select ct-w-auto" data-size="xs">';
            [1, 6, 12, 24, 48, 168].forEach(function (h2) {
                var label = h2 < 24 ? t("pilot.backups.freq_hours", { n: h2 }) : t("pilot.backups.freq_days", { n: h2 / 24 });
                h += '<option value="' + h2 + '"' + (cfg.frequency_hours === h2 ? ' selected' : '') + '>' + label + '</option>';
            });
            h += '</select></td>';
            h += '<td class="ct-nowrap">'
                + '<input type="number" min="0" id="bk-' + mod + '-rd" class="ct-input ct-w-52" value="' + cfg.retention_daily + '" title="' + t("pilot.backups.daily_tooltip") + '"> ' + t("pilot.backups.unit_days")
                + ' <input type="number" min="0" id="bk-' + mod + '-rw" class="ct-input ct-w-52" value="' + cfg.retention_weekly + '" title="' + t("pilot.backups.weekly_tooltip") + '"> ' + t("pilot.backups.unit_weeks")
                + ' <input type="number" min="0" id="bk-' + mod + '-rm" class="ct-input ct-w-52" value="' + cfg.retention_monthly + '" title="' + t("pilot.backups.monthly_tooltip") + '"> ' + t("pilot.backups.unit_months")
                + '</td>';
            h += '<td><button class="ct-btn" data-size="xs" data-click="_runBackup" data-args=\'' + _da(mod) + '\'>' + t("pilot.backups.run") + '</button></td>';
            h += '</tr>';
        });
        h += '</tbody></table>';
        h += '<div class="ct-flex ct-gap-2 ct-mt-3">';
        h += '<button class="ct-btn" data-variant="primary" data-click="_saveBackupConfig">' + t("pilot.backups.save_config") + '</button>';
        h += '<button class="ct-btn" data-click="_runAllBackups">' + t("pilot.backups.run_all") + '</button>';
        h += '</div></div>';
        // Backup history
        h += '<div class="ct-bordered ct-r-lg ct-p-4">';
        h += '<div class="ct-flex ct-gap-3 ct-mb-3" style="align-items:center">';
        h += '<h3 class="ct-text-data" style="margin:0">' + t("pilot.backups.history") + '</h3>';
        if (_backupList && _backupList.length) {
            var mods = [];
            _backupList.forEach(function (b) { if (mods.indexOf(b.module) < 0)
                mods.push(b.module); });
            mods.sort();
            h += '<select class="ct-select ct-w-auto" data-size="xs" data-change="_bkFilterChanged" data-pass-value>';
            h += '<option value="all"' + (_bkFilter === "all" ? ' selected' : '') + '>' + t("pilot.backups.filter_all") + '</option>';
            mods.forEach(function (m2) {
                h += '<option value="' + esc(m2) + '"' + (_bkFilter === m2 ? ' selected' : '') + '>' + esc(m2) + '</option>';
            });
            h += '</select>';
        }
        h += '</div>';
        if (!_backupList || !_backupList.length) {
            h += '<div class="ct-muted ct-text-meta">' + t("pilot.backups.empty") + '</div>';
        }
        else {
            var shown = _backupList.filter(function (b) { return _bkFilter === "all" || b.module === _bkFilter; });
            // Grouped by module (then newest first) — the backup_<mod>_<ts> key
            // sorts naturally by date within a module.
            shown.sort(function (a, b2) { return a.module === b2.module ? (a.key < b2.key ? 1 : -1) : (a.module < b2.module ? -1 : 1); });
            // Only what is on screen counts as "all": ticking the header while a
            // module filter is active must not select rows the user cannot see.
            var selectedShown = shown.filter(function (b) { return _bkSelected[b.key]; }).length;
            var nSel = _bkSelectedKeys().length;
            if (nSel) {
                h += '<div class="ct-flex ct-gap-2 ct-mb-3" style="align-items:center">';
                h += '<span class="ct-text-meta">' + t("pilot.backups.n_selected", { n: nSel }) + '</span>';
                h += '<button class="ct-btn" data-variant="danger" data-size="xs" data-click="_deleteSelectedBackups">'
                    + t("pilot.backups.delete_selected") + '</button>';
                h += '<button class="ct-btn" data-size="xs" data-click="_bkClearSelection">'
                    + t("pilot.backups.clear_selection") + '</button>';
                h += '</div>';
            }
            h += '<table class="ct-table"><thead><tr>';
            h += '<th class="ct-ta-c"><input type="checkbox" data-change="_bkToggleAll" data-pass-el'
                + (shown.length && selectedShown === shown.length ? ' checked' : '') + '></th>';
            h += '<th>' + t("pilot.col.module") + '</th><th>' + t("pilot.backups.col_date") + '</th><th>' + t("pilot.backups.col_items") + '</th><th>' + t("pilot.backups.col_size") + '</th><th></th></tr></thead><tbody>';
            shown.forEach(function (b) {
                var date = b.timestamp ? new Date(b.timestamp).toLocaleString() : b.key;
                h += '<tr>';
                h += '<td class="ct-ta-c"><input type="checkbox" data-change="_bkToggleOne" data-args=\'' + _da(b.key) + '\' data-pass-el'
                    + (_bkSelected[b.key] ? ' checked' : '') + '></td>';
                h += '<td><span class="ct-ref" data-module="' + esc(b.module) + '">' + esc(b.module) + '</span></td>';
                h += '<td class="ct-text-meta">' + esc(date)
                    + (b.manual ? ' <span class="ct-badge" data-tone="info" title="' + esc(b.created_by || "") + '">' + t("pilot.backups.badge_manual") + '</span>' : '')
                    + '</td>';
                h += '<td>' + b.items_count + '</td>';
                h += '<td class="ct-text-meta">' + t("pilot.backups.kb", { n: b.size_kb || 0 }) + '</td>';
                h += '<td><div class="ct-flex ct-gap-1">';
                h += '<button class="ct-btn" data-size="xs" data-click="_downloadBackup" data-args=\'' + _da(b.key) + '\' title="' + t("pilot.action.download") + '" data-size="xs" data-icon>&#8595;</button>';
                h += '<button class="ct-btn" data-size="xs" data-click="_restoreBackup" data-args=\'' + _da(b.key, b.module) + '\' title="' + t("pilot.backups.restore") + '" data-size="xs" data-icon>&#8634;</button>';
                h += '<button class="ct-btn" data-variant="danger" data-icon data-size="xs" data-click="_deleteBackup" data-args=\'' + _da(b.key) + '\' title="' + t("pilot.action.delete") + '">' + _icon("trash", 14) + '</button>';
                h += '</div></td></tr>';
            });
            h += '</tbody></table>';
        }
        h += '</div>';
        c.innerHTML = h;
    }
    window._saveBackupConfig = function () {
        var configs = [];
        // Must mirror the module list rendered by _renderBackups above.
        // Keeping these two lists in sync is required — a stale entry here
        // throws when getElementById returns null and silently aborts the
        // whole save; a missing entry never gets persisted server-side.
        ["pilot", "risk", "vendor", "compliance", "audit", "asset", "access", "surface", "appsec", "watch"].forEach(function (mod) {
            var enabledEl = document.getElementById("bk-" + mod + "-enabled");
            var freqEl = document.getElementById("bk-" + mod + "-freq");
            var rdEl = document.getElementById("bk-" + mod + "-rd");
            var rwEl = document.getElementById("bk-" + mod + "-rw");
            var rmEl = document.getElementById("bk-" + mod + "-rm");
            if (!enabledEl || !freqEl || !rdEl || !rwEl || !rmEl)
                return;
            configs.push({
                module: mod,
                enabled: enabledEl.checked,
                frequency_hours: parseInt(freqEl.value),
                retention_daily: Math.max(0, parseInt(rdEl.value) || 0),
                retention_weekly: Math.max(0, parseInt(rwEl.value) || 0),
                retention_monthly: Math.max(0, parseInt(rmEl.value) || 0),
            });
        });
        _fetch("/backups/config", { method: "PUT", body: { configs: configs } }).then(function (cfg) {
            _backupConfig = cfg;
            showStatus(t("pilot.backups.config_saved"));
        }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: (e && e.message) || t("pilot.common.failed") })); });
    };
    window._runBackup = function (mod) {
        showStatus(t("pilot.backups.running", { mod: mod }));
        _fetch("/backups/run/" + mod, { method: "POST" }).then(function (r) {
            showStatus(t("pilot.backups.done_items", { mod: mod, n: r.items }));
            _backupList = null;
            _backupConfig = null;
            _renderPanel();
        }).catch(function (e) { showStatus(t("pilot.common.error_msg", { msg: e.message })); });
    };
    window._runAllBackups = function () {
        showStatus(t("pilot.backups.running_all"));
        _fetch("/backups/run-all", { method: "POST" }).then(function (report) {
            var parts = [];
            for (var m in report)
                parts.push(m + ": " + report[m]);
            showStatus(t("pilot.backups.done_all", { detail: parts.join(", ") }));
            _backupList = null;
            _backupConfig = null;
            _renderPanel();
        }).catch(function (e) { showStatus(t("pilot.backups.failed", { msg: e.message || String(e) }), true); });
    };
    window._downloadBackup = function (key) {
        var a = document.createElement("a");
        a.href = "/api/backups/download/" + encodeURIComponent(key);
        a.download = key + ".json";
        a.click();
    };
    window._restoreBackup = function (key, mod) {
        if (!confirm(t("pilot.backups.restore_confirm", { mod: mod })))
            return;
        showStatus(t("pilot.backups.restoring"));
        _fetch("/backups/restore/" + encodeURIComponent(key), { method: "POST" }).then(function (r) {
            // Blocking confirmation: a restore can take a while and the 3 s toast
            // is easy to miss — the admin must know it is DONE.
            alert(t("pilot.backups.restored_confirm", { mod: r.module, n: r.restored })
                + (r.errors ? "\n" + t("pilot.backups.restore_errors", { n: r.errors }) : "")
                + (r.left_out && r.left_out.length ? "\n" + t("pilot.backups.restore_left_out", { keys: r.left_out.join(", ") }) : ""));
            _backupList = null;
            _renderPanel();
        }).catch(function (e) { alert(t("pilot.backups.restore_failed", { msg: e.message || String(e) })); });
    };
    window._deleteBackup = function (key) {
        if (!confirm(t("pilot.backups.delete_confirm")))
            return;
        _fetch("/backups/" + encodeURIComponent(key), { method: "DELETE" }).then(function () {
            delete _bkSelected[key];
            _backupList = null;
            _renderPanel();
        });
    };
    window._bkToggleOne = function (key, el) {
        if (el.checked)
            _bkSelected[key] = true;
        else
            delete _bkSelected[key];
        _renderPanel();
    };
    window._bkToggleAll = function (el) {
        var list = _backupList || [];
        list.filter(function (b) { return _bkFilter === "all" || b.module === _bkFilter; })
            .forEach(function (b) {
            if (el.checked)
                _bkSelected[b.key] = true;
            else
                delete _bkSelected[b.key];
        });
        _renderPanel();
    };
    window._bkClearSelection = function () {
        _bkSelected = {};
        _renderPanel();
    };
    window._deleteSelectedBackups = function () {
        var keys = _bkSelectedKeys();
        if (!keys.length)
            return;
        if (!confirm(t("pilot.backups.delete_selected_confirm", { n: keys.length })))
            return;
        showStatus(t("pilot.backups.deleting"));
        _fetch("/backups/delete-many", { method: "POST", body: { keys: keys } }).then(function (r) {
            _bkSelected = {};
            _backupList = null;
            showStatus(t("pilot.backups.deleted_n", { n: (r && r.deleted) || keys.length }));
            _renderPanel();
        }).catch(function (e) {
            showStatus(t("pilot.common.error_msg", { msg: e.message || "" }));
        });
    };
    // ═══════════════════════════════════════════════════════════════
    // SETTINGS
    // ═══════════════════════════════════════════════════════════════
    var _settings = null;
    // The provider/model catalogue, fetched from GET /ai/config (which returns the
    // shared AI_PROVIDERS). The model dropdowns are built from this, never from a
    // hand-kept list — that duplication is exactly the drift the shared catalogue
    // exists to prevent.
    var _aiProviders = null;
    // Model <option> list for a provider, sourced from the catalogue above. When
    // the stored model is unset or belongs to another provider, the provider's
    // defaultModel is pre-selected so the panel never opens on an empty choice.
    function _aiModelOptions(provider, s) {
        var conf = _aiProviders ? _aiProviders[provider] : null;
        var models = (conf && conf.models) || [];
        var ids = models.map(function (m) { return m.id; });
        var cur = s.ai_model || "";
        var selected = ids.indexOf(cur) >= 0 ? cur : ((conf && conf.defaultModel) || "");
        return models.map(function (m) {
            return '<option value="' + esc(m.id) + '"' + (m.id === selected ? ' selected' : '') + '>' + esc(m.label || m.id) + '</option>';
        }).join("");
    }
    // A key field: bullets for a configured key, and a button that clears it
    // (the field alone cannot tell "emptied on purpose" from "clicked into").
    function _keyInput(id, placeholder, configured) {
        var h = '<input type="password" id="' + id + '" class="ct-input" placeholder="' + esc(placeholder) + '" value="'
            + (configured ? "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" : "") + '">';
        if (configured)
            h += '<button type="button" class="ct-btn ct-mt-1" data-size="xs" data-click="_clearAiKey" data-args=\'' + _da(id) + '\'>' + esc(t("pilot.settings.clear_key")) + '</button>';
        return h;
    }
    function _renderAiProviderFields(provider, s) {
        var h = '';
        if (provider === "anthropic") {
            h += '<div class="ct-form-grid">';
            h += '<div><label class="pilot-label">' + t("pilot.settings.model") + '</label><select id="set-ai-model" class="ct-select">' + _aiModelOptions("anthropic", s) + '</select></div>';
            h += '<div><label class="pilot-label">' + t("pilot.settings.api_key_anthropic") + '</label>';
            h += _keyInput("set-key-anthropic", "sk-ant-...", s.ai_key_anthropic === "configured");
            h += '<div style="font-size:var(--ct-text-label);color:' + (s.ai_key_anthropic === "configured" ? 'var(--ct-low)' : 'var(--ct-ink-2)') + ';margin-top:2px">' + (s.ai_key_anthropic === "configured" ? t("pilot.settings.key_configured") : t("pilot.settings.key_not_configured")) + '</div></div>';
            h += '</div>';
        }
        else if (provider === "openai") {
            h += '<div class="ct-form-grid">';
            h += '<div><label class="pilot-label">' + t("pilot.settings.model") + '</label><select id="set-ai-model" class="ct-select">' + _aiModelOptions("openai", s) + '</select></div>';
            h += '<div><label class="pilot-label">' + t("pilot.settings.api_key_openai") + '</label>';
            h += _keyInput("set-key-openai", "sk-...", s.ai_key_openai === "configured");
            h += '<div style="font-size:var(--ct-text-label);color:' + (s.ai_key_openai === "configured" ? 'var(--ct-low)' : 'var(--ct-ink-2)') + ';margin-top:2px">' + (s.ai_key_openai === "configured" ? t("pilot.settings.key_configured") : t("pilot.settings.key_not_configured")) + '</div></div>';
            h += '</div>';
        }
        else if (provider === "gemini") {
            h += '<div class="ct-form-grid">';
            h += '<div><label class="pilot-label">' + t("pilot.settings.model") + '</label><select id="set-ai-model" class="ct-select">' + _aiModelOptions("gemini", s) + '</select></div>';
            h += '<div><label class="pilot-label">' + t("pilot.settings.api_key_gemini") + '</label>';
            h += _keyInput("set-key-gemini", "AIza...", s.ai_key_gemini === "configured");
            h += '<div style="font-size:var(--ct-text-label);color:' + (s.ai_key_gemini === "configured" ? 'var(--ct-low)' : 'var(--ct-ink-2)') + ';margin-top:2px">' + (s.ai_key_gemini === "configured" ? t("pilot.settings.key_configured") : t("pilot.settings.key_not_configured")) + '</div></div>';
            h += '</div>';
        }
        else if (provider === "custom") {
            h += '<p class="ct-text-label ct-muted ct-mb-2">' + t("pilot.settings.custom_hint") + '</p>';
            h += '<div class="ct-form-grid ct-mb-2">';
            h += '<div><label class="pilot-label">' + t("pilot.settings.display_name") + '</label><input type="text" id="set-custom-label" class="ct-input" placeholder="Ollama Llama3" value="' + esc(s.ai_custom_label || '') + '"></div>';
            h += '<div><label class="pilot-label">' + t("pilot.settings.model") + '</label><input type="text" id="set-ai-model" class="ct-input" placeholder="llama3, mistral-large, ..." value="' + esc(s.ai_model || s.ai_custom_model || '') + '"></div>';
            h += '</div>';
            h += '<div class="ct-mb-2"><label class="pilot-label">' + t("pilot.settings.endpoint_url") + '</label><input type="text" id="set-custom-endpoint" class="ct-input" placeholder="http://ollama:11434/v1" value="' + esc(s.ai_custom_endpoint || '') + '"></div>';
            h += '<div><label class="pilot-label">' + t("pilot.settings.api_key_optional") + '</label>' + _keyInput("set-custom-key", t("pilot.settings.no_auth_placeholder"), s.ai_custom_key === "configured") + '</div>';
        }
        return h;
    }
    // The value to send for a key field, or null to leave the stored key alone:
    // the bullets of a configured key, or an empty field, send nothing; a typed
    // key is sent; only the clear button (``cleared``) sends it empty.
    function _aiKeyToSend(value, cleared) {
        if (value === null || value.indexOf("\u2022") >= 0)
            return null;
        return value || cleared ? value : null;
    }
    // "Clear the key": the field empty and marked, so the save sends it empty.
    window._clearAiKey = function (id) {
        var el = document.getElementById(id);
        if (!el)
            return;
        el.value = "";
        el.dataset.cleared = "1";
        el.placeholder = t("pilot.settings.key_cleared_on_save");
    };
    function _bindAiKeyFocusHandlers() {
        ["set-key-anthropic", "set-key-openai", "set-key-gemini", "set-custom-key"].forEach(function (id) {
            var el = document.getElementById(id);
            if (!el)
                return;
            // Focus clears the bullets: typing gives a new key, a field left
            // empty keeps the stored one (only the clear button removes it).
            el.onfocus = function () { var inp = this; if (inp.value.indexOf("\u2022") >= 0)
                inp.value = ""; };
        });
    }
    function _renderSettings(c) {
        // Language is a per-user, per-browser preference — shown to EVERY user,
        // unlike the rest of this panel which is admin-only.
        function _langBtn(lang, label) {
            var on = _locale === lang;
            return '<button id="settings-lang-' + lang + '" style="padding:var(--ct-s2) var(--ct-s4);border:1px solid '
                + (on ? "var(--ct-accent)" : "var(--ct-line)")
                + ';border-radius:4px;cursor:pointer;font-size:0.85em;'
                + (on ? "background:var(--ct-accent);color:var(--ct-onaccent)" : "background:var(--ct-surface);color:var(--ct-ink)") + '">' + esc(label) + '</button>';
        }
        var langSection = '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">'
            + '<h3 class="ct-text-data ct-mb-3">' + esc(t("settings.language")) + '</h3>'
            + '<div class="ct-flex ct-gap-2">' + _langBtn("fr", "Français") + _langBtn("en", "English") + '</div></div>';
        function wireLang() {
            ["fr", "en"].forEach(function (lang) {
                var b = document.getElementById("settings-lang-" + lang);
                if (b)
                    b.onclick = function () { switchLang(lang, _renderPanel); };
            });
        }
        if (!window._currentUser || window._currentUser.role !== "admin") {
            c.innerHTML = '<h2>' + t("pilot.settings.title") + '</h2>' + langSection
                + '<div class="ct-p-5 ct-muted">' + t("pilot.settings.admin_only_rest") + '</div>';
            wireLang();
            return;
        }
        if (!_settings) {
            c.innerHTML = '<h2>' + t("pilot.settings.title") + '</h2><div class="ct-ta-c ct-p-8 ct-muted">' + t("pilot.common.loading") + '</div>';
            _fetch("/settings").then(function (s) { _settings = s; _renderSettings(c); });
            return;
        }
        if (!_aiProviders) {
            // The model dropdowns need the shared catalogue (GET /ai/config). Fetch
            // it as a SEPARATE, non-fatal step: if it fails, degrade to an empty
            // catalogue so the rest of the panel (proxy, SMTP, demo) still renders
            // rather than hanging on "loading" — the model <select> is the only
            // part that depends on it.
            c.innerHTML = '<h2>' + t("pilot.settings.title") + '</h2><div class="ct-ta-c ct-p-8 ct-muted">' + t("pilot.common.loading") + '</div>';
            _fetch("/ai/config").then(function (cfg) { _aiProviders = (cfg && cfg.providers) || {}; _renderSettings(c); }, function () { _aiProviders = {}; _renderSettings(c); });
            return;
        }
        var s = _settings;
        var h = '<h2>' + t("pilot.settings.title_cross") + '</h2>';
        h += '<p class="ct-text-label ct-muted ct-mb-5">' + t("pilot.settings.pushed_note") + '</p>';
        h += langSection;
        // Demo data toggle
        var demoOn = s.demo_mode !== "false";
        h += '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">';
        h += '<h3 class="ct-text-data ct-mb-2">' + t("pilot.settings.demo_data") + '</h3>';
        h += '<label class="ct-flex ct-items-center ct-gap-2 ct-clickable">';
        h += '<input type="checkbox" id="set-demo-mode"' + (demoOn ? ' checked' : '') + ' class="ct-w-auto">';
        h += '<span>' + t("pilot.settings.demo_toggle") + '</span>';
        h += '</label>';
        h += '<div class="ct-text-label ct-muted ct-mt-1">' + t("pilot.settings.demo_hint") + '</div>';
        h += '</div>';
        // AI section — progressive disclosure: pick provider, then show only relevant fields
        h += '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">';
        h += '<h3 class="ct-text-data ct-mb-3">' + t("pilot.settings.ai_section") + '</h3>';
        var providerLabels = { anthropic: "Anthropic (Claude)", openai: "OpenAI (GPT)", gemini: "Google (Gemini)", custom: s.ai_custom_label || "Custom LLM" };
        h += '<div class="ct-mb-3"><label class="pilot-label">' + t("pilot.settings.ai_provider_default") + '</label><select id="set-ai-provider" class="ct-select">';
        ["anthropic", "openai", "gemini", "custom"].forEach(function (p) {
            h += '<option value="' + p + '"' + (s.ai_provider === p ? ' selected' : '') + '>' + (providerLabels[p] || p) + '</option>';
        });
        h += '</select></div>';
        h += '<div id="ai-provider-fields">' + _renderAiProviderFields(s.ai_provider || "anthropic", s) + '</div>';
        h += '</div>';
        // Proxy section
        h += '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">';
        h += '<h3 class="ct-text-data ct-mb-3">' + t("pilot.settings.proxy_config") + '</h3>';
        h += '<p class="ct-text-label ct-muted ct-mb-3">' + t("pilot.settings.proxy_hint") + '</p>';
        h += '<div class="ct-form-grid ct-mb-3">';
        h += '<div><label class="pilot-label">HTTP_PROXY</label><input type="text" id="set-http-proxy" class="ct-input" placeholder="http://proxy:3128" value="' + esc(s.http_proxy || '') + '"></div>';
        h += '<div><label class="pilot-label">HTTPS_PROXY</label><input type="text" id="set-https-proxy" class="ct-input" placeholder="http://proxy:3128" value="' + esc(s.https_proxy || '') + '"></div>';
        h += '</div>';
        h += '<div><label class="pilot-label">NO_PROXY</label><input type="text" id="set-no-proxy" class="ct-input" placeholder="10.4.2.1,*.medsecure.local,ldap.medsecure.example:636" value="' + esc(s.no_proxy || '') + '">'
            + '<div class="ct-text-label ct-muted ct-mt-1">' + esc(t("pilot.settings.no_proxy_hint")) + '</div></div>';
        h += '</div>';
        // SMTP section — consumed by Watch (daily digest) and future module notifications.
        var bullets = '\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022';
        h += '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">';
        h += '<h3 class="ct-text-data ct-mb-3">' + t("pilot.settings.smtp_section") + '</h3>';
        h += '<p class="ct-text-label ct-muted ct-mb-3">' + t("pilot.settings.smtp_hint") + '</p>';
        h += '<div class="ct-form-grid ct-mb-3" data-cols="2-1">';
        h += '<div><label class="pilot-label">' + t("pilot.settings.smtp_host") + '</label><input type="text" id="set-smtp-host" class="ct-input" placeholder="smtp.example.com" value="' + esc(s.smtp_host || '') + '"></div>';
        h += '<div><label class="pilot-label">' + t("pilot.settings.smtp_port") + '</label><input type="text" id="set-smtp-port" class="ct-input" placeholder="587" value="' + esc(s.smtp_port || '') + '"></div>';
        h += '</div>';
        h += '<div class="ct-form-grid ct-mb-3">';
        h += '<div><label class="pilot-label">' + t("pilot.settings.smtp_user") + '</label><input type="text" id="set-smtp-user" class="ct-input" placeholder="watch@example.com" value="' + esc(s.smtp_user || '') + '"></div>';
        h += '<div><label class="pilot-label">' + t("pilot.settings.smtp_password") + '</label><input type="password" id="set-smtp-password" class="ct-input" placeholder="' + (s.smtp_password === "configured" ? bullets : '') + '" value="' + (s.smtp_password === "configured" ? bullets : '') + '">';
        h += '<div style="font-size:var(--ct-text-label);color:' + (s.smtp_password === "configured" ? 'var(--ct-low)' : 'var(--ct-ink-2)') + ';margin-top:2px">' + (s.smtp_password === "configured" ? t("pilot.settings.pwd_configured") : t("pilot.settings.pwd_not_configured")) + '</div></div>';
        h += '</div>';
        h += '<div class="ct-form-grid" data-cols="2-1">';
        h += '<div><label class="pilot-label">' + t("pilot.settings.smtp_from") + '</label><input type="text" id="set-smtp-from" class="ct-input" placeholder="watch@example.com" value="' + esc(s.smtp_from || '') + '"></div>';
        h += '<div><label class="pilot-label">TLS</label><select id="set-smtp-tls" class="ct-select"><option value="true"' + ((s.smtp_tls || 'true') === 'true' ? ' selected' : '') + '>' + t("pilot.settings.tls_on") + '</option><option value="false"' + ((s.smtp_tls || '') === 'false' ? ' selected' : '') + '>' + t("pilot.settings.tls_off") + '</option></select></div>';
        h += '</div>';
        h += '</div>';
        // Save + Push
        h += '<div class="ct-flex ct-gap-2">';
        h += '<button class="ct-btn" data-variant="primary" data-click="_saveSettings">' + t("pilot.settings.save_push") + '</button>';
        h += '<button class="ct-btn" data-click="_resyncModules">' + t("pilot.settings.resync") + '</button>';
        h += '</div>';
        h += '<p class="ct-hint">' + t("pilot.settings.resync_hint") + '</p>';
        c.innerHTML = h;
        wireLang();
        // Re-render provider fields when provider changes
        var sel = document.getElementById("set-ai-provider");
        if (sel)
            sel.onchange = function () {
                var box = document.getElementById("ai-provider-fields");
                if (box) {
                    box.innerHTML = _renderAiProviderFields(this.value, _settings || {});
                    _bindAiKeyFocusHandlers();
                }
            };
        _bindAiKeyFocusHandlers();
    }
    // "module (reason)" for every module the settings push did not fully reach.
    function _pushFailures(push) {
        var ko = [];
        for (var m in push || {})
            if (push[m] !== "ok")
                ko.push(m + " (" + push[m] + ")");
        return ko;
    }
    window._saveSettings = function () {
        function _val(id) { var el = document.getElementById(id); return el ? el.value : null; }
        var data = {
            ai_provider: _val("set-ai-provider"),
            http_proxy: (_val("set-http-proxy") || "").trim(),
            https_proxy: (_val("set-https-proxy") || "").trim(),
            no_proxy: (_val("set-no-proxy") || "").trim(),
        };
        var demoEl = document.getElementById("set-demo-mode");
        if (demoEl)
            data.demo_mode = demoEl.checked ? "true" : "false";
        var modelVal = _val("set-ai-model");
        if (modelVal !== null)
            data.ai_model = modelVal;
        function _keyField(id, key) {
            var el = document.getElementById(id);
            var v = _aiKeyToSend(el ? el.value : null, !!(el && el.dataset.cleared));
            if (v !== null)
                data[key] = v;
        }
        _keyField("set-key-anthropic", "ai_key_anthropic");
        _keyField("set-key-openai", "ai_key_openai");
        _keyField("set-key-gemini", "ai_key_gemini");
        // Custom LLM (only present when provider === "custom")
        var customEndpoint = _val("set-custom-endpoint");
        var customLabel = _val("set-custom-label");
        if (customEndpoint !== null)
            data.ai_custom_endpoint = customEndpoint.trim();
        if (customLabel !== null)
            data.ai_custom_label = customLabel.trim();
        // Custom model is captured via set-ai-model when provider=custom; mirror to ai_custom_model
        if (data.ai_provider === "custom" && modelVal)
            data.ai_custom_model = modelVal.trim();
        _keyField("set-custom-key", "ai_custom_key");
        // SMTP — only send password if user typed a real value (not the bullet
        // placeholder shown when a password is already configured).
        var smtpHost = _val("set-smtp-host");
        var smtpPort = _val("set-smtp-port");
        var smtpUser = _val("set-smtp-user");
        var smtpPassword = _val("set-smtp-password");
        var smtpFrom = _val("set-smtp-from");
        var smtpTls = _val("set-smtp-tls");
        if (smtpHost !== null)
            data.smtp_host = smtpHost.trim();
        if (smtpPort !== null)
            data.smtp_port = smtpPort.trim();
        if (smtpUser !== null)
            data.smtp_user = smtpUser.trim();
        if (smtpPassword && smtpPassword.indexOf("\u2022") < 0)
            data.smtp_password = smtpPassword;
        if (smtpFrom !== null)
            data.smtp_from = smtpFrom.trim();
        if (smtpTls !== null)
            data.smtp_tls = smtpTls;
        var hasKey = data.ai_key_anthropic || data.ai_key_openai || data.ai_key_gemini;
        showStatus(hasKey ? t("pilot.settings.validating_keys") : t("pilot.common.saving"));
        _fetch("/settings", { method: "PUT", body: data }).then(function (resp) {
            _settings = null;
            var msg = t("pilot.settings.saved_pushed");
            if (resp.validation) {
                for (var p in resp.validation) {
                    if (resp.validation[p].valid)
                        msg += t("pilot.settings.key_valid", { provider: p });
                }
            }
            // The push is not an HTTP error: a module that refused part of it, or
            // a key Pilot could not decrypt and did not send, shows only here.
            var ko = _pushFailures(resp.push);
            if (ko.length)
                msg = t("pilot.settings.saved_push_partial", { modules: ko.join(", ") });
            showStatus(msg, ko.length > 0);
            _renderPanel();
        }).catch(function (e) {
            var msg = e.message || "";
            // Extract detail from API error
            if (msg.indexOf("400") >= 0) {
                try {
                    msg = msg.split(": ").slice(1).join(": ");
                }
                catch (x) { }
            }
            showStatus(t("pilot.common.error_msg", { msg: msg }), true);
        });
    };
    // Re-push the stored settings without editing them. Needed after adding a
    // module to the deployment: the registry gains a row, but nothing was ever
    // sent to it until someone re-saved this page.
    window._resyncModules = function () {
        showStatus(t("pilot.settings.resyncing"));
        _fetch("/settings/resync", { method: "POST", body: {} }).then(function (resp) {
            var push = resp.push || {};
            var ko = _pushFailures(resp.push);
            showStatus(ko.length
                ? t("pilot.settings.resync_partial", { modules: ko.join(", ") })
                : t("pilot.settings.resync_done", { count: String(Object.keys(push).length) }), ko.length > 0);
        }).catch(function (e) {
            showStatus(t("pilot.common.error_msg", { msg: e.message || "" }), true);
        });
    };
    // ═══════════════════════════════════════════════════════════════
    // DATA LOADING
    // ═══════════════════════════════════════════════════════════════
    function _loadDashboard() { return _fetch("/dashboard").then(function (d) { _dashData = d; }); }
    function _loadMeasures() {
        return Promise.all([
            _fetch("/measures"),
            _fetch("/measure-groups").catch(function () { return []; })
        ]).then(function (r) { _measures = r[0]; _groups = r[1] || []; });
    }
    function _loadEvidences() { return _fetch("/evidences").then(function (e) { _evidences = e || []; }).catch(function () { _evidences = []; }); }
    function _syncEvidencesBackground() {
        _evidenceSyncStatus = t("pilot.sync.in_progress");
        return _fetch("/evidences/sync", { method: "POST" }).then(function (res) {
            var report = (res && res.report) || {};
            var parts = [];
            for (var mod in report) {
                var r = report[mod];
                if (r.error)
                    parts.push(t("pilot.sync.module_error", { mod: mod }));
                else if (r.skipped)
                    continue;
                else
                    parts.push(mod + ": " + ((r.added || 0) + (r.updated || 0)));
            }
            _evidenceSyncStatus = t("pilot.sync.last_prefix") + new Date().toLocaleTimeString() + (parts.length ? " (" + parts.join(", ") + ")" : "");
            return _loadEvidences();
        }).catch(function () { _evidenceSyncStatus = t("pilot.sync.error"); });
    }
    window._syncEvidencesNow = function () {
        _syncEvidencesBackground().then(function () { if (_panel === "evidences")
            _renderPanel(); });
    };
    var _EV_STATUS_META = {
        expiree: { color: "var(--ct-critical)" },
        bientot: { color: "#f97316" },
        valide: { color: "var(--ct-low)" },
        na: { color: "#94a3b8" },
    };
    // ── Non-conformities and derogations (FEAT-45) ─────────────────
    // The register lives in the modules; the console reads them live and relays
    // what it may decide (approvals, refusals) or declare. Records keep their
    // module so a relayed write goes to the right one.
    var _ncModuleOf = {};
    var _ncRegistryModules = [];
    function _ncRegisterOptions() {
        var remember = function (items) {
            items.forEach(function (it) { if (it.id && it.module)
                _ncModuleOf[it.id] = it.module; });
        };
        return {
            listNc: function (status) {
                return _fetch("/nonconformities" + (status ? "?status=" + encodeURIComponent(status) : "")).then(function (r) {
                    remember(r.items || []);
                    if (r.errors && Object.keys(r.errors).length)
                        showStatus(t("pilot.nc.partial", { modules: Object.keys(r.errors).join(", ") }), true);
                    return r;
                });
            },
            listDer: function (filters) {
                var parts = [];
                if (filters)
                    for (var k in filters)
                        if (filters[k])
                            parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(filters[k]));
                return _fetch("/derogations" + (parts.length ? "?" + parts.join("&") : "")).then(function (r) { remember(r.items || []); return r; });
            },
            createNc: function (body) { return _fetch("/nonconformities", { method: "POST", body: body }); },
            decideDer: function (id, approve, note) {
                var mod = _ncModuleOf[id];
                if (!mod)
                    return Promise.reject(new Error(t("pilot.nc.unknown_module")));
                return _fetch("/derogations/" + encodeURIComponent(mod) + "/" + encodeURIComponent(id) + "/decision", { method: "POST", body: { approve: approve, note: note } });
            },
            // The console has no module role: its own account role is the authority,
            // the same one Pilot's relay checks (admin decides, a viewer writes nothing).
            isAdmin: function () { return !!(window._currentUser && window._currentUser.role === "admin"); },
            canWrite: function () { var u = window._currentUser; return !u || u.role !== "viewer"; },
            subjectTypes: [],
            modules: _ncRegistryModules,
            openSettings: _openNcSettings,
            onChange: function () { return Promise.resolve(); }
        };
    }
    function _renderNonconformities(c) {
        // The modules that keep a register are those answering the settings probe.
        _fetch("/nonconformities-settings").then(function (r) {
            _ncRegistryModules = ((r && r.items) || []).map(function (it) { return { id: it.module, label: it.module_name || it.module }; });
        }).catch(function () { _ncRegistryModules = []; }).then(function () {
            ct_nonconformity.renderPanel(c, _ncRegisterOptions());
        });
    }
    // Per-module maximum derogation duration, edited from the console.
    function _openNcSettings() {
        _fetch("/nonconformities-settings").then(function (r) {
            var items = (r && r.items) || [];
            var h = '<div class="fs-xs ct-muted ct-mb-3">' + esc(t("pilot.nc.settings_help")) + '</div>';
            if (!items.length)
                h += '<div class="ct-muted">' + esc(t("pilot.nc.settings_empty")) + '</div>';
            items.forEach(function (it) {
                h += '<label class="ct-block ct-mb-2"><span class="fs-xs ct-muted">' + esc(it.module_name || it.module) + '</span>'
                    + '<input type="number" min="1" max="3650" class="w-full" id="ct-nc-days-' + esc(it.module) + '" value="' + esc(String(it.max_derogation_days || 365)) + '" /></label>';
            });
            return ct_modal.open({ title: t("pilot.nc.settings_title"), body: h, size: "sm", buttons: [
                    { id: "cancel", label: t("pilot.action.cancel") },
                    { id: "save", label: t("pilot.action.save"), primary: true, result: function () {
                            var out = {};
                            items.forEach(function (it) {
                                var el = document.getElementById("ct-nc-days-" + it.module);
                                var n = el ? parseInt(el.value, 10) : NaN;
                                if (n >= 1 && n <= 3650 && n !== it.max_derogation_days)
                                    out[it.module] = n;
                            });
                            return { changes: out };
                        } }
                ] });
        }).then(function (r) {
            if (!r || !r.changes)
                return;
            var mods = Object.keys(r.changes);
            if (!mods.length)
                return;
            return Promise.all(mods.map(function (m) {
                return _fetch("/nonconformities-settings/" + encodeURIComponent(m), { method: "PUT", body: { max_derogation_days: r.changes[m] } });
            })).then(function () { showStatus(t("pilot.nc.settings_saved")); });
        }).catch(function (e) { showStatus((e && e.message) || t("pilot.nc.error"), true); });
    }
    function _renderEvidences(c) {
        var h = '<div class="ct-flex ct-items-center ct-gap-3 ct-row-wrap"><h2 class="ct-m-0">' + t("pilot.evidences.title") + '</h2>';
        h += '<button class="ct-btn mt-8" data-write data-variant="primary" data-click="_syncEvidencesNow">&#x21bb; ' + t("pilot.action.sync") + '</button></div>';
        if (_evidenceSyncStatus)
            h += '<div style="font-size:var(--ct-text-label);color:var(--ct-ink-2);margin:var(--ct-s2) 0 var(--ct-s3)">' + esc(_evidenceSyncStatus) + '</div>';
        // Transverse expiration summary — the cross-module alert.
        var counts = { expiree: 0, bientot: 0, valide: 0, na: 0 };
        _evidences.forEach(function (e) { var s = e.status || "na"; counts[s] = (counts[s] || 0) + 1; });
        // Shared ct-kpi tiles (dashboard / watch consistency).
        var evTones = { expiree: "critical", bientot: "medium", valide: "low", na: "" };
        h += '<div class="ct-kpigrid ct-mb-3">';
        ["expiree", "bientot", "valide", "na"].forEach(function (st) {
            var tone = evTones[st];
            var emphasized = (st === "expiree" && counts[st] > 0) || (st === "bientot" && counts[st] > 0);
            h += '<div class="ct-kpi"' + (tone && emphasized ? ' data-emphasis="value" data-tone="' + tone + '"' : '') + '>'
                + '<div class="ct-kpi-tone"></div><div class="ct-kpi-body">'
                + '<div class="ct-kpi-label">' + esc(t("pilot.evidence.status." + st)) + '</div>'
                + '<div class="ct-kpi-value">' + counts[st] + '</div>'
                + '</div></div>';
        });
        h += '</div>';
        if (!_evidences.length) {
            h += '<div class="ct-ta-c ct-p-8 ct-muted">' + t("pilot.evidences.empty") + '</div>';
            c.innerHTML = h;
            return;
        }
        // Filters: module + free-text search (label, entity, owner, tags, linked
        // objects) — same pattern as the Actions page.
        h += '<div class="pilot-actions ct-row-wrap ct-gap-2 ct-mb-2">';
        h += '<input type="text" id="ev-filter-search" placeholder="' + t("pilot.common.search") + '" value="' + esc(_evidenceFilter.search) + '" data-input="_filterEvidences" data-pass-value class="ct-py-1 ct-px-2 ct-bordered ct-r-sm ct-text-meta ct-minw-180">';
        h += '<select id="ev-filter-module" data-change="_filterEvidences" data-pass-value class="ct-filter"><option value="">' + t("pilot.filter.all_modules") + '</option>';
        var evMods = {};
        _evidences.forEach(function (e) { if (e.module)
            evMods[e.module] = true; });
        Object.keys(evMods).sort().forEach(function (mod) {
            h += '<option value="' + esc(mod) + '"' + (_evidenceFilter.module === mod ? ' selected' : '') + '>' + esc(mod) + '</option>';
        });
        h += '</select></div>';
        var evShown = _evidences.filter(function (e) {
            if (_evidenceFilter.module && e.module !== _evidenceFilter.module)
                return false;
            var q = (_evidenceFilter.search || "").toLowerCase();
            if (q) {
                var hay = ((e.label || "") + " " + (e.entity_name || "") + " " + _ownerName(e.owner) + " "
                    + (e.tags || []).join(" ") + " "
                    + (e.linked || []).map(function (l) { return l.object_id + " " + (l.label || ""); }).join(" ")).toLowerCase();
                if (hay.indexOf(q) < 0)
                    return false;
            }
            return true;
        });
        if (evShown.length !== _evidences.length) {
            h += '<div class="ct-text-label ct-muted ct-mb-2">' + t("pilot.measures.count", { shown: evShown.length, total: _evidences.length }) + '</div>';
        }
        h += '<table class="ct-journal-body ct-collapse ct-text-meta"><thead><tr style="text-align:left;border-bottom:2px solid var(--ct-line)">';
        [t("pilot.col.module"), t("pilot.evidences.col_proof"), t("pilot.col.entity"), t("pilot.col.owner"), t("pilot.col.due_date"), t("pilot.col.status"), t("pilot.evidences.col_linked"), ""].forEach(function (col) { h += '<th class="ct-py-1 ct-px-2">' + col + '</th>'; });
        h += '</tr></thead><tbody>';
        evShown.forEach(function (e) {
            var evStatus = _EV_STATUS_META[e.status] ? e.status : "na";
            var sm = _EV_STATUS_META[evStatus];
            var linked = (e.linked || []).map(function (l) { return l.object_id; }).join(", ");
            // Table consistency: row click = edit; the link to the proof lives in
            // the last column.
            h += '<tr class="ct-clickable ct-border-bottom" data-click="_editEvidence" data-args=\'' + _da(e.module, e.source_id) + '\'>';
            h += '<td class="ct-py-1 ct-px-2"><span class="ct-ref" data-module="' + esc(e.module || "") + '">' + esc(e.module || "") + '</span></td>';
            h += '<td class="ct-py-1 ct-px-2">' + esc(e.label || e.source_id || "") + '</td>';
            h += '<td class="ct-py-1 ct-px-2">' + esc(e.entity_name || "") + '</td>';
            h += '<td class="ct-py-1 ct-px-2">' + esc(_ownerName(e.owner)) + '</td>';
            h += '<td class="ct-py-1 ct-px-2">' + esc(e.date_expiration || "") + '</td>';
            h += '<td class="ct-py-1 ct-px-2"><span style="color:' + sm.color + ';font-weight:600">' + esc(t("pilot.evidence.status." + evStatus)) + '</span></td>';
            h += '<td class="ct-py-1 ct-px-2 ct-muted">' + esc(linked) + '</td>';
            h += '<td class="ct-py-1 ct-px-2 ct-ta-r">';
            if (e.url) {
                h += '<button class="ct-btn" data-size="xs" data-stop data-click="_openModule" data-args=\'' + _da(e.url) + '\' title="' + esc(e.url) + '">\u2197</button>';
            }
            else {
                h += '<span class="text-muted">&mdash;</span>';
            }
            h += '</td>';
            h += '</tr>';
        });
        h += '</tbody></table>';
        c.innerHTML = h;
    }
    window._filterEvidences = function () {
        var s0 = document.getElementById("ev-filter-search");
        var m0 = document.getElementById("ev-filter-module");
        _evidenceFilter.search = s0 ? s0.value : "";
        _evidenceFilter.module = m0 ? m0.value : "";
        var focus = document.activeElement && document.activeElement.id;
        _renderPanel();
        if (focus === "ev-filter-search") {
            var s1 = document.getElementById("ev-filter-search");
            if (s1) {
                s1.focus();
                s1.setSelectionRange(s1.value.length, s1.value.length);
            }
        }
    };
    window._editEvidence = function (module, sourceId) {
        var e = _evidences.find(function (x) { return x.module === module && x.source_id === sourceId; });
        if (!e)
            return;
        // Modules supporting evidence write-back (FEAT-08) — the backend returns
        // a clear 400 for the others anyway.
        if (module !== "compliance" && module !== "vendor") {
            showStatus(t("pilot.evidences.edit_unsupported"), true);
            return;
        }
        var fields = module === "vendor" ? [
            { key: "label", label: t("pilot.evidences.field_label"), type: "text" },
            { key: "date_expiration", label: t("pilot.col.due_date"), type: "date" },
            { key: "url", label: t("pilot.evidences.field_link"), type: "text" }
        ] : [
            { key: "label", label: t("pilot.evidences.field_label"), type: "text" },
            { key: "owner", label: t("pilot.col.owner"), type: "picker" },
            { key: "date_obtention", label: t("pilot.evidences.field_obtained"), type: "date" },
            { key: "date_expiration", label: t("pilot.col.due_date"), type: "date" },
            { key: "url", label: t("pilot.evidences.field_link"), type: "text" },
            { key: "commentaire", label: t("pilot.evidences.field_comment"), type: "textarea" }
        ];
        var body = '<div class="ct-flex ct-col ct-gap-2">';
        fields.forEach(function (f) {
            var v = String(e[f.key] || "");
            body += '<label class="ct-flex ct-col ct-gap-1 ct-text-meta">' + esc(f.label);
            if (f.type === "picker")
                body += '<div id="ev-owner-slot"></div>';
            else if (f.type === "textarea")
                body += '<textarea id="ev-' + f.key + '" rows="2" class="ct-w-full">' + esc(v) + '</textarea>';
            else
                body += '<input type="' + f.type + '" id="ev-' + f.key + '" value="' + esc(v) + '" class="ct-w-full">';
            body += '</label>';
        });
        body += '</div>';
        ct_modal.open({
            title: t("pilot.evidences.edit_title", { name: e.label || sourceId }),
            body: body,
            onOpen: function () {
                if (typeof ct_userpicker === "undefined" || !ct_userpicker.mount)
                    return;
                ct_userpicker.mount({
                    slotId: "ev-owner-slot", pickerId: "ev-owner",
                    value: String(e.owner || ""), placeholder: t("pilot.common.search"),
                    directoryUrl: "api/directory", sourceUrl: null,
                    refs: _REF_MODULES.indexOf(module) >= 0, functionsUrl: "api/functions",
                });
            },
            buttons: [
                { id: "cancel", label: t("pilot.action.cancel") },
                { id: "save", primary: true, label: t("pilot.action.save"), result: function () {
                        var data = {};
                        fields.forEach(function (f) {
                            if (f.type === "picker") {
                                data[f.key] = (typeof ct_userpicker !== "undefined" && ct_userpicker.getRef)
                                    ? ct_userpicker.getRef("ev-owner") : "";
                                return;
                            }
                            var el = document.getElementById("ev-" + f.key);
                            if (el)
                                data[f.key] = el.value;
                        });
                        return data;
                    } }
            ]
        }).then(function (data) {
            if (!data)
                return;
            _fetch("/evidences/" + encodeURIComponent(module) + "/" + encodeURIComponent(sourceId), {
                method: "PATCH", body: data
            }).then(function () {
                showStatus(t("pilot.evidences.updated"));
                _loadEvidences().then(function () { if (_panel === "evidences")
                    _renderPanel(); });
            }).catch(function (err) { showStatus((err && err.message) || t("pilot.common.error"), true); });
        });
    };
    function _loadUsers() { return _fetch("/users").then(function (u) { _users = u; }).catch(function () { _users = []; }); }
    function _loadModules() { return _fetch("/modules").then(function (m) { _modules = m; }); }
    function _loadProjects() { return _fetch("/projects").then(function (p) { _projects = p; }).catch(function () { _projects = []; }); }
    function _boot() {
        // Fill static [data-i18n] / [data-i18n-html] placeholders (help overlay
        // content lives in translation keys and the divs are empty in the HTML).
        _applyStaticTranslations();
        // First: load modules registry, then sync measures, then load everything
        _loadModules().then(function () {
            return _syncMeasuresBackground();
        }).then(function () {
            // The directory and the functions name the owners references stand for (FEAT-76).
            return Promise.all([_loadDashboard(), _loadUsers(), _loadProjects(), _loadDirectory(), _loadFunctions()]);
        }).then(function () {
            _renderPanel();
            // Refresh every 5 minutes
            setInterval(function () {
                _syncMeasuresBackground().then(function () {
                    return _loadDashboard();
                }).then(function () {
                    if (_panel === "dashboard" || _panel === "measures")
                        _renderPanel();
                });
            }, 300000);
        }).catch(function (e) {
            console.error("Boot error:", e);
            _renderPanel();
        });
    }
    // ═══════════════════════════════════════════════════════════════
    // RESTORE — point-in-time exploration & granular restore (FEAT-30 ph.2)
    // ═══════════════════════════════════════════════════════════════
    var _rstWindow = null;
    var _rstModule = "";
    var _rstSession = null;
    var _rstPollTimer = null;
    // Last failure of the session poll, shown until the next successful one.
    var _rstPollError = "";
    var _rstDiffs = {};
    var _rstJournal = null;
    // Last promotion of the selected module (running|done|failed), followed by
    // polling while it runs; undefined = not fetched yet, null = none.
    var _rstPromotion = undefined;
    var _rstPromoTimer = null;
    // Consecutive failures to read the promotion state; polling stops after a few.
    var _rstPromoFails = 0;
    var _rstPromoError = "";
    function _rstRender(c) {
        if (!_rstWindow) {
            c.innerHTML = '<div class="ct-ta-c ct-p-8 ct-muted">' + t("pilot.common.loading") + '</div>';
            _fetch("/restore/window").then(function (d) { _rstWindow = d; _rstRender(c); })
                .catch(function (e) { c.innerHTML = '<div class="ct-p-5 ct-muted">' + esc(e.message || String(e)) + '</div>'; });
            return;
        }
        var h = '<p class="ct-muted ct-mb-4">' + t("pilot.restore.intro") + '</p>';
        // ── Selector: module + instant ──
        h += '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">';
        h += '<div class="ct-flex ct-gap-3 ct-flex-wrap ct-items-end">';
        h += '<div><label class="ct-label">' + t("pilot.col.module") + '</label>'
            + '<select id="restore-module" class="ct-select" data-change="_rstModuleChanged" data-pass-value>';
        Object.keys(_rstWindow).forEach(function (m) {
            var w = _rstWindow[m];
            var dis = !w.from ? ' disabled' : '';
            h += '<option value="' + esc(m) + '"' + (m === _rstModule ? ' selected' : '') + dis + '>'
                + esc(m) + (w.from ? '' : ' (' + t("pilot.restore.no_backup") + ')') + '</option>';
        });
        h += '</select></div>';
        var modSel = _rstModule || Object.keys(_rstWindow)[0];
        var winSel = _rstWindow[modSel] || {};
        var minAttr = "";
        if (winSel.from) {
            // datetime-local wants local "YYYY-MM-DDTHH:MM" — bound to the window start.
            var df = new Date(winSel.from);
            var pl = function (n) { return (n < 10 ? "0" : "") + n; };
            minAttr = ' min="' + df.getFullYear() + "-" + pl(df.getMonth() + 1) + "-" + pl(df.getDate())
                + "T" + pl(df.getHours()) + ":" + pl(df.getMinutes()) + '"';
        }
        h += '<div><label class="ct-label">' + t("pilot.restore.instant") + '</label>'
            + '<input type="datetime-local" id="restore-time" class="ct-input" step="1"' + minAttr + '></div>';
        h += '<button class="ct-btn" data-variant="primary" data-click="_rstExplore">' + t("pilot.restore.explore") + '</button>';
        if (_rstSession) {
            h += '<button class="ct-btn" data-click="_rstCloseSession">' + t("pilot.restore.close_session") + '</button>';
        }
        h += '</div>';
        var mod = _rstModule || Object.keys(_rstWindow)[0];
        var win = _rstWindow[mod];
        if (win && win.from) {
            h += '<div class="ct-muted ct-mt-2" data-size="sm">' + t("pilot.restore.window_hint", { from: _rstFmtDT(win.from), to: _rstFmtDT(win.to) }) + '</div>';
        }
        h += '</div>';
        // ── Recent module activity (server journal): pick an EVENT rather than
        // guessing a timestamp ──
        if (_rstPromotion === undefined) {
            _rstPromotion = null;
            _rstPollPromotion(mod);
        }
        if (_rstJournal === null) {
            _fetch("/restore/journal/" + encodeURIComponent(mod)).then(function (d) {
                _rstJournal = d || [];
                if (_panel === "backups" && _bkTab === "restore")
                    _renderPanel();
            }).catch(function () { _rstJournal = []; });
        }
        else if (_rstJournal.length) {
            h += '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">';
            h += '<div class="ct-flex ct-gap-2" style="align-items:center;justify-content:space-between">';
            h += '<h3 class="ct-text-data ct-mb-1">' + t("pilot.restore.activity_title") + '</h3>';
            h += '<button class="ct-btn" data-size="xs" data-click="_rstRefreshJournal">' + t("pilot.restore.refresh") + '</button></div>';
            h += '<p class="ct-muted ct-mb-3" data-size="sm">' + t("pilot.restore.activity_hint") + '</p>';
            h += '<table class="ct-table" data-size="sm"><thead><tr><th>' + t("pilot.restore.col_when") + '</th><th>' + t("pilot.restore.col_who") + '</th><th>' + t("pilot.restore.col_action") + '</th><th>' + t("pilot.restore.col_target") + '</th><th></th></tr></thead><tbody>';
            _rstJournal.slice(0, 15).forEach(function (e) {
                h += '<tr><td class="ct-nowrap">' + esc(_rstFmtDT(e.logged_at)) + '</td>'
                    + '<td>' + esc(e.user_email || "?") + '</td>'
                    + '<td><code>' + esc(e.action) + '</code></td>'
                    + '<td>' + esc(e.target || e.entity_id || "") + '</td>'
                    + '<td class="ct-ta-r"><button class="ct-btn" data-size="xs" data-click="_rstExploreBefore" data-args=\'' + _da(e.logged_at) + '\'>' + t("pilot.restore.explore_before") + '</button></td></tr>';
            });
            h += '</tbody></table></div>';
        }
        // ── Session state ──
        if (_rstSession) {
            var s = _rstSession;
            if (s.status === "preparing") {
                h += '<div class="ct-bordered ct-r-lg ct-p-5 ct-ta-c ct-muted">' + t("pilot.restore.preparing") + '</div>';
            }
            else if (s.status === "unreadable") {
                h += '<div class="ct-bordered ct-r-lg ct-p-4"><p><span class="ct-badge" data-tone="medium">' + t("pilot.restore.action_needed") + '</span> ' + esc(t("pilot.restore.unreadable", { module: _rstModule })) + '</p>'
                    + '<p><code>bash tools/rotate-db-passwords.sh --recovery-session ' + esc(_rstModule) + '</code></p>'
                    + '<p class="ct-muted">' + esc(s.error || "") + '</p></div>';
            }
            else if (s.status === "error") {
                h += '<div class="ct-bordered ct-r-lg ct-p-4" data-tone="critical">' + t("pilot.restore.error") + ' : ' + esc(s.error || "?") + '</div>';
            }
            else if (s.status === "promoted") {
                h += '<div class="ct-bordered ct-r-lg ct-p-4">' + esc(t("pilot.restore.promoted_session", { module: _rstModule })) + '</div>';
            }
            else if (s.status === "ready") {
                h += _rstObjectsTable(s);
            }
        }
        if (_rstPollError && _rstSession && (_rstSession.status === "preparing" || _rstSession.status === "unreadable")) {
            h += '<p class="ct-muted">' + esc(t("pilot.restore.poll_error", { error: _rstPollError })) + '</p>';
        }
        h += _rstPromotionBlock();
        c.innerHTML = h;
        if (_rstSession && (_rstSession.status === "preparing" || _rstSession.status === "unreadable"))
            _rstSchedulePoll();
    }
    function _rstPromotionBlock() {
        var p = _rstPromotion;
        if (_rstPromoError) {
            return '<div class="ct-bordered ct-r-lg ct-p-4 ct-mt-4" data-tone="critical">'
                + esc(t("pilot.restore.n2_poll_stopped", { error: _rstPromoError })) + '</div>';
        }
        if (!p)
            return "";
        var when = p.time ? _rstFmtDT(p.time) : t("pilot.restore.latest");
        if (p.state === "unknown") {
            return '<div class="ct-bordered ct-r-lg ct-p-4 ct-mt-4" data-tone="critical"><span class="ct-badge" data-tone="high">' + t("pilot.restore.n2_unknown_badge") + '</span> '
                + esc(t("pilot.restore.n2_unknown", { module: p.module || _rstModule, time: when })) + ' ' + esc(p.error || "") + '</div>';
        }
        if (p.state === "running") {
            return '<div class="ct-bordered ct-r-lg ct-p-4 ct-mt-4"><span class="ct-badge" data-tone="info">' + t("pilot.restore.n2_running_badge") + '</span> '
                + esc(t("pilot.restore.n2_running", { module: p.module || _rstModule, time: when }))
                + ' <span class="ct-muted">(' + esc(t("pilot.restore.n2_phase_" + (p.phase || "promote"))) + ')</span></div>';
        }
        if (p.state === "failed") {
            return '<div class="ct-bordered ct-r-lg ct-p-4 ct-mt-4" data-tone="critical">'
                + esc(t("pilot.restore.n2_failed", { module: p.module || _rstModule, time: when })) + ' : ' + esc(p.error || "?") + '</div>';
        }
        return '<div class="ct-bordered ct-r-lg ct-p-4 ct-mt-4"><span class="ct-badge" data-tone="low">' + t("pilot.restore.n2_done_badge") + '</span> '
            + esc(t("pilot.restore.n2_done_at", { module: p.module || _rstModule, time: when, at: _rstFmtDT(p.finished_at ? new Date(p.finished_at * 1000).toISOString() : null) }))
            + (p.error ? ' <span class="ct-muted">' + esc(p.error) + '</span>' : '') + '</div>';
    }
    // Follow the module's promotion: once on entry (a promotion started before a
    // reload is still shown), then every few seconds while it runs.
    function _rstPollPromotion(mod) {
        if (_rstPromoTimer) {
            window.clearTimeout(_rstPromoTimer);
            _rstPromoTimer = null;
        }
        var again = function (delay) {
            _rstPromoTimer = window.setTimeout(function () {
                if (_panel === "backups" && _bkTab === "restore")
                    _rstPollPromotion(mod);
            }, delay);
        };
        _fetch("/restore/sessions/" + encodeURIComponent(mod) + "/promote").then(function (d) {
            if (mod !== (_rstModule || mod))
                return;
            var was = _rstPromotion && _rstPromotion.state;
            _rstPromotion = d;
            _rstPromoFails = 0;
            _rstPromoError = "";
            if (was === "running" && d.state === "done")
                showStatus(t("pilot.restore.n2_done", { module: mod }));
            if (was === "running" && d.state === "failed")
                showStatus(d.error || t("pilot.restore.error"), true);
            // Running: follow it. Unknown: Pilot asks the agent again on each read.
            if (d.state === "running")
                again(3000);
            if (d.state === "unknown")
                again(10000);
            if (_panel === "backups" && _bkTab === "restore")
                _renderPanel();
        }).catch(function (e) {
            var msg = e.message || String(e);
            if (/^API 404/.test(msg))
                return; // never promoted
            // Back off, then stop and say so rather than poll an unreachable
            // server forever.
            _rstPromoFails++;
            if (_rstPromoFails >= 5) {
                _rstPromoError = msg;
                if (_panel === "backups" && _bkTab === "restore")
                    _renderPanel();
                return;
            }
            again(5000 * _rstPromoFails);
        });
    }
    // The server refused an action because the session changed under this
    // screen (closed, expired, or reopened by another admin): drop it.
    function _rstSessionChanged(msg) {
        if (!/session changed/.test(msg))
            return false;
        _rstSession = null;
        _rstDiffs = {};
        showStatus(t("pilot.restore.session_changed"), true);
        _renderPanel();
        return true;
    }
    function _rstSessionParam() {
        return "session=" + encodeURIComponent((_rstSession && _rstSession.session) || "");
    }
    function _rstFmtDT(iso) {
        if (!iso)
            return "—";
        try {
            return new Date(iso).toLocaleString();
        }
        catch (e) {
            return String(iso);
        }
    }
    function _rstObjectsTable(s) {
        var h = '<div class="ct-bordered ct-r-lg ct-p-4 ct-mb-5">';
        h += '<h3 class="ct-text-data ct-mb-1">' + t("pilot.restore.state_at", { module: esc(s.module || _rstModule), time: s.time ? _rstFmtDT(s.time) : t("pilot.restore.latest") }) + '</h3>';
        h += '<p class="ct-muted ct-mb-3" data-size="sm">' + t("pilot.restore.objects_hint") + '</p>';
        h += '<table class="ct-table"><thead><tr><th>' + t("pilot.restore.col_object") + '</th><th>' + t("pilot.restore.col_status") + '</th><th class="ct-ta-c">' + t("pilot.restore.col_diff") + '</th><th></th></tr></thead><tbody>';
        (s.objects || []).forEach(function (o) {
            var badge = "";
            if (o.missing_live)
                badge = '<span class="ct-badge" data-tone="critical">' + t("pilot.restore.deleted_since") + '</span>';
            else if (o.created_after_t)
                badge = '<span class="ct-badge" data-tone="info">' + t("pilot.restore.created_after") + '</span>';
            else if (o.suspect)
                badge = '<span class="ct-badge" data-tone="high">' + t("pilot.restore.modified_since") + '</span>';
            else
                badge = '<span class="ct-badge" data-tone="low">' + t("pilot.restore.identical") + '</span>';
            h += '<tr><td>' + esc(o.name || o.id) + '</td><td>' + badge + '</td>';
            var d = _rstDiffs[o.id];
            h += '<td class="ct-ta-c">';
            if (o.created_after_t) {
                h += '—';
            }
            else if (d) {
                h += d.diff.identical ? t("pilot.restore.identical")
                    : t("pilot.restore.diff_counts", { removed: _rstSumDiff(d, "removed_since_t"), changed: _rstSumDiff(d, "changed"), added: _rstSumDiff(d, "added_since_t") });
            }
            else {
                h += '<button class="ct-btn" data-size="xs" data-click="_rstObjDiff" data-args=\'' + _da(o.id) + '\'>' + t("pilot.restore.compute_diff") + '</button>';
            }
            h += '</td><td class="ct-ta-r">';
            if (!o.created_after_t) {
                h += '<button class="ct-btn" data-size="xs" data-variant="primary" data-click="_rstObjApply" data-args=\'' + _da(o.id, o.name || o.id) + '\'>' + t("pilot.restore.restore_object") + '</button>';
            }
            h += '</td></tr>';
            if (d && !d.diff.identical) {
                h += '<tr><td colspan="4" class="ct-muted" data-size="sm"><table class="ct-table" data-size="xs"><thead><tr><th>' + t("pilot.restore.col_collection") + '</th><th class="ct-ta-c">' + t("pilot.restore.col_at_t") + '</th><th class="ct-ta-c">' + t("pilot.restore.col_live") + '</th><th class="ct-ta-c">' + t("pilot.restore.col_removed") + '</th><th class="ct-ta-c">' + t("pilot.restore.col_changed") + '</th><th class="ct-ta-c">' + t("pilot.restore.col_added") + '</th></tr></thead><tbody>';
                (d.diff.collections || []).forEach(function (r) {
                    h += '<tr><td>' + esc(r.collection) + '</td><td class="ct-ta-c">' + r.at_t + '</td><td class="ct-ta-c">' + r.live + '</td><td class="ct-ta-c">' + (r.removed_since_t || "") + '</td><td class="ct-ta-c">' + (r.changed || "") + '</td><td class="ct-ta-c">' + (r.added_since_t || "") + '</td></tr>';
                    var ex = r.examples || {};
                    var parts = [];
                    if ((ex.removed || []).length)
                        parts.push(t("pilot.restore.col_removed") + " : " + ex.removed.map(esc).join(", "));
                    if ((ex.changed || []).length)
                        parts.push(t("pilot.restore.col_changed") + " : " + ex.changed.map(esc).join(", "));
                    if ((ex.added || []).length)
                        parts.push(t("pilot.restore.col_added") + " : " + ex.added.map(esc).join(", "));
                    if (parts.length) {
                        h += '<tr><td colspan="6" class="ct-muted" data-size="xs">' + parts.join(" · ") + '</td></tr>';
                    }
                });
                h += '</tbody></table>';
                if ((d.journal || []).length) {
                    h += '<div class="ct-mt-2 ct-muted" data-size="xs"><strong>' + t("pilot.restore.obj_activity") + '</strong> ';
                    h += d.journal.slice(0, 5).map(function (e) {
                        return esc(_rstFmtDT(e.logged_at)) + " — " + esc(e.user_email || "?") + " — " + esc(e.action);
                    }).join("<br>");
                    h += '</div>';
                }
                h += '</td></tr>';
            }
        });
        h += '</tbody></table></div>';
        // ── N2 danger zone ── once per session: offered again, it would replace
        // the live database a second time and lose what was written since.
        var spent = _rstPromotion && _rstPromotion.state === "done" && _rstPromotion.session === s.session;
        if ((s.module || _rstModule) !== "pilot" && !spent) {
            h += '<div class="ct-bordered ct-r-lg ct-p-4" data-tone="critical">';
            h += '<h3 class="ct-text-data ct-mb-2">' + t("pilot.restore.n2_title") + '</h3>';
            h += '<p class="ct-muted ct-mb-3" data-size="sm">' + t("pilot.restore.n2_warning") + '</p>';
            h += '<button class="ct-btn" data-variant="danger" data-click="_rstPromote">' + t("pilot.restore.n2_button") + '</button>';
            h += '</div>';
        }
        return h;
    }
    function _rstSumDiff(d, key) {
        var n = 0;
        (d.diff.collections || []).forEach(function (r) { n += r[key] || 0; });
        return n;
    }
    function _rstRefreshJournal() {
        _rstJournal = null;
        _renderPanel();
    }
    function _rstModuleChanged(val) {
        // The agent keeps one session at a time: switching module abandons the
        // previous exploration, so close it rather than leave it open, unseen.
        // Only the session this screen opened: another admin may have reopened
        // the module since, and that one is theirs.
        if (_rstSession && _rstSession.session && _rstModule && _rstModule !== val) {
            _fetch("/restore/sessions/" + encodeURIComponent(_rstModule) + "?" + _rstSessionParam(), { method: "DELETE" }).catch(function () { });
        }
        _rstModule = val;
        _rstSession = null;
        _rstPollError = "";
        _rstDiffs = {};
        _rstJournal = null;
        _rstPromotion = undefined;
        _rstPromoFails = 0;
        _rstPromoError = "";
        _renderPanel();
    }
    function _rstExploreBefore(loggedAt) {
        var d = new Date(new Date(loggedAt).getTime() - 1000);
        var p2 = function (n) { return (n < 10 ? "0" : "") + n; };
        var time = d.getUTCFullYear() + "-" + p2(d.getUTCMonth() + 1) + "-" + p2(d.getUTCDate())
            + " " + p2(d.getUTCHours()) + ":" + p2(d.getUTCMinutes()) + ":" + p2(d.getUTCSeconds()) + "+00";
        var mod = document.getElementById("restore-module").value;
        _rstModule = mod;
        _rstDiffs = {};
        _rstStart(mod, time);
    }
    function _rstExplore() {
        var mod = document.getElementById("restore-module").value;
        var timeRaw = document.getElementById("restore-time").value;
        var time = null;
        if (timeRaw) {
            // pgBackRest target format: "YYYY-MM-DD HH:MM:SS+00" (UTC), no ISO T/Z.
            var d = new Date(timeRaw);
            var p2 = function (n) { return (n < 10 ? "0" : "") + n; };
            time = d.getUTCFullYear() + "-" + p2(d.getUTCMonth() + 1) + "-" + p2(d.getUTCDate())
                + " " + p2(d.getUTCHours()) + ":" + p2(d.getUTCMinutes()) + ":" + p2(d.getUTCSeconds()) + "+00";
        }
        _rstModule = mod;
        _rstDiffs = {};
        _rstStart(mod, time);
    }
    // Open a restore session. The agent keeps one at a time: when another one is
    // still open (a reload, another admin), offer to close it rather than leave
    // the operator facing a refusal the screen cannot act on.
    function _rstStart(mod, time) {
        _rstPollError = "";
        _fetch("/restore/sessions", { method: "POST", body: { module: mod, time: time } }).then(function (d) {
            _rstSession = { status: "preparing", module: mod, time: (d && d.time) || time, session: d && d.session };
            _renderPanel();
        }).catch(function (e) {
            var msg = e.message || String(e);
            var other = /already open for '([a-z]+)'/.exec(msg);
            if (!other) {
                showStatus(msg, true);
                return;
            }
            var otherMod = other[1];
            _confirmDialog(t("pilot.restore.close_other", { module: otherMod })).then(function (yes) {
                if (!yes)
                    return;
                _fetch("/restore/sessions/" + encodeURIComponent(otherMod), { method: "DELETE" })
                    .then(function () { _rstStart(mod, time); })
                    .catch(function (e2) { showStatus(e2.message || String(e2), true); });
            });
        });
    }
    function _rstSchedulePoll() {
        if (_rstPollTimer)
            window.clearTimeout(_rstPollTimer);
        var delay = _rstSession && _rstSession.status === "unreadable" ? 10000 : 3000;
        _rstPollTimer = window.setTimeout(function () {
            if (!_rstSession || _panel !== "backups" || _bkTab !== "restore")
                return;
            _fetch("/restore/sessions/" + encodeURIComponent(_rstModule)).then(function (d) {
                // Reopened by someone else (another admin, another tab): not ours.
                if (_rstSession && _rstSession.session && d.session !== _rstSession.session) {
                    _rstSessionChanged("session changed");
                    return;
                }
                _rstSession = d;
                _rstPollError = "";
                _renderPanel();
            }).catch(function (e) {
                // Keep trying, but never silently: the operator sees why it stalls.
                // A session the agent no longer knows (expired, agent restarted)
                // will not come back: stop.
                _rstPollError = e.message || String(e);
                if (/no session/.test(_rstPollError)) {
                    _rstSession = null;
                    showStatus(t("pilot.restore.session_gone"), true);
                }
                _renderPanel();
            });
        }, delay);
    }
    function _rstObjDiff(id) {
        _fetch("/restore/sessions/" + encodeURIComponent(_rstModule) + "/objects/" + encodeURIComponent(id) + "/diff?" + _rstSessionParam())
            .then(function (d) { _rstDiffs[id] = d; _renderPanel(); })
            .catch(function (e) { var m = e.message || String(e); if (!_rstSessionChanged(m))
            showStatus(m, true); });
    }
    function _rstObjApply(id, name) {
        _confirmDialog(t("pilot.restore.confirm_title", { name: name }), t("pilot.restore.confirm_body"), { yes: t("pilot.restore.confirm_yes"), no: t("btn_cancel") }).then(function (ok) {
            if (!ok)
                return;
            showStatus(t("pilot.restore.restoring"));
            _fetch("/restore/sessions/" + encodeURIComponent(_rstModule) + "/objects/" + encodeURIComponent(id) + "/restore", { method: "POST", body: { session: _rstSession ? _rstSession.session : "" } })
                .then(function () {
                showStatus(t("pilot.restore.restored", { name: name }));
                delete _rstDiffs[id];
                _fetch("/restore/sessions/" + encodeURIComponent(_rstModule)).then(function (d) { _rstSession = d; _renderPanel(); });
            })
                .catch(function (e) { var m = e.message || String(e); if (!_rstSessionChanged(m))
                showStatus(m, true); });
        });
    }
    function _rstPromote() {
        var mod = _rstModule;
        var s = _rstSession;
        if (!s)
            return;
        // The confirmation names the instant too: the module alone does not say
        // which state replaces the live one.
        var when = s.time ? _rstFmtDT(s.time) : t("pilot.restore.latest");
        var typed = window.prompt(t("pilot.restore.n2_prompt", { module: mod, time: when }));
        if (typed === null)
            return;
        if (typed !== mod) {
            showStatus(t("pilot.restore.n2_mismatch"), true);
            return;
        }
        _fetch("/restore/sessions/" + encodeURIComponent(mod) + "/promote", { method: "POST", body: { confirm: typed, session: s.session || "" } })
            .then(function (d) {
            _rstPromotion = d;
            // Already over: a promotion Pilot had lost track of, now resolved.
            if (d.state === "done") {
                showStatus(t("pilot.restore.n2_done", { module: mod }));
                _renderPanel();
                return;
            }
            showStatus(t("pilot.restore.n2_started", { module: mod }));
            _rstPollPromotion(mod);
        })
            .catch(function (e) { var m = e.message || String(e); if (!_rstSessionChanged(m))
            showStatus(m, true); });
    }
    function _rstCloseSession() {
        _fetch("/restore/sessions/" + encodeURIComponent(_rstModule) + "?" + _rstSessionParam(), { method: "DELETE" })
            .then(function () { _rstSession = null; _rstDiffs = {}; _rstPollError = ""; _renderPanel(); })
            .catch(function (e) { var m = e.message || String(e); if (!_rstSessionChanged(m))
            showStatus(m, true); });
    }
    window._rstModuleChanged = _rstModuleChanged;
    window._rstExplore = _rstExplore;
    window._rstExploreBefore = _rstExploreBefore;
    window._rstRefreshJournal = _rstRefreshJournal;
    window._bkSelectTab = _bkSelectTab;
    window._bkFilterChanged = _bkFilterChanged;
    window._rstObjDiff = _rstObjDiff;
    window._rstObjApply = _rstObjApply;
    window._rstPromote = _rstPromote;
    window._rstCloseSession = _rstCloseSession;
    _initAuth();
})();
