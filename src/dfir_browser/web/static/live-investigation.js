(function () {
  "use strict";

  var root = document.getElementById("live-root");
  if (!root) return;

  var VIEW_FALLBACK = {};
  function sessionLabel(value) {
    return ({created: "Đã tạo", running: "Đang mở", paused: "Tạm dừng", completed: "Hoàn tất",
      failed: "Có lỗi", cancelled: "Đã dừng", interrupted: "Gián đoạn"})[value] || value;
  }
  var state = {
    csrfToken: root.dataset.csrfToken || "",
    caseId: root.dataset.caseId || "",
    sessionId: root.dataset.sessionId || "",
    cases: [],
    sessions: [],
    views: [],
    viewMap: {},
    sessionState: null,
    session: null,
    evidenceState: { status: "current", items: [], warnings: [] },
    findings: [],
    jobs: [],
    activeJobs: [],
    requests: [],
    recentRequests: [],
    agentConnection: null,
    notes: [],
    publications: [],
    publicationPreviews: {},
    preferences: {},
    mode: "follow",
    eventSource: null,
    pollTimer: null,
    polling: false,
    connected: false,
    transport: "",
    lastSeq: 0,
    seenEventIds: new Set(),
    eventsLog: [],
    toolExecutions: new Map(),
    activityExtras: [],
    replayData: null,
    currentPresentation: null,
    currentLivePayload: null,
    currentView: null,
    currentViewEvidence: "",
    currentViewFilters: {},
    currentViewPage: 1,
    currentViewPageSize: 50,
    currentPagination: null,
    clientFilter: "",
    selectedRowKey: null,
    selectedFindingId: null,
    selectedArtifact: null,
    agentSuggestedView: null,
    agentPresentationRef: null,
    jumpTarget: null,
    manualFilterTouched: false,
    navTimer: null,
    navToken: 0,
    flushTimer: null,
    lightRefreshTimer: null,
    sseRetryTimer: null,
    prefSaveTimer: null,
    elapsedTimer: null,
    busy: false,
    handlersBound: false,
    viewToken: 0,
    presentationToken: 0,
    activityToken: 0,
    replayIndex: -1,
    replayPlayTimer: null,
    replayCache: new Map(),
    tableSort: { by: null, dir: "asc" },
    tableSortPayload: null,
  };

  try {
    if (root.dataset.views) state.views = JSON.parse(root.dataset.views) || [];
  } catch (err) {
    state.views = [];
  }

  var CHART_COLORS = ["#3b6fd8", "#2e9d6a", "#d08b24", "#c24f4f", "#7a5bd6", "#2b8aa8", "#8a6b2e", "#5c7a3d"];
  var TEXT_EXTENSIONS = /\.(txt|log|csv|json|xml|ini|conf|cfg|bat|ps1|cmd|js|py|sh|html|htm|md|yml|yaml)$/i;
  var IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;

  // ------------------------------------------------------------------ utilities
  function $(id) {
    return document.getElementById(id);
  }

  function make(tag, attrs) {
    var node = document.createElement(tag);
    attrs = attrs || {};
    Object.keys(attrs).forEach(function (key) {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) return;
      if (key === "className") {
        node.className = value;
      } else if (key === "text") {
        node.textContent = String(value);
      } else if (key === "dataset") {
        Object.keys(value || {}).forEach(function (dataKey) {
          if (value[dataKey] !== undefined && value[dataKey] !== null) {
            node.dataset[dataKey] = String(value[dataKey]);
          }
        });
      } else if (key === "on") {
        Object.keys(value || {}).forEach(function (eventName) {
          if (typeof value[eventName] === "function") {
            node.addEventListener(eventName, value[eventName]);
          }
        });
      } else if (key === "style" && typeof value === "object") {
        Object.assign(node.style, value);
      } else if (key === "hidden" || key === "disabled" || key === "checked" || key === "selected") {
        node[key] = !!value;
      } else {
        node.setAttribute(key, String(value));
      }
    });
    for (var i = 2; i < arguments.length; i += 1) {
      appendChild(node, arguments[i]);
    }
    return node;
  }

  function appendChild(node, child) {
    if (child === null || child === undefined || child === false || child === "") return;
    if (Array.isArray(child)) {
      child.forEach(function (item) {
        appendChild(node, item);
      });
      return;
    }
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (key) {
      if (attrs[key] !== null && attrs[key] !== undefined) {
        node.setAttribute(key === "className" ? "class" : key, String(attrs[key]));
      }
    });
    for (var i = 2; i < arguments.length; i += 1) {
      var child = arguments[i];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        child.forEach(function (item) {
          if (item) node.appendChild(item);
        });
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function safeLocalUrl(url) {
    if (typeof url !== "string") return null;
    var value = url.trim();
    if (!value || value.charAt(0) !== "/" || value.indexOf("//") === 0 || /[\u0000-\u001f]/.test(value)) {
      return null;
    }
    return value;
  }

  function isSafeLink(url) {
    return !!safeLocalUrl(url);
  }

  function fmtTime(value) {
    if (!value) return "—";
    var text = String(value);
    var date = new Date(text);
    if (isNaN(date.getTime())) return text;
    return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
  }

  function fmtDuration(ms) {
    if (ms === null || ms === undefined || isNaN(Number(ms))) return "—";
    var value = Number(ms);
    if (value < 1000) return Math.round(value) + " ms";
    if (value < 60000) return (value / 1000).toFixed(1) + " s";
    return Math.floor(value / 60000) + "m " + Math.round((value % 60000) / 1000) + "s";
  }

  function fmtElapsed(start, end) {
    if (!start) return "—";
    var startMs = new Date(start).getTime();
    if (isNaN(startMs)) return "—";
    var endMs = end ? new Date(end).getTime() : Date.now();
    if (isNaN(endMs)) endMs = Date.now();
    var seconds = Math.max(0, Math.floor((endMs - startMs) / 1000));
    if (seconds < 60) return seconds + "s";
    var minutes = Math.floor(seconds / 60);
    if (minutes < 60) return minutes + "m " + (seconds % 60) + "s";
    return Math.floor(minutes / 60) + "h " + (minutes % 60) + "m";
  }

  function fmtCell(value) {
    if (value === null || value === undefined || value === "") return "—";
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "object") {
      try {
        var text = JSON.stringify(value);
        return text.length > 500 ? text.slice(0, 500) + "…" : text;
      } catch (err) {
        return String(value);
      }
    }
    var str = String(value);
    return str.length > 800 ? str.slice(0, 800) + "…" : str;
  }

  function shortText(value, limit) {
    var text = value === null || value === undefined ? "" : String(value);
    limit = limit || 220;
    return text.length > limit ? text.slice(0, limit) + "…" : text;
  }

  function textBadge(text, extraClass) {
    return make("span", { className: "badge" + (extraClass ? " " + extraClass : ""), text: text });
  }

  function severityBadge(severity, confidence) {
    var sev = String(severity || "info").toLowerCase();
    var levels = { info: "Thông tin", low: "Thấp", medium: "Trung bình", high: "Cao", critical: "Nghiêm trọng" };
    var label = (levels[sev] || sev) + (confidence ? " · tin cậy " + (levels[confidence] || confidence).toLowerCase() : "");
    return make("span", { className: "live-sev live-sev-" + (["critical", "high", "medium", "low", "info"].indexOf(sev) >= 0 ? sev : "info"), text: label });
  }

  function statusBadgeClass(status) {
    var value = String(status || "");
    if (/complete|ready|ok|current|active|published/i.test(value)) return "live-cell";
    return "live-cell";
  }

  function viewLabel(viewId) {
    if (!viewId) return "Agent presentation";
    if (state.viewMap[viewId]) return state.viewMap[viewId].label;
    for (var i = 0; i < state.views.length; i += 1) {
      if (state.views[i].view === viewId) return state.views[i].label;
    }
    return viewId;
  }

  function viewMeta(viewId) {
    if (state.viewMap[viewId]) return state.viewMap[viewId];
    for (var i = 0; i < state.views.length; i += 1) {
      if (state.views[i].view === viewId) return state.views[i];
    }
    return null;
  }

  // ------------------------------------------------------------------ API
  async function refreshCsrf() {
    var params = new URLSearchParams();
    if (state.caseId) params.set("case_id", state.caseId);
    if (state.sessionId) params.set("session", state.sessionId);
    var data = await apiRequest("/api/live/bootstrap?" + params.toString(), { method: "GET", retryCsrf: false });
    if (data.csrf_token) state.csrfToken = data.csrf_token;
    return data;
  }

  async function apiRequest(path, options) {
    options = options || {};
    var method = options.method || "GET";
    var opts = { method: method, headers: { Accept: "application/json" }, credentials: "same-origin" };
    if (method !== "GET" && method !== "HEAD") {
      opts.headers["Content-Type"] = "application/json";
      opts.headers["X-CSRF-Token"] = state.csrfToken;
      opts.body = JSON.stringify(options.body || {});
    }
    var res;
    try {
      res = await fetch(path, opts);
    } catch (err) {
      throw new Error("Không kết nối được Web server.");
    }
    var data = null;
    try {
      data = await res.json();
    } catch (err) {
      data = null;
    }
    if (!res.ok || (data && data.ok === false)) {
      var errorObj = (data && data.error) || { code: "http_" + res.status, message: "HTTP " + res.status };
      var error = new Error(errorObj.message || "Yêu cầu thất bại");
      error.code = errorObj.code;
      error.details = errorObj.details;
      if ((res.status === 403 || error.code === "csrf_rejected") && method !== "GET" && options.retryCsrf !== false) {
        try {
          await refreshCsrf();
          return apiRequest(path, { method: method, body: options.body, retryCsrf: false });
        } catch (refreshError) {
          /* use the original error */
        }
      }
      throw error;
    }
    return data || { ok: true };
  }

  function showToast(message, isError) {
    var toast = $("live-toast");
    if (!toast) return;
    toast.textContent = message;
    toast.className = "live-toast" + (isError ? " error" : "");
    toast.hidden = false;
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(function () {
      toast.hidden = true;
    }, isError ? 6000 : 3500);
  }

  // ------------------------------------------------------------------ state reset & bootstrap
  function resetSessionState() {
    stopStreaming();
    stopReplayPlayback();
    state.sessionState = null;
    state.session = null;
    state.evidenceState = { status: "current", items: [], warnings: [] };
    state.findings = [];
    state.jobs = [];
    state.activeJobs = [];
    state.requests = [];
    state.recentRequests = [];
    state.agentConnection = null;
    state.notes = [];
    state.publications = [];
    state.publicationPreviews = {};
    state.preferences = {};
    state.lastSeq = 0;
    state.seenEventIds = new Set();
    state.eventsLog = [];
    state.toolExecutions = new Map();
    state.activityExtras = [];
    state.replayData = null;
    state.currentPresentation = null;
    state.currentLivePayload = null;
    state.currentView = null;
    state.currentViewEvidence = "";
    state.currentViewFilters = {};
    state.currentViewPage = 1;
    state.currentPagination = null;
    state.clientFilter = "";
    state.selectedRowKey = null;
    state.selectedFindingId = null;
    state.selectedArtifact = null;
    state.agentSuggestedView = null;
    state.agentPresentationRef = null;
    state.jumpTarget = null;
    state.manualFilterTouched = false;
    state.replayIndex = -1;
    state.replayCache = new Map();
    clearTimeout(state.navTimer);
    state.viewToken += 1;
    state.presentationToken += 1;
    var details = $("live-details");
    if (details) {
      details.hidden = true;
      clear(details);
    }
  }

  function applyViews(views) {
    state.views = Array.isArray(views) ? views : [];
    state.viewMap = {};
    state.views.forEach(function (view) {
      if (view && view.view) state.viewMap[view.view] = view;
    });
    populateViewSelect();
  }

  async function bootstrap(explicitSession) {
    var params = new URLSearchParams();
    if (state.caseId) params.set("case_id", state.caseId);
    var wanted = explicitSession || state.sessionId;
    if (wanted) params.set("session", wanted);
    var data = await apiRequest("/api/live/bootstrap?" + params.toString());
    state.cases = data.cases || [];
    state.sessions = data.sessions || [];
    if (data.case_id) state.caseId = data.case_id;
    if (data.csrf_token) state.csrfToken = data.csrf_token;
    applyViews(data.views || []);
    renderCaseOptions();
    renderSessionList();
    if (data.selected_session_id) {
      await activateSession(data.selected_session_id, {
        initialState: data.initial_state,
        updateUrl: !!explicitSession,
        skipBootstrapRefresh: true,
      });
      if (state.session && state.session.case_id) state.caseId = state.session.case_id;
    } else {
      state.sessionId = "";
      state.caseId = data.case_id || state.caseId;
      renderAll();
      renderEmptyWorkspace();
    }
  }

  async function activateSession(sessionId, options) {
    options = options || {};
    if (!sessionId) return;
    resetSessionState();
    state.sessionId = sessionId;
    var composerStatus = $("live-composer-status");
    if (composerStatus) composerStatus.textContent = "";
    if (options.updateUrl !== false) {
      var url = "/investigation/live?session=" + encodeURIComponent(sessionId);
      try {
        window.history.replaceState({ sessionId: sessionId }, "", url);
      } catch (err) {
        /* ignore */
      }
    }
    try {
      var statePromise = options.initialState
        ? Promise.resolve(options.initialState)
        : apiRequest("/api/live/sessions/" + encodeURIComponent(sessionId));
      var replayPromise = apiRequest("/api/live/sessions/" + encodeURIComponent(sessionId) + "/replay");
      var results = await Promise.all([statePromise, replayPromise]);
      if (state.sessionId !== sessionId) return;
      applyWorkspaceState(results[0], { preserveMain: true });
      applyReplay(results[1]);
      renderAll();
      applyPanelPreferences();
      await openInitialWorkspaceView();
      startStreaming();
    } catch (err) {
      if (state.sessionId === sessionId) {
        renderPresentationError(err);
        showToast("Không tải được phiên: " + (err.message || err), true);
      }
    }
  }

  function applyWorkspaceState(ws, options) {
    options = options || {};
    if (!ws) return;
    state.sessionState = ws;
    state.session = ws.session || null;
    state.evidenceState = ws.evidence_state || { status: "current", items: [], warnings: [] };
    state.findings = Array.isArray(ws.findings) ? ws.findings : [];
    state.jobs = Array.isArray(ws.jobs) ? ws.jobs : [];
    state.activeJobs = Array.isArray(ws.active_jobs) ? ws.active_jobs : state.jobs.filter(function (j) { return !j.terminal; });
    state.requests = Array.isArray(ws.pending_requests) ? ws.pending_requests : [];
    state.recentRequests = Array.isArray(ws.recent_requests) ? ws.recent_requests : [];
    state.agentConnection = ws.agent_connection || null;
    state.notes = Array.isArray(ws.notes) ? ws.notes : [];
    state.publications = Array.isArray(ws.publications) ? ws.publications.slice() : [];
    var prefs = ws.preferences || {};
    state.preferences = prefs.preferences || {};
    if (prefs.mode && ["follow", "manual", "presentation"].indexOf(prefs.mode) >= 0) state.mode = prefs.mode;
    else if (state.session && state.session.preferences && state.session.preferences.mode) state.mode = state.session.preferences.mode;
    else state.mode = "follow";
    state.currentView = ws.current_view || (state.session && state.session.current_view) || null;
    if (ws.latest_presentation) {
      state.agentPresentationRef = ws.latest_presentation;
      state.jumpTarget = ws.latest_presentation;
    }
    if (ws.latest_event_id) state.lastEventId = ws.latest_event_id;
  }

  function applyReplay(replay) {
    if (!replay) return;
    state.replayData = replay;
    state.evidenceState = replay.evidence_state || state.evidenceState;
    if (Array.isArray(replay.findings) && replay.findings.length >= state.findings.length) state.findings = replay.findings;
    if (Array.isArray(replay.notes) && replay.notes.length >= state.notes.length) state.notes = replay.notes;
    if (Array.isArray(replay.publications) && replay.publications.length >= state.publications.length) {
      state.publications = replay.publications.slice();
    }
    state.eventsLog = Array.isArray(replay.events) ? replay.events.slice(-2000) : [];
    state.toolExecutions = new Map();
    (replay.tool_executions || []).forEach(function (exec) {
      if (!exec || !exec.execution_id) return;
      state.toolExecutions.set(exec.execution_id, Object.assign({}, exec));
    });
    state.activityExtras = [];
    var maxSeq = 0;
    var lastId = null;
    state.eventsLog.forEach(function (ev) {
      var seq = Number(ev.seq || 0);
      if (seq > maxSeq) {
        maxSeq = seq;
        lastId = ev.event_id;
      }
      if (ev.event_id) state.seenEventIds.add(ev.event_id);
      var payload = ev.payload || {};
      if (ev.event_type === "workspace.content_published" && payload.presentation_id) {
        if (payload.preview !== undefined) state.publicationPreviews[payload.presentation_id] = payload;
      } else if (ev.event_type === "workspace.view_changed") {
        state.agentSuggestedView = payload;
      } else if (ev.event_type === "session.completed" || ev.event_type === "session.failed" || ev.event_type === "investigation.summary" || ev.event_type === "investigation.warning") {
        if (ev.event_type !== "investigation.summary" || !payload.report) {
          state.activityExtras.push({ entryType: "event", event: ev });
        }
      } else if (ev.event_type === "artifact.discovered" || ev.event_type === "job.progress" || ev.event_type === "job.completed") {
        state.activityExtras.push({ entryType: "event", event: ev });
      }
    });
    if (maxSeq > state.lastSeq) state.lastSeq = maxSeq;
    if (lastId) state.lastEventId = lastId;
  }

  function renderAll() {
    updateModeButtons();
    renderHeader();
    renderSessionList();
    renderSidebarEvidence();
    renderJobs();
    renderToolbar();
    renderFindings();
    renderRequests();
    renderNotes();
    renderUpdates();
    renderActivity();
    renderAgentBanner();
    updateJumpButton();
    renderConnectionIndicator();
  }

  async function refreshWorkspaceStateLight(options) {
    options = options || {};
    if (!state.sessionId) return;
    var sid = state.sessionId;
    try {
      var ws = await apiRequest("/api/live/sessions/" + encodeURIComponent(sid));
      if (state.sessionId !== sid) return;
      var mode = state.mode;
      var manualTouched = state.manualFilterTouched;
      var currentPresentation = state.currentPresentation;
      var currentLivePayload = state.currentLivePayload;
      var currentView = state.currentView;
      var currentViewEvidence = state.currentViewEvidence;
      var currentViewFilters = state.currentViewFilters;
      var currentPagination = state.currentPagination;
      applyWorkspaceState(ws, { preserveMain: true });
      state.mode = mode;
      state.manualFilterTouched = manualTouched;
      state.currentPresentation = currentPresentation;
      state.currentLivePayload = currentLivePayload;
      state.currentView = currentView;
      state.currentViewEvidence = currentViewEvidence;
      state.currentViewFilters = currentViewFilters;
      state.currentPagination = currentPagination;
      renderHeader();
      renderSessionList();
      renderSidebarEvidence();
      renderJobs();
      renderFindings();
      renderRequests();
      renderNotes();
      renderUpdates();
      if (options.renderPresentation && state.mode === "presentation") renderPresentationMode();
      if (options.messages) options.messages.forEach(function (msg) { showToast(msg); });
    } catch (err) {
      if (options.showError) showToast("Làm mới thất bại: " + (err.message || err), true);
    }
  }

  function scheduleLightRefresh(ms) {
    clearTimeout(state.lightRefreshTimer);
    state.lightRefreshTimer = setTimeout(function () {
      refreshWorkspaceStateLight();
    }, ms === undefined ? 180 : ms);
  }

  // ------------------------------------------------------------------ session header & sidebar
  function renderCaseOptions() {
    var select = $("live-new-case");
    if (!select) return;
    var current = select.value || state.caseId;
    clear(select);
    state.cases.forEach(function (c) {
      var option = make("option", { value: c.case_id, text: (c.name || c.case_id) + " (" + c.case_id + ")" });
      if (c.case_id === current) option.selected = true;
      select.appendChild(option);
    });
  }

  function renderSessionList() {
    var container = $("live-session-list");
    if (!container) return;
    clear(container);
    if (!state.sessions.length) {
      container.appendChild(make("p", { className: "muted small-note", text: "Chưa có phiên. Trao đổi với Agent để bắt đầu và công bố kết quả qua MCP." }));
      return;
    }
    state.sessions.forEach(function (item) {
      var link = make("a", {
        className: "live-session-item" + (item.session_id === state.sessionId ? " active" : ""),
        href: "/investigation/live?session=" + encodeURIComponent(item.session_id),
        dataset: { sessionLink: item.session_id },
        on: {
          click: function (event) {
            event.preventDefault();
            switchSession(item.session_id);
          },
        },
      });
      link.appendChild(make("span", { className: "live-session-title", text: shortText((item.objective || "(không có mục tiêu)").split("\n")[0], 100) }));
      var sub = make("span", { className: "live-session-sub" });
      sub.appendChild(make("span", { className: "badge", text: sessionLabel(item.status) }));
      sub.appendChild(make("code", { text: item.session_id }));
      if (item.evidence_state && item.evidence_state.status && item.evidence_state.status !== "current") {
        sub.appendChild(make("span", { className: "badge", text: item.evidence_state.status }));
      }
      link.appendChild(sub);
      container.appendChild(link);
    });
  }

  async function switchSession(sessionId) {
    if (!sessionId) return;
    state.caseId = state.caseId || "";
    await activateSession(sessionId, { updateUrl: true });
  }

  function renderHeader() {
    var session = state.session;
    root.classList.toggle("lu-no-session", !session);
    var objective = $("live-objective");
    if (objective) objective.textContent = session ? shortText((session.objective || "Phiên điều tra").split("\n")[0], 150) : "Không gian điều tra trực tiếp";
    var fullObjective = $("live-full-objective"); if (fullObjective) fullObjective.textContent = session ? session.objective : "";
    var sidLabel = $("live-session-id-label");
    if (sidLabel) sidLabel.textContent = state.sessionId || "—";
    var caseLabel = $("live-case-label");
    if (caseLabel) caseLabel.textContent = (session && session.case_id) || state.caseId || "—";
    var agentLabel = $("live-agent-label");
    if (agentLabel) agentLabel.textContent = (session && session.agent_id) || "—";
    var statusBadge = $("live-session-status-badge");
    if (statusBadge) statusBadge.textContent = session ? sessionLabel(session.status) : "Chưa chọn phiên";
    var activeCount = $("live-active-job-count");
    if (activeCount) activeCount.textContent = String(state.activeJobs.length);
    var elapsed = $("live-elapsed");
    if (elapsed) {
      elapsed.textContent = session ? fmtElapsed(session.started_at || session.created_at, session.completed_at) : "—";
    }
    var scope = $("live-evidence-scope");
    if (scope) {
      clear(scope);
      var ids = (session && session.evidence_ids) || [];
      if (!ids.length) {
        scope.appendChild(make("span", { className: "muted small-note", text: "Chưa chọn bằng chứng." }));
      } else {
        ids.forEach(function (eid) {
          var item = (state.evidenceState.items || []).find(function (value) { return value.evidence_id === eid; });
          scope.appendChild(make("span", { className: "live-chip", text: (item && item.filename) || eid, title: eid }));
        });
      }
    }
    var warn = $("live-permission-warning");
    if (warn) {
      var warnings = [];
      if (state.evidenceState && state.evidenceState.warnings) warnings = warnings.concat(state.evidenceState.warnings);
      if (session && session.status === "paused") warnings.push("Phiên đang tạm dừng. Agent bên ngoài không bị gián đoạn; job nền vẫn tiếp tục.");
      if (warnings.length) {
        warn.textContent = warnings.join(" · ");
        warn.hidden = false;
      } else {
        warn.hidden = true;
      }
    }
    updateSessionControls();
    updateModeButtons();
  }

  function updateSessionControls() {
    var status = state.session ? state.session.status : "";
    var active = ["created", "running", "paused"].indexOf(status) >= 0;
    var pauseBtn = $("live-pause-btn");
    var resumeBtn = $("live-resume-btn");
    var finishBtn = $("live-finish-btn");
    var cancelBtn = $("live-cancel-btn");
    if (pauseBtn) pauseBtn.hidden = !(status === "running" || status === "created");
    if (resumeBtn) resumeBtn.hidden = !(status === "paused" || ["completed", "failed", "cancelled", "interrupted"].indexOf(status) >= 0);
    if (finishBtn) finishBtn.disabled = !active || state.busy;
    if (cancelBtn) cancelBtn.disabled = !active || state.busy;
    var cancelJobsBtn = $("live-cancel-jobs-btn");
    if (cancelJobsBtn) cancelJobsBtn.disabled = !active || state.busy;
  }

  function renderSidebarEvidence() {
    var container = $("live-sidebar-evidence");
    if (!container) return;
    clear(container);
    var items = (state.evidenceState && state.evidenceState.items) || [];
    if (!items.length) {
      container.appendChild(make("p", { className: "muted small-note", text: "Chưa có bằng chứng trong phiên." }));
      return;
    }
    items.forEach(function (item) {
      var row = make("div", { className: "live-mini-row" });
      var url = "/evidence/" + encodeURIComponent(item.evidence_id);
      row.appendChild(make("a", { href: url, text: item.filename || item.evidence_id, title: "Mở bằng chứng thủ công" }));
      row.appendChild(make("span", { className: "badge", text: item.status || "current" }));
      container.appendChild(row);
    });
    var evidenceSelect = $("live-evidence-select");
    if (evidenceSelect) {
      var current = evidenceSelect.value || state.currentViewEvidence || "";
      clear(evidenceSelect);
      evidenceSelect.appendChild(make("option", { value: "", text: "Tự động / mặc định" }));
      items.forEach(function (item) {
        if (!item.exists) return;
        var option = make("option", { value: item.evidence_id, text: (item.filename || item.evidence_id) + " · " + item.evidence_id });
        if (item.evidence_id === current) option.selected = true;
        evidenceSelect.appendChild(option);
      });
      if (current && !Array.from(evidenceSelect.options).some(function (o) { return o.value === current; })) {
        evidenceSelect.value = "";
      }
    }
  }

  function mergeJob(job) {
    if (!job || !job.job_id) return;
    var found = false;
    for (var i = 0; i < state.jobs.length; i += 1) {
      if (state.jobs[i].job_id === job.job_id) {
        state.jobs[i] = Object.assign({}, state.jobs[i], job);
        found = true;
        break;
      }
    }
    if (!found) state.jobs.unshift(Object.assign({}, job));
    state.activeJobs = state.jobs.filter(function (item) { return !item.terminal && ["completed", "partial", "failed", "cancelled", "interrupted"].indexOf(item.status) < 0; });
  }

  function renderJobs() {
    var container = $("live-sidebar-jobs");
    if (!container) return;
    clear(container);
    var jobs = state.jobs.slice().sort(function (a, b) {
      var aTerminal = a.terminal ? 1 : 0;
      var bTerminal = b.terminal ? 1 : 0;
      if (aTerminal !== bTerminal) return aTerminal - bTerminal;
      return String(b.updated_at || "").localeCompare(String(a.updated_at || ""));
    });
    if (!jobs.length) {
      container.appendChild(make("p", { className: "muted small-note", text: "Chưa có job được ghi nhận." }));
      return;
    }
    jobs.slice(0, 30).forEach(function (job) {
      var row = make("div", { className: "live-mini-row", style: { flexDirection: "column", alignItems: "stretch" } });
      var head = make("div", { style: { display: "flex", justifyContent: "space-between", gap: "6px", alignItems: "center" } });
      head.appendChild(make("code", { text: job.job_id, style: { fontSize: "10px", overflowWrap: "anywhere" } }));
      head.appendChild(make("span", { className: "badge", text: job.status || "unknown" }));
      row.appendChild(head);
      var detail = [];
      if (job.subsystem) detail.push(job.subsystem);
      if (job.progress_available && job.progress !== null && job.progress !== undefined) detail.push(Math.round(Number(job.progress)) + "%");
      if (job.evidence_id) detail.push(job.evidence_id);
      row.appendChild(make("span", { className: "small-note muted", text: detail.join(" · ") || "N/A" }));
      if (job.errors && job.errors.length) {
        row.appendChild(make("span", { className: "live-activity-error", text: shortText(job.errors[0].message || job.errors[0].code || "error", 140) }));
      }
      container.appendChild(row);
    });
    var count = $("live-active-job-count");
    if (count) count.textContent = String(state.activeJobs.length);
  }

  // ------------------------------------------------------------------ toolbar & view navigation
  function populateViewSelect() {
    var select = $("live-view-select");
    if (!select) return;
    var current = select.value;
    clear(select);
    select.appendChild(make("option", { value: "", text: "Chọn loại dữ liệu…" }));
    state.views.forEach(function (view) {
      select.appendChild(make("option", { value: view.view, text: view.label }));
    });
    if (current) select.value = current;
  }

  function renderToolbar() {
    var explorer = document.querySelector(".lr-explorer");
    if (explorer && state.mode === "manual") explorer.open = true;
    var viewSelect = $("live-view-select");
    var evidenceSelect = $("live-evidence-select");
    var filterInput = $("live-filter-input");
    var applyBtn = $("live-apply-filter");
    var clearBtn = $("live-clear-filter");
    var prevBtn = $("live-page-prev");
    var nextBtn = $("live-page-next");
    var pageLabel = $("live-page-label");
    var pagination = $("live-view-pagination");
    var refreshBtn = $("live-refresh-view");
    var banner = $("live-manual-banner");
    var hasSession = !!state.sessionId;
    if (viewSelect) {
      viewSelect.disabled = !hasSession;
      var selectedView = state.currentView || "";
      if (selectedView && !Array.from(viewSelect.options).some(function (o) { return o.value === selectedView; })) {
        if (state.viewMap[selectedView]) {
          viewSelect.appendChild(make("option", { value: selectedView, text: viewLabel(selectedView) }));
        }
      }
      viewSelect.value = selectedView;
    }
    if (evidenceSelect) evidenceSelect.disabled = !hasSession;
    var evidenceValue = state.currentViewEvidence || "";
    if (evidenceSelect) evidenceSelect.value = evidenceValue;
    if (filterInput) {
      filterInput.disabled = !hasSession;
      var q = (state.currentViewFilters && state.currentViewFilters.q) || state.clientFilter || "";
      if (document.activeElement !== filterInput) filterInput.value = q;
    }
    if (applyBtn) applyBtn.disabled = !hasSession;
    if (clearBtn) clearBtn.disabled = !hasSession;
    if (pagination && pageLabel && prevBtn && nextBtn) {
      var pag = state.currentPagination;
      if (pag && pag.page) {
        pagination.hidden = false;
        pageLabel.textContent = "Trang " + pag.page + " / " + (pag.pages || 1) + " · " + (pag.total !== undefined ? pag.total : (pag.row_count || 0)) + " mục";
        prevBtn.disabled = pag.page <= 1;
        nextBtn.disabled = !pag.has_more && pag.page >= (pag.pages || 1);
      } else {
        pagination.hidden = true;
      }
    }
    if (refreshBtn) {
      var canRefresh = !!(state.currentPresentation && state.currentPresentation.payload && (state.currentPresentation.payload.view || (state.currentPresentation.payload.data_source && state.currentPresentation.payload.data_source.view)));
      refreshBtn.hidden = !canRefresh;
      refreshBtn.disabled = !canRefresh;
    }
    if (banner) {
      if (state.mode === "manual") {
        banner.hidden = false;
        banner.textContent = "Manual Navigation: Agent có thể đề xuất view/findings nhưng không tự chuyển tab của bạn.";
      } else if (state.mode === "follow" && state.manualFilterTouched) {
        banner.hidden = false;
        banner.textContent = "Bạn đang xem/lọc thủ công — Agent sẽ không ghi đè filter. Bấm Về kết quả Agent để quay lại view của Agent.";
      } else {
        banner.hidden = true;
        banner.textContent = "";
      }
    }
  }

  function manualTouched() {
    if (state.mode === "follow") {
      state.manualFilterTouched = true;
      renderToolbar();
      renderAgentBanner();
      updateJumpButton();
    }
  }

  function currentViewContext() {
    var payload = state.currentPresentation && state.currentPresentation.payload;
    return {
      view: state.currentView || (payload && payload.view) || "",
      evidence_id: state.currentViewEvidence || (payload && payload.evidence_id) || "",
      filters: state.currentViewFilters || {},
    };
  }

  async function loadViewData(view, options) {
    options = options || {};
    if (!state.sessionId || !view) return;
    var token = ++state.viewToken;
    var sid = state.sessionId;
    var evidence = options.evidence_id !== undefined ? options.evidence_id : state.currentViewEvidence;
    var filters = Object.assign({}, options.filters || {});
    var page = Math.max(1, Number(options.page || 1));
    var pageSize = Number(options.page_size || state.currentViewPageSize || 50);
    if (options.manual) manualTouched();
    state.currentView = view;
    state.currentViewEvidence = evidence || "";
    state.currentViewFilters = filters;
    state.currentViewPage = page;
    state.currentPagination = null;
    state.currentPresentation = null;
    state.isLiveView = true;
    state.currentLivePayload = null;
    renderToolbar();
    var presentation = $("live-presentation");
    if (presentation) {
      clear(presentation);
      presentation.appendChild(make("p", { className: "muted live-empty-state", text: "Đang tải dữ liệu từ forensic store…" }));
    }
    try {
      var params = new URLSearchParams();
      if (evidence) params.set("evidence_id", evidence);
      if (Object.keys(filters).length) params.set("filters", JSON.stringify(filters));
      params.set("page", String(page));
      params.set("page_size", String(pageSize));
      var res = await apiRequest("/api/live/sessions/" + encodeURIComponent(sid) + "/views/" + encodeURIComponent(view) + "?" + params.toString());
      if (token !== state.viewToken || state.sessionId !== sid) return;
      if (res.evidence_state) state.evidenceState = res.evidence_state;
      var meta = viewMeta(view);
      var payload = {
        presentation_id: null,
        session_id: sid,
        presentation_type: res.presentation_type || (meta && meta.default_presentation_type) || "table",
        view: view,
        title: viewLabel(view),
        subtitle: "Dữ liệu trực tiếp từ forensic store",
        evidence_id: res.evidence_id || evidence || null,
        filters: filters,
        rows: res.rows || [],
        columns: res.columns || [],
        roots: res.roots || [],
        cards: res.cards || [],
        pagination: res.pagination || null,
        warnings: res.warnings || [],
        provenance: res.provenance || {},
        completeness: res.completeness || "complete",
        data_source: res.data_source || null,
        highlights: res.highlights || [],
        artifact_refs: [],
        artifact_detail: null,
      };
      state.currentLivePayload = payload;
      state.currentPagination = res.pagination || null;
      if (res.evidence_state) state.evidenceState = res.evidence_state;
      renderPresentationPayload(payload, { live: true, evidence_state: res.evidence_state });
      renderToolbar();
    } catch (err) {
      if (token === state.viewToken && state.sessionId === sid) renderPresentationError(err);
    }
  }

  function applyFilter() {
    var input = $("live-filter-input");
    if (!input) return;
    var q = input.value.trim();
    state.clientFilter = q;
    var ctx = currentViewContext();
    var payload = state.currentPresentation && state.currentPresentation.payload;
    if (payload && payload.view) {
      var filters = Object.assign({}, payload.filters || {}, q ? { q: q } : {});
      if (!q) delete filters.q;
      loadViewData(payload.view, { evidence_id: payload.evidence_id || ctx.evidence_id, filters: filters, page: 1, manual: true });
      state.manualFilterTouched = state.mode === "follow";
      return;
    }
    if (payload && !payload.view) {
      renderPresentationPayload(payload, { live: state.isLiveView });
      return;
    }
    if (ctx.view) {
      var f = Object.assign({}, ctx.filters || {});
      if (q) f.q = q; else delete f.q;
      loadViewData(ctx.view, { evidence_id: ctx.evidence_id, filters: f, page: 1, manual: true });
    }
  }

  function clearFilter() {
    var input = $("live-filter-input");
    if (input) input.value = "";
    state.clientFilter = "";
    var ctx = currentViewContext();
    var payload = state.currentPresentation && state.currentPresentation.payload;
    if (payload && payload.view) {
      var filters = Object.assign({}, payload.filters || {});
      delete filters.q;
      loadViewData(payload.view, { evidence_id: payload.evidence_id || ctx.evidence_id, filters: filters, page: 1, manual: true });
      return;
    }
    if (payload && !payload.view) {
      renderPresentationPayload(payload, { live: state.isLiveView });
      return;
    }
    if (ctx.view) {
      var f = Object.assign({}, ctx.filters || {});
      delete f.q;
      loadViewData(ctx.view, { evidence_id: ctx.evidence_id, filters: f, page: 1, manual: true });
    }
  }

  function selectView(viewId) {
    if (!viewId) return;
    var meta = viewMeta(viewId);
    var evidence = state.currentViewEvidence || "";
    if (meta && meta.evidence_kind === "memory" && evidence && evidence === state.currentViewEvidence) {
      evidence = evidence;
    }
    var filters = {};
    if (meta && /search|explorer/.test(viewId) && state.clientFilter) filters.q = state.clientFilter;
    state.manualFilterTouched = state.mode === "follow";
    loadViewData(viewId, { evidence_id: evidence, filters: filters, page: 1, manual: state.mode === "follow" });
  }

  function pageChange(delta) {
    var ctx = currentViewContext();
    if (!ctx.view) return;
    var page = Math.max(1, state.currentViewPage + delta);
    state.manualFilterTouched = state.mode === "follow";
    loadViewData(ctx.view, { evidence_id: ctx.evidence_id, filters: ctx.filters, page: page, manual: state.mode === "follow" });
  }

  function refreshCurrentViewLive() {
    var payload = state.currentPresentation && state.currentPresentation.payload;
    var view = (payload && (payload.view || (payload.data_source && payload.data_source.view))) || state.currentView;
    if (!view) return;
    var evidence = (payload && payload.evidence_id) || state.currentViewEvidence;
    var filters = (payload && payload.filters) || {};
    loadViewData(view, { evidence_id: evidence, filters: filters, page: 1, manual: false });
  }

  // ------------------------------------------------------------------ loading presentations & initial view
  async function openInitialWorkspaceView() {
    if (!state.sessionId) {
      renderEmptyWorkspace();
      return;
    }
    if (state.mode === "presentation" && state.publications.length) {
      var last = state.publications.length - 1;
      await selectReplayIndex(last, { render: true });
      return;
    }
    var latest = state.sessionState && state.sessionState.latest_presentation;
    var cv = state.currentView || (state.session && state.session.current_view);
    if (latest && latest.presentation_type === "update" && cv && cv.view) {
      state.currentViewEvidence = cv.evidence_id || "";
      state.currentViewFilters = cv.filters || {};
      await loadViewData(cv.view, { evidence_id: cv.evidence_id || "", filters: cv.filters || {}, page: 1 });
      return;
    }
    if (latest && latest.presentation_id) {
      await loadPresentation(latest.presentation_id, { fromAgent: true });
      return;
    }
    if (cv && cv.view) {
      state.currentViewEvidence = cv.evidence_id || "";
      state.currentViewFilters = cv.filters || {};
      await loadViewData(cv.view, { evidence_id: cv.evidence_id || "", filters: cv.filters || {}, page: 1 });
    } else {
      await loadViewData("case.overview", { page: 1 });
    }
  }

  function renderEmptyWorkspace() {
    var presentation = $("live-presentation");
    if (!presentation) return;
    clear(presentation);
    var box = make("div", { className: "live-empty-state" });
    box.appendChild(make("h2", { text: "Bắt đầu một phiên điều tra" }));
    box.appendChild(make("p", { className: "muted", text: "Trao đổi trực tiếp với Agent. Khi Agent tạo phiên và công bố kết quả qua MCP, dấu hiệu cùng chứng cứ sẽ xuất hiện tại đây." }));
    box.appendChild(make("p", { className: "small-note" }));
    box.lastChild.appendChild(make("a", { href: "/investigation", text: "Mở dashboard điều tra" }));
    box.lastChild.appendChild(document.createTextNode(" · "));
    box.lastChild.appendChild(make("a", { href: "/", text: "Danh sách bằng chứng" }));
    presentation.appendChild(box);
  }

  async function loadPresentation(presentationId, options) {
    options = options || {};
    if (!state.sessionId || !presentationId) return;
    var token = ++state.presentationToken;
    var sid = state.sessionId;
    state.currentLivePayload = null;
    state.currentPagination = null;
    if (!options.silent) {
      var presentation = $("live-presentation");
      if (presentation) {
        clear(presentation);
        presentation.appendChild(make("p", { className: "muted live-empty-state", text: "Đang tải nội dung Agent công bố…" }));
      }
    }
    try {
      var res = await apiRequest("/api/live/sessions/" + encodeURIComponent(sid) + "/presentations/" + encodeURIComponent(presentationId));
      if (token !== state.presentationToken || state.sessionId !== sid) return;
      var payload = res.payload || {};
      state.currentPresentation = {
        presentation_id: presentationId,
        payload: payload,
        stale_status: res.stale_status || "current",
        warnings: res.warnings || [],
      };
      state.isLiveView = false;
      state.currentView = payload.view || state.currentView || "";
      state.currentViewEvidence = payload.evidence_id || "";
      state.currentViewFilters = payload.filters || {};
      state.currentViewPage = 1;
      state.currentPagination = null;
      state.selectedRowKey = null;
      state.selectedFindingId = payload.highlighted_finding_id || null;
      if (payload.highlighted_finding_id) state.selectedFindingId = payload.highlighted_finding_id;
      state.tableSort = { by: null, dir: "asc" };
      state.tableSortPayload = payload;
      renderPresentationPayload(payload, {
        stale: res.stale_status,
        warnings: res.warnings || [],
        live: false,
      });
      renderToolbar();
      if (options.fromAgent) {
        state.manualFilterTouched = false;
        state.jumpTarget = {
          presentation_id: presentationId,
          view: payload.view,
          evidence_id: payload.evidence_id,
          filters: payload.filters || {},
        };
        state.agentPresentationRef = state.jumpTarget;
        if (payload.view) {
          state.agentSuggestedView = {
            view: payload.view,
            evidence_id: payload.evidence_id,
            filters: payload.filters || {},
            title: payload.title,
            presentation_id: presentationId,
            presentation_type: payload.presentation_type,
            presentation_mode: payload.presentation_mode,
          };
        }
        renderAgentBanner();
        updateJumpButton();
        renderToolbar();
      }
    } catch (err) {
      if (token === state.presentationToken && state.sessionId === sid) renderPresentationError(err);
    }
  }

  function renderPresentationError(err) {
    var presentation = $("live-presentation");
    if (!presentation) return;
    clear(presentation);
    var box = make("div", { className: "live-empty-state" });
    box.appendChild(make("h2", { text: "Không hiển thị được nội dung" }));
    box.appendChild(make("p", { className: "muted", text: (err && (err.message || String(err))) || "Đã xảy ra lỗi." }));
    if (err && err.code) box.appendChild(make("p", { className: "small-note muted", text: "Mã lỗi: " + err.code }));
    presentation.appendChild(box);
  }

  // ------------------------------------------------------------------ presentation rendering
  function renderPresentationPayload(payload, options) {
    options = options || {};
    var container = $("live-presentation");
    if (!container) return;
    clear(container);
    var node = buildPresentationNode(payload, options);
    container.appendChild(node);
  }

  function buildPresentationNode(payload, options) {
    options = options || {};
    var wrapper = make("div", { className: "live-presentation-inner" });
    var head = make("div", { className: "live-pres-head" });
    var left = make("div");
    left.appendChild(make("h2", { text: payload.title || (state.currentLivePayload ? viewLabel(payload.view) : "Workspace") }));
    if (payload.subtitle) left.appendChild(make("div", { className: "live-pres-sub", text: payload.subtitle }));
    if (payload.reason) left.appendChild(make("div", { className: "live-pres-reason", text: "Lý do: " + payload.reason }));
    head.appendChild(left);
    var badgeWrap = make("div", { className: "live-pres-meta" });
    if (payload.view) badgeWrap.appendChild(make("span", { className: "badge", text: payload.view }));
    if (payload.presentation_type) badgeWrap.appendChild(make("span", { className: "badge", text: payload.presentation_type }));
    if (options.live) badgeWrap.appendChild(make("span", { className: "live-status live-status-online", text: "Live data" }));
    else if (payload.presentation_id) badgeWrap.appendChild(make("span", { className: "live-status live-status-offline", text: "Published snapshot" }));
    if (payload.completeness) badgeWrap.appendChild(make("span", { className: "badge", text: payload.completeness }));
    if (options.stale && options.stale !== "current") badgeWrap.appendChild(make("span", { className: "badge", text: options.stale }));
    if (payload.pagination && payload.pagination.page) badgeWrap.appendChild(make("span", { className: "small-note muted", text: "Trang " + payload.pagination.page + (payload.pagination.pages ? " / " + payload.pagination.pages : "") }));
    head.appendChild(badgeWrap);
    wrapper.appendChild(head);

    if (options.stale === "unavailable" || options.stale === "stale") {
      var staleBox = make("div", { className: "alert warn live-stale-banner", role: "status" });
      var staleText = options.stale === "unavailable"
        ? "Bằng chứng hoặc derived index không còn khả dụng. Dữ liệu hiển thị là ảnh chụp đã công bố trước đó."
        : "Bằng chứng hoặc derived index đã thay đổi sau khi nội dung này được công bố. Ảnh chụp lịch sử được giữ nguyên và có thể khác dữ liệu hiện tại.";
      staleBox.appendChild(make("span", { text: staleText }));
      var refreshBtn = null;
      var viewId = payload.view || (payload.data_source && payload.data_source.view);
      if (viewId) {
        refreshBtn = make("button", {
          type: "button",
          className: "tree-btn",
          text: "Tải dữ liệu hiện tại",
          on: {
            click: function () {
              loadViewData(viewId, {
                evidence_id: payload.evidence_id,
                filters: payload.filters || {},
                page: 1,
                manual: false,
              });
            },
          },
        });
        staleBox.appendChild(refreshBtn);
      }
      wrapper.appendChild(staleBox);
    }

    if (payload._snapshot_truncated) {
      wrapper.appendChild(make("div", { className: "alert info live-stale-banner", text: "Ảnh chụp đã công bố được giới hạn số dòng. Dùng “Tải dữ liệu hiện tại” để xem dữ liệu đầy đủ." }));
    }
    var warnings = (payload.warnings || []).slice();
    if (options.warnings) warnings = warnings.concat(options.warnings);
    if (options.evidence_state && options.evidence_state.warnings) warnings = warnings.concat(options.evidence_state.warnings);
    if (warnings.length) {
      var warningList = make("ul", { className: "live-warning-list" });
      Array.from(new Set(warnings)).slice(0, 20).forEach(function (warning) {
        warningList.appendChild(make("li", { text: String(warning) }));
      });
      wrapper.appendChild(warningList);
    }

    var type = payload.presentation_type || "table";
    if (type === "summary_cards") {
      appendSummaryCards(wrapper, payload, options);
    } else if (type === "table" || type === "findings_list" || type === "artifact" || type === "key_value") {
      if (type === "findings_list") {
        if (state.mode === "follow" && state.findings.length) wrapper.appendChild(make("p", { className: "muted", text: "Phát hiện mới đã được cập nhật ở mục IOC & phát hiện phía trên." }));
        else appendFindingsList(wrapper, payload, options);
      }
      else if (type === "artifact" || type === "key_value") appendArtifactDetail(wrapper, payload, options);
      else appendTable(wrapper, payload, options);
    } else if (type === "timeline") {
      appendTimeline(wrapper, payload, options);
    } else if (type === "graph") {
      appendGraph(wrapper, payload, options);
    } else if (type === "process_tree") {
      appendProcessTree(wrapper, payload, options);
    } else if (type === "chart") {
      appendChart(wrapper, payload, options);
    } else if (type === "file_preview") {
      appendFilePreview(wrapper, payload, options);
    } else if (type === "report") {
      appendReport(wrapper, payload, options);
    } else if (type === "update") {
      appendUpdate(wrapper, payload, options);
    } else if (Array.isArray(payload.rows) || Array.isArray(payload.columns)) {
      appendTable(wrapper, payload, options);
    } else {
      appendKeyValues(wrapper, payload.fields || payload, "Nội dung");
    }

    var prov = payload.provenance || {};
    var footerBits = [];
    if (prov.source) footerBits.push("Nguồn: " + prov.source);
    if (payload.data_source && !options.live) footerBits.push("Tham chiếu dữ liệu");
    if (payload.pagination && payload.pagination.has_more && !options.live && payload.view) footerBits.push("Còn dữ liệu — bấm Tải dữ liệu hiện tại để phân trang.");
    if (footerBits.length) wrapper.appendChild(make("p", { className: "small-note muted", style: { marginTop: "10px" }, text: footerBits.join(" · ") }));

    if (payload.artifact_refs && payload.artifact_refs.length && payload.presentation_type !== "report") {
      var footerRefs = make("div", { className: "live-ref-list" });
      payload.artifact_refs.slice(0, 12).forEach(function (ref) {
        footerRefs.appendChild(artifactRefButton(ref, options));
      });
      wrapper.appendChild(make("div", { className: "live-section-label", text: "Artifact references" }));
      wrapper.appendChild(footerRefs);
    }
    return wrapper;
  }

  function appendSummaryCards(wrapper, payload, options) {
    var cards = payload.cards || [];
    if (cards.length) {
      var grid = make("div", { className: "live-cards-grid" });
      cards.forEach(function (card) {
        var box = make("div", { className: "live-card-metric" });
        box.appendChild(make("span", { text: card.label || "Metric" }));
        box.appendChild(make("strong", { text: fmtCell(card.value) }));
        grid.appendChild(box);
      });
      wrapper.appendChild(grid);
    }
    if (payload.rows && payload.rows.length) appendTable(wrapper, payload, options);
  }

  function deriveColumns(rows, provided) {
    if (Array.isArray(provided) && provided.length) return provided.slice(0, 30);
    var cols = [];
    rows.slice(0, 8).forEach(function (row) {
      if (!row || typeof row !== "object") return;
      Object.keys(row).forEach(function (key) {
        if (cols.indexOf(key) < 0 && key.charAt(0) !== "_" && cols.length < 30) cols.push(key);
      });
    });
    if (!cols.length && rows.length && typeof rows[0] === "object") cols = Object.keys(rows[0]).slice(0, 30);
    return cols;
  }

  function rowKey(row, index) {
    if (!row || typeof row !== "object") return "row-" + index;
    var keys = ["entry_id", "record_id", "source_record_id", "node_id", "finding_id", "process_key", "offset", "session_id", "ordinal", "artifact_id", "job_id", "id", "target_url", "path", "url", "full_path", "address", "qname", "title"];
    for (var i = 0; i < keys.length; i += 1) {
      var value = row[keys[i]];
      if (value !== undefined && value !== null && value !== "") {
        return keys[i] + "-" + String(value);
      }
    }
    try {
      return "row-" + index + "-" + JSON.stringify(row).slice(0, 80);
    } catch (err) {
      return "row-" + index;
    }
  }

  function appendTable(wrapper, payload, options) {
    var rows = Array.isArray(payload.rows) ? payload.rows.slice() : [];
    var columns = deriveColumns(rows, payload.columns);
    var wrap = make("div", { className: "live-table-wrap" });
    var tableRoot = make("div");
    wrap.appendChild(tableRoot);
    wrapper.appendChild(wrap);

    var clientFilter = state.clientFilter && (!payload.view || !state.currentPresentation) ? state.clientFilter.toLowerCase() : "";
    if (payload.view && !options.live && state.clientFilter) clientFilter = state.clientFilter.toLowerCase();

    var sortState = payload === state.tableSortPayload ? state.tableSort : { by: null, dir: "asc" };
    if (payload !== state.tableSortPayload) {
      state.tableSortPayload = payload;
      state.tableSort = sortState;
    }

    function renderTable() {
      clear(tableRoot);
      var visibleRows = rows;
      if (clientFilter) {
        visibleRows = rows.filter(function (row) {
          try {
            return JSON.stringify(row).toLowerCase().indexOf(clientFilter) >= 0;
          } catch (err) {
            return false;
          }
        });
      }
      if (sortState.by) {
        visibleRows = visibleRows.slice().sort(function (a, b) {
          var av = a ? a[sortState.by] : null;
          var bv = b ? b[sortState.by] : null;
          if (av === null || av === undefined) return 1;
          if (bv === null || bv === undefined) return -1;
          var an = Number(av);
          var bn = Number(bv);
          if (!isNaN(an) && !isNaN(bn) && String(av).trim() !== "" && String(bv).trim() !== "") {
            return sortState.dir === "desc" ? bn - an : an - bn;
          }
          return sortState.dir === "desc"
            ? String(bv).localeCompare(String(av))
            : String(av).localeCompare(String(bv));
        });
      }
      var table = make("table", { className: "live-table" });
      var thead = make("thead");
      var headRow = make("tr");
      columns.forEach(function (column) {
        var th = make("th", { scope: "col" });
        var button = make("button", {
          type: "button",
          text: column + (sortState.by === column ? (sortState.dir === "desc" ? " ▼" : " ▲") : ""),
          on: {
            click: function () {
              if (sortState.by === column) sortState.dir = sortState.dir === "asc" ? "desc" : "asc";
              else { sortState.by = column; sortState.dir = "asc"; }
              state.tableSort = sortState;
              renderTable();
            },
          },
        });
        th.appendChild(button);
        headRow.appendChild(th);
      });
      thead.appendChild(headRow);
      table.appendChild(thead);
      var tbody = make("tbody");
      if (!visibleRows.length) {
        var emptyRow = make("tr");
        emptyRow.appendChild(make("td", { colspan: String(Math.max(1, columns.length)), className: "live-table-empty", text: state.currentPresentation && rows.length === 0 && state.currentPresentation.stale_status !== "current" ? "Ảnh chụp không có dòng dữ liệu." : "Không có dữ liệu hiển thị." }));
        tbody.appendChild(emptyRow);
      } else {
        var highlights = (payload.highlights || []).map(function (v) { return String(v).toLowerCase(); });
        visibleRows.forEach(function (row, index) {
          var key = rowKey(row, index);
          var tr = make("tr", {
            dataset: { rowKey: key },
            on: {
              click: function () {
                selectRow(row, payload, key);
              },
            },
          });
          if (row._highlighted || highlights.length && highlights.some(function (h) {
            return ["finding_id", "id", "entry_id", "record_id", "process_key", "pid", "node_id", "path", "name", "title", "target_url"].some(function (k) {
              return row[k] !== undefined && row[k] !== null && String(row[k]).toLowerCase().indexOf(h) >= 0;
            });
          })) {
            tr.dataset.highlighted = "true";
          }
          if (state.selectedRowKey === key) tr.dataset.selected = "true";
          columns.forEach(function (column) {
            var value = row ? row[column] : null;
            var cell = make("td", { className: "live-cell", text: fmtCell(value) });
            tr.appendChild(cell);
          });
          tbody.appendChild(tr);
        });
      }
      table.appendChild(tbody);
      tableRoot.appendChild(table);
      if (clientFilter && payload.view) {
        tableRoot.appendChild(make("p", { className: "small-note muted", text: "Đang lọc nhanh trên ảnh chụp (" + visibleRows.length + "/" + rows.length + " dòng). Bấm “Tìm” để truy vấn dữ liệu hiện tại." }));
      }
    }

    renderTable();
  }

  function appendTimeline(wrapper, payload, options) {
    var rows = Array.isArray(payload.rows) ? payload.rows : [];
    if (!rows.length) {
      wrapper.appendChild(make("div", { className: "live-table-empty", text: "Không có sự kiện timeline." }));
      return;
    }
    var list = make("div", { className: "live-timeline-list" });
    rows.forEach(function (row, index) {
      var key = rowKey(row, index);
      var time = row.occurred_at_utc || row.timestamp_utc || row.timestamp || row.time || row.created_at || row.first_time || row.modified_time || row.last_write_time || "";
      var title = row.title || row.summary || row.name || row.basename || row.qname || row.image_name || row.event_type || row.kind || "Event";
      var bits = [];
      if (row.source) bits.push(row.source);
      if (row.artifact_type) bits.push(row.artifact_type);
      if (row.kind) bits.push(row.kind);
      if (row.channel) bits.push(row.channel);
      if (row.event_id && row.log_id) bits.push("EventID " + row.event_id);
      if (row.timestamp_basis) bits.push("basis: " + row.timestamp_basis);
      var item = make("div", {
        className: "live-timeline-item",
        dataset: { rowKey: key },
        on: {
          click: function () {
            selectRow(row, payload, key);
          },
        },
      });
      if (state.selectedRowKey === key) item.dataset.selected = "true";
      item.appendChild(make("div", { className: "live-timeline-time", text: fmtTime(time) }));
      var body = make("div", { className: "live-timeline-body" });
      body.appendChild(make("div", { className: "live-timeline-title", text: shortText(title, 280) }));
      if (bits.length) body.appendChild(make("div", { className: "live-timeline-sub", text: bits.join(" · ") }));
      var desc = row.summary || row.description || row.message || row.cmdline || row.path || "";
      if (desc && String(desc) !== String(title)) body.appendChild(make("div", { className: "live-timeline-sub", text: shortText(desc, 260) }));
      item.appendChild(body);
      list.appendChild(item);
    });
    wrapper.appendChild(list);
  }

  function appendGraph(wrapper, payload, options) {
    var nodes = Array.isArray(payload.nodes) ? payload.nodes.slice(0, 80) : [];
    var edges = Array.isArray(payload.edges) ? payload.edges.slice(0, 200) : [];
    if (!nodes.length) {
      wrapper.appendChild(make("div", { className: "live-table-empty", text: "Không có node để hiển thị đồ thị." }));
      return;
    }
    var width = 640;
    var height = 460;
    var cx = width / 2;
    var cy = height / 2;
    var radius = Math.min(width, height) * 0.34;
    var positions = {};
    nodes.forEach(function (node, index) {
      var angle = (Math.PI * 2 * index) / Math.max(1, nodes.length) - Math.PI / 2;
      positions[node.id] = {
        x: nodes.length === 1 ? cx : cx + Math.cos(angle) * radius,
        y: nodes.length === 1 ? cy : cy + Math.sin(angle) * radius,
      };
    });
    var groups = Array.from(new Set(nodes.map(function (n) { return n.group || n.kind || "entity"; })));
    var colorByGroup = {};
    groups.forEach(function (group, index) { colorByGroup[group] = CHART_COLORS[index % CHART_COLORS.length]; });
    var svg = svgEl("svg", { viewBox: "0 0 " + width + " " + height, className: "live-graph-svg", role: "img", "aria-label": "Relationship graph" });
    edges.forEach(function (edge) {
      var a = positions[edge.source];
      var b = positions[edge.target];
      if (!a || !b) return;
      var line = svgEl("line", { x1: a.x.toFixed(1), y1: a.y.toFixed(1), x2: b.x.toFixed(1), y2: b.y.toFixed(1), className: "live-graph-edge" });
      var title = svgEl("title");
      title.textContent = (edge.label || edge.kind || "related") + (edge.classification ? " · " + edge.classification : "");
      line.appendChild(title);
      svg.appendChild(line);
    });
    nodes.forEach(function (node) {
      var pos = positions[node.id];
      if (!pos) return;
      var group = node.group || node.kind || "entity";
      var g = svgEl("g", { className: "live-graph-node", tabindex: "0" });
      g.addEventListener("click", function () { selectNode(node, payload); });
      g.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          selectNode(node, payload);
        }
      });
      var circle = svgEl("circle", { cx: pos.x.toFixed(1), cy: pos.y.toFixed(1), r: "17", fill: colorByGroup[group] + "33", stroke: colorByGroup[group] });
      g.appendChild(circle);
      var label = svgEl("text", { x: pos.x.toFixed(1), y: (pos.y + 31).toFixed(1), "text-anchor": "middle", className: "live-graph-label" });
      label.textContent = shortText(node.label || node.id, 20);
      g.appendChild(label);
      var title = svgEl("title");
      title.textContent = (node.label || node.id) + " (" + (node.kind || "entity") + ")";
      g.appendChild(title);
      svg.appendChild(g);
    });
    var wrap = make("div", { className: "live-graph-wrap" });
    wrap.appendChild(svg);
    wrapper.appendChild(wrap);
    var legend = make("div", { className: "live-legend" });
    groups.forEach(function (group) {
      legend.appendChild(make("span", { className: "live-legend-item" }, make("span", { className: "live-legend-swatch", style: { background: colorByGroup[group] } }), make("span", { text: group })));
    });
    wrapper.appendChild(legend);
  }

  function treeNodeLabel(node) {
    var name = node.image_name || node.name || node.label || "(process)";
    var bits = [String(name)];
    if (node.pid !== undefined && node.pid !== null) bits.push("PID " + node.pid);
    if (node.ppid !== undefined && node.ppid !== null) bits.push("PPID " + node.ppid);
    return bits.join(" · ");
  }

  function appendProcessTree(wrapper, payload, options) {
    var roots = Array.isArray(payload.roots) ? payload.roots : [];
    if (!roots.length && Array.isArray(payload.rows) && payload.rows.length) {
      roots = buildTreeFromRows(payload.rows);
    }
    if (!roots.length) {
      wrapper.appendChild(make("div", { className: "live-table-empty", text: "Chưa có kết quả cây tiến trình (có thể bộ nhớ chưa được phân tích)." }));
      return;
    }
    var tree = make("div", { className: "live-tree" });
    var maxRender = 500;
    var rendered = 0;

    function renderNode(node) {
      if (!node || rendered >= maxRender) return null;
      rendered += 1;
      var children = node.children || node.__children || node.subprocesses || [];
      var label = treeNodeLabel(node);
      if (children && children.length) {
        var details = make("details", { className: "live-tree-node", open: (node.tree_depth || 1) <= 2 });
        var summary = make("summary", { text: label + " (" + children.length + ")" });
        summary.addEventListener("click", function (event) {
          if (event.offsetX !== undefined && event.altKey) event.preventDefault();
        });
        details.appendChild(summary);
        var action = make("button", { type: "button", className: "live-link-btn", text: "Chi tiết", on: { click: function (event) { event.preventDefault(); event.stopPropagation(); selectRow(node, payload, "tree-" + (node.process_key || node.pid || rendered)); } } });
        summary.appendChild(action);
        children.forEach(function (child) {
          var childNode = renderNode(child);
          if (childNode) details.appendChild(childNode);
        });
        return details;
      }
      var leaf = make("div", {
        className: "live-tree-leaf",
        text: label,
        on: { click: function () { selectRow(node, payload, "tree-" + (node.process_key || node.pid || rendered)); } },
      });
      return leaf;
    }

    roots.forEach(function (root) {
      var node = renderNode(root);
      if (node) tree.appendChild(node);
    });
    wrapper.appendChild(tree);
    if (rendered >= maxRender) wrapper.appendChild(make("p", { className: "small-note muted", text: "Cây tiến trình quá lớn; chỉ hiển thị " + maxRender + " node đầu tiên." }));
    if (payload.tree_source_plugin) wrapper.appendChild(make("p", { className: "small-note muted", text: "Nguồn plugin: " + payload.tree_source_plugin }));
  }

  function buildTreeFromRows(rows) {
    var byPid = {};
    var nodes = rows.map(function (row) {
      var node = Object.assign({}, row, { children: [] });
      var key = String(row.pid !== undefined ? row.pid : (row.process_key || Math.random()));
      byPid[key] = node;
      return node;
    });
    var roots = [];
    nodes.forEach(function (node) {
      var ppid = node.ppid !== undefined && node.ppid !== null ? String(node.ppid) : "";
      if (ppid && byPid[ppid] && byPid[ppid] !== node) {
        byPid[ppid].children.push(node);
      } else {
        roots.push(node);
      }
    });
    return roots;
  }

  function appendChart(wrapper, payload, options) {
    var labels = Array.isArray(payload.labels) ? payload.labels.slice(0, 60) : [];
    var series = Array.isArray(payload.series) ? payload.series.slice(0, 8) : [];
    if (!labels.length || !series.length) {
      wrapper.appendChild(make("div", { className: "live-table-empty", text: "Không có dữ liệu biểu đồ." }));
      return;
    }
    var chartType = payload.chart_type || "bar";
    var svg = svgEl("svg", { viewBox: "0 0 680 340", className: "live-chart-svg", role: "img", "aria-label": "Chart" });
    if (chartType === "donut") {
      var first = series[0] || { values: [] };
      var values = (first.values || []).map(function (v) { return Math.max(0, Number(v) || 0); });
      var total = values.reduce(function (sum, v) { return sum + v; }, 0);
      var circumference = 2 * Math.PI * 78;
      var offset = 0;
      values.forEach(function (value, index) {
        if (total <= 0) return;
        var fraction = value / total;
        var arc = circumference * fraction;
        var cx = 130;
        var cy = 160;
        var circle = svgEl("circle", {
          cx: cx,
          cy: cy,
          r: 78,
          fill: "none",
          stroke: CHART_COLORS[index % CHART_COLORS.length],
          "stroke-width": 30,
          "stroke-dasharray": arc.toFixed(2) + " " + (circumference - arc).toFixed(2),
          "stroke-dashoffset": (-offset).toFixed(2),
          transform: "rotate(-90 " + cx + " " + cy + ")",
        });
        var title = svgEl("title");
        title.textContent = (labels[index] || ("#" + (index + 1))) + ": " + value;
        circle.appendChild(title);
        svg.appendChild(circle);
        offset += arc;
      });
      labels.forEach(function (label, index) {
        var value = values[index] || 0;
        var pct = total > 0 ? Math.round((value / total) * 100) + "%" : "0%";
        var y = 42 + index * 20;
        if (y > 320) return;
        svg.appendChild(svgEl("rect", { x: 285, y: y - 9, width: 11, height: 11, rx: 2, fill: CHART_COLORS[index % CHART_COLORS.length] }));
        var text = svgEl("text", { x: 303, y: y, "font-size": 11, fill: "#333" });
        text.textContent = shortText(label, 34) + " — " + value + " (" + pct + ")";
        svg.appendChild(text);
      });
    } else {
      var maxValue = 0;
      series.forEach(function (item) {
        (item.values || []).forEach(function (value) {
          var num = Number(value);
          if (!isNaN(num) && num > maxValue) maxValue = num;
        });
      });
      if (maxValue <= 0) maxValue = 1;
      var plotLeft = 48;
      var plotRight = 660;
      var plotTop = 24;
      var plotBottom = 285;
      var plotWidth = plotRight - plotLeft;
      var plotHeight = plotBottom - plotTop;
      for (var tick = 0; tick <= 4; tick += 1) {
        var y = plotTop + (plotHeight * tick) / 4;
        svg.appendChild(svgEl("line", { x1: plotLeft, y1: y, x2: plotRight, y2: y, stroke: "#e5e7eb", "stroke-width": 1 }));
        var tickText = svgEl("text", { x: plotLeft - 6, y: y + 3, "text-anchor": "end", "font-size": 9, fill: "#666" });
        tickText.textContent = String(Math.round((maxValue * (4 - tick)) / 4 * 100) / 100);
        svg.appendChild(tickText);
      }
      var useBars = chartType !== "line";
      if (useBars || chartType === "line") {
        var step = plotWidth / Math.max(1, labels.length);
        labels.forEach(function (label, index) {
          var x = plotLeft + step * index + step / 2;
          var text = svgEl("text", { x: x, y: plotBottom + 18, "text-anchor": "middle", "font-size": 9, fill: "#555", transform: "rotate(-25 " + x + " " + (plotBottom + 18) + ")" });
          text.textContent = shortText(label, 12);
          svg.appendChild(text);
        });
        if (chartType === "line") {
          series.forEach(function (item, seriesIndex) {
            var points = [];
            (item.values || []).forEach(function (value, index) {
              var num = Number(value) || 0;
              var x = plotLeft + step * index + step / 2;
              var y = plotBottom - (num / maxValue) * plotHeight;
              points.push(x.toFixed(1) + "," + y.toFixed(1));
            });
            if (points.length) {
              svg.appendChild(svgEl("polyline", { points: points.join(" "), fill: "none", stroke: CHART_COLORS[seriesIndex % CHART_COLORS.length], "stroke-width": 2 }));
            }
          });
        } else {
          var groupWidth = step * 0.8;
          var barWidth = groupWidth / Math.max(1, series.length);
          labels.forEach(function (label, index) {
            series.forEach(function (item, seriesIndex) {
              var num = Number((item.values || [])[index]) || 0;
              var barHeight = (num / maxValue) * plotHeight;
              var x = plotLeft + step * index + step * 0.1 + seriesIndex * barWidth;
              var y = plotBottom - barHeight;
              var rect = svgEl("rect", { x: x.toFixed(1), y: y.toFixed(1), width: Math.max(1, barWidth - 1).toFixed(1), height: Math.max(0, barHeight).toFixed(1), rx: 2, fill: CHART_COLORS[seriesIndex % CHART_COLORS.length] });
              var title = svgEl("title");
              title.textContent = shortText(label, 30) + " · " + item.name + ": " + num;
              rect.appendChild(title);
              svg.appendChild(rect);
            });
          });
        }
      }
    }
    var wrap = make("div", { className: "live-chart-wrap" });
    wrap.appendChild(svg);
    wrapper.appendChild(wrap);
    var legend = make("div", { className: "live-legend" });
    if (chartType === "donut") {
      labels.slice(0, 16).forEach(function (label, index) {
        legend.appendChild(make("span", { className: "live-legend-item" }, make("span", { className: "live-legend-swatch", style: { background: CHART_COLORS[index % CHART_COLORS.length] } }), make("span", { text: shortText(label, 28) })));
      });
    } else {
      series.forEach(function (item, index) {
        legend.appendChild(make("span", { className: "live-legend-item" }, make("span", { className: "live-legend-swatch", style: { background: CHART_COLORS[index % CHART_COLORS.length] } }), make("span", { text: item.name || ("series " + (index + 1)) })));
      });
    }
    wrapper.appendChild(legend);
  }

  function appendFilePreview(wrapper, payload, options) {
    var preview = payload.preview || {};
    var meta = make("div", { className: "live-preview-meta" });
    var fields = [
      ["Tệp", preview.filename || preview.name || "—"],
      ["Loại phát hiện", preview.detected_type || preview.kind || "—"],
      ["Chế độ xem", preview.preview_mode || preview.kind || "—"],
      ["Mã hóa", preview.encoding || "—"],
      ["Kích thước", preview.total_size !== undefined ? preview.total_size : preview.size],
      ["Đã trả về", preview.returned_bytes !== undefined ? preview.returned_bytes : preview.bytes_returned],
      ["Offset", preview.offset],
      ["SHA-256", preview.sha256],
    ];
    fields.forEach(function (pair) {
      if (pair[1] === undefined || pair[1] === null || pair[1] === "") return;
      var item = make("div");
      item.appendChild(make("span", { text: pair[0] }));
      item.appendChild(make("strong", { text: fmtCell(pair[1]) }));
      meta.appendChild(item);
    });
    wrapper.appendChild(meta);
    var content = preview.content || preview.preview;
    if (typeof content === "string" && content.length) {
      wrapper.appendChild(make("pre", { className: "live-preview-text", text: content }));
    } else if (preview.analysis && typeof preview.analysis === "object") {
      appendKeyValues(wrapper, preview.analysis, "Phân tích tệp");
    } else if (preview.image && typeof preview.image === "object") {
      appendKeyValues(wrapper, preview.image, "Image preview metadata");
    } else if (preview.sqlite && typeof preview.sqlite === "object") {
      appendKeyValues(wrapper, preview.sqlite, "SQLite metadata");
    } else {
      wrapper.appendChild(make("div", { className: "live-table-empty", text: "Preview không có nội dung văn bản (binary). Dùng mở artifact gốc để xem chi tiết." }));
    }
    if (preview.truncated || preview.has_more) {
      wrapper.appendChild(make("p", { className: "small-note muted", text: "Preview bị giới hạn kích thước" + (preview.next_offset !== null && preview.next_offset !== undefined ? " · next_offset=" + preview.next_offset : "") + "." }));
    }
    if (payload.artifact_refs && payload.artifact_refs.length) {
      var actions = make("div", { className: "live-action-row" });
      var ref = payload.artifact_refs[0];
      actions.appendChild(artifactRefButton(ref, options));
      appendActionButtons(actions, ref, payload, { title: preview.filename || "File preview" });
      wrapper.appendChild(actions);
    }
  }

  function appendFindingsList(wrapper, payload, options) {
    var rows = Array.isArray(payload.rows) ? payload.rows : [];
    if (!rows.length) {
      wrapper.appendChild(make("div", { className: "live-table-empty", text: "Chưa có phát hiện trong phiên." }));
      return;
    }
    var list = make("div", { className: "live-stack-list" });
    rows.forEach(function (row) {
      var card = buildFindingCard(row, {
        selected: state.selectedFindingId === row.finding_id,
        highlighted: payload.highlighted_finding_id === row.finding_id,
      });
      list.appendChild(card);
    });
    wrapper.appendChild(list);
  }

  function appendReport(wrapper, payload, options) {
    var summary = payload.executive_summary || "";
    if (summary) {
      wrapper.appendChild(make("div", { className: "live-section-label", text: "Tóm tắt điều hành" }));
      wrapper.appendChild(make("p", { className: "live-update-message", text: summary }));
    }
    var sections = Array.isArray(payload.sections) ? payload.sections : [];
    sections.forEach(function (section) {
      var box = make("section", { className: "live-report-section" });
      box.appendChild(make("h4", { text: section.heading || "Section" }));
      if (section.body) box.appendChild(make("p", { text: section.body }));
      var refActions = make("div", { className: "live-action-row" });
      var reportRefs = section.artifact_refs || [];
      if (reportRefs.length) {
        var sources = make("details", { className: "lr-report-sources" });
        sources.appendChild(make("summary", { text: "Chứng cứ gốc cho mục này · " + reportRefs.length + " nguồn" }));
        var proof = make("div", { className: "lr-report-proof" });
        appendEvidenceSources(proof, reportRefs); sources.appendChild(proof); box.appendChild(sources);
      }
      (section.finding_ids || []).forEach(function (fid) {
        var finding = findFinding(fid);
        refActions.appendChild(make("button", {
          type: "button",
          className: "tree-btn",
          text: "Finding " + fid,
          on: {
            click: function () {
              if (finding) selectFinding(finding);
              else showToast("Finding " + fid + " chưa có trong bộ nhớ phiên.", true);
            },
          },
        }));
      });
      if (refActions.childNodes.length) box.appendChild(refActions);
      wrapper.appendChild(box);
    });
    if (payload.limitations) {
      wrapper.appendChild(make("div", { className: "live-section-label", text: "Giới hạn" }));
      wrapper.appendChild(make("p", { className: "live-update-message", text: payload.limitations }));
    }
    if (payload.finding_ids && payload.finding_ids.length) {
      var fWrap = make("div", { className: "live-section-label", text: "Findings tham chiếu" });
      wrapper.appendChild(fWrap);
      var refList = make("div", { className: "live-ref-list" });
      payload.finding_ids.forEach(function (fid) {
        refList.appendChild(make("button", {
          type: "button",
          className: "tree-btn",
          text: fid,
          on: {
            click: function () {
              var finding = findFinding(fid);
              if (finding) selectFinding(finding);
              else showToast("Finding " + fid + " không có trong bộ nhớ phiên.", true);
            },
          },
        }));
      });
      wrapper.appendChild(refList);
    }
  }

  function appendUpdate(wrapper, payload, options) {
    var message = payload.message || "";
    wrapper.appendChild(make("div", { className: "live-update-kind", text: payload.kind || "info" }));
    if (message) wrapper.appendChild(make("div", { className: "live-update-message", text: message }));
    if (payload.suggested_view) {
      var btn = make("button", {
        type: "button",
        className: "tree-btn",
        text: "Mở view đề xuất: " + viewLabel(payload.suggested_view),
        on: {
          click: function () {
            loadViewData(payload.suggested_view, {
              evidence_id: payload.evidence_id,
              filters: payload.suggested_filters || {},
              page: 1,
              manual: true,
            });
          },
        },
      });
      wrapper.appendChild(make("div", { className: "live-action-row" }, btn));
    }
    if (payload.related_refs && payload.related_refs.length) {
      var refs = make("div", { className: "live-ref-list" });
      payload.related_refs.slice(0, 12).forEach(function (ref) {
        refs.appendChild(artifactRefButton(ref, options));
      });
      wrapper.appendChild(refs);
    }
    if (payload.related_finding_ids && payload.related_finding_ids.length) {
      var actions = make("div", { className: "live-action-row" });
      payload.related_finding_ids.forEach(function (fid) {
        actions.appendChild(make("button", {
          type: "button",
          className: "tree-btn",
          text: "Finding " + fid,
          on: {
            click: function () {
              var finding = findFinding(fid);
              if (finding) selectFinding(finding);
              else showToast("Finding " + fid + " chưa được tải.", true);
            },
          },
        }));
      });
      wrapper.appendChild(actions);
    }
  }

  function appendArtifactDetail(wrapper, payload, options) {
    var detail = payload.artifact_detail || payload;
    if (detail.title) wrapper.appendChild(make("div", { className: "live-pres-sub", text: detail.title }));
    if (detail.fields) appendKeyValues(wrapper, detail.fields, "Chi tiết");
    else if (payload.fields) appendKeyValues(wrapper, payload.fields, "Chi tiết");
    else appendKeyValues(wrapper, payload, "Chi tiết");
    if (payload.artifact && !payload.artifact_refs.length) {
      wrapper.appendChild(make("div", { className: "live-section-label", text: "Artifact reference" }));
      wrapper.appendChild(make("div", { className: "live-ref-list" }, artifactRefButton(payload.artifact, options)));
    }
    if (payload.artifact_detail && payload.artifact_detail.target_url) {
      var url = safeLocalUrl(payload.artifact_detail.target_url);
      if (url) {
        wrapper.appendChild(make("div", { className: "live-action-row" }, make("a", { className: "tree-btn", href: url, text: "Mở artifact gốc" })));
      }
    }
    if (detail.warnings && detail.warnings.length) {
      var warn = make("ul", { className: "live-warning-list" });
      detail.warnings.forEach(function (w) { warn.appendChild(make("li", { text: String(w) })); });
      wrapper.appendChild(warn);
    }
  }

  function appendKeyValues(wrapper, fields, label) {
    var entries = Object.entries(fields || {}).filter(function (pair) {
      return pair[1] !== undefined && pair[1] !== null && pair[0] !== "trust" && pair[0] !== "fingerprint";
    });
    if (!entries.length) return;
    var dl = make("dl", { className: "live-kv" });
    entries.slice(0, 80).forEach(function (pair) {
      dl.appendChild(make("dt", { text: String(pair[0]) }));
      dl.appendChild(make("dd", { text: fmtCell(pair[1]) }));
    });
    wrapper.appendChild(dl);
  }

  // ------------------------------------------------------------------ findings panel & replay publications
  function findFinding(findingId) {
    for (var i = 0; i < state.findings.length; i += 1) {
      if (state.findings[i].finding_id === findingId) return state.findings[i];
    }
    return null;
  }

  function upsertFinding(finding) {
    if (!finding || !finding.finding_id) return;
    var replaced = false;
    for (var i = 0; i < state.findings.length; i += 1) {
      if (state.findings[i].finding_id === finding.finding_id) {
        state.findings[i] = Object.assign({}, state.findings[i], finding);
        replaced = true;
        break;
      }
    }
    if (!replaced) state.findings.push(finding);
  }

  var reviewType = "all", reviewSignature = "";
  function evidenceKind(ref) {
    var name = (ref.label || "").toLowerCase();
    if (/^pcap_/.test(ref.kind || "") || /\.pcap(ng)?/.test(name)) return "network";
    if (ref.kind === "evtx_event" || /\.log|\.evtx/.test(name) || (ref.filters || {}).line_number) return "log";
    return ["filesystem_entry", "case_file"].indexOf(ref.kind) >= 0 ? "file" : "artifact";
  }
  function appendEvidenceSources(container, refs) {
    if (!refs.length) { container.appendChild(make("p", { className: "muted small-note", text: "Chưa có chứng cứ gốc đính kèm. Đây là nhận định chưa có nguồn để kiểm chứng tại đây." })); return; }
    function add(ref, target) {
      if (window.DfirEvidence) {
        var source = make("section"); target.appendChild(source);
        window.DfirEvidence.mount(source, { sessionId: state.sessionId, ref: ref, onOpen: openArtifactRef });
      } else target.appendChild(artifactRefButton(ref, {}));
    }
    refs.slice(0, 3).forEach(function (ref) { add(ref, container); });
    if (refs.length > 3) {
      var extra = make("details"), loaded = false;
      extra.appendChild(make("summary", { text: "Xem thêm " + (refs.length - 3) + " nguồn chứng cứ" }));
      extra.addEventListener("toggle", function () { if (extra.open && !loaded) { loaded = true; refs.slice(3).forEach(function (ref) { add(ref, extra); }); } });
      container.appendChild(extra);
    }
  }
  function buildFindingCard(finding, options) {
    options = options || {};
    var refs = (finding.supporting_refs || []).concat(finding.related_refs || []);
    var card = make("article", { className: "live-finding-card lr-finding" + (options.selected ? " selected" : ""), dataset: { findingId: finding.finding_id || "" } });
    var header = make("header", { className: "lr-finding-heading" });
    var title = make("div"); title.appendChild(make("div", { className: "lr-kicker", text: finding.legacy ? "KẾT QUẢ ĐÃ CÔNG BỐ" : "IOC / DẤU HIỆU CẦN XEM XÉT" }));
    title.appendChild(make("h3", { text: finding.title || "Phát hiện chưa có tên" }));
    var verification = {observed:"Agent khai báo: quan sát có nguồn",inferred:"Suy luận",unverified:"Chưa xác minh",contradicted:"Có bằng chứng mâu thuẫn"};
    title.appendChild(make("div", {className:"lr-find-meta",text:verification[finding.verification] || verification.unverified}));
    title.appendChild(make("div", { className: "lr-find-meta", text: "Agent · " + fmtTime(finding.updated_at || finding.created_at) }));
    header.appendChild(title); if (!finding.legacy) header.appendChild(severityBadge(finding.severity, finding.confidence)); card.appendChild(header);
    var indicators = finding.indicators || [];
    if (indicators.length) {
      var chips = make("div", { className: "lr-indicators" });
      var types = { ip: "IP", domain: "Tên miền", url: "URL", hash: "Hash", file: "Tệp", process: "Tiến trình", user: "Tài khoản", other: "Giá trị" };
      indicators.forEach(function (ioc) { var chip = make("span", { className: "lr-indicator" }); chip.appendChild(make("strong", { text: ioc.label || types[ioc.type] || "IOC" })); chip.appendChild(make("code", { text: ioc.value })); chips.appendChild(chip); });
      card.appendChild(chips);
    }
    var assertion = make("div", { className: "lr-observation" });
    assertion.appendChild(make("h4", { text: "Nhận định của Agent · Dấu hiệu này thể hiện điều gì?" }));
    assertion.appendChild(make("p", { text: finding.behavior || finding.description || "Agent chưa mô tả hành vi. Đối chiếu các nguồn bên dưới trước khi kết luận." }));
    if (finding.behavior && finding.description && finding.behavior !== finding.description) { var more = make("details"); more.appendChild(make("summary", { text: "Mô tả bổ sung" })); more.appendChild(make("p", { text: finding.description })); assertion.appendChild(more); }
    card.appendChild(assertion);
    var proof = make("div", { className: "lr-finding-evidence" }); proof.appendChild(make("h4", { className: "lr-evidence-heading", text: "CHỨNG CỨ GỐC · " + refs.length + " nguồn" })); appendEvidenceSources(proof, refs); card.appendChild(proof);
    if (finding.limitations) card.appendChild(make("p", { className: "lr-finding-limits", text: "Giới hạn nhận định: " + finding.limitations }));
    var foot = make("div", { className: "lr-finding-footer" });
    if (!finding.legacy) foot.appendChild(make("button", { type: "button", className: "live-link-btn", text: "Chi tiết phát hiện & ghi chú", on: { click: function () { selectFinding(finding); } } }));
    card.appendChild(foot); return card;
  }

  function renderFindings() {
    var container = $("live-findings-panel"); if (!container) return;
    var findings = state.findings.slice().reverse();
    if (!findings.length) {
      findings = (state.recentRequests || []).filter(function (r) { return r.status === "completed" && r.response_note; }).map(function (r) {
        return { finding_id: r.request_id, title: r.response_note.split("\n")[0], description: r.response_note, supporting_refs: r.result_ref && r.result_ref.kind ? [r.result_ref] : [], created_at: r.completed_at || r.updated_at, legacy: true };
      });
    }
    var input = $("live-review-search"), query = input ? input.value.trim().toLowerCase() : "";
    var signature = JSON.stringify([state.sessionId, findings, query, reviewType, state.selectedFindingId]);
    if (signature === reviewSignature) return; reviewSignature = signature;
    var visible = findings.filter(function (finding) {
      var refs = (finding.supporting_refs || []).concat(finding.related_refs || []);
      var typeMatch = reviewType === "all" || (reviewType === "ioc" ? (finding.indicators || []).length > 0 : refs.some(function (r) { return evidenceKind(r) === reviewType; }));
      return typeMatch && (!query || JSON.stringify([finding.title, finding.description, finding.behavior, finding.indicators, refs]).toLowerCase().includes(query));
    });
    clear(container); var count = $("live-finding-count"); if (count) count.textContent = visible.length + " / " + findings.length + " phát hiện";
    if (!visible.length) container.appendChild(make("p", { className: "muted", text: findings.length ? "Không có phát hiện khớp bộ lọc hiện tại." : "Chưa có phát hiện được công bố. Kết quả Agent gửi qua MCP sẽ xuất hiện tại đây, kèm nguồn để đối chiếu." }));
    visible.slice(0,100).forEach(function (finding) { container.appendChild(buildFindingCard(finding, { selected: finding.finding_id === state.selectedFindingId })); });
  }

  function selectFinding(finding) {
    if (!finding) return;
    state.selectedFindingId = finding.finding_id;
    renderFindings();
    var payload = {
      presentation_type: "findings_list",
      artifact_refs: (finding.supporting_refs || []).concat(finding.related_refs || []),
    };
    var details = $("live-details");
    if (!details) return;
    clear(details);
    details.hidden = false;
    var head = make("div", { className: "live-details-head" });
    head.appendChild(make("h3", { text: finding.title || "Finding" }));
    head.appendChild(make("button", { type: "button", className: "live-link-btn", text: "Đóng", on: { click: function () { details.hidden = true; } } }));
    details.appendChild(head);
    var meta = make("div", { className: "live-ref-list" });
    meta.appendChild(severityBadge(finding.severity, finding.confidence));
    if (finding.classification) meta.appendChild(make("span", { className: "badge", text: finding.classification }));
    if (finding.finding_id) meta.appendChild(make("code", { text: finding.finding_id }));
    details.appendChild(meta);
    var observation = make("section", { className: "lr-observation" });
    observation.appendChild(make("h4", { text: "Nhận định của Agent" }));
    observation.appendChild(make("p", { text: finding.behavior || finding.description || "Chưa có mô tả." }));
    details.appendChild(observation);
    var refs = (finding.supporting_refs || []).concat(finding.related_refs || []);
    var proof = make("div", { className: "lr-finding-evidence" });
    appendEvidenceSources(proof, refs); details.appendChild(proof);
    var primaryRef = refs[0] || { kind: "finding", record_id: finding.finding_id, evidence_id: finding.evidence_id || null, label: finding.title };
    var actions = make("div", { className: "live-action-row" });
    appendActionButtons(actions, primaryRef, { presentation_type: "findings_list", evidence_id: finding.evidence_id, artifact_refs: refs }, { title: finding.title || "Finding", findingId: finding.finding_id });
    details.appendChild(actions);
    details.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function renderUpdates() {
    var container = $("live-updates-panel");
    if (!container) return;
    clear(container);
    var updates = state.publications.filter(function (item) {
      return item && (item.presentation_type === "update" || item.presentation_type === "report");
    }).slice().reverse().slice(0, 60);
    if (!updates.length) {
      container.appendChild(make("p", { className: "muted small-note", text: "Chưa có cập nhật hoặc báo cáo." }));
      return;
    }
    updates.forEach(function (item) {
      var preview = state.publicationPreviews[item.presentation_id] || {};
      var card = make("div", {
        className: "live-update-card",
        dataset: { presentationId: item.presentation_id },
        tabindex: "0",
        role: "button",
        on: {
          click: function () {
            openPublication(item);
          },
          keydown: function (event) {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              openPublication(item);
            }
          },
        },
      });
      var head = make("div", { className: "live-finding-head" });
      head.appendChild(make("span", { className: "live-finding-title", text: item.title || "(không có tiêu đề)" }));
      head.appendChild(make("span", { className: "badge", text: item.presentation_type }));
      card.appendChild(head);
      if (preview.update_kind) card.appendChild(make("div", { className: "live-update-kind", text: preview.update_kind }));
      if (preview.preview) card.appendChild(make("div", { className: "live-update-message", text: shortText(preview.preview, 280) }));
      if (preview.suggested_view) card.appendChild(make("div", { className: "small-note muted", text: "Đề xuất view: " + viewLabel(preview.suggested_view) }));
      card.appendChild(make("div", { className: "small-note muted", text: fmtTime(item.created_at) }));
      container.appendChild(card);
    });
  }

  async function openPublication(item) {
    if (!item) return;
    if (state.mode === "presentation") {
      var index = state.publications.findIndex(function (p) { return p.presentation_id === item.presentation_id; });
      if (index >= 0) {
        await selectReplayIndex(index, { render: true });
        return;
      }
    }
    await loadPresentation(item.presentation_id, { fromAgent: false });
  }

  // ------------------------------------------------------------------ artifact details & human-in-the-loop
  function compactRow(row) {
    var out = {};
    if (!row || typeof row !== "object") return out;
    Object.keys(row).slice(0, 20).forEach(function (key) {
      var value = row[key];
      if (typeof value === "string") out[key] = value.slice(0, 300);
      else if (value === null || ["number", "boolean"].indexOf(typeof value) >= 0) out[key] = value;
      else if (typeof value === "object") {
        try { out[key] = JSON.stringify(value).slice(0, 300); } catch (err) { out[key] = String(value).slice(0, 300); }
      }
    });
    return out;
  }

  function buildArtifactRef(row, payload) {
    payload = payload || {};
    var view = payload.view || state.currentView || "";
    var ds = payload.data_source || {};
    var prov = payload.provenance || {};
    var evidenceId = row.evidence_id || payload.evidence_id || ds.evidence_id || state.currentViewEvidence || "";
    var label = row.title || row.basename || row.image_name || row.name || row.qname || row.filename || row.target_url || row.finding_id || "artifact";
    var ref = { kind: "artifact", label: String(label).slice(0, 200), filters: { view: view, row: compactRow(row) } };
    if (evidenceId) ref.evidence_id = String(evidenceId);
    if (isSafeLink(row.target_url)) ref.target_url = row.target_url;
    if (view === "investigation.findings" && row.finding_id) {
      ref.kind = "finding";
      ref.record_id = row.finding_id;
      return ref;
    }
    if (row.finding_id) {
      ref.kind = "finding";
      ref.record_id = row.finding_id;
      return ref;
    }
    if ((row.entry_id !== undefined || row.inode !== undefined) && evidenceId) {
      var entryId = row.entry_id !== undefined ? row.entry_id : row.id;
      if (entryId !== undefined && entryId !== null) {
        ref.kind = "filesystem_entry";
        ref.entry_id = Number(entryId);
        return ref;
      }
    }
    if (row.log_id && (row.record_id !== undefined || row.record_number !== undefined)) {
      ref.kind = "evtx_event";
      ref.log_id = row.log_id;
      ref.record_id = Number(row.record_id !== undefined ? row.record_id : row.record_number);
      return ref;
    }
    if (row.hive_id && row.key_id !== undefined) {
      ref.kind = "registry_key";
      ref.hive_id = row.hive_id;
      ref.key_id = Number(row.key_id);
      return ref;
    }
    if (row.node_id !== undefined && row.node_id !== null) {
      ref.kind = "shellbag_node";
      ref.node_id = Number(row.node_id);
      return ref;
    }
    if (row.job_id && /triage/i.test(view || row.kind || "")) {
      ref.kind = "triage_job";
      ref.job_id = String(row.job_id);
      return ref;
    }
    if (row.process_key || (/memory\./.test(view) && row.pid !== undefined && evidenceId)) {
      ref.kind = "memory_process";
      if (row.process_key) ref.process_key = String(row.process_key);
      if (row.pid !== undefined && row.pid !== null) ref.pid = Number(row.pid);
      var offsetFromKey = String(row.process_key || "").split(":")[1];
      if (offsetFromKey) ref.filters = Object.assign({}, ref.filters, { offset: offsetFromKey });
      return ref;
    }
    if (view === "browser.history" && evidenceId && (row.id !== undefined || row.record_id !== undefined)) {
      ref.kind = "browser_visit";
      ref.record_id = Number(row.id !== undefined ? row.id : row.record_id);
      return ref;
    }
    if (view === "browser.downloads" && evidenceId && (row.id !== undefined || row.record_id !== undefined)) {
      ref.kind = "browser_download";
      ref.record_id = Number(row.id !== undefined ? row.id : row.record_id);
      return ref;
    }
    if (/^pcap\./.test(view)) {
      var cid = prov.case_id || ds.case_id || row.case_id || state.caseId;
      var itemId = prov.item_id || ds.item_id || row.item_id;
      if (cid && itemId) {
        ref.case_id = String(cid);
        ref.item_id = String(itemId);
      }
      if (view === "pcap.flows" && row.session_id) {
        ref.kind = "pcap_session";
        ref.record_id = row.session_id;
        if (ref.case_id && ref.item_id) return ref;
      }
      if (view === "pcap.dns" && row.ordinal !== undefined) {
        ref.kind = "pcap_dns";
        ref.record_id = Number(row.ordinal);
        ref.ordinal = Number(row.ordinal);
        if (ref.case_id && ref.item_id) return ref;
      }
      if (view === "pcap.http" && row.artifact_id !== undefined) {
        ref.kind = "pcap_http_object";
        ref.record_id = row.artifact_id;
        if (ref.case_id && ref.item_id) return ref;
      }
    }
    if (row.kind === "case_attachment" && row.item_id) {
      ref.kind = "case_file";
      ref.item_id = String(row.item_id);
      delete ref.evidence_id;
      return ref;
    }
    if (payload.artifact_detail && payload.artifact_detail.kind) {
      return normalizeRefObject(payload.artifact_detail.artifact || payload.artifact_detail);
    }
    return ref;
  }

  function normalizeRefObject(ref) {
    var copy = {};
    Object.keys(ref || {}).forEach(function (key) {
      if (ref[key] !== null && ref[key] !== undefined && key !== "filters") copy[key] = ref[key];
    });
    if (ref && ref.filters && typeof ref.filters === "object") copy.filters = Object.assign({}, ref.filters);
    if (!copy.kind) copy.kind = "artifact";
    return copy;
  }

  function artifactRefButton(ref, options) {
    var safeRef = normalizeRefObject(ref);
    var label = safeRef.label || safeRef.kind || "artifact";
    if (safeRef.kind && safeRef.record_id !== undefined && safeRef.record_id !== null) label += " " + shortText(safeRef.record_id, 18);
    var button = make("button", {
      type: "button",
      className: "live-ref-chip",
      text: "Xem chứng cứ · " + label,
      title: "Mở nội dung và nguồn chứng cứ",
      on: {
        click: function () {
          openArtifactRef(safeRef);
        },
      },
    });
    return button;
  }

  function artifactRefQuery(ref) {
    var params = new URLSearchParams();
    var scalars = ["kind", "evidence_id", "case_id", "record_id", "item_id", "process_key", "log_id", "hive_id", "job_id", "label", "view", "target_url"];
    scalars.forEach(function (key) {
      if (ref[key] !== undefined && ref[key] !== null && ref[key] !== "") params.set(key, String(ref[key]));
    });
    var ints = ["entry_id", "inode", "pid", "record_number", "key_id", "node_id", "ordinal"];
    ints.forEach(function (key) {
      if (ref[key] !== undefined && ref[key] !== null && ref[key] !== "" && !isNaN(Number(ref[key]))) params.set(key, String(Number(ref[key])));
    });
    if (ref.filters && Object.keys(ref.filters).length) {
      try { params.set("filters", JSON.stringify(ref.filters)); } catch (err) { /* ignore */ }
    }
    return params;
  }

  var artifactLoadId = 0;
  async function openArtifactRef(ref) {
    ref = normalizeRefObject(ref);
    var details = $("live-details");
    if (!details) return;
    var loadId = ++artifactLoadId;
    clear(details);
    details.hidden = false;
    var head = make("div", { className: "live-details-head" });
    head.appendChild(make("h3", { text: "Chứng cứ · " + (ref.label || ref.kind || "Nguồn") }));
    head.appendChild(make("button", { type: "button", className: "live-link-btn", text: "Đóng", on: { click: function () { artifactLoadId++; details.hidden = true; clear(details); } } }));
    details.appendChild(head);
    var content = make("div");
    details.appendChild(content);
    content.appendChild(make("p", { className: "muted small-note", text: "Đang tải chứng cứ…" }));
    details.scrollIntoView({ behavior: "smooth", block: "start" });
    try {
      if (!state.sessionId) throw new Error("Chưa có phiên điều tra.");
      var res = await apiRequest("/api/live/sessions/" + encodeURIComponent(state.sessionId) + "/artifact?" + artifactRefQuery(ref).toString());
      if (loadId !== artifactLoadId) return;
      if (res.artifact) ref = Object.assign({}, ref, res.artifact);
      var detail = res.detail || {};
      clear(content);
      var safeUrl = safeLocalUrl(ref.target_url);
      if (safeUrl) content.appendChild(make("div", { className: "live-action-row" }, make("a", {
        className: "tree-btn", href: safeUrl, target: "_blank", rel: "noopener", text: "Mở chứng cứ gốc ↗"
      })));
      var filename = String((detail.fields || {}).filename || (detail.fields || {}).name || (detail.fields || {}).full_path || "");
      var binaryArtifact = /\.(pcapng?|evtx|e01|elf|zip|gz|7z|png|jpe?g|pdf|exe|dll|sqlite|db)$/i.test(filename);
      if (["filesystem_entry", "case_file"].indexOf(ref.kind) >= 0 && !binaryArtifact && window.DfirLogReader) {
        var reader = make("section");
        content.appendChild(reader);
        var filters = ref.filters || {};
        var legacyLine = /(?:dòng|line)\s+(\d+)/i.exec(ref.label || "");
        var sourceLine = Number(filters.line_number || filters.start_line || filters.line || (legacyLine && legacyLine[1]) || 1);
        if (!Number.isSafeInteger(sourceLine) || sourceLine < 1) sourceLine = 1;
        window.DfirLogReader.mount(reader, {
          url: "/api/live/sessions/" + encodeURIComponent(state.sessionId) + "/artifact/log?" + artifactRefQuery(ref).toString(),
          line: sourceLine, query: filters.query || ""
        });
      }
      if ((binaryArtifact || /^pcap_/.test(ref.kind) || ref.kind === "evtx_event") && window.DfirEvidence) {
        var sourcePreview = make("section"); content.appendChild(sourcePreview);
        window.DfirEvidence.mount(sourcePreview, { sessionId: state.sessionId, ref: ref, onOpen: function () { if (safeUrl) window.open(safeUrl, "_blank", "noopener"); } });
      }
      var metadata = make("details");
      metadata.open = ["filesystem_entry", "case_file"].indexOf(ref.kind) < 0;
      metadata.appendChild(make("summary", { text: "Thông tin nguồn chứng cứ" }));
      appendKeyValues(metadata, detail.fields || {}, "Chứng cứ");
      content.appendChild(metadata);
      if (detail.warnings && detail.warnings.length) {
        var warn = make("ul", { className: "live-warning-list" });
        detail.warnings.forEach(function (w) { warn.appendChild(make("li", { text: String(w) })); });
        content.appendChild(warn);
      }
      appendDetailsActions(content, ref, { evidence_id: ref.evidence_id }, { title: detail.title || ref.label || ref.kind || "Chứng cứ" });
    } catch (err) {
      if (loadId !== artifactLoadId) return;
      clear(content);
      content.appendChild(make("div", { className: "alert warn", role: "status", text: "Không tải được chứng cứ: " + (err.message || err) }));
    }
  }

  function selectRow(row, payload, key) {
    if (!row) return;
    state.selectedRowKey = key;
    document.querySelectorAll("[data-row-key]").forEach(function (node) {
      if (node.dataset.rowKey === key) node.dataset.selected = "true";
      else delete node.dataset.selected;
    });
    var details = $("live-details");
    if (!details) return;
    clear(details);
    details.hidden = false;
    var ref = buildArtifactRef(row, payload);
    state.selectedArtifact = ref;
    var head = make("div", { className: "live-details-head" });
    head.appendChild(make("h3", { text: ref.label || "Chi tiết bản ghi" }));
    head.appendChild(make("button", { type: "button", className: "live-link-btn", text: "Đóng", on: { click: function () { details.hidden = true; } } }));
    details.appendChild(head);
    appendKeyValues(details, row, "Bản ghi");
    var safeUrl = safeLocalUrl(row.target_url || ref.target_url);
    if (safeUrl) {
      details.appendChild(make("div", { className: "live-action-row" }, make("a", { className: "tree-btn", href: safeUrl, text: "Mở artifact gốc" })));
    }
    appendDetailsActions(details, ref, payload, { title: ref.label || "Artifact" });
  }

  function selectNode(node, payload) {
    if (!node) return;
    var ref = buildArtifactRef({
      label: node.label,
      title: node.label,
      process_key: node.kind === "memory_process" ? node.id : undefined,
      pid: node.value,
      evidence_id: payload.evidence_id,
      target_url: node.target_url,
    }, payload);
    if (node.kind === "hash") {
      ref.kind = "artifact";
      ref.label = node.label;
    }
    ref.label = node.label || node.id;
    state.selectedArtifact = ref;
    var details = $("live-details");
    if (!details) return;
    clear(details);
    details.hidden = false;
    var head = make("div", { className: "live-details-head" });
    head.appendChild(make("h3", { text: node.label || node.id }));
    head.appendChild(make("button", { type: "button", className: "live-link-btn", text: "Đóng", on: { click: function () { details.hidden = true; } } }));
    details.appendChild(head);
    appendKeyValues(details, {
      id: node.id,
      label: node.label,
      kind: node.kind,
      group: node.group,
      value: node.value,
      metadata: node.metadata,
    }, "Node");
    appendDetailsActions(details, ref, payload, { title: node.label || node.id });
  }

  function appendDetailsActions(container, ref, payload, info) {
    var row = Object.assign({}, ref.filters && ref.filters.row ? ref.filters.row : {}, ref);
    var actions = make("div", { className: "live-action-row" });
    appendActionButtons(actions, ref, payload, info || {});
    container.appendChild(actions);
  }

  function detectIp(row) {
    var keys = ["foreign_addr", "local_addr", "address", "a_ip", "b_ip", "src_ip", "dst_ip", "ip", "remote_address", "local_address"];
    for (var i = 0; i < keys.length; i += 1) {
      var value = row[keys[i]];
      if (typeof value === "string" && IP_RE.test(value)) {
        var match = value.match(IP_RE);
        return match ? match[0] : value;
      }
    }
    if (typeof row.ip === "string" && IP_RE.test(row.ip)) return row.ip;
    var matchFields = ["summary", "cmdline", "path"];
    for (var j = 0; j < matchFields.length; j += 1) {
      var text = row[matchFields[j]];
      if (typeof text === "string" && IP_RE.test(text)) {
        var m = text.match(IP_RE);
        return m ? m[0] : null;
      }
    }
    return null;
  }

  function appendActionButtons(container, ref, payload, info) {
    if (!state.sessionId) return;
    info = info || {};
    var row = Object.assign({}, ref.filters && ref.filters.row ? ref.filters.row : {});
    var label = info.title || ref.label || row.title || row.basename || row.name || row.filename || row.image_name || "Artifact";
    var evidenceId = ref.evidence_id || (payload && payload.evidence_id) || row.evidence_id || "";
    var kind = ref.kind || "artifact";
    var isFile = kind === "filesystem_entry" || kind === "case_file" || TEXT_EXTENSIONS.test(String(row.basename || row.filename || row.name || label));
    var isProcess = kind === "memory_process" || row.pid !== undefined || row.process_key || row.image_name || /memory\.process|process_tree/.test(payload && payload.view || "");
    var ip = detectIp(row) || (IP_RE.test(String(label)) ? label.match(IP_RE)[0] : null);

    container.appendChild(make("button", {
      type: "button",
      className: "btn-primary",
      text: "Thêm finding",
      on: {
        click: function () {
          showFindingForm(container, ref, row, label, evidenceId);
        },
      },
    }));
    container.appendChild(make("button", {
      type: "button",
      className: "tree-btn",
      text: "Bookmark",
      on: {
        click: function () {
          submitNote("bookmark", "Bookmarked: " + shortText(label, 200), makeRequestRef(ref, row), evidenceId);
        },
      },
    }));
    container.appendChild(make("button", {
      type: "button",
      className: "tree-btn",
      text: "Ghi chú điều tra",
      on: {
        click: function () {
          showNoteForm(container, ref, label, evidenceId);
        },
      },
    }));
  }

  function makeRequestRef(ref, row, extraFilters) {
    var out = normalizeRefObject(ref);
    out.label = out.label || String(row.basename || row.name || row.title || out.kind || "Artifact").slice(0, 200);
    if (row && Object.keys(row).length) {
      out.filters = Object.assign({}, out.filters || {}, extraFilters || {});
    } else if (extraFilters) {
      out.filters = Object.assign({}, out.filters || {}, extraFilters);
    }
    out.target_url = safeLocalUrl(out.target_url) || undefined;
    delete out.filters?.row;
    return out;
  }

  function showFindingForm(container, ref, row, label, evidenceId) {
    var existing = container.querySelector("[data-live-finding-form]");
    if (existing) existing.remove();
    var form = make("form", { className: "live-inline-form", dataset: { liveFindingForm: "1" } });
    form.appendChild(make("label", { text: "Tiêu đề finding" }));
    var titleInput = make("input", { type: "text", value: shortText(row.title || row.image_name || row.basename || label || "Investigator finding", 180), required: true, "aria-label": "Tiêu đề finding" });
    form.appendChild(titleInput);
    var rowSelect = make("div", { style: { display: "flex", gap: "6px" } });
    var severitySelect = make("select", { "aria-label": "Mức độ" });
    ["info", "low", "medium", "high", "critical"].forEach(function (sev) {
      var opt = make("option", { value: sev, text: "Severity: " + sev });
      if (sev === "medium") opt.selected = true;
      severitySelect.appendChild(opt);
    });
    var confidenceSelect = make("select", { "aria-label": "Độ tin cậy" });
    ["low", "medium", "high", "unknown"].forEach(function (conf) {
      var opt = make("option", { value: conf, text: "Confidence: " + conf });
      if (conf === "low") opt.selected = true;
      confidenceSelect.appendChild(opt);
    });
    rowSelect.appendChild(severitySelect);
    rowSelect.appendChild(confidenceSelect);
    form.appendChild(rowSelect);
    form.appendChild(make("label", { text: "Mô tả / nhận định" }));
    var description = make("textarea", { rows: 2, placeholder: "Nhận định của người điều tra (không phải kết luận malware tự động)", "aria-label": "Mô tả finding" });
    form.appendChild(description);
    form.appendChild(make("label", { text: "Giới hạn / cần kiểm chứng" }));
    var limitations = make("textarea", { rows: 2, placeholder: "Giới hạn của finding này", "aria-label": "Giới hạn finding" });
    form.appendChild(limitations);
    var buttons = make("div", { className: "live-action-row" });
    var save = make("button", { type: "submit", className: "btn-primary", text: "Lưu finding" });
    var cancel = make("button", { type: "button", className: "tree-btn", text: "Hủy", on: { click: function () { form.remove(); } } });
    buttons.appendChild(save);
    buttons.appendChild(cancel);
    form.appendChild(buttons);
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      var title = titleInput.value.trim();
      if (!title) { showToast("Cần nhập tiêu đề finding.", true); return; }
      save.disabled = true;
      try {
        var res = await apiRequest("/api/live/sessions/" + encodeURIComponent(state.sessionId) + "/findings", {
          method: "POST",
          body: {
            title: title,
            severity: severitySelect.value,
            confidence: confidenceSelect.value,
            description: description.value.trim(),
            limitations: limitations.value.trim(),
            artifact_ref: makeRequestRef(ref, row),
            evidence_id: evidenceId || undefined,
          },
        });
        if (res.finding) {
          upsertFinding(res.finding);
          state.selectedFindingId = res.finding.finding_id;
          renderFindings();
        } else {
          scheduleLightRefresh(80);
        }
        form.remove();
        showToast("Đã thêm finding vào phiên.");
      } catch (err) {
        save.disabled = false;
        showToast("Không thêm được finding: " + (err.message || err), true);
      }
    });
    container.appendChild(form);
    titleInput.focus();
  }

  function showNoteForm(container, ref, label, evidenceId) {
    var existing = container.querySelector("[data-live-note-form]");
    if (existing) existing.remove();
    var form = make("form", { className: "live-inline-form", dataset: { liveNoteForm: "1" } });
    form.appendChild(make("label", { text: "Ghi chú của người điều tra" }));
    var input = make("textarea", { rows: 2, placeholder: "Ghi chú về artifact này…", "aria-label": "Nội dung ghi chú" });
    form.appendChild(input);
    var buttons = make("div", { className: "live-action-row" });
    var save = make("button", { type: "submit", className: "btn-primary", text: "Lưu ghi chú" });
    var cancel = make("button", { type: "button", className: "tree-btn", text: "Hủy", on: { click: function () { form.remove(); } } });
    buttons.appendChild(save);
    buttons.appendChild(cancel);
    form.appendChild(buttons);
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      var text = input.value.trim();
      if (!text) { showToast("Cần nhập nội dung ghi chú.", true); return; }
      save.disabled = true;
      try {
        await submitNote("note", text, makeRequestRef(ref, {}), evidenceId);
        form.remove();
      } catch (err) {
        save.disabled = false;
      }
    });
    container.appendChild(form);
    input.focus();
  }

  async function submitNote(kind, text, artifactRef, evidenceId) {
    if (!state.sessionId) return;
    try {
      var res = await apiRequest("/api/live/sessions/" + encodeURIComponent(state.sessionId) + "/notes", {
        method: "POST",
        body: {
          kind: kind,
          text: text,
          artifact_ref: artifactRef,
          evidence_id: evidenceId || undefined,
        },
      });
      if (res.note) {
        state.notes = state.notes.filter(function (item) { return item.note_id !== res.note.note_id; });
        state.notes.push(res.note);
        renderNotes();
      } else {
        scheduleLightRefresh(80);
      }
      showToast(kind === "bookmark" ? "Đã đánh dấu bookmark." : "Đã lưu ghi chú.");
    } catch (err) {
      showToast("Không lưu được " + kind + ": " + (err.message || err), true);
      throw err;
    }
  }

  // ------------------------------------------------------------------ right panel: requests, notes, activity
  var REQUEST_STATUS_LABELS = {
    pending: "Đã gửi · Đang chờ Agent",
    acknowledged: "Agent đã xác nhận",
    processing: "Đang xử lý",
    in_progress: "Đang xử lý",
    completed: "Hoàn tất",
    rejected: "Từ chối",
    cancelled: "Đã hủy",
    failed: "Thất bại",
  };
  var REQUEST_WAITING = { pending: true, acknowledged: true, processing: true, in_progress: true };

  function requestStatusLabel(item) {
    var status = String(item && item.status || "pending");
    return item && item.status_label && item.status_label !== status
      ? REQUEST_STATUS_LABELS[status] || item.status_label
      : REQUEST_STATUS_LABELS[status] || status;
  }

  function formatElapsed(seconds) {
    var value = Number(seconds);
    if (!isFinite(value) || value < 0) return "";
    if (value < 60) return Math.round(value) + " giây";
    if (value < 3600) return Math.round(value / 60) + " phút";
    return (value / 3600).toFixed(1) + " giờ";
  }

  function renderAgentConnection() {
    var el = $("live-agent-connection");
    if (!el) return;
    var conn = state.agentConnection || {};
    var stateName = conn.state || "unknown";
    var labels = {
      active: "Agent vừa có hoạt động",
      idle: "Agent đang chờ lượt",
      stale: "Agent lâu chưa phản hồi",
      unknown: "Chưa thấy Agent nhận việc",
    };
    var text = labels[stateName] || labels.unknown;
    if (conn.seconds_since_last_seen !== null && conn.seconds_since_last_seen !== undefined) {
      text += " · lần cuối " + formatElapsed(conn.seconds_since_last_seen) + " trước";
    }
    el.textContent = text;
    el.title = conn.note || "Trạng thái dựa trên hoạt động MCP gần nhất; yêu cầu được Agent đọc qua polling.";
  }

  function renderRequests() {
    renderAgentConnection();
    renderFindings();
  }

  function waitedText(item) {
    var seconds = Number(item.waiting_seconds || item.elapsed_seconds || 0);
    if (!isFinite(seconds)) return "";
    var duration = formatElapsed(seconds);
    if (!duration) return "";
    var status = String(item.status || "");
    if (REQUEST_WAITING[status] && (status === "pending" || status === "acknowledged")) return "Đã chờ " + duration;
    if (status === "processing" || status === "in_progress") return "Đang xử lý " + duration;
    if (!REQUEST_WAITING[status]) return "Thời gian xử lý " + duration;
    return "";
  }

  function renderNotes() {
    var container = $("live-notes-panel");
    if (!container) return;
    clear(container);
    if (!state.notes.length) {
      container.appendChild(make("p", { className: "muted small-note", text: "Chưa có ghi chú hoặc bookmark." }));
      return;
    }
    state.notes.slice().reverse().slice(0, 100).forEach(function (note) {
      var item = make("div", { className: "live-note-item" });
      var head = make("div", { className: "live-activity-head" });
      head.appendChild(make("span", { className: "badge", text: note.kind || "note" }));
      head.appendChild(make("span", { className: "small-note muted", text: fmtTime(note.created_at) }));
      item.appendChild(head);
      item.appendChild(make("div", { className: "live-update-message", text: note.text || "—" }));
      if (note.artifact_ref && (note.artifact_ref.kind || note.artifact_ref.label)) {
        item.appendChild(make("div", { className: "live-ref-list" }, artifactRefButton(note.artifact_ref, {})));
      }
      container.appendChild(item);
    });
  }

  function renderActivity() {
    var container = $("live-activity-feed");
    if (!container) return;
    clear(container);
    var executions = Array.from(state.toolExecutions.values()).map(function (exec) {
      return {
        entryType: "tool",
        seq: Number(exec.end_seq || exec.start_seq || 0),
        timestamp: exec.completed_at || exec.started_at || "",
        exec: exec,
      };
    });
    var extras = state.activityExtras.slice(-120).map(function (extra) {
      var ev = extra.event || {};
      return {
        entryType: "event",
        seq: Number(ev.seq || 0),
        timestamp: ev.timestamp || "",
        event: ev,
      };
    });
    var entries = executions.concat(extras).sort(function (a, b) {
      if (a.seq !== b.seq) return b.seq - a.seq;
      return String(b.timestamp || "").localeCompare(String(a.timestamp || ""));
    }).slice(0, 80);
    var count = $("live-activity-count");
    if (count) count.textContent = entries.length ? entries.length + " mục" : "";
    if (!entries.length) {
      container.appendChild(make("p", { className: "muted small-note", text: "Chưa có hoạt động." }));
      return;
    }
    entries.forEach(function (entry) {
      if (entry.entryType === "tool") {
        var exec = entry.exec;
        var item = make("div", { className: "live-activity-item" });
        var head = make("div", { className: "live-activity-head" });
        head.appendChild(make("span", { className: "live-activity-tool", text: exec.tool_name || "tool" }));
        var statusText = exec.status === "running" ? "running" : (exec.result_status || exec.status || "done");
        head.appendChild(make("span", { className: "badge", text: statusText }));
        item.appendChild(head);
        var bits = [];
        if (exec.duration_ms !== null && exec.duration_ms !== undefined) bits.push(fmtDuration(exec.duration_ms));
        if (exec.evidence_id) bits.push(exec.evidence_id);
        if (exec.job_id) bits.push("job " + exec.job_id);
        if (exec.result_ref && exec.result_ref.summary) bits.push(shortText(exec.result_ref.summary, 180));
        if (exec.result_ref && exec.result_ref.result_status) bits.push("result: " + exec.result_ref.result_status);
        if (bits.length) item.appendChild(make("div", { className: "live-activity-sub", text: bits.join(" · ") }));
        if (exec.error && (exec.error.message || exec.error.code)) {
          item.appendChild(make("div", { className: "live-activity-error", text: shortText((exec.error.code ? exec.error.code + ": " : "") + (exec.error.message || ""), 260) }));
        }
        if ((exec.arguments && Object.keys(exec.arguments).length) || exec.result_ref) {
          var details = make("details", { className: "live-activity-detail" });
          details.appendChild(make("summary", { className: "small-note muted", text: "Chi tiết thực thi" }));
          var pre = make("pre");
          pre.textContent = JSON.stringify({ arguments: exec.arguments || {}, result: exec.result_ref || {}, error: exec.error || {} }, null, 2).slice(0, 2500);
          details.appendChild(pre);
          item.appendChild(details);
        }
        container.appendChild(item);
        return;
      }
      var ev = entry.event;
      var type = ev.event_type || "event";
      if (type === "job.progress" || type === "job.completed") {
        var job = (ev.payload && ev.payload.job) || {};
        var jobItem = make("div", { className: "live-activity-item" });
        var jobHead = make("div", { className: "live-activity-head" });
        jobHead.appendChild(make("span", { className: "live-activity-tool", text: "job " + (job.job_id || ev.job_id || "") }));
        jobHead.appendChild(make("span", { className: "badge", text: job.status || ev.status || type }));
        jobItem.appendChild(jobHead);
        var jobBits = [];
        if (job.subsystem) jobBits.push(job.subsystem);
        if (job.progress_available && job.progress !== null && job.progress !== undefined) jobBits.push(Math.round(Number(job.progress)) + "%");
        if (job.evidence_id) jobBits.push(job.evidence_id);
        if (job.terminal) jobBits.push("terminal");
        if (jobBits.length) jobItem.appendChild(make("div", { className: "live-activity-sub", text: jobBits.join(" · ") }));
        if (job.errors && job.errors.length) jobItem.appendChild(make("div", { className: "live-activity-error", text: shortText(job.errors[0].message || job.errors[0].code || "", 220) }));
        container.appendChild(jobItem);
      } else if (type === "artifact.discovered") {
        var payload = ev.payload || {};
        var artifactItem = make("div", { className: "live-activity-item" });
        var artifactHead = make("div", { className: "live-activity-head" });
        artifactHead.appendChild(make("span", { className: "live-activity-tool", text: "artifact.discovered" }));
        artifactHead.appendChild(make("span", { className: "badge", text: String((payload.artifacts || []).length) + " ref" }));
        artifactItem.appendChild(artifactHead);
        artifactItem.appendChild(make("div", { className: "live-activity-sub", text: shortText(payload.title || "", 220) }));
        container.appendChild(artifactItem);
      } else if (type === "tool.failed") {
        var failItem = make("div", { className: "live-activity-item" });
        var failHead = make("div", { className: "live-activity-head" });
        failHead.appendChild(make("span", { className: "live-activity-tool", text: (ev.payload && ev.payload.tool) || "tool" }));
        failHead.appendChild(make("span", { className: "badge", text: "failed" }));
        failItem.appendChild(failHead);
        var err = ev.payload && ev.payload.error || {};
        failItem.appendChild(make("div", { className: "live-activity-error", text: shortText((err.code ? err.code + ": " : "") + (err.message || ""), 260) }));
        container.appendChild(failItem);
      } else if (type === "investigation.warning") {
        var warningItem = make("div", { className: "live-activity-item" });
        warningItem.appendChild(make("div", { className: "live-activity-head" }, make("span", { className: "live-activity-tool", text: "investigation.warning" }), make("span", { className: "badge", text: "warning" })));
        warningItem.appendChild(make("div", { className: "live-activity-error", text: shortText((ev.payload && (ev.payload.title || ev.payload.message)) || ev.warnings && ev.warnings[0] || "", 260) }));
        container.appendChild(warningItem);
      } else if (type === "investigation.summary") {
        var summaryItem = make("div", { className: "live-activity-item" });
        summaryItem.appendChild(make("div", { className: "live-activity-head" }, make("span", { className: "live-activity-tool", text: "investigation.summary" }), make("span", { className: "badge", text: "summary" })));
        summaryItem.appendChild(make("div", { className: "live-activity-sub", text: shortText((ev.payload && (ev.payload.title || ev.payload.executive_summary)) || "", 220) }));
        container.appendChild(summaryItem);
      } else if (type === "session.completed" || type === "session.failed") {
        var sessionItem = make("div", { className: "live-activity-item" });
        sessionItem.appendChild(make("div", { className: "live-activity-head" }, make("span", { className: "live-activity-tool", text: type }), make("span", { className: "badge", text: ev.status || "" })));
        if (ev.payload && ev.payload.summary) sessionItem.appendChild(make("div", { className: "live-activity-sub", text: shortText(ev.payload.summary, 240) }));
        container.appendChild(sessionItem);
      }
    });
  }

  // ------------------------------------------------------------------ modes, agent navigation, jump
  function updateModeButtons() {
    document.querySelectorAll("[data-live-mode]").forEach(function (button) {
      var active = button.dataset.liveMode === state.mode;
      button.setAttribute("aria-pressed", active ? "true" : "false");
      button.classList.toggle("active", active);
    });
  }

  async function setMode(mode) {
    if (["follow", "manual", "presentation"].indexOf(mode) < 0) return;
    state.mode = mode;
    state.manualFilterTouched = false;
    state.preferences = Object.assign({}, state.preferences, { mode: mode });
    updateModeButtons();
    renderToolbar();
    renderAgentBanner();
    updateJumpButton();
    savePreferences();
    if (mode === "presentation") {
      stopReplayPlayback();
      if (state.publications.length) await selectReplayIndex(Math.max(0, state.publications.length - 1), { render: true });
      else renderPresentationMode();
    } else if (mode === "follow") {
      if (state.jumpTarget || state.agentPresentationRef || state.agentSuggestedView) {
        state.jumpTarget = state.agentPresentationRef || state.jumpTarget;
        state.manualFilterTouched = false;
        applyAgentNavigation();
      }
    } else if (mode === "manual") {
      renderAgentBanner();
      updateJumpButton();
    }
  }

  function savePreferences() {
    if (!state.sessionId) return;
    clearTimeout(state.prefSaveTimer);
    state.prefSaveTimer = setTimeout(async function () {
      try {
        await apiRequest("/api/live/sessions/" + encodeURIComponent(state.sessionId) + "/preferences", {
          method: "PUT",
          body: { mode: state.mode, preferences: state.preferences },
        });
      } catch (err) {
        /* preference persistence is best-effort; keep UI usable */
      }
    }, 300);
  }

  function applyPanelPreferences() {
    var layout = $("live-layout");
    var sidebar = $("live-sidebar");
    var right = $("live-right");
    if (!layout || !sidebar || !right) return;
    var hideLeft = !!state.preferences.left_hidden;
    var hideRight = !!state.preferences.right_hidden;
    sidebar.hidden = hideLeft;
    right.hidden = hideRight;
    layout.classList.toggle("hide-left", hideLeft);
    layout.classList.toggle("hide-right", hideRight);
    document.querySelectorAll("[data-live-toggle-panel]").forEach(function (button) {
      var side = button.dataset.liveTogglePanel;
      var pressed = side === "left" ? !hideLeft : !hideRight;
      button.setAttribute("aria-pressed", pressed ? "true" : "false");
    });
  }

  function togglePanel(side) {
    state.preferences = Object.assign({}, state.preferences);
    if (side === "left") state.preferences.left_hidden = !state.preferences.left_hidden;
    if (side === "right") state.preferences.right_hidden = !state.preferences.right_hidden;
    applyPanelPreferences();
    savePreferences();
  }

  function agentTargetExists() {
    return !!(state.agentPresentationRef || state.agentSuggestedView || state.jumpTarget);
  }

  function updateJumpButton() {
    var button = $("live-jump-agent");
    if (!button) return;
    button.hidden = !agentTargetExists();
    if (state.agentSuggestedView && state.agentSuggestedView.view) {
      button.textContent = "Về kết quả Agent: " + viewLabel(state.agentSuggestedView.view);
    } else if (state.agentPresentationRef && state.agentPresentationRef.title) {
      button.textContent = "Về kết quả Agent";
      button.title = state.agentPresentationRef.title;
    } else {
      button.textContent = "Về kết quả Agent";
    }
  }

  function renderAgentBanner() {
    var banner = $("live-agent-banner");
    if (!banner) return;
    if (!agentTargetExists() || state.mode === "presentation") {
      banner.hidden = true;
      clear(banner);
      return;
    }
    var showBanner = state.mode === "manual" || (state.mode === "follow" && state.manualFilterTouched);
    if (!showBanner) {
      banner.hidden = true;
      clear(banner);
      return;
    }
    var suggested = state.agentSuggestedView;
    var content = state.agentPresentationRef;
    var title = (suggested && suggested.title) || (content && content.title) || "Agent view";
    var viewId = suggested && suggested.view || content && content.view || "";
    var text = "Agent đề xuất: " + (viewId ? viewLabel(viewId) + " — " : "") + title + ".";
    if (state.mode === "manual") text += " Chế độ Manual không tự chuyển tab.";
    else text += " Bạn đang xem/lọc thủ công nên filter hiện tại không bị ghi đè.";
    clear(banner);
    banner.hidden = false;
    banner.appendChild(make("span", { text: text }));
    banner.appendChild(make("button", {
      type: "button",
      className: "tree-btn live-jump-btn",
      text: "Về kết quả Agent",
      on: { click: function () { jumpToAgentView(); } },
    }));
  }

  function queueAgentNavigation() {
    updateJumpButton();
    if (state.mode !== "follow") {
      renderAgentBanner();
      return;
    }
    if (state.manualFilterTouched) {
      renderAgentBanner();
      return;
    }
    clearTimeout(state.navTimer);
    state.navTimer = setTimeout(function () {
      state.navTimer = null;
      applyAgentNavigation();
    }, 350);
  }

  function applyAgentNavigation(options) {
    options = options || {};
    if (!state.sessionId) return;
    var content = state.agentPresentationRef;
    var suggested = state.agentSuggestedView;
    if (state.mode === "presentation" && !options.force) {
      renderAgentBanner();
      return;
    }
    if (content && content.presentation_id && ["table", "timeline", "graph", "process_tree", "chart", "file_preview", "findings_list", "report", "artifact", "key_value", "summary_cards"].indexOf(content.presentation_type) >= 0) {
      loadPresentation(content.presentation_id, { fromAgent: true });
      return;
    }
    if (content && (content.presentation_type === "update" || content.presentation_type === "report")) {
      if (content.view && (content.presentation_type === "update" || content.view)) {
        var filters = (suggested && suggested.filters) || {};
        loadViewData(content.view, {
          evidence_id: content.evidence_id || (suggested && suggested.evidence_id) || "",
          filters: filters,
          page: 1,
          manual: false,
        });
        state.agentPresentationRef = content;
        state.jumpTarget = content;
        updateJumpButton();
        renderAgentBanner();
        return;
      }
      loadPresentation(content.presentation_id, { fromAgent: true });
      return;
    }
    if (suggested && suggested.view) {
      var sFilters = suggested.filters || {};
      loadViewData(suggested.view, {
        evidence_id: suggested.evidence_id || "",
        filters: sFilters,
        page: 1,
        manual: false,
      });
      state.jumpTarget = suggested;
      updateJumpButton();
      renderAgentBanner();
    }
  }

  function jumpToAgentView() {
    if (!agentTargetExists()) return;
    state.manualFilterTouched = false;
    state.navTimer && clearTimeout(state.navTimer);
    var content = state.agentPresentationRef;
    var suggested = state.agentSuggestedView;
    if (!content && suggested && suggested.presentation_id) {
      content = {
        presentation_id: suggested.presentation_id,
        presentation_type: suggested.presentation_type || "findings_list",
        view: suggested.view,
        title: suggested.title,
        evidence_id: suggested.evidence_id,
        presentation_mode: suggested.presentation_mode,
      };
      state.agentPresentationRef = content;
    }
    var target = content || state.jumpTarget || suggested;
    if (target && target.presentation_id && target.presentation_type && ["update", "report"].indexOf(target.presentation_type) < 0 && !(state.currentPresentation && state.currentPresentation.presentation_id === target.presentation_id)) {
      loadPresentation(target.presentation_id, { fromAgent: true });
    } else if (target && target.presentation_id && ["update", "report"].indexOf(target.presentation_type) >= 0 && target.view && state.mode !== "presentation") {
      var filters = (suggested && suggested.filters) || target.filters || {};
      loadViewData(target.view, { evidence_id: target.evidence_id, filters: filters, page: 1, manual: false });
    } else if (suggested && suggested.view) {
      var sFilters = suggested.filters || {};
      loadViewData(suggested.view, { evidence_id: suggested.evidence_id, filters: sFilters, page: 1, manual: false });
    } else if (target && target.presentation_id) {
      loadPresentation(target.presentation_id, { fromAgent: true });
    }
    renderAgentBanner();
    renderToolbar();
    showToast("Đã chuyển tới view của Agent.");
  }

  // ------------------------------------------------------------------ presentation mode replay
  function stopReplayPlayback() {
    if (state.replayPlayTimer) {
      clearInterval(state.replayPlayTimer);
      state.replayPlayTimer = null;
    }
  }

  function renderPresentationModeShell() {
    var container = $("live-presentation");
    if (!container) return null;
    clear(container);
    var shell = make("div");
    var head = make("div", { className: "live-pres-head" });
    var titleWrap = make("div");
    titleWrap.appendChild(make("h2", { text: "Presentation Mode — Phát lại theo thứ tự Agent công bố" }));
    titleWrap.appendChild(make("div", { className: "live-pres-sub", text: "Các bản công bố được hiển thị theo đúng thứ tự; dữ liệu lịch sử được giữ nguyên và đánh dấu stale nếu nguồn thay đổi." }));
    head.appendChild(titleWrap);
    shell.appendChild(head);
    if (!state.publications.length) {
      shell.appendChild(make("div", { className: "live-empty-state", text: "Chưa có presentation, cập nhật hay báo cáo nào để phát lại." }));
      container.appendChild(shell);
      return null;
    }
    var controls = make("div", { className: "live-replay-controls" });
    controls.appendChild(make("button", {
      type: "button",
      className: "tree-btn",
      text: "⏮ Phát lại từ đầu",
      on: {
        click: function () {
          stopReplayPlayback();
          selectReplayIndex(0, { render: true });
        },
      },
    }));
    controls.appendChild(make("button", {
      type: "button",
      className: "tree-btn",
      text: "‹ Trước",
      disabled: state.replayIndex <= 0,
      on: {
        click: function () {
          stopReplayPlayback();
          selectReplayIndex(Math.max(0, state.replayIndex - 1), { render: true });
        },
      },
    }));
    controls.appendChild(make("button", {
      type: "button",
      className: "tree-btn",
      text: "Sau ›",
      disabled: state.replayIndex >= state.publications.length - 1,
      on: {
        click: function () {
          stopReplayPlayback();
          selectReplayIndex(Math.min(state.publications.length - 1, state.replayIndex + 1), { render: true });
        },
      },
    }));
    controls.appendChild(make("button", {
      type: "button",
      className: "tree-btn",
      text: state.replayPlayTimer ? "⏸ Tạm dừng" : "▶ Phát",
      on: {
        click: function () {
          if (state.replayPlayTimer) {
            stopReplayPlayback();
            renderPresentationModeShell();
          } else {
            if (state.replayIndex >= state.publications.length - 1) state.replayIndex = 0;
            state.replayPlayTimer = setInterval(function () {
              if (state.replayIndex >= state.publications.length - 1) {
                stopReplayPlayback();
                renderPresentationModeShell();
                return;
              }
              selectReplayIndex(state.replayIndex + 1, { render: true });
            }, 2200);
            selectReplayIndex(state.replayIndex, { render: true });
          }
        },
      },
    }));
    controls.appendChild(make("span", { className: "small-note muted", text: state.replayIndex >= 0 ? ("Bản " + (state.replayIndex + 1) + " / " + state.publications.length) : ("0 / " + state.publications.length) }));
    shell.appendChild(controls);
    var order = make("div", { className: "live-replay-order" });
    state.publications.forEach(function (item, index) {
      var button = make("button", {
        type: "button",
        text: String(index + 1) + ". " + shortText(item.title || item.presentation_type || "item", 30),
        "aria-current": index === state.replayIndex ? "true" : undefined,
        on: {
          click: function () {
            stopReplayPlayback();
            selectReplayIndex(index, { render: true });
          },
        },
      });
      if (index === state.replayIndex) button.setAttribute("aria-current", "true");
      order.appendChild(button);
    });
    shell.appendChild(order);
    var content = make("div", { id: "live-replay-content" });
    content.appendChild(make("p", { className: "muted live-empty-state", text: "Chọn một bản công bố để xem lại." }));
    shell.appendChild(content);
    container.appendChild(shell);
    return content;
  }

  function renderPresentationMode() {
    if (!state.publications.length) {
      renderPresentationModeShell();
      return;
    }
    if (state.replayIndex < 0 || state.replayIndex >= state.publications.length) {
      state.replayIndex = state.publications.length - 1;
    }
    var content = renderPresentationModeShell();
    if (content) populateReplayContent(content);
  }

  async function selectReplayIndex(index, options) {
    if (!state.publications.length) {
      renderPresentationMode();
      return;
    }
    index = Math.max(0, Math.min(state.publications.length - 1, Number(index) || 0));
    state.replayIndex = index;
    var content = renderPresentationModeShell();
    if (content) await populateReplayContent(content);
  }

  async function populateReplayContent(container) {
    if (!container) return;
    var item = state.publications[state.replayIndex];
    if (!item) return;
    var sid = state.sessionId;
    var pid = item.presentation_id;
    clear(container);
    container.appendChild(make("p", { className: "muted", text: "Đang tải bản công bố theo thứ tự…" }));
    try {
      var res;
      if (state.replayCache.has(pid)) {
        res = state.replayCache.get(pid);
      } else {
        res = await apiRequest("/api/live/sessions/" + encodeURIComponent(sid) + "/presentations/" + encodeURIComponent(pid));
        state.replayCache.set(pid, res);
      }
      if (state.mode !== "presentation" || state.sessionId !== sid) return;
      clear(container);
      var payload = res.payload || {};
      var node = buildPresentationNode(payload, {
        stale: res.stale_status || "current",
        warnings: res.warnings || [],
        live: false,
      });
      container.appendChild(node);
    } catch (err) {
      clear(container);
      container.appendChild(make("div", { className: "alert error", role: "alert", text: "Không tải được bản công bố: " + (err.message || err) }));
    }
  }

  // ------------------------------------------------------------------ streaming / polling
  function renderConnectionIndicator() {
    var node = $("live-connection-state");
    if (!node) return;
    node.className = "live-status " + (state.transport === "sse" && state.connected ? "live-status-online" : state.polling ? "live-status-polling" : "live-status-offline");
    if (state.transport === "sse" && state.connected) node.textContent = "Trực tiếp (SSE)";
    else if (state.polling) node.textContent = "Polling dự phòng";
    else if (!state.sessionId) node.textContent = "Chưa có phiên";
    else node.textContent = "Đang kết nối…";
  }

  function stopStreaming() {
    if (state.eventSource) {
      try { state.eventSource.close(); } catch (err) { /* ignore */ }
      state.eventSource = null;
    }
    state.polling = false;
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
    if (state.sseRetryTimer) {
      clearTimeout(state.sseRetryTimer);
      state.sseRetryTimer = null;
    }
    state.connected = false;
    state.transport = "";
  }

  function startStreaming() {
    stopStreaming();
    if (!state.sessionId) {
      renderConnectionIndicator();
      return;
    }
    state.transport = "connecting";
    renderConnectionIndicator();
    startEventSource();
  }

  function startEventSource() {
    if (!state.sessionId || state.eventSource) return;
    if (typeof window.EventSource === "undefined") {
      startPolling();
      return;
    }
    var sid = state.sessionId;
    var url = "/api/live/sessions/" + encodeURIComponent(sid) + "/stream?after_seq=" + encodeURIComponent(String(state.lastSeq));
    var source;
    try {
      source = new EventSource(url, { withCredentials: true });
    } catch (err) {
      startPolling();
      return;
    }
    state.eventSource = source;
    source.onopen = function () {
      if (state.eventSource !== source || state.sessionId !== sid) return;
      state.connected = true;
      state.transport = "sse";
      stopPolling();
      renderConnectionIndicator();
    };
    source.addEventListener("investigation", function (evt) {
      if (state.sessionId !== sid) return;
      var event;
      try {
        event = JSON.parse(evt.data);
      } catch (err) {
        return;
      }
      handleLiveEvent(event);
    });
    source.onerror = function () {
      if (state.eventSource !== source || state.sessionId !== sid) return;
      try { source.close(); } catch (err) { /* ignore */ }
      state.eventSource = null;
      state.connected = false;
      state.transport = "polling";
      renderConnectionIndicator();
      startPolling();
      scheduleSseRetry();
    };
  }

  function scheduleSseRetry() {
    if (state.sseRetryTimer) return;
    state.sseRetryTimer = setTimeout(function () {
      state.sseRetryTimer = null;
      if (!state.sessionId || state.eventSource) return;
      startEventSource();
    }, 4000);
  }

  function startPolling() {
    if (state.polling || !state.sessionId) return;
    state.polling = true;
    state.transport = "polling";
    renderConnectionIndicator();
    pollEvents();
  }

  function stopPolling() {
    state.polling = false;
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
    if (state.transport === "polling") {
      state.transport = state.eventSource ? "sse" : "";
      renderConnectionIndicator();
    }
  }

  async function pollEvents() {
    if (!state.polling || !state.sessionId) return;
    var sid = state.sessionId;
    try {
      var data = await apiRequest("/api/live/sessions/" + encodeURIComponent(sid) + "/events?after_seq=" + encodeURIComponent(String(state.lastSeq)) + "&limit=200");
      if (state.sessionId !== sid) return;
      var items = data.items || data.events || [];
      items.forEach(function (event) {
        handleLiveEvent(event);
      });
      if (data.session_status && state.session && state.session.status !== data.session_status) {
        state.session.status = data.session_status;
        renderHeader();
      }
      state.connected = true;
      state.transport = "polling";
    } catch (err) {
      if (state.sessionId === sid) {
        state.connected = false;
        state.transport = "polling";
      }
    }
    renderConnectionIndicator();
    if (state.polling && state.sessionId === sid) {
      state.pollTimer = setTimeout(pollEvents, 1500);
    }
  }

  // ------------------------------------------------------------------ live event handling
  function handleLiveEvent(event) {
    if (!event || !event.event_type) return;
    var eventId = event.event_id || "";
    var seq = Number(event.seq || 0);
    if (eventId && state.seenEventIds.has(eventId)) return;
    if (eventId) state.seenEventIds.add(eventId);
    if (seq && seq <= state.lastSeq) {
      if (event.event_id) return;
      return;
    }
    if (seq > state.lastSeq) state.lastSeq = seq;
    if (eventId) state.lastEventId = eventId;
    state.eventsLog.push(event);
    if (state.eventsLog.length > 2000) state.eventsLog = state.eventsLog.slice(-2000);
    var payload = event.payload || {};
    var type = event.event_type;

    if (type === "tool.started") {
      var execId = event.tool_execution_id || "";
      if (execId) {
        state.toolExecutions.set(execId, {
          execution_id: execId,
          tool_name: payload.tool || "",
          arguments: payload.arguments || {},
          status: "running",
          started_at: event.timestamp || "",
          start_seq: seq,
          evidence_id: event.evidence_id || "",
          job_id: event.job_id || "",
          result_ref: {},
        });
      }
      scheduleFlush();
      return;
    }
    if (type === "tool.completed" || type === "tool.failed") {
      var completedId = event.tool_execution_id || "";
      var existing = completedId ? state.toolExecutions.get(completedId) : null;
      var row = Object.assign({}, existing || {}, {
        execution_id: completedId,
        tool_name: payload.tool || (existing && existing.tool_name) || "",
        status: type === "tool.failed" ? "failed" : "completed",
        completed_at: event.timestamp || "",
        end_seq: seq,
        result_status: payload.result_status || (type === "tool.failed" ? "failed" : event.status) || "ready",
        duration_ms: payload.duration_ms,
        result_ref: {
          result_status: payload.result_status,
          operation_status: payload.operation_status,
          summary: payload.summary,
          jobs: payload.jobs || [],
          result_summary: payload.result_summary || {},
        },
        error: payload.error || {},
        evidence_id: event.evidence_id || (existing && existing.evidence_id) || "",
        job_id: event.job_id || (existing && existing.job_id) || "",
        arguments: (existing && existing.arguments) || payload.arguments || {},
        warnings: event.warnings || [],
      });
      if (completedId) state.toolExecutions.set(completedId, row);
      if (payload.jobs) {
        payload.jobs.forEach(function (job) {
          mergeJob(job);
        });
      }
      scheduleFlush();
      return;
    }
    if (type === "job.progress" || type === "job.completed") {
      if (payload.job) mergeJob(payload.job);
      state.activityExtras.push({ entryType: "event", event: event });
      if (state.activityExtras.length > 300) state.activityExtras = state.activityExtras.slice(-300);
      scheduleFlush();
      return;
    }
    if (type === "artifact.discovered") {
      state.activityExtras.push({ entryType: "event", event: event });
      if (state.activityExtras.length > 300) state.activityExtras = state.activityExtras.slice(-300);
      scheduleFlush();
      return;
    }
    if (type === "finding.created" || type === "finding.updated") {
      if (payload.finding) {
        upsertFinding(payload.finding);
        if (payload.highlighted) state.selectedFindingId = payload.finding.finding_id;
        renderFindings();
      } else {
        scheduleLightRefresh(120);
      }
      scheduleFlush();
      return;
    }
    if (type === "workspace.view_changed") {
      state.agentSuggestedView = payload;
      if (payload.title || payload.view) state.jumpTarget = payload;
      renderAgentBanner();
      updateJumpButton();
      queueAgentNavigation();
      scheduleFlush();
      return;
    }
    if (type === "workspace.content_published") {
      var summary = {
        presentation_id: payload.presentation_id,
        session_id: state.sessionId,
        seq: event.seq,
        event_id: event.event_id,
        view: payload.view,
        presentation_type: payload.presentation_type,
        title: payload.title,
        subtitle: payload.subtitle,
        reason: payload.reason,
        presentation_mode: payload.presentation_mode,
        evidence_id: payload.evidence_id,
        row_count: payload.row_count,
        columns: payload.columns,
        pagination: payload.pagination,
        highlights: payload.highlights,
        warnings: payload.warnings || [],
        completeness: payload.completeness,
        artifact_refs: payload.artifact_refs || [],
        created_at: event.timestamp || "",
      };
      var existingIndex = state.publications.findIndex(function (item) { return item.presentation_id === payload.presentation_id; });
      var wasAtLast = state.mode === "presentation" && existingIndex < 0 && state.replayIndex >= state.publications.length - 1;
      if (existingIndex >= 0) state.publications[existingIndex] = Object.assign({}, state.publications[existingIndex], summary);
      else state.publications.push(summary);
      if (payload.preview !== undefined || payload.update_kind !== undefined || payload.suggested_view !== undefined) {
        state.publicationPreviews[payload.presentation_id] = payload;
      }
      state.agentPresentationRef = payload;
      state.jumpTarget = payload;
      renderUpdates();
      updateJumpButton();
      if (state.mode === "presentation") {
        if (wasAtLast) {
          selectReplayIndex(state.publications.length - 1, { render: true });
        } else {
          selectReplayIndex(state.replayIndex, { render: true });
        }
      } else {
        renderAgentBanner();
        queueAgentNavigation();
      }
      scheduleFlush();
      return;
    }
    if (type === "investigation.summary" || type === "investigation.warning") {
      state.activityExtras.push({ entryType: "event", event: event });
      if (state.activityExtras.length > 300) state.activityExtras = state.activityExtras.slice(-300);
      if (type === "investigation.warning") {
        showToast("Agent cảnh báo: " + shortText(payload.message || payload.title || (event.warnings || [])[0] || "", 240), true);
      }
      scheduleFlush();
      return;
    }
    if (type === "session.updated") {
      if (payload.request) {
        var req = payload.request;
        var requestIdValue = req.request_id;
        var requestStatus = String(req.status || payload.status || "pending");
        var terminalStatuses = { completed: true, rejected: true, cancelled: true, failed: true };
        var existingIndex = -1;
        for (var i = 0; i < state.requests.length; i += 1) {
          if (state.requests[i].request_id === requestIdValue) {
            existingIndex = i;
            break;
          }
        }
        if (terminalStatuses[requestStatus]) {
          state.requests = state.requests.filter(function (item) { return item.request_id !== requestIdValue; });
          state.recentRequests = [Object.assign({}, req, { terminal: true })].concat(
            (state.recentRequests || []).filter(function (item) { return item.request_id !== requestIdValue; })
          ).slice(0, 30);
        } else {
          if (existingIndex >= 0) {
            state.requests[existingIndex] = Object.assign({}, state.requests[existingIndex], req);
          } else {
            state.requests.push(req);
          }
          state.requests = state.requests.filter(function (item) {
            return REQUEST_WAITING[String(item.status || "pending")];
          });
        }
        renderRequests();
      }
      if (payload.note) {
        state.notes = state.notes.filter(function (item) { return item.note_id !== payload.note.note_id; });
        state.notes.push(payload.note);
        renderNotes();
      }
      if (payload.status && ["paused", "running", "cancelled"].indexOf(payload.status) >= 0 && state.session) {
        state.session.status = payload.status;
        if (payload.status === "cancelled") state.session.completed_at = state.session.completed_at || event.timestamp;
        renderHeader();
      }
      scheduleLightRefresh(180);
      scheduleFlush();
      return;
    }
    if (type === "session.started" || type === "session.completed" || type === "session.failed") {
      if (state.session) {
        if (type === "session.completed") state.session.status = payload.status || "completed";
        if (type === "session.failed") state.session.status = "failed";
        if (payload.completed_at) state.session.completed_at = payload.completed_at;
        renderHeader();
      }
      state.activityExtras.push({ entryType: "event", event: event });
      if (state.activityExtras.length > 300) state.activityExtras = state.activityExtras.slice(-300);
      scheduleLightRefresh(100);
      scheduleFlush();
      return;
    }
    scheduleFlush();
  }

  function scheduleFlush() {
    if (state.flushTimer) return;
    state.flushTimer = setTimeout(function () {
      state.flushTimer = null;
      renderHeader();
      renderJobs();
      renderFindings();
      renderRequests();
      renderNotes();
      renderUpdates();
      renderActivity();
      updateJumpButton();
      renderAgentBanner();
      renderToolbar();
    }, 80);
  }

  // ------------------------------------------------------------------ session actions
  async function sessionAction(action, body) {
    if (!state.sessionId || state.busy) return;
    state.busy = true;
    updateSessionControls();
    try {
      var res = await apiRequest("/api/live/sessions/" + encodeURIComponent(state.sessionId) + "/" + action, {
        method: "POST",
        body: body || {},
      });
      if (action === "cancel") {
        var outcomes = res.job_cancellation || [];
        var failed = outcomes.filter(function (item) { return !!item.error || (item.result && ["error", "not_supported", "failed"].indexOf(item.result.status) !== -1); });
        showToast(body && body.cancel_jobs ? "Đã dừng phiên; gửi yêu cầu hủy " + outcomes.length + " job. " + failed.length + " job cần kiểm tra thêm." : "Đã hủy phiên. Các job nền tiếp tục chạy.", failed.length > 0);
      } else if (action === "finish") {
        showToast("Đã hoàn tất phiên.");
      } else if (action === "pause") {
        showToast("Đã tạm dừng phiên.");
      } else if (action === "resume") {
        showToast("Đã tiếp tục phiên.");
      }
      if (res.session && state.session) state.session = Object.assign({}, state.session, res.session);
      await refreshWorkspaceStateLight();
    } catch (err) {
      showToast("Thao tác thất bại: " + (err.message || err), true);
    } finally {
      state.busy = false;
      updateSessionControls();
    }
  }

  // ------------------------------------------------------------------ event bindings & init
  function bindHandlers() {
    if (state.handlersBound) return;
    var reviewSearch = $("live-review-search");
    if (reviewSearch) reviewSearch.addEventListener("input", renderFindings);
    document.querySelectorAll("[data-review-type]").forEach(function (button) {
      button.addEventListener("click", function () {
        reviewType = button.dataset.reviewType;
        document.querySelectorAll("[data-review-type]").forEach(function (other) { other.setAttribute("aria-pressed", String(other === button)); });
        renderFindings();
      });
    });
    state.handlersBound = true;

    document.querySelectorAll("[data-live-mode]").forEach(function (button) {
      button.addEventListener("click", function () {
        setMode(button.dataset.liveMode);
      });
    });

    document.querySelectorAll("[data-live-toggle-panel]").forEach(function (button) {
      button.addEventListener("click", function () {
        togglePanel(button.dataset.liveTogglePanel);
      });
    });

    var jump = $("live-jump-agent");
    if (jump) jump.addEventListener("click", jumpToAgentView);

    var refresh = $("live-refresh-state");
    if (refresh) {
      refresh.addEventListener("click", function () {
        refreshWorkspaceStateLight({ renderPresentation: state.mode === "presentation", showError: true, messages: ["Đã làm mới trạng thái phiên."] });
      });
    }

    var pauseBtn = $("live-pause-btn");
    if (pauseBtn) pauseBtn.addEventListener("click", function () { sessionAction("pause", {}); });
    var resumeBtn = $("live-resume-btn");
    if (resumeBtn) resumeBtn.addEventListener("click", function () { sessionAction("resume", {}); });
    var finishBtn = $("live-finish-btn");
    if (finishBtn) finishBtn.addEventListener("click", function () { sessionAction("finish", { status: "completed" }); });
    var cancelBtn = $("live-cancel-btn");
    if (cancelBtn) cancelBtn.addEventListener("click", function () { sessionAction("cancel", { reason: "Cancelled from Web workspace" }); });
    var cancelJobsBtn = $("live-cancel-jobs-btn");
    if (cancelJobsBtn) cancelJobsBtn.addEventListener("click", function () {
      if (window.confirm("Dừng phiên và yêu cầu hủy các job của phiên?")) sessionAction("cancel", { cancel_jobs: true });
    });

    var sessionList = $("live-session-list");
    if (sessionList) {
      sessionList.addEventListener("click", function (event) {
        var link = event.target.closest("[data-session-link]");
        if (!link) return;
        event.preventDefault();
        switchSession(link.dataset.sessionLink);
      });
    }

    var viewSelect = $("live-view-select");
    if (viewSelect) {
      viewSelect.addEventListener("change", function () {
        selectView(viewSelect.value);
      });
    }
    var evidenceSelect = $("live-evidence-select");
    if (evidenceSelect) {
      evidenceSelect.addEventListener("change", function () {
        var ctx = currentViewContext();
        var view = ctx.view || state.currentView;
        if (!view) return;
        state.currentViewEvidence = evidenceSelect.value;
        state.manualFilterTouched = state.mode === "follow";
        loadViewData(view, { evidence_id: evidenceSelect.value, filters: ctx.filters, page: 1, manual: false });
      });
    }
    var filterInput = $("live-filter-input");
    if (filterInput) {
      filterInput.addEventListener("keydown", function (event) {
        if (event.key === "Enter") {
          event.preventDefault();
          applyFilter();
        }
      });
    }
    var applyBtn = $("live-apply-filter");
    if (applyBtn) applyBtn.addEventListener("click", applyFilter);
    var clearBtn = $("live-clear-filter");
    if (clearBtn) clearBtn.addEventListener("click", clearFilter);
    var prevBtn = $("live-page-prev");
    if (prevBtn) prevBtn.addEventListener("click", function () { pageChange(-1); });
    var nextBtn = $("live-page-next");
    if (nextBtn) nextBtn.addEventListener("click", function () { pageChange(1); });
    var refreshView = $("live-refresh-view");
    if (refreshView) refreshView.addEventListener("click", refreshCurrentViewLive);

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        var details = $("live-details");
        if (details) details.hidden = true;
      }
    });

    state.elapsedTimer = setInterval(function () {
      if (state.session) {
        var elapsed = $("live-elapsed");
        if (elapsed) elapsed.textContent = fmtElapsed(state.session.started_at || state.session.created_at, state.session.completed_at);
      }
    }, 1000);
  }

  async function init() {
    bindHandlers();
    try {
      await bootstrap(root.dataset.sessionId || "");
    } catch (err) {
      renderPresentationError(err);
      showToast("Không khởi tạo được Live Workspace: " + (err.message || err), true);
    }
  }

  init();

})();
