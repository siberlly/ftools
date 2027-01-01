/* Read-only file preview: rendering, search, clipboard and registry hand-off.
 *
 * Evidence content is already server-escaped inside <pre>. This file never
 * assigns evidence text to innerHTML; highlights are built with text nodes and
 * <mark> elements only.
 */
(function () {
  "use strict";

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function cardOf(node) {
    return node.closest("[data-preview-card]");
  }

  function slotOf(card) {
    return card ? card.querySelector("[data-preview-slot]") : null;
  }

  function loadPreview(card, opts) {
    var slot = slotOf(card);
    if (!slot) return;
    var evidence = card.getAttribute("data-preview-evidence");
    var entry = card.getAttribute("data-preview-entry");
    var fallbackLimit = card.getAttribute("data-preview-default-limit") || "";
    var mode = (opts && opts.mode) || "auto";
    var offset = (opts && opts.offset) || 0;
    var limit = (opts && opts.limit) || fallbackLimit;
    var params = new URLSearchParams();
    params.set("offset", String(offset));
    params.set("mode", mode);
    if (limit) params.set("limit", String(limit));
    var url =
      "/evidence/" +
      encodeURIComponent(evidence) +
      "/entries/" +
      encodeURIComponent(entry) +
      "/preview/panel?" +
      params.toString();

    slot.textContent = "";
    slot.appendChild(el("p", "muted small-note", "Loading preview…"));
    slot.setAttribute("aria-busy", "true");
    fetch(url, { headers: { Accept: "text/html" }, credentials: "same-origin" })
      .then(function (response) {
        if (!response.ok) throw new Error("HTTP " + response.status);
        return response.text();
      })
      .then(function (html) {
        var template = document.createElement("template");
        template.innerHTML = html;
        slot.textContent = "";
        slot.appendChild(template.content);
        slot.removeAttribute("aria-busy");
        if (window.htmx && typeof window.htmx.process === "function") {
          window.htmx.process(slot);
        }
        var pre = slot.querySelector("[data-preview-content]");
        if (pre) pre.setAttribute("data-preview-ready", "1");
        var pcap = slot.querySelector("[data-pcap-panel]");
        if (pcap) loadPcapPage(card, pcap, 0);
      })
      .catch(function (err) {
        slot.removeAttribute("aria-busy");
        slot.textContent = "";
        var box = el("div", "alert error");
        box.appendChild(el("strong", null, "Xem trước thất bại. "));
        box.appendChild(el("span", null, err.message));
        slot.appendChild(box);
      });
  }

  function loadPcapPage(card, panel, cursor) {
    var form = panel.querySelector("[data-pcap-filter]");
    var status = panel.querySelector("[data-pcap-status]");
    var rows = panel.querySelector("[data-pcap-rows]");
    var next = panel.querySelector("[data-pcap-next]");
    var analysis = panel.hasAttribute("data-pcap-url");
    var state = panel.__pcapState || { generation: 0, loading: false, cursor: 0,
      hasMore: true, loaded: 0, scanned: 0, emptyWindows: 0 };
    panel.__pcapState = state;
    if (cursor === 0) {
      state.generation += 1;
      state.loading = false;
      state.cursor = 0;
      state.hasMore = true;
      state.loaded = 0;
      state.scanned = 0;
      state.emptyWindows = 0;
      rows.textContent = "";
      if (analysis) {
        var inspector = panel.querySelector("[data-packet-inspector]");
        if (inspector) {
          inspector.removeAttribute("data-current-packet");
          inspector.querySelector("[data-packet-title]").textContent = "Chi tiết gói tin";
          inspector.querySelector("[data-packet-status]").textContent = "Đang tải danh sách gói tin…";
          inspector.querySelector("[data-packet-layers]").textContent = "";
          inspector.querySelector("[data-packet-hex]").textContent = "";
          inspector.querySelector("[data-packet-payload]").textContent = "";
          inspector.querySelector("[data-follow-stream]").hidden = true;
          inspector.querySelector("[data-stream-view]").hidden = true;
        }
      }
      var scroll = panel.querySelector(".packet-list-scroll");
      if (scroll) scroll.scrollTop = 0;
      next.hidden = true;
    }
    if (state.loading || !state.hasMore) return;
    state.loading = true;
    var generation = state.generation;
    var params = new URLSearchParams();
    params.set("cursor", String(cursor));
    params.set("limit", "100");
    ["query", "protocol", "address", "port"].forEach(function (key) {
      var field = form.elements.namedItem(key);
      if (field && field.value.trim()) params.set(key, field.value.trim());
    });
    var base = panel.getAttribute("data-pcap-url") ||
      ("/evidence/" + encodeURIComponent(card.getAttribute("data-preview-evidence")) +
      "/entries/" + encodeURIComponent(card.getAttribute("data-preview-entry")) +
      "/pcap/packets");
    var url = base + "?" + params.toString();
    status.textContent = state.loaded ? "Đang tải thêm gói tin…" : "Đang tải danh sách gói tin…";
    next.hidden = true;
    fetch(url, { credentials: "same-origin" }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok) throw new Error((data.error && (data.error.message || data.error)) || "Truy vấn gói tin thất bại");
        return data;
      });
    }).then(function (data) {
      if (generation !== state.generation) return;
      if (!analysis) rows.textContent = "";
      var wasEmpty = !rows.querySelector("[data-inspect-packet]");
      data.rows.forEach(function (row) {
        var tr = document.createElement("tr");
        var values = analysis ? [row.number, row.time, row.source, row.destination,
          row.protocol, row.length, row.info] : [row.number, row.time, row.length, row.summary];
        values.forEach(function (value) {
          tr.appendChild(el("td", null, value));
        });
        if (analysis) {
          tr.setAttribute("data-inspect-packet", String(row.number));
          tr.setAttribute("data-protocol", row.protocol);
          tr.setAttribute("aria-selected", "false");
          tr.tabIndex = 0;
          tr.title = "Inspect packet #" + row.number;
        }
        rows.appendChild(tr);
      });
      state.cursor = data.next_cursor;
      state.hasMore = data.has_more;
      state.loaded += data.rows.length;
      state.scanned += data.scanned;
      state.emptyWindows = data.rows.length ? 0 : state.emptyWindows + 1;
      status.textContent = analysis
        ? state.loaded + " packet(s) loaded · " + state.scanned + " scanned" +
          (state.hasMore ? " · scroll down for more" : " · end of capture")
        : data.rows.length + " match(es) in " + data.scanned + " scanned packet(s) on this page.";
      next.hidden = analysis ? true : !data.has_more;
      next.setAttribute("data-pcap-cursor", String(data.next_cursor));
      if (analysis) {
        var firstPacket = rows.querySelector("[data-inspect-packet]");
        if (wasEmpty && firstPacket) firstPacket.click();
        else if (!firstPacket) {
          var inspector = document.querySelector("[data-packet-inspector]");
          if (inspector) {
            inspector.removeAttribute("data-current-packet");
            inspector.querySelector("[data-packet-title]").textContent = "Chi tiết gói tin";
            inspector.querySelector("[data-packet-status]").textContent = "Không có gói tin khớp trong trang này.";
            inspector.querySelector("[data-packet-layers]").textContent = "";
            inspector.querySelector("[data-packet-hex]").textContent = "";
            inspector.querySelector("[data-packet-payload]").textContent = "";
            inspector.querySelector("[data-follow-stream]").hidden = true;
            inspector.querySelector("[data-stream-view]").hidden = true;
          }
        }
      }
      state.loading = false;
      if (analysis) window.setTimeout(function () { maybeLoadMore(panel); }, 0);
    }).catch(function (error) {
      if (generation !== state.generation) return;
      state.loading = false;
      status.textContent = error.message;
      if (analysis && state.hasMore) {
        next.textContent = "Thử lại tải gói tin";
        next.hidden = false;
      }
    });
  }

  function maybeLoadMore(panel) {
    if (!panel || !panel.hasAttribute("data-pcap-url") || panel.hidden) return;
    var state = panel.__pcapState;
    var scroll = panel.querySelector(".packet-list-scroll");
    if (!state || !scroll || state.loading || !state.hasMore) return;
    if (scroll.scrollHeight - scroll.scrollTop - scroll.clientHeight > 180) return;
    if (state.emptyWindows >= 5) {
      var next = panel.querySelector("[data-pcap-next]");
      panel.querySelector("[data-pcap-status]").textContent = state.loaded +
        " packet(s) loaded · " + state.scanned +
        " scanned · no matches in recent windows";
      next.textContent = "Continue scanning for matches";
      next.hidden = false;
      return;
    }
    loadPcapPage(null, panel, state.cursor);
  }

  /* --- content search (safe: text nodes plus <mark> only) ------------- */
  function highlight(content, query) {
    if (!content.__pvOriginal && content.__pvOriginal !== "") {
      content.__pvOriginal = content.textContent || "";
    }
    var original = content.__pvOriginal;
    content.textContent = "";
    if (!query) {
      content.textContent = original;
      return 0;
    }
    var lower = original.toLowerCase();
    var needle = query.toLowerCase();
    var index = 0;
    var count = 0;
    var fragment = document.createDocumentFragment();
    while (true) {
      var hit = lower.indexOf(needle, index);
      if (hit < 0) {
        fragment.appendChild(document.createTextNode(original.slice(index)));
        break;
      }
      if (hit > index) {
        fragment.appendChild(
          document.createTextNode(original.slice(index, hit))
        );
      }
      var mark = document.createElement("mark");
      mark.textContent = original.slice(hit, hit + needle.length);
      fragment.appendChild(mark);
      count += 1;
      index = hit + needle.length;
      if (count >= 5000) {
        fragment.appendChild(document.createTextNode(original.slice(index)));
        break;
      }
    }
    content.appendChild(fragment);
    return count;
  }

  function copyText(text, button) {
    if (!text) return;
    var done = function () {
      if (!button) return;
      var previous = button.textContent;
      button.textContent = "Đã sao chép";
      window.setTimeout(function () {
        button.textContent = previous;
      }, 1500);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {});
    }
  }

  /* --- main tab activation for registry hand-off ---------------------- */
  function activateMainTab(tabId) {
    var list = document.querySelector("[data-tablist]");
    if (!list) return;
    var tabs = Array.prototype.slice.call(
      list.querySelectorAll('[role="tab"]')
    );
    var target = document.getElementById(tabId);
    if (!target) return;
    tabs.forEach(function (tab) {
      var active = tab === target;
      tab.setAttribute("aria-selected", active ? "true" : "false");
      tab.classList.toggle("active", active);
      tab.tabIndex = active ? 0 : -1;
    });
    var panel = document.getElementById("tab-content");
    if (panel) {
      panel.setAttribute("aria-labelledby", tabId);
      panel.setAttribute("data-active-tab", tabId);
    }
  }

  function swapPanel(url) {
    if (!window.htmx || typeof window.htmx.ajax !== "function") {
      window.location.href = url;
      return;
    }
    window.htmx.ajax("GET", url, {
      target: "#tab-content",
      swap: "innerHTML",
    });
  }

  function loadSqliteRows(wrap, table, offset, limit) {
    var target = wrap.querySelector("#preview-sqlite-rows");
    if (!target) return;
    var evidence = wrap.getAttribute("data-preview-evidence");
    var entry = wrap.getAttribute("data-preview-entry");
    var url =
      "/evidence/" + encodeURIComponent(evidence) +
      "/entries/" + encodeURIComponent(entry) +
      "/sqlite/panel?table=" + encodeURIComponent(table) +
      "&offset=" + encodeURIComponent(String(offset || 0)) +
      (limit ? "&limit=" + encodeURIComponent(String(limit)) : "");
    target.textContent = "";
    target.appendChild(el("p", "muted small-note", "Loading rows…"));
    fetch(url, { headers: { Accept: "text/html" }, credentials: "same-origin" })
      .then(function (response) {
        if (!response.ok) throw new Error("HTTP " + response.status);
        return response.text();
      })
      .then(function (html) {
        var template = document.createElement("template");
        template.innerHTML = html;
        target.textContent = "";
        target.appendChild(template.content);
        target.setAttribute("data-sqlite-offset", String(offset || 0));
        if (window.htmx && typeof window.htmx.process === "function") {
          window.htmx.process(target);
        }
      })
      .catch(function (err) {
        target.textContent = "";
        target.appendChild(el("p", "badge deleted", "Could not load rows: " + err.message));
      });
  }

  document.addEventListener("click", function (event) {
    var pcapNext = event.target.closest("[data-pcap-next]");
    if (pcapNext) {
      event.preventDefault();
      var pcapPanel = pcapNext.closest("[data-pcap-panel]");
      loadPcapPage(cardOf(pcapNext), pcapPanel,
        Number(pcapNext.getAttribute("data-pcap-cursor") || 0));
      return;
    }
    var tableBtn = event.target.closest("button[data-sqlite-table]");
    if (tableBtn) {
      event.preventDefault();
      var wrap = tableBtn.closest(".preview-wrap");
      if (wrap) loadSqliteRows(wrap, tableBtn.getAttribute("data-sqlite-table"), 0);
      return;
    }
    var limitBtn = event.target.closest("[data-sqlite-limit]");
    if (limitBtn) {
      event.preventDefault();
      var limitWrap = limitBtn.closest(".preview-wrap");
      if (limitWrap) {
        var nameEl = limitWrap.querySelector("[data-sqlite-table-name]");
        var name = nameEl ? nameEl.getAttribute("data-sqlite-table-name") : null;
        var box = limitWrap.querySelector("#preview-sqlite-rows");
        var offset = box
          ? parseInt(box.getAttribute("data-sqlite-offset") || "0", 10)
          : 0;
        if (name) {
          loadSqliteRows(
            limitWrap,
            name,
            offset,
            parseInt(limitBtn.getAttribute("data-sqlite-limit"), 10)
          );
        }
      }
      return;
    }
    var toggleCols = event.target.closest("[data-sqlite-toggle-columns]");
    if (toggleCols) {
      event.preventDefault();
      var host2 = toggleCols.closest(".preview-wrap");
      var table = host2 ? host2.querySelector("[data-sqlite-rows-table]") : null;
      if (table) {
        table.classList.toggle("show-all-columns");
        toggleCols.textContent = table.classList.contains("show-all-columns")
          ? "Fewer columns"
          : "All columns";
      }
      return;
    }
    var pageBtn = event.target.closest("[data-sqlite-page]");
    if (pageBtn) {
      event.preventDefault();
      var host = pageBtn.closest(".preview-wrap");
      if (host) {
        loadSqliteRows(
          host,
          pageBtn.getAttribute("data-sqlite-page"),
          parseInt(pageBtn.getAttribute("data-sqlite-offset") || "0", 10)
        );
      }
      return;
    }

    var load = event.target.closest("[data-preview-load]");
    if (load) {
      event.preventDefault();
      var card = cardOf(load);
      loadPreview(card, {
        mode: load.getAttribute("data-preview-mode") || "auto",
        limit: load.getAttribute("data-preview-limit") || null,
        offset: 0,
      });
      return;
    }

    var goto = event.target.closest("[data-preview-goto]");
    if (goto) {
      event.preventDefault();
      var wrap = goto.closest("[data-preview-card]");
      loadPreview(wrap, {
        mode: goto.getAttribute("data-preview-mode") || "auto",
        offset: goto.getAttribute("data-preview-goto") || 0,
        limit: goto.getAttribute("data-preview-limit") || null,
      });
      return;
    }

    var toggle = event.target.closest("[data-preview-toggle]");
    if (toggle) {
      event.preventDefault();
      var body = document.getElementById(
        toggle.getAttribute("aria-controls")
      );
      if (!body) return;
      var collapsed = body.hasAttribute("hidden");
      if (collapsed) {
        body.removeAttribute("hidden");
        toggle.textContent = "Collapse";
        toggle.setAttribute("aria-expanded", "true");
      } else {
        body.setAttribute("hidden", "");
        toggle.textContent = "Expand";
        toggle.setAttribute("aria-expanded", "false");
      }
      return;
    }

    var copyAll = event.target.closest("[data-preview-copy-all]");
    if (copyAll) {
      event.preventDefault();
      var panel = copyAll.closest(".preview-wrap");
      var pre = panel ? panel.querySelector("[data-preview-content]") : null;
      if (pre) copyText(pre.textContent || "", copyAll);
      return;
    }

    var copySel = event.target.closest("[data-preview-copy-selection]");
    if (copySel) {
      event.preventDefault();
      var selection = window.getSelection
        ? String(window.getSelection())
        : "";
      copyText(selection, copySel);
      return;
    }

    var openHive = event.target.closest("[data-open-registry-hive]");
    if (openHive) {
      event.preventDefault();
      var hiveId = openHive.getAttribute("data-open-registry-hive");
      activateMainTab("tab-registry");
      swapPanel("/registry/hives/" + encodeURIComponent(hiveId));
      return;
    }

    var openTab = event.target.closest("[data-open-registry-tab]");
    if (openTab) {
      event.preventDefault();
      var evidence = openTab.getAttribute("data-open-registry-tab");
      var entry = openTab.getAttribute("data-registry-entry") || "";
      activateMainTab("tab-registry");
      swapPanel(
        "/evidence/" +
          encodeURIComponent(evidence) +
          "/registry?highlight=" +
          encodeURIComponent(entry)
      );
      return;
    }
  });

  document.addEventListener("input", function (event) {
    var input = event.target.closest("[data-preview-search]");
    if (!input) return;
    var panel = input.closest(".preview-wrap");
    if (!panel) return;
    var content = panel.querySelector("[data-preview-content]");
    if (!content) return;
    var count = highlight(content, input.value.trim());
    var counter = panel.querySelector("[data-preview-match-count]");
    if (counter) {
      counter.textContent = input.value.trim()
        ? count + " match(es)"
        : "";
    }
  });

  document.addEventListener("submit", function (event) {
    var form = event.target.closest("[data-pcap-filter]");
    if (!form) return;
    event.preventDefault();
    var panel = form.closest("[data-pcap-panel]");
    loadPcapPage(cardOf(form), panel, 0);
  });

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-pcap-panel][data-pcap-url]").forEach(function (panel) {
      var scroll = panel.querySelector(".packet-list-scroll");
      if (scroll) scroll.addEventListener("scroll", function () { maybeLoadMore(panel); }, { passive: true });
      panel.addEventListener("pcap:visible", function () { maybeLoadMore(panel); });
      loadPcapPage(null, panel, 0);
    });
  });

  /* Keep the Registry tab visually in sync with registry panel loads. */
  document.addEventListener("htmx:beforeRequest", function (event) {
    var detail = event.detail || {};
    var target = detail.target;
    var request = detail.requestConfig || detail.elt;
    var url = "";
    if (detail.requestConfig && detail.requestConfig.path) {
      url = detail.requestConfig.path;
    } else if (detail.pathInfo && detail.pathInfo.requestPath) {
      url = detail.pathInfo.requestPath;
    }
    if (!target || target.id !== "tab-content" || !url) return;
    if (/^\/registry\/hives\//.test(url) || /\/registry(\?|$)/.test(url)) {
      activateMainTab("tab-registry");
    }
  });

  document.addEventListener("htmx:afterSwap", function (event) {
    var target = event.detail && event.detail.target;
    if (!target || target.id !== "tab-content") return;
    var row = document.getElementById("registry-focus-row");
    if (row && typeof row.scrollIntoView === "function") {
      row.scrollIntoView({ block: "center" });
    }
  });

  /* Clear stale preview content when the selected entry changes. */
  document.addEventListener("htmx:beforeSwap", function (event) {
    var target = event.detail && event.detail.target;
    if (!target) return;
    if (target.id === "tree-detail" || target.id === "detail") {
      target.querySelectorAll("[data-preview-slot]").forEach(function (slot) {
        slot.textContent = "";
      });
    }
  });
})();
