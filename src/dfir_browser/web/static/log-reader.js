(function () {
  "use strict";
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function mount(root, options) {
    if (!Number.isSafeInteger(Number(options.line)) || Number(options.line) < 1) options.line = 1;
    root.replaceChildren();
    root.classList.add("log-reader");
    var heading = el("div", "log-reader-heading");
    heading.append(el("strong", "", "Đọc chứng cứ · Log / văn bản"));
    var expand = el("button", "tree-btn", "Mở rộng");
    expand.type = "button";
    expand.onclick = function () {
      var expanded = root.classList.toggle("log-reader-expanded");
      expand.textContent = expanded ? "Thu gọn" : "Mở rộng";
      expand.setAttribute("aria-pressed", String(expanded));
    };
    heading.append(expand);
    var form = el("form", "log-reader-toolbar");
    var search = el("input");
    search.type = "search"; search.placeholder = "Tìm IP, đường dẫn, từ khóa trong log…";
    search.setAttribute("aria-label", "Tìm trong toàn bộ log"); search.maxLength = 300;
    search.value = options.query || "";
    var submit = el("button", "tree-btn", "Tìm trong log"); submit.type = "submit";
    var line = el("input"); line.type = "number"; line.min = "1";
    line.value = String(options.line || 1); line.setAttribute("aria-label", "Số dòng cần đến");
    var jump = el("button", "tree-btn", "Đến dòng"); jump.type = "button";
    form.append(search, submit, line, jump);
    var status = el("p", "log-reader-status small-note"); status.setAttribute("role", "status");
    var viewport = el("div", "log-reader-viewport"); viewport.tabIndex = 0;
    viewport.setAttribute("aria-label", "Nội dung chứng cứ, có số dòng");
    var table = el("table", "log-reader-table"); var tbody = el("tbody"); table.append(tbody); viewport.append(table);
    var foot = el("div", "log-reader-footer");
    var prev = el("button", "tree-btn", "← Trước"); prev.type = "button";
    var next = el("button", "tree-btn", "Tiếp →"); next.type = "button";
    var wrap = el("button", "tree-btn", "Ngắt dòng"); wrap.type = "button";
    wrap.onclick = function () { viewport.classList.toggle("log-reader-wrap"); wrap.setAttribute("aria-pressed", String(viewport.classList.contains("log-reader-wrap"))); };
    foot.append(prev, next, wrap);
    var source = el("p", "small-note muted log-reader-source", "Nguồn chỉ đọc · số dòng theo file gốc");
    root.append(heading, form, status, viewport, foot, source);
    var history = [], current = 1, nextLine = 1, requestId = 0, activeQuery = search.value;
    function renderText(cell, text) {
      if (!activeQuery) { cell.textContent = text; return; }
      var lower = text.toLocaleLowerCase(), needle = activeQuery.toLocaleLowerCase(), at = 0, found;
      while ((found = lower.indexOf(needle, at)) !== -1) {
        cell.append(document.createTextNode(text.slice(at, found)), el("mark", "", text.slice(found, found + needle.length)));
        at = found + needle.length;
      }
      cell.append(document.createTextNode(text.slice(at)));
    }
    async function load(start) {
      var id = ++requestId;
      status.textContent = "Đang đọc chứng cứ…"; prev.disabled = true; next.disabled = true;
      try {
        var url = new URL(options.url, location.origin);
        if (url.origin !== location.origin) throw new Error("Nguồn chứng cứ không hợp lệ");
        url.searchParams.set("start_line", String(start)); url.searchParams.set("limit", "200");
        url.searchParams.set("query", activeQuery);
        var response = await fetch(url, { headers: { Accept: "application/json" }, cache: "no-store" });
        var data = await response.json();
        if (id !== requestId || !root.isConnected) return;
        if (!response.ok || data.ok === false) throw new Error((data.error || {}).message || "Không đọc được file");
        current = start; nextLine = Math.max(start, data.next_line); tbody.replaceChildren();
        (data.rows || []).forEach(function (row) {
          var tr = el("tr"); tr.dataset.line = row.line;
          if (Number(row.line) === Number(options.line)) tr.className = "log-reader-cited";
          var number = el("td", "log-reader-number", String(row.line));
          var content = el("td", "log-reader-content"); renderText(content, row.text);
          if (row.truncated) content.append(el("span", "muted", " … [dòng dài đã rút gọn]"));
          tr.append(number, content); tbody.append(tr);
        });
        var count = (data.rows || []).length;
        status.textContent = count + (activeQuery ? " dòng khớp" : " dòng") + " · đã đọc đến dòng " + data.scanned_through_line +
          (data.eof ? " · hết file" : "") + (data.scan_limited ? " · còn dữ liệu, bấm Tiếp để tìm tiếp" : "");
        source.textContent = (data.title || "Chứng cứ") + " · " + data.size.toLocaleString() + " byte · " + data.encoding +
          (data.sha256 ? " · SHA-256: " + data.sha256 : "") + " · chỉ đọc";
        prev.disabled = history.length === 0; next.disabled = !data.has_more;
        viewport.scrollTop = 0;
        var cited = tbody.querySelector(".log-reader-cited");
        if (cited) viewport.scrollTop = Math.max(0, cited.offsetTop - tbody.offsetTop - 70);
      } catch (err) {
        if (id !== requestId) return;
        tbody.replaceChildren(); status.textContent = "Không mở được dạng log: " + err.message;
        prev.disabled = history.length === 0; next.disabled = true;
      }
    }
    form.onsubmit = function (event) { event.preventDefault(); activeQuery = search.value.trim(); history = []; load(1); };
    jump.onclick = function () {
      var target = Number(line.value);
      if (!Number.isSafeInteger(target) || target < 1) { line.reportValidity(); return; }
      activeQuery = ""; search.value = ""; options.line = target; history = []; load(Math.max(1, target - 15));
    };
    line.onkeydown = function (event) { if (event.key === "Enter") { event.preventDefault(); jump.click(); } };
    next.onclick = function () { history.push(current); load(nextLine); };
    prev.onclick = function () { if (history.length) load(history.pop()); };
    load(Math.max(1, Number(options.line || 1) - 15));
  }
  window.DfirLogReader = { mount: mount };
  document.addEventListener("keydown", function (event) {
    var expanded = document.querySelectorAll(".log-reader-expanded");
    if (event.key !== "Escape" || !expanded.length) return;
    event.preventDefault(); event.stopImmediatePropagation();
    expanded.forEach(function (root) {
      root.classList.remove("log-reader-expanded");
      var button = root.querySelector(".log-reader-heading button");
      button.textContent = "Mở rộng"; button.setAttribute("aria-pressed", "false");
    });
  }, true);
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-log-reader-url]").forEach(function (root) {
      mount(root, { url: root.dataset.logReaderUrl, line: Number(new URLSearchParams(location.search).get("line") || 1) });
    });
  });
})();
