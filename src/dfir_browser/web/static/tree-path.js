/* Terminal-style completion over the evidence index; never a host shell. */
(function () {
  "use strict";

  function bind(root) {
    if (root.dataset.pathBooted) return;
    var form = root.querySelector("[data-tree-path-form]");
    if (!form) return;
    root.dataset.pathBooted = "1";
    var input = form.querySelector("[data-tree-path-input]");
    var list = form.querySelector("[data-tree-path-options]");
    var status = form.querySelector("[data-tree-path-status]");
    var matches = [], selected = -1, cycleValue = null;
    var controller = null, sequence = 0, releaseTab = false;

    function hide() {
      list.hidden = true;
      input.setAttribute("aria-expanded", "false");
      input.removeAttribute("aria-activedescendant");
    }

    function cancel() {
      sequence += 1;
      if (controller) controller.abort();
      input.removeAttribute("aria-busy");
    }

    function reset() {
      cancel();
      matches = []; selected = -1; cycleValue = null;
      hide();
    }

    function highlight(index) {
      selected = index;
      list.querySelectorAll('[role="option"]').forEach(function (option, i) {
        option.setAttribute("aria-selected", i === index ? "true" : "false");
        if (i === index) {
          input.setAttribute("aria-activedescendant", option.id);
          if (option.offsetTop < list.scrollTop) list.scrollTop = option.offsetTop;
          else if (option.offsetTop + option.offsetHeight > list.scrollTop + list.clientHeight) {
            list.scrollTop = option.offsetTop + option.offsetHeight - list.clientHeight;
          }
        }
      });
    }

    function choose(index) {
      if (!matches[index]) return;
      input.value = matches[index].path;
      input.setSelectionRange(input.value.length, input.value.length);
      cycleValue = input.value;
      highlight(index);
    }

    function request(complete) {
      cancel();
      var current = sequence, value = input.value;
      controller = new AbortController();
      input.setAttribute("aria-busy", "true");
      status.textContent = complete ? "Đang tìm gợi ý…" : "Đang mở đường dẫn…";
      var tree = root.__dfirTree;
      var params = new URLSearchParams({
        path: value, complete: complete ? "true" : "false",
        include_deleted: tree.includeDeleted ? "true" : "false",
        directories_only: tree.directoriesOnly ? "true" : "false"
      });
      return fetch("/evidence/" + tree.evidenceId + "/tree/path?" + params.toString(), {
        credentials: "same-origin", headers: { Accept: "application/json" }, signal: controller.signal
      }).then(function (response) {
        return response.json().then(function (data) {
          if (current !== sequence || !root.isConnected || value !== input.value) return null;
          input.removeAttribute("aria-busy");
          if (!response.ok || !data.ok) {
            throw new Error((data.error && data.error.message) || "Không tìm thấy đường dẫn trong chỉ mục.");
          }
          return data;
        });
      }).catch(function (error) {
        if (error.name !== "AbortError" && current === sequence && root.isConnected) {
          hide();
          input.removeAttribute("aria-busy");
          status.textContent = "Không mở được đường dẫn: " + error.message;
        }
        return null;
      });
    }

    function navigate() {
      var picked = matches[selected];
      if (picked && picked.path !== input.value) picked = null;
      hide();
      return request(false).then(function (data) {
        if (!data) return;
        var tree = root.__dfirTree;
        tree.filterText = "";
        if (tree.filterInput) tree.filterInput.value = "";
        tree.applyFilter();
        var pane = root.querySelector("#tree-pane");
        var toggle = root.querySelector('[data-tree-action="toggle-sidebar"]');
        if (pane && pane.classList.contains("tree-pane-hidden")) tree.toggleSidebar(toggle);
        input.value = data.path;
        status.textContent = "Đang hiển thị " + data.path;
        var entryId = picked && picked.path === data.path ? picked.entry_id : data.entry_id;
        reset();
        if (entryId === 0) return tree.goToRoot();
        return tree.revealEntry(entryId).then(function () {
          if (data.type === "directory") return tree.openNode(entryId);
        });
      });
    }

    function render(data) {
      matches = data.suggestions || [];
      selected = -1;
      cycleValue = input.value;
      list.textContent = "";
      matches.forEach(function (match, index) {
        var option = document.createElement("button");
        option.type = "button";
        option.id = list.id + "-" + index;
        option.setAttribute("role", "option");
        option.setAttribute("aria-selected", "false");
        option.tabIndex = -1;
        option.textContent = (match.type === "directory" ? "▸ " : "  ") + match.path;
        option.addEventListener("click", function () { choose(index); navigate(); });
        list.appendChild(option);
      });
      if (!matches.length) {
        hide();
        status.textContent = "Không có mục khớp trong chỉ mục và bộ lọc hiện tại.";
        return;
      }
      if (matches.length === 1 && !data.has_more) {
        choose(0);
        hide();
        matches = [];
        status.textContent = "Đã hoàn thành. Enter để mở; Tab tiếp để xem mục con.";
        return;
      }
      if (!data.has_more) {
        var common = matches[0].path;
        matches.slice(1).forEach(function (match) {
          while (common && !match.path.startsWith(common)) common = common.slice(0, -1);
        });
        if (common.length > data.path.length) {
          input.value = common;
          input.setSelectionRange(common.length, common.length);
          cycleValue = common;
        }
      }
      list.hidden = false;
      input.setAttribute("aria-expanded", "true");
      status.textContent = matches.length + " gợi ý" + (data.has_more ? " đầu tiên; nhập thêm để thu hẹp." : ". Tab hoặc ↑ ↓ để chọn; Enter mở.");
    }

    input.addEventListener("input", function () { reset(); releaseTab = false; status.textContent = ""; });
    input.addEventListener("keydown", function (event) {
      if (event.isComposing) return;
      if (event.key === "Escape") {
        var wasOpen = !list.hidden || input.hasAttribute("aria-busy");
        reset(); releaseTab = true; status.textContent = "";
        if (wasOpen) event.preventDefault();
      } else if (event.key === "Tab" && !event.shiftKey && !event.ctrlKey && !event.altKey && !event.metaKey) {
        if (releaseTab) { releaseTab = false; return; }
        if (input.selectionStart !== input.value.length || input.selectionEnd !== input.value.length) return;
        event.preventDefault();
        if (matches.length && cycleValue === input.value) choose((selected + 1) % matches.length);
        else request(true).then(function (data) { if (data) render(data); });
      } else if ((event.key === "ArrowDown" || event.key === "ArrowUp") && !list.hidden && matches.length) {
        event.preventDefault();
        choose((selected + (event.key === "ArrowDown" ? 1 : -1) + matches.length) % matches.length);
      }
    });
    form.addEventListener("submit", function (event) { event.preventDefault(); navigate(); });
    input.addEventListener("blur", function () { cancel(); });
    document.addEventListener("click", function (event) { if (!form.contains(event.target)) hide(); });
  }

  function boot() { document.querySelectorAll(".tree-explorer").forEach(bind); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
  document.addEventListener("htmx:afterSwap", boot);
})();
