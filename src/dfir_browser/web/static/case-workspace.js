(function () {
  "use strict";

  var fileSearch = document.getElementById("case-file-search");
  if (fileSearch) {
    var fileType = document.getElementById("case-file-type");
    var clearFiles = document.getElementById("case-file-clear");
    var fileCount = document.getElementById("case-file-result-count");
    var noFiles = document.getElementById("case-file-no-results");
    function normalizeFileText(value) {
      return String(value || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/đ/g, "d");
    }
    var fileRows = Array.from(document.querySelectorAll("#case-file-rows [data-case-file-name]")).map(function (row) {
      var name = row.dataset.caseFileName.toLowerCase();
      var type = "other";
      if (/\.evtx$/.test(name)) type = "evtx";
      else if (/\.pcap(ng)?$/.test(name)) type = "pcap";
      else if (/\.(zip|gz|tgz|bz2|xz|7z|rar|tar)$/.test(name)) type = "archive";
      else if (/\.(log|txt|csv|json|jsonl|ndjson|out|xml|yaml|yml)$/.test(name) || name.indexOf(".log.") !== -1) type = "log";
      return { node: row, type: type, search: normalizeFileText(row.dataset.caseFileName + " " + row.dataset.caseFileSha256) };
    });
    function filterFiles() {
      var words = normalizeFileText(fileSearch.value).trim().split(/\s+/).filter(Boolean);
      var visible = 0;
      fileRows.forEach(function (row) {
        var matches = (!fileType.value || fileType.value === row.type) && words.every(function (word) { return row.search.indexOf(word) !== -1; });
        row.node.hidden = !matches;
        if (matches) visible++;
      });
      fileCount.textContent = "Hiển thị " + visible + " / " + fileRows.length + " tệp";
      noFiles.hidden = visible !== 0;
      clearFiles.disabled = !fileSearch.value && !fileType.value;
    }
    fileSearch.addEventListener("input", filterFiles);
    document.getElementById("case-file-search-button").addEventListener("click", filterFiles);
    fileSearch.addEventListener("keydown", function (event) {
      if (event.key === "Enter") { event.preventDefault(); filterFiles(); }
    });
    fileType.addEventListener("change", filterFiles);
    clearFiles.addEventListener("click", function () { fileSearch.value = ""; fileType.value = ""; filterFiles(); fileSearch.focus(); });
    window.addEventListener("pageshow", filterFiles);
    filterFiles();
  }

  var caseNavigation = document.querySelector(".cw-case-navigation");
  if (caseNavigation && window.matchMedia("(max-width: 700px)").matches) {
    caseNavigation.open = false;
  }

  document.addEventListener("click", function (event) {
    var opener = event.target.closest("[data-dialog-open]");
    if (opener) {
      var dialog = document.getElementById(opener.getAttribute("data-dialog-open"));
      if (!dialog) return;
      var choice = opener.getAttribute("data-import-choice") || "evidence";
      if (dialog.id === "add-evidence-dialog") {
        dialog.querySelectorAll("[data-import-option]").forEach(function (option) {
          option.open = option.getAttribute("data-import-option") === choice;
        });
      }
      if (typeof dialog.showModal === "function") dialog.showModal();
      else dialog.setAttribute("open", "");
      return;
    }
    var closer = event.target.closest("[data-dialog-close]");
    if (closer) {
      var parent = closer.closest("dialog");
      if (parent && typeof parent.close === "function") parent.close();
      else if (parent) parent.removeAttribute("open");
    }
  });

  document.addEventListener("toggle", function (event) {
    var option = event.target;
    if (!option.matches || !option.matches("[data-import-option]") || !option.open) return;
    option.parentElement.querySelectorAll("[data-import-option]").forEach(function (other) {
      if (other !== option) other.open = false;
    });
  }, true);

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!form.matches("[data-busy-form]") || event.defaultPrevented) return;
    if (form.dataset.submitting) { event.preventDefault(); return; }
    form.dataset.submitting = "true";
    var submit = form.querySelector('button[type="submit"]');
    if (submit) {
      submit.dataset.idleText = submit.textContent;
      submit.textContent = "Đang xử lý…";
      submit.setAttribute("aria-busy", "true");
      submit.disabled = true;
    }
  });
  window.addEventListener("pageshow", function () {
    document.querySelectorAll("form[data-busy-form]").forEach(function (form) {
      delete form.dataset.submitting;
      var submit = form.querySelector('button[type="submit"]');
      if (submit && submit.dataset.idleText) {
        submit.textContent = submit.dataset.idleText;
        submit.removeAttribute("aria-busy");
        submit.disabled = false;
      }
    });
  });
})();
