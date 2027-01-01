/* Keep the selected analysis tool when the evidence page is reloaded. */
(function () {
  "use strict";
  var views = ["tree", "search", "timeline", "entries", "deleted", "registry",
    "event-logs", "shellbags", "browser"];

  document.addEventListener("change", function (event) {
    if (!event.target.matches("[data-analysis-tool-select]")) return;
    var view = event.target.value;
    if (views.indexOf(view) === -1) return;
    var tab = document.getElementById("tab-" + view);
    if (tab) tab.click();
  });

  document.addEventListener("click", function (event) {
    if (!document.body.classList.contains("analysis-workspace-page")) return;
    var integrityLink = event.target.closest('.aw-header-link[href="#integrity-heading"]');
    if (integrityLink) {
      var target = document.getElementById("integrity-heading");
      var section = target && target.closest("details");
      if (section) section.open = true;
      return;
    }
    var tab = event.target.closest('[data-tab-target][aria-controls="tab-content"]');
    if (!tab) return;
    var view = tab.id.replace(/^tab-/, "");
    if (views.indexOf(view) === -1) return;
    var picker = document.querySelector("[data-analysis-tool-select]");
    if (picker) picker.value = view;
    var url = new URL(window.location.href);
    if (view === "tree") url.searchParams.delete("view");
    else url.searchParams.set("view", view);
    window.history.replaceState({}, "", url.toString());
    var heading = document.querySelector("[data-analysis-view-title]");
    if (heading) heading.textContent = tab.dataset.viewTitle || tab.textContent.trim();
  });
})();
