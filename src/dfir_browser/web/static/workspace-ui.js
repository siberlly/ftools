/* Small usability helpers for the evidence workspace. */
(function () {
  "use strict";

  document.addEventListener("input", function (event) {
    if (!event.target.matches("[data-evidence-filter]")) return;
    var query = event.target.value.trim().toLocaleLowerCase();
    var rows = document.querySelectorAll("[data-evidence-row]");
    var visible = 0;
    rows.forEach(function (row) {
      var matches = !query || (row.dataset.search || "").toLocaleLowerCase().includes(query);
      row.hidden = !matches;
      if (matches) visible += 1;
    });
    var count = document.getElementById("evidence-filter-count");
    if (count) count.textContent = query ? visible + " of " + rows.length + " evidence shown" : "";
    var empty = document.querySelector("[data-evidence-empty]");
    if (empty) empty.hidden = visible !== 0;
  });
})();
