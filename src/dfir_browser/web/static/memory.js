(function () {
  "use strict";

  function setActiveTab(button) {
    var tablist = button.closest('[role="tablist"]');
    if (!tablist) return;
    tablist.querySelectorAll('[data-memory-tab]').forEach(function (item) {
      var active = item === button;
      item.classList.toggle('active', active);
      item.setAttribute('aria-selected', active ? 'true' : 'false');
      item.setAttribute('tabindex', active ? '0' : '-1');
    });
    var panel = document.getElementById('memory-content');
    if (panel) panel.setAttribute('aria-labelledby', button.id);
  }

  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-memory-tab]');
    if (!button) return;
    setActiveTab(button);
  });

  document.addEventListener('keydown', function (event) {
    var button = event.target.closest('[data-memory-tab]');
    if (!button) return;
    if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
    var tabs = Array.from(button.closest('[role="tablist"]').querySelectorAll('[data-memory-tab]'));
    var index = tabs.indexOf(button);
    if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') index = (index - 1 + tabs.length) % tabs.length;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') index = (index + 1) % tabs.length;
    if (event.key === 'Home') index = 0;
    if (event.key === 'End') index = tabs.length - 1;
    event.preventDefault();
    tabs[index].focus();
    tabs[index].click();
  });

  document.addEventListener('htmx:beforeRequest', function (event) {
    var status = document.querySelector('[data-memory-loading]');
    if (status && event.target && event.target.id === 'memory-content') {
      status.hidden = false;
      event.target.setAttribute('aria-busy', 'true');
    }
  });
  document.addEventListener('htmx:afterSwap', function (event) {
    var status = document.querySelector('[data-memory-loading]');
    if (status && event.target && event.target.id === 'memory-content') {
      status.hidden = true;
      event.target.setAttribute('aria-busy', 'false');
      var active = document.querySelector('[data-memory-tab].active');
      if (active) event.target.setAttribute('aria-labelledby', active.id);
    }
  });
})();
