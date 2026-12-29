// Bootstrap leaves tooltips off until each one is created. Load this after it.
document.querySelectorAll('[data-bs-toggle="tooltip"]').forEach(function (element) {
  new bootstrap.Tooltip(element);
});
