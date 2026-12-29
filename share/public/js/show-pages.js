// Behaviour for the user and OIDC client pages. Each part does nothing on a
// page that lacks its elements.

// Copy buttons: put data-copy on the clipboard and show a brief tick.
document.querySelectorAll('.oidc-copy-btn').forEach(function (button) {
  button.addEventListener('click', function () {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(button.getAttribute('data-copy')).then(function () {
      var original = button.innerHTML;
      button.innerHTML = '&#10003;';
      setTimeout(function () { button.innerHTML = original; }, 1200);
    });
  });
});

// Set Password: both fields have to match before the form will submit.
(function () {
  var modal = document.getElementById('modal-password');
  if (!modal) return;

  var newPassword     = document.getElementById('pw-new');
  var confirmPassword = document.getElementById('pw-confirm');

  function validate() {
    var matches = newPassword.value === confirmPassword.value;
    confirmPassword.setCustomValidity(matches ? '' : 'Passwords do not match.');
    confirmPassword.classList.toggle('is-invalid', !matches);
  }

  newPassword.addEventListener('input', validate);
  confirmPassword.addEventListener('input', validate);

  // Start clean each time the modal opens.
  modal.addEventListener('show.bs.modal', function () {
    newPassword.value     = '';
    confirmPassword.value = '';
    validate();
  });
})();

// Add to Groups: clicking anywhere on a row toggles its checkbox, and the
// header checkbox sets them all.
(function () {
  var table = document.getElementById('group-add-table');
  if (!table) return;

  table.querySelector('tbody').addEventListener('click', function (event) {
    // The checkbox already toggles itself; doing it here too would undo that.
    if (event.target.matches('input[type=checkbox]')) return;
    var checkbox = event.target.closest('tr').querySelector('input[type=checkbox]');
    checkbox.checked = !checkbox.checked;
  });

  var selectAll = document.getElementById('group-add-all');
  selectAll.addEventListener('change', function () {
    table.querySelectorAll('input[name=group]').forEach(function (checkbox) {
      checkbox.checked = selectAll.checked;
    });
  });
})();
