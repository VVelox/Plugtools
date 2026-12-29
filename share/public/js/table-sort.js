// Click-to-sort for every table with th.sortable headers. Each header names its
// column in data-col and how to compare it (text or number) in data-type.
document.querySelectorAll('table').forEach(function (table) {
  var headers = table.querySelectorAll('th.sortable');
  if (!headers.length) return;

  var tbody         = table.querySelector('tbody');
  var sortColumn    = 0;
  var sortAscending = true;

  // data-sort, when present, stands in for cells with mixed content.
  function cellValue(row, column) {
    var cell = row.cells[column];
    if (cell.dataset.sort !== undefined) return cell.dataset.sort;
    return cell.textContent.trim();
  }

  function sortRows(column, type, ascending) {
    var rows = Array.from(tbody.querySelectorAll('tr'));
    rows.sort(function (rowA, rowB) {
      var valueA = cellValue(rowA, column);
      var valueB = cellValue(rowB, column);
      var order  = (type === 'number')
        ? (parseFloat(valueA) || 0) - (parseFloat(valueB) || 0)
        : valueA.localeCompare(valueB);
      return ascending ? order : -order;
    });
    rows.forEach(function (row) { tbody.appendChild(row); });
  }

  headers.forEach(function (header) {
    header.addEventListener('click', function () {
      var column = parseInt(header.dataset.col, 10);
      if (sortColumn === column) {
        sortAscending = !sortAscending;
      } else {
        sortColumn    = column;
        sortAscending = true;
      }
      headers.forEach(function (other) { other.classList.remove('sort-asc', 'sort-desc'); });
      header.classList.add(sortAscending ? 'sort-asc' : 'sort-desc');
      sortRows(column, header.dataset.type, sortAscending);
    });
  });
});
