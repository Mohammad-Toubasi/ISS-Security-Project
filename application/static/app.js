const filter = document.querySelector("#filter");
filter?.addEventListener("input", () => {
  const rows = [...document.querySelectorAll("tbody tr")];
  for (const row of rows) {
    row.hidden = !row.textContent
      .toLowerCase()
      .includes(filter.value.trim().toLowerCase());
  }
  document.querySelector("#empty").hidden = rows.some((row) => !row.hidden);
});
const tasks = [...document.querySelectorAll(".task input")];
for (const task of tasks) {
  task.addEventListener("change", () => {
    document.querySelector("#count").textContent =
      tasks.filter((t) => t.checked).length + " of " + tasks.length + " done";
  });
}
