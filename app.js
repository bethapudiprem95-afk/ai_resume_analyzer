document.addEventListener("DOMContentLoaded", () => {
  const picker = document.getElementById("resume-files");
  const list = document.getElementById("file-list");
  if (picker && list) picker.addEventListener("change", () => {
    const files = [...picker.files];
    list.textContent = files.length ? files.map(f => `${f.name} · ${(f.size/1024/1024).toFixed(2)} MB`).join("  |  ") : "No files selected";
  });
  document.querySelectorAll('form[action*="/compare"]').forEach(form => form.addEventListener("submit", e => {
    const checked = form.querySelectorAll('input[type="checkbox"]:checked');
    if (!checked.length) { e.preventDefault(); alert("Select at least one candidate to compare."); }
    if (checked.length > 4) { e.preventDefault(); alert("Select no more than four candidates."); }
  }));
});
