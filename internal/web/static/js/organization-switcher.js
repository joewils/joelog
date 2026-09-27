document.getElementById("organization-switcher")?.addEventListener("change", (event) => {
  event.currentTarget.form.requestSubmit();
});