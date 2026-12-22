document.addEventListener("DOMContentLoaded", () => {
  const input = document.querySelector("#url");
  if (input) input.addEventListener("keydown", event => {
    if (event.key === "Enter") input.form?.requestSubmit();
  });
});
