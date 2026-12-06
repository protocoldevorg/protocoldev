(() => {
  const button = document.getElementById("copy-code");
  if (!button) return;

  button.addEventListener("click", async () => {
    const code = document.getElementById("join-code")?.textContent ?? "";
    const status = document.getElementById("copy-status");
    try {
      await navigator.clipboard.writeText(code);
      if (status) status.textContent = "Copied to clipboard";
    } catch {
      if (status) status.textContent = "Select and copy the code above";
    }
  });
})();
