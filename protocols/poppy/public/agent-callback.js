(() => {
  const params = new URLSearchParams(window.location.search);
  const data = {
    type: "poppy-oauth-callback",
    code: params.get("code"),
    state: params.get("state"),
    iss: params.get("iss"),
    error: params.get("error"),
    error_description: params.get("error_description"),
  };
  // Authorization codes and state should not remain in the popup URL/history.
  window.history.replaceState(null, "", window.location.pathname);
  const status = document.getElementById("status");

  if (!window.opener) {
    if (status) status.textContent = "The sign-in window is no longer connected. Close it and restart sign-in from Poppy Lab.";
    return;
  }

  let openerOrigin = window.location.origin;
  try {
    openerOrigin = window.opener.location.origin;
  } catch {
    // Keep the callback origin if the opener is cross-origin.
  }
  window.opener.postMessage(data, openerOrigin);
  if (status) status.textContent = "Authorization response returned. This window will close.";
  window.setTimeout(() => window.close(), 1000);
})();
