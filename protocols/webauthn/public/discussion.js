const discussion = document.querySelector("#discussion");
const link = document.querySelector("#discussion-link");
const frame = document.querySelector("#discussion-frame");
const status = document.querySelector("#discussion-status");
const giscusOrigin = "https://giscus.app";
const workbenchOrigin = "https://webauthn.protocoldev.org";
const sessionKey = "protocoldev-webauthn-giscus";
const page = new URL(window.location.href);
const callbackSession = page.searchParams.get("giscus");

if (page.searchParams.has("giscus")) {
  page.searchParams.delete("giscus");
  window.history.replaceState(null, "", page);
}

if (page.origin === workbenchOrigin) {
  // An empty value records that this tab opened the discussion before an OAuth return.
  let session = window.sessionStorage.getItem(sessionKey);
  if (session !== null && callbackSession && page.hash === "#discussion") {
    session = callbackSession;
    window.sessionStorage.setItem(sessionKey, session);
  }

  function loadDiscussion() {
    const widget = new URL("/en/widget", giscusOrigin);
    widget.search = new URLSearchParams({
      origin: workbenchOrigin + "/#discussion",
      repo: "protocoldevorg/protocoldev",
      repoId: "R_kgDOWJQJmw",
      number: new URL(link.href).pathname.split("/").at(-1),
      theme: "light",
      reactionsEnabled: "1",
      inputPosition: "bottom",
    });
    if (session) widget.searchParams.set("session", session);
    status.textContent = "";
    frame.src = widget.href;
    frame.hidden = false;
  }

  discussion.addEventListener("toggle", () => {
    if (!discussion.open || frame.hasAttribute("src")) return;
    if (session === null) {
      session = "";
      window.sessionStorage.setItem(sessionKey, session);
    }
    loadDiscussion();
  });

  window.addEventListener("message", (event) => {
    if (event.origin !== giscusOrigin || event.source !== frame.contentWindow) return;
    const message = event.data?.giscus;
    if (!message || typeof message !== "object") return;

    if (Number.isFinite(message.resizeHeight) && message.resizeHeight > 0) {
      frame.style.height = Math.min(message.resizeHeight, 2000) + "px";
    }
    const invalidSession = typeof message.error === "string"
      && /Bad credentials|Invalid state value|State has expired/u.test(message.error);
    if (session && (message.signOut === true || invalidSession)) {
      session = "";
      window.sessionStorage.setItem(sessionKey, session);
      loadDiscussion();
    } else if (typeof message.error === "string") {
      status.textContent = "The embedded discussion could not load. Open it on GitHub.";
      frame.hidden = true;
    }
  });

  if (page.hash === "#discussion") discussion.open = true;
}
