const status = new URLSearchParams(location.search).get("status");
if (status === "failed") {
  document.querySelector("#sign-in-result").textContent = "GitHub sign-in did not complete";
  document.querySelector("#sign-in-guidance").textContent = "Return to your discussion tab to try again.";
}
if ("BroadcastChannel" in window) {
  const channel = new BroadcastChannel("protocoldev-discussions");
  channel.postMessage("session-changed");
  channel.close();
}
