const $ = (id) => document.getElementById(id);
const github = "https://github.com/protocoldevorg/protocoldev/discussions";
const params = new URLSearchParams(location.search);
const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });

function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content) node.textContent = content;
  if (className) node.className = className;
  return node;
}

function discussionURL(query) {
  const url = new URL("/discussions/", location.origin);
  for (const [name, value] of Object.entries(query)) {
    if (value) url.searchParams.set(name, value);
  }
  return url.href;
}

async function api(endpoint, { query, body } = {}) {
  const url = new URL("/api/discussions/" + endpoint, location.origin);
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value) url.searchParams.set(key, value);
  }
  const response = await fetch(url, body ? {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  } : {});
  const data = await response.json().catch(() => null);
  if (!response.ok || !data) {
    const error = new Error(data?.error ?? "The discussion service is temporarily unavailable.");
    error.status = response.status;
    throw error;
  }
  return data;
}

async function loadProtocols() {
  try {
    const response = await fetch("/protocols.json");
    return (await response.json()).protocols;
  } catch {
    return [];
  }
}

function metadata(post) {
  return ["@" + (post.author?.login ?? "deleted"), date.format(new Date(post.createdAt)), post.category?.name]
    .filter(Boolean).join(" · ");
}

function showErrorWithLink(target, error, href = github) {
  const link = element("a", "Open on GitHub", "community-link");
  link.href = href;
  link.target = "_blank";
  link.rel = "noreferrer";
  target.replaceChildren(error.message + " ", link);
}

async function initIndex() {
  const form = $("discussion-search");
  const protocol = $("discussion-protocol");
  const search = $("discussion-query");
  const status = $("discussion-list-status");
  const more = $("discussion-load-topics");
  const q = params.get("q") ?? "";
  const activeProtocol = params.get("protocol") ?? "";
  search.value = q;
  const protocols = await loadProtocols();
  for (const entry of protocols) protocol.add(new Option(entry.standard || entry.title, entry.id));
  protocol.value = activeProtocol;
  $("discussion-protocol-field").hidden = protocols.length === 0;
  $("new-topic").href = discussionURL({ new: "1", protocol: activeProtocol });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    location.assign(discussionURL({ q: search.value.trim(), protocol: protocol.value }));
  });
  const standard = protocols.find((entry) => entry.id === activeProtocol)?.standard;
  const query = [standard?.split("/")[0].trim(), q].filter(Boolean).join(" ");
  let cursor;
  async function load(append = false) {
    status.textContent = "Loading discussions…";
    more.disabled = true;
    try {
      const { nodes, pageInfo } = await api("list", { query: { q: query, after: append ? cursor : null } });
      for (const topic of nodes) {
        const row = element("li", "", "discussion-topic");
        const link = element("a");
        link.href = discussionURL({ topic: topic.number });
        const comments = topic.comments.totalCount;
        link.append(element("h2", topic.title), element("p", metadata(topic) + " · " +
          (comments === 1 ? "1 reply" : comments + " replies"), "discussion-meta"));
        row.append(link);
        $("discussion-topics").append(row);
      }
      status.textContent = $("discussion-topics").childElementCount ? "" : "No discussions found.";
      cursor = pageInfo.endCursor;
      more.hidden = !pageInfo.hasNextPage;
    } catch (error) {
      showErrorWithLink(status, error);
    } finally {
      more.disabled = false;
    }
  }
  more.addEventListener("click", () => load(true));
  await load();
}

const postTags = new Set("a b blockquote br code dd del div dl dt em h2 h3 h4 h5 hr i kbd li ol p pre s span strong sub sup ul".split(" "));
const blockedTags = new Set("button embed form iframe img input object script style svg template".split(" "));

function postBody(markup, source) {
  const output = element("div", "", "discussion-body");
  const template = document.createElement("template");
  template.innerHTML = markup;
  function render(nodes, destination) {
    for (const node of nodes) {
      if (node.nodeType === Node.TEXT_NODE) {
        destination.append(node.textContent);
      } else if (node.nodeType === Node.ELEMENT_NODE) {
        const tag = node.localName;
        if (blockedTags.has(tag)) continue;
        const rendered = postTags.has(tag) ? element(tag) : null;
        if (tag === "a" && node.hasAttribute("href")) {
          try {
            const url = new URL(node.getAttribute("href"), source);
            if (url.protocol === "https:" || url.protocol === "http:") {
              rendered.href = url.href;
              rendered.target = "_blank";
              rendered.rel = "noreferrer";
            }
          } catch {
            // Keep the visible link text if a URL is invalid.
          }
        }
        render(node.childNodes, rendered ?? destination);
        if (rendered) destination.append(rendered);
      }
    }
  }
  render(template.content.childNodes, output);
  return output;
}

function commentRow(comment, source) {
  const row = element("li", "", "discussion-comment");
  row.append(element("p", metadata(comment) + (comment.isAnswer ? " · Accepted answer" : ""), "discussion-meta"),
    postBody(comment.bodyHTML, source));
  if (comment.replies?.nodes.length) {
    const replies = element("ol");
    for (const reply of comment.replies.nodes) replies.append(commentRow(reply, source));
    row.append(replies);
    if (comment.replies.totalCount > comment.replies.nodes.length) {
      const link = element("a", "See all replies on GitHub", "community-link");
      link.href = source;
      link.target = "_blank";
      link.rel = "noreferrer";
      row.append(link);
    }
  }
  return row;
}

async function initReader() {
  $("discussion-index").hidden = true;
  $("discussion-reader").hidden = false;
  const status = $("discussion-reader-status");
  const more = $("discussion-load-replies");
  const number = params.get("topic");
  const source = /^\d+$/u.test(number) ? github + "/" + number : github;
  $("discussion-source").href = source;
  let cursor;
  async function load(append = false) {
    more.disabled = true;
    try {
      const topic = await api("topic", { query: { number, after: append ? cursor : null } });
      if (!append) {
        $("discussion-title").textContent = topic.title;
        document.title = topic.title + " · ProtocolDev Discussions";
        $("discussion-metadata").textContent = metadata(topic);
        $("discussion-body").replaceWith(postBody(topic.bodyHTML, source));
        $("discussion-post").hidden = false;
        $("discussion-replies").hidden = false;
        $("reply-heading").textContent = topic.comments.totalCount === 1 ? "1 reply" : topic.comments.totalCount + " replies";
      }
      for (const comment of topic.comments.nodes) $("discussion-comments").append(commentRow(comment, source));
      cursor = topic.comments.pageInfo.endCursor;
      more.hidden = !topic.comments.pageInfo.hasNextPage;
      status.textContent = "";
    } catch (error) {
      showErrorWithLink(status, error, source);
    } finally {
      more.disabled = false;
    }
  }
  more.addEventListener("click", () => load(true));
  await load();
}

async function initComposer() {
  $("discussion-index").hidden = true;
  $("discussion-compose").hidden = false;
  const form = $("discussion-draft");
  const category = $("draft-category");
  const login = $("discussion-login");
  const logout = $("discussion-logout");
  const publish = $("discussion-publish");
  const session = $("discussion-session");
  const status = $("draft-status");
  let publishing = false;
  let signedIn = false;

  async function refreshSession() {
    try {
      const info = await api("session");
      signedIn = Boolean(info.login && info.posting);
      session.textContent = signedIn ? "Signed in as @" + info.login
        : info.posting ? "Sign in with GitHub to publish your draft." : "On-site publishing is temporarily unavailable.";
      login.hidden = !info.posting || signedIn;
      logout.hidden = !signedIn;
      if (category.options.length === 0) {
        for (const option of info.categories) category.add(new Option(option.name, option.slug));
      }
    } catch (error) {
      signedIn = false;
      session.textContent = error.message;
    }
    publish.disabled = !signedIn || publishing;
  }

  window.addEventListener("focus", refreshSession);
  if ("BroadcastChannel" in window) {
    const channel = new BroadcastChannel("protocoldev-discussions");
    channel.addEventListener("message", refreshSession);
  }
  logout.addEventListener("click", async () => {
    try {
      await api("sign-out", { body: {} });
      await refreshSession();
    } catch (error) {
      status.textContent = error.message;
    }
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!signedIn || publishing) return;
    publishing = true;
    publish.disabled = true;
    status.textContent = "Publishing…";
    try {
      const draft = Object.fromEntries(new FormData(form));
      const result = await api("publish", { body: draft });
      location.assign(discussionURL({ topic: result.number }));
    } catch (error) {
      status.textContent = error.message;
      publishing = false;
      await refreshSession();
    }
  });

  const protocolId = params.get("protocol");
  if (protocolId) {
    const target = $("draft-title");
    const protocol = (await loadProtocols()).find((entry) => entry.id === protocolId);
    if (protocol && !target.value) target.value = (protocol.standard || protocol.title) + " ";
  }
  await refreshSession();
}

if (params.has("new")) {
  await initComposer();
} else if (params.has("topic")) {
  await initReader();
} else {
  await initIndex();
}
