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

const relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
function relativeTime(iso) {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "";
  const minutes = Math.round((then - Date.now()) / 60_000);
  if (minutes > -60) return relative.format(minutes, "minute");
  const hours = Math.round(minutes / 60);
  if (hours > -24) return relative.format(hours, "hour");
  const days = Math.round(hours / 24);
  if (days > -7) return relative.format(days, "day");
  return date.format(then);
}

function avatar(author, size) {
  const image = element("img", "", "thread-avatar");
  image.src = author?.avatarUrl
    ? author.avatarUrl + (author.avatarUrl.includes("?") ? "&" : "?") + "s=" + size
    : "https://avatars.githubusercontent.com/u/0?v=4&s=" + size;
  image.alt = "";
  image.width = size;
  image.height = size;
  image.loading = "lazy";
  image.referrerPolicy = "no-referrer";
  return image;
}

function byline(post, extraClass = "") {
  const row = element("p", "", "thread-byline" + (extraClass ? " " + extraClass : ""));
  const login = post.author?.login ?? "deleted";
  const name = element("a", login, "thread-author");
  name.href = "https://github.com/" + encodeURIComponent(login);
  name.target = "_blank";
  name.rel = "noreferrer";
  const time = element("time", relativeTime(post.createdAt), "thread-time");
  time.dateTime = post.createdAt;
  time.title = new Date(post.createdAt).toLocaleString();
  row.append(name, time);
  return row;
}

function heartButton(post, onReact) {
  const button = element("button", "", "thread-heart");
  button.type = "button";
  button.dataset.subject = post.id ?? "";
  button.innerHTML = '<span aria-hidden="true">♥</span>';
  const count = element("span", String(post.reactions?.totalCount ?? 0), "thread-heart-count");
  button.append(count);
  button.setAttribute("aria-label", "React to this post");
  button.disabled = !post.id;
  if (onReact) button.addEventListener("click", () => onReact(button, post));
  return button;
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

function commentRow(comment, source, react, replyTo) {
  const row = element("li", "", "discussion-comment");
  const card = element("div", "", "thread-card");
  if (comment.isAnswer) card.classList.add("is-answer");

  const head = element("div", "", "thread-head");
  head.append(avatar(comment.author, 28), byline(comment));
  card.append(head, postBody(comment.bodyHTML, source));

  const actions = element("div", "", "thread-actions");
  if (react) actions.append(heartButton(comment, react));
  if (replyTo && comment.author?.login) {
    const reply = element("button", "Reply", "thread-reply");
    reply.type = "button";
    reply.addEventListener("click", () => replyTo(comment.author.login));
    actions.append(reply);
  }
  if (actions.childElementCount) card.append(actions);

  row.append(card);
  if (comment.replies?.nodes.length) {
    const replies = element("ol", "", "thread-replies");
    for (const reply of comment.replies.nodes) replies.append(commentRow(reply, source, react, replyTo));
    row.append(replies);
    if (comment.replies.totalCount > comment.replies.nodes.length) {
      const link = element("a", "See all replies on GitHub", "community-link thread-more");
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
  const reacting = new Set();

  async function react(button, post) {
    if (!signedIn) {
      replyStatus.textContent = "Sign in with GitHub to react.";
      replyText.focus();
      return;
    }
    if (reacting.has(post.id)) return;
    reacting.add(post.id);
    const remove = button.classList.toggle("is-reacted");
    const counter = button.querySelector(".thread-heart-count");
    counter.textContent = String(Math.max(0, Number(counter.textContent || 0) + (remove ? -1 : 1)));
    try {
      await api("react", { body: { subjectId: post.id, content: "HEART", remove, number: Number(number) } });
    } catch (error) {
      button.classList.toggle("is-reacted");
      counter.textContent = String(Math.max(0, Number(counter.textContent || 0) + (remove ? 1 : -1)));
      replyStatus.textContent = error.message;
    } finally {
      reacting.delete(post.id);
    }
  }

  function replyTo(login) {
    if (!replyText.value.includes("@" + login)) {
      replyText.value = "@" + login + " " + replyText.value;
    }
    replyText.focus();
    replyText.setSelectionRange(replyText.value.length, replyText.value.length);
  }

  async function load(append = false) {
    more.disabled = true;
    try {
      const topic = await api("topic", { query: { number, after: append ? cursor : null } });
      if (!append) {
        $("discussion-title").textContent = topic.title;
        document.title = topic.title + " · ProtocolDev Discussions";
        const meta = $("discussion-metadata");
        meta.replaceChildren(avatar(topic.author, 36), byline(topic, "thread-byline-op"), heartButton(topic, react));
        if (topic.category?.name) meta.append(element("span", topic.category.name, "thread-category"));
        $("discussion-body").replaceChildren(postBody(topic.bodyHTML, source));
        $("discussion-comments").replaceChildren();
        $("discussion-post").hidden = false;
        $("discussion-replies").hidden = false;
        $("reply-heading").textContent = topic.comments.totalCount === 1 ? "1 reply" : topic.comments.totalCount + " replies";
      }
      for (const comment of topic.comments.nodes) {
        $("discussion-comments").append(commentRow(comment, source, react, replyTo));
      }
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

  // Reply form
  const replyForm = $("reply-draft");
  const replyText = $("reply-body");
  const replyStatus = $("reply-status");
  const replyPublish = $("reply-publish");
  const replySession = $("reply-session");
  const replyLogin = $("reply-login");
  const replyLogout = $("reply-logout");
  let replying = false;
  let signedIn = false;

  async function refreshReplySession() {
    try {
      const info = await api("session");
      signedIn = Boolean(info.login && info.posting);
      replySession.textContent = signedIn ? "Replying as @" + info.login
        : info.posting ? "Sign in with GitHub to reply." : "On-site replies are temporarily unavailable.";
      replyLogin.hidden = !info.posting || signedIn;
      replyLogout.hidden = !signedIn;
    } catch (error) {
      signedIn = false;
      replySession.textContent = error.message;
    }
    replyPublish.disabled = !signedIn || replying;
  }

  window.addEventListener("focus", refreshReplySession);
  if ("BroadcastChannel" in window) {
    const channel = new BroadcastChannel("protocoldev-discussions");
    channel.addEventListener("message", refreshReplySession);
  }
  replyLogout.addEventListener("click", async () => {
    try {
      await api("sign-out", { body: {} });
      await refreshReplySession();
    } catch (error) {
      replyStatus.textContent = error.message;
    }
  });
  replyForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!signedIn || replying || !/^\d+$/u.test(number ?? "")) return;
    replying = true;
    replyPublish.disabled = true;
    replyStatus.textContent = "Posting reply…";
    try {
      await api("reply", { body: { number: Number(number), body: replyText.value } });
      replyText.value = "";
      cursor = undefined;
      await load();
      replyStatus.textContent = "";
    } catch (error) {
      replyStatus.textContent = error.message;
    } finally {
      replying = false;
      await refreshReplySession();
    }
  });

  void refreshReplySession();
}

function initComposer() {
  const dialog = $("discussion-compose");
  const form = $("discussion-draft");
  const category = $("draft-category");
  const protocolSelect = $("draft-protocol");
  const login = $("discussion-login");
  const logout = $("discussion-logout");
  const publish = $("discussion-publish");
  const session = $("discussion-session");
  const status = $("draft-status");
  const title = $("draft-title");
  let publishing = false;
  let signedIn = false;
  let protocolsCache = [];

  async function refreshSession() {
    try {
      const info = await api("session");
      signedIn = Boolean(info.login && info.posting);
      session.textContent = signedIn ? "Signed in as @" + info.login
        : info.posting ? "Sign in with GitHub to publish." : "On-site publishing is temporarily unavailable.";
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

  async function loadProtocolPicker() {
    if (protocolsCache.length) return;
    protocolsCache = await loadProtocols();
    for (const entry of protocolsCache) {
      protocolSelect.add(new Option(entry.standard || entry.title, entry.id));
    }
  }

  function chosenStandard() {
    const entry = protocolsCache.find((item) => item.id === protocolSelect.value);
    return entry ? (entry.standard || entry.title) : "";
  }

  async function openCompose(protocolId) {
    await loadProtocolPicker();
    protocolSelect.value = protocolId
      && [...protocolSelect.options].some((option) => option.value === protocolId) ? protocolId : "";
    status.textContent = "";
    await refreshSession();
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
    title.focus();
  }

  const openButton = $("new-topic");
  if (openButton) {
    openButton.addEventListener("click", (event) => {
      event.preventDefault();
      void openCompose(params.get("protocol") ?? "");
    });
  }
  $("compose-close").addEventListener("click", () => dialog.close());
  $("compose-cancel").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  dialog.addEventListener("close", () => {
    status.textContent = "";
    publishing = false;
    publish.disabled = !signedIn;
  });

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
      let text = draft.body;
      const standard = chosenStandard();
      if (standard && !text.toLowerCase().includes(standard.toLowerCase())) {
        text = "**Protocol:** " + standard + "\n\n" + text;
      }
      const result = await api("publish", { body: { title: draft.title, body: text, category: draft.category } });
      dialog.close();
      location.assign(discussionURL({ topic: result.number }));
    } catch (error) {
      status.textContent = error.message;
      publishing = false;
      await refreshSession();
    }
  });

  void refreshSession();
  return openCompose;
}

if (params.has("topic")) {
  await initReader();
} else {
  const openCompose = initComposer();
  await initIndex();
  if (params.has("new")) void openCompose(params.get("protocol") ?? "");
}
