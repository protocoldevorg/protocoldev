const $ = (id) => document.getElementById(id);
const github = "https://github.com/protocoldevorg/protocoldev/discussions";
const params = new URLSearchParams(location.search);
const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });
const reacting = new Set();
let signedIn = false;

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

const REACTIONS = [["THUMBS_UP", "👍"], ["THUMBS_DOWN", "👎"], ["LAUGH", "😄"], ["HOORAY", "🎉"],
  ["CONFUSED", "😕"], ["HEART", "❤️"], ["ROCKET", "🚀"], ["EYES", "👀"]];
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

function reactionBar(post, react, requireSignIn) {
  const bar = element("span", "", "thread-reactions");
  if (!post.id) return bar;
  const active = new Set();
  const counts = post.reactions?.counts ?? {};

  function chip(content, emoji) {
    const chip = element("button", "", "thread-chip");
    chip.type = "button";
    chip.dataset.content = content;
    chip.append(element("span", emoji, "thread-chip-emoji"), element("span", String(counts[content] ?? 0), "thread-chip-count"));
    chip.setAttribute("aria-label", "React " + emoji);
    chip.hidden = (counts[content] ?? 0) === 0;
    chip.addEventListener("click", () => toggle(content));
    return chip;
  }

  const add = element("button", "", "thread-react-add");
  add.type = "button";
  add.innerHTML = '<span aria-hidden="true">☺</span><span aria-hidden="true" class="thread-react-plus">+</span>';
  add.setAttribute("aria-label", "Add reaction");
  add.setAttribute("aria-expanded", "false");

  const pop = element("span", "", "thread-react-pop");
  pop.hidden = true;
  const options = new Map();
  for (const [content, emoji] of REACTIONS) {
    const option = element("button", "", "thread-react-option");
    option.type = "button";
    option.dataset.content = content;
    option.append(element("span", emoji, "thread-react-emoji"), element("span", String(counts[content] ?? 0), "thread-react-count"));
    option.title = content.charAt(0) + content.slice(1).toLowerCase().replace(/_/g, " ");
    option.addEventListener("click", () => { close(); toggle(content); });
    options.set(content, option);
    pop.append(option);
  }

  function close() {
    pop.hidden = true;
    add.setAttribute("aria-expanded", "false");
    document.removeEventListener("click", onOutside, true);
  }
  function onOutside(event) {
    if (!bar.contains(event.target)) close();
  }
  add.addEventListener("click", (event) => {
    event.stopPropagation();
    const open = pop.hidden;
    if (open) {
      pop.hidden = false;
      add.setAttribute("aria-expanded", "true");
      document.addEventListener("click", onOutside, true);
    } else close();
  });

  function paint(content) {
    const on = active.has(content);
    const chip = [...bar.querySelectorAll(".thread-chip")].find((c) => c.dataset.content === content);
    if (chip) chip.classList.toggle("is-on", on);
    const option = options.get(content);
    if (option) option.classList.toggle("is-on", on);
  }
  function setCount(content, delta) {
    counts[content] = Math.max(0, (counts[content] ?? 0) + delta);
    const chip = [...bar.querySelectorAll(".thread-chip")].find((c) => c.dataset.content === content);
    if (chip) {
      chip.querySelector(".thread-chip-count").textContent = String(counts[content]);
      chip.hidden = counts[content] === 0;
    }
    const option = options.get(content);
    if (option) option.querySelector(".thread-react-count").textContent = String(counts[content]);
  }

  async function toggle(content) {
    if (reacting.has(post.id + ":" + content)) return;
    if (!signedIn) {
      requireSignIn?.();
      return;
    }
    reacting.add(post.id + ":" + content);
    const remove = active.has(content);
    active[remove ? "delete" : "add"](content);
    setCount(content, remove ? -1 : 1);
    paint(content);
    try {
      await react(post, content, remove);
    } catch (error) {
      active[remove ? "add" : "delete"](content);
      setCount(content, remove ? 1 : -1);
      paint(content);
      requireSignIn?.(error.message);
    } finally {
      reacting.delete(post.id + ":" + content);
    }
  }

  const chips = element("span", "", "thread-chips");
  for (const [content, emoji] of REACTIONS) chips.append(chip(content, emoji));
  bar.append(chips, add, pop);
  return bar;
}

function feedReactionChips(topic) {
  const counts = topic?.reactions?.counts ?? {};
  const active = REACTIONS.filter(([content]) => (counts[content] ?? 0) > 0);
  if (!active.length) return null;
  const wrap = element("span", "", "feed-reactions");
  for (const [content, emoji] of active) {
    const chip = element("span", "", "feed-reaction");
    chip.append(element("span", emoji, "feed-reaction-emoji"), element("span", String(counts[content]), "feed-reaction-count"));
    chip.title = emoji + " " + counts[content];
    wrap.append(chip);
  }
  return wrap;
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
  const status = $("discussion-list-status");
  const sentinel = $("discussion-load-sentinel");
  const feed = $("discussion-topics");
  const newTopicBtn = $("new-topic");
  if (!feed) return;

  const q = params.get("q") ?? "";
  const activeProtocol = params.get("protocol") ?? "";
  const protocols = await loadProtocols();
  if (newTopicBtn) newTopicBtn.href = discussionURL({ new: "1", protocol: activeProtocol });
  const standard = protocols.find((entry) => entry.id === activeProtocol)?.standard;
  const query = [standard?.split("/")[0].trim(), q].filter(Boolean).join(" ");
  let cursor;
  let loading = false;
  let hasMore = true;

  async function load(append = false) {
    if (loading || (!append && !hasMore)) return;
    loading = true;
    if (!append) status.textContent = "Loading discussions\u2026";
    try {
      const { nodes, pageInfo } = await api("list", { query: { q: query, after: append ? cursor : null } });
      for (const topic of nodes) {
        const item = element("li", "", "discussion-feed-item");
        const link = element("a");
        link.href = discussionURL({ topic: topic.number });
        const comments = topic.comments.totalCount;
        const metaParts = [];
        metaParts.push(element("span", "@" + (topic.author?.login ?? "deleted"), "feed-author"));
        metaParts.push(element("span", date.format(new Date(topic.createdAt))));
        if (topic.category?.name) metaParts.push(element("span", topic.category.name, "discussion-feed-category"));
        metaParts.push(element("span", comments === 1 ? "1 reply" : comments + " replies", "discussion-feed-replies"));
        const meta = element("p", "", "discussion-feed-meta");
        meta.append(...metaParts);
        link.append(element("h2", topic.title, "discussion-feed-title"), meta);
        const chips = feedReactionChips(topic);
        if (chips) link.append(chips);
        item.append(link);
        feed.append(item);
      }
      status.textContent = feed.childElementCount ? "" : "No discussions found.";
      cursor = pageInfo.endCursor;
      hasMore = pageInfo.hasNextPage;
      if (sentinel) sentinel.hidden = !hasMore;
    } catch (error) {
      showErrorWithLink(status, error);
    } finally {
      loading = false;
    }
  }

  if (sentinel) {
    const observer = new IntersectionObserver((entries) => {
      if (entries[0]?.isIntersecting && hasMore && !loading) {
        load(true);
      }
    }, { rootMargin: "200px" });
    observer.observe(sentinel);
  }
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

function commentRow(comment, source, react, replyTo, requireSignIn) {
  const row = element("li", "", "discussion-comment");
  if (comment.isAnswer) row.classList.add("is-answer");

  const row1 = element("div", "", "thread-row");
  row1.append(avatar(comment.author, 24), byline(comment));
  if (comment.isAnswer) row1.append(element("span", "✓ Answer", "thread-answer-tag"));
  const end = element("span", "", "thread-row-end");
  if (react) end.append(reactionBar(comment, react, requireSignIn));
  if (replyTo && comment.author?.login) {
    const reply = element("button", "Reply", "thread-reply");
    reply.type = "button";
    reply.addEventListener("click", () => replyTo(comment.author.login));
    end.append(reply);
  }
  if (end.childElementCount) row1.append(end);

  const body = element("div", "", "thread-body");
  body.append(postBody(comment.bodyHTML, source));
  row.append(row1, body);

  if (comment.replies?.nodes.length) {
    const replies = element("ol", "", "thread-replies");
    for (const reply of comment.replies.nodes) replies.append(commentRow(reply, source, react, replyTo, requireSignIn));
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
  const sentinel = $("discussion-replies-sentinel");
  const number = params.get("topic");
  const source = /^\d+$/u.test(number) ? github + "/" + number : github;
  $("discussion-source").href = source;
  let cursor;

  async function react(post, content, remove) {
    await api("react", { body: { subjectId: post.id, content, remove, number: Number(number) } });
  }

  function requireSignIn(message) {
    openComposer();
    replyStatus.textContent = message ?? "Sign in with GitHub to react.";
  }

  function replyTo(login) {
    openComposer();
    if (!replyText.value.includes("@" + login)) {
      replyText.value = "@" + login + " " + replyText.value;
    }
    replyText.focus();
    replyText.setSelectionRange(replyText.value.length, replyText.value.length);
  }

  let loading = false;
  let hasMore = false;

  async function load(append = false) {
    loading = true;
    try {
      const topic = await api("topic", { query: { number, after: append ? cursor : null } });
      if (!append) {
        $("discussion-title").textContent = topic.title;
        document.title = topic.title + " · ProtocolDev Discussions";
        const meta = $("discussion-metadata");
        meta.replaceChildren(avatar(topic.author, 28), byline(topic, "thread-byline-op"));
        if (topic.category?.name) meta.append(element("span", topic.category.name, "thread-category"));
        const opEnd = element("span", "", "thread-row-end");
        opEnd.append(reactionBar(topic, react, requireSignIn));
        meta.append(opEnd);
        $("discussion-body").replaceChildren(postBody(topic.bodyHTML, source));
        $("discussion-comments").replaceChildren();
        $("discussion-thread").hidden = false;
        $("discussion-post").hidden = false;
        $("discussion-replies").hidden = false;
        $("reply-heading").textContent = topic.comments.totalCount === 1 ? "1 reply" : topic.comments.totalCount + " replies";
      }
      for (const comment of topic.comments.nodes) {
        $("discussion-comments").append(commentRow(comment, source, react, replyTo, requireSignIn));
      }
      cursor = topic.comments.pageInfo.endCursor;
      hasMore = Boolean(topic.comments.pageInfo.hasNextPage);
      if (sentinel) sentinel.hidden = !hasMore;
      status.textContent = "";
    } catch (error) {
      showErrorWithLink(status, error, source);
    } finally {
      loading = false;
    }
  }
  // Infinite scroll via IntersectionObserver
  if (sentinel) {
    const observer = new IntersectionObserver((entries) => {
      if (entries[0]?.isIntersecting && hasMore && !loading) {
        void load(true);
      }
    }, { rootMargin: "200px" });
    observer.observe(sentinel);
  }
  await load();

  // Reply form
  const replyForm = $("reply-draft");
  const replyText = $("reply-body");
  const replyStatus = $("reply-status");
  const replyPublish = $("reply-publish");
  const replySession = $("reply-session");
  const replyLogin = $("reply-login");
  const replyLogout = $("reply-logout");
  const replyOpen = $("reply-open");
  const replyCancel = $("reply-cancel");
  let replying = false;

  function openComposer(focus = true) {
    replyOpen.hidden = true;
    replyForm.hidden = false;
    if (focus) replyText.focus();
  }

  function closeComposer() {
    if (replying) return;
    replyForm.hidden = true;
    replyOpen.hidden = false;
    replyStatus.textContent = "";
  }

  replyOpen.addEventListener("click", () => openComposer());
  replyCancel.addEventListener("click", closeComposer);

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
      closeComposer();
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
  const compose = $("discussion-compose");
  const form = $("discussion-draft");
  const category = $("draft-category");
  const protocolSelect = $("draft-protocol");
  const login = $("discussion-login");
  const logout = $("discussion-logout");
  const publish = $("discussion-publish");
  const session = $("discussion-session");
  const status = $("draft-status");
  const title = $("draft-title");
  const cancel = $("compose-cancel");
  const openAvatar = $("compose-open-avatar");
  const openName = $("compose-open-name");
  let publishing = false;
  let signedIn = false;
  let protocolsCache = [];

  async function refreshSession() {
    try {
      const info = await api("session");
      signedIn = Boolean(info.login && info.posting);
      if (signedIn) {
        session.textContent = "Signed in as @" + info.login;
        openName.textContent = "Posting as @" + info.login;
        const av = info.avatarUrl || "https://github.com/" + info.login + ".png?size=32";
        openAvatar.style.backgroundImage = "url('" + av + "')";
      } else {
        session.textContent = info.posting ? "Sign in with GitHub to publish." : "On-site publishing is temporarily unavailable.";
        openName.textContent = "Sign in to post";
        openAvatar.style.backgroundImage = "";
      }
      login.hidden = !info.posting || signedIn;
      logout.hidden = !signedIn;
      if (category.options.length === 0) {
        for (const option of info.categories) category.add(new Option(option.name, option.slug));
      }
    } catch (error) {
      signedIn = false;
      session.textContent = error.message;
      openName.textContent = "Sign in to post";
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

  function openCompose(protocolId) {
    compose.hidden = false;
    form.hidden = false;
    loadProtocolPicker();
    protocolSelect.value = protocolId
      && [...protocolSelect.options].some((option) => option.value === protocolId) ? protocolId : "";
    status.textContent = "";
    refreshSession();
    compose.scrollIntoView({ behavior: "smooth", block: "center" });
    title.focus({ preventScroll: true });
  }

  function closeCompose() {
    if (publishing) return;
    form.hidden = true;
    compose.hidden = true;
    status.textContent = "";
    publishing = false;
    publish.disabled = !signedIn;
  }

  const openButton = $("new-topic");
  if (openButton) {
    openButton.addEventListener("click", (event) => {
      event.preventDefault();
      void openCompose(params.get("protocol") ?? "");
    });
  }
  if (cancel) {
    cancel.addEventListener("click", closeCompose);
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
    status.textContent = "Publishing...";
    try {
      const draft = Object.fromEntries(new FormData(form));
      let text = draft.body;
      const standard = chosenStandard();
      if (standard && !text.toLowerCase().includes(standard.toLowerCase())) {
        text = "**Protocol:** " + standard + "\n\n" + text;
      }
      const result = await api("publish", { body: { title: draft.title, body: text, category: draft.category } });
      closeCompose();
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
