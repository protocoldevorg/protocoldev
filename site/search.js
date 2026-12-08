const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });

function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content) node.textContent = content;
  if (className) node.className = className;
  return node;
}

async function loadProtocols() {
  try {
    const response = await fetch("/protocols.json");
    if (!response.ok) return [];
    const data = await response.json().catch(() => null);
    return data?.protocols ?? [];
  } catch {
    return [];
  }
}

async function searchDiscussions(query) {
  const url = new URL("/api/discussions/list", location.origin);
  url.searchParams.set("q", query);
  const response = await fetch(url);
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    throw new Error("Discussion search is unavailable right now.");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok || !data) {
    throw new Error(data?.error ?? "Discussion search is temporarily unavailable.");
  }
  return data.nodes ?? [];
}

function tokenize(value) {
  return String(value ?? "")
    .toLowerCase()
    .split(/[^a-z0-9+]+/i)
    .filter(Boolean);
}

/**
 * Score a protocol against the query terms.
 * Returns 0 when nothing matched. Short terms (1-2 chars) only match exactly.
 */
function scoreProtocol(entry, terms) {
  const fields = {
    title: entry.title ?? "",
    protocol: entry.protocol ?? "",
    standard: entry.standard ?? "",
    summary: entry.summary ?? "",
    area: entry.area ?? "",
    id: entry.id ?? "",
  };
  let score = 0;
  for (const term of terms) {
    let termScore = 0;
    for (const [field, value] of Object.entries(fields)) {
      const haystack = value.toLowerCase();
      if (!haystack) continue;
      if (term.length <= 2) {
        // Very short terms are noisy: only accept exact field matches.
        if (haystack === term) termScore = Math.max(termScore, field === "standard" ? 12 : 8);
      } else if (haystack.includes(term)) {
        termScore = Math.max(termScore, field === "title" ? 8 : field === "standard" ? 9 : field === "protocol" ? 6 : 3);
      }
    }
    if (!termScore) return 0;
    score += termScore;
  }
  return score;
}

/** Loose overlap used only to suggest alternatives when nothing matched. */
function suggestProtocols(entry, terms) {
  const tokens = new Set(tokenize([
    entry.title, entry.protocol, entry.standard, entry.summary, entry.area, entry.id,
  ].filter(Boolean).join(" ")));
  let overlap = 0;
  for (const term of terms) {
    if (tokens.has(term)) { overlap += 2; continue; }
    for (const token of tokens) {
      if (token.length >= 4 && (token.startsWith(term) || term.startsWith(token))) { overlap += 1; break; }
    }
  }
  return overlap;
}

function protocolResult(entry) {
  const item = element("li", "", "search-item");
  const link = element("a", "", "search-item-link");
  link.href = entry.url ?? "/";
  if (entry.url) {
    link.target = "_blank";
    link.rel = "noreferrer";
  }
  link.append(element("span", entry.title, "search-item-title"));
  const badges = element("span", "", "search-item-badges");
  if (entry.standard) badges.append(element("span", entry.standard, "search-item-badge"));
  if (entry.area) badges.append(element("span", entry.area, "search-item-badge"));
  link.append(badges);
  if (entry.summary) link.append(element("p", entry.summary, "search-item-summary"));
  item.append(link);
  return item;
}

function discussionResult(topic) {
  const item = element("li", "", "search-item");
  const link = element("a", "", "search-item-link");
  link.href = "/discussions/?topic=" + topic.number;
  link.append(element("span", topic.title, "search-item-title"));
  const meta = element("p", "", "search-item-summary");
  const comments = topic.comments?.totalCount ?? 0;
  meta.append(
    element("span", "@" + (topic.author?.login ?? "deleted"), "search-item-author"),
    element("span", date.format(new Date(topic.createdAt)), "search-item-date"),
    element("span", comments === 1 ? "1 reply" : comments + " replies", "search-item-replies"),
  );
  link.append(meta);
  item.append(link);
  return item;
}

function emptyState(query, suggestions) {
  const wrap = element("div", "", "search-empty");
  wrap.append(element("p", "No matches for “" + query + "”.", "search-empty-title"));

  if (suggestions.length) {
    wrap.append(element("p", "Did you mean:", "search-empty-label"));
    const list = element("ul", "", "search-suggestions");
    for (const entry of suggestions.slice(0, 4)) {
      const item = element("li", "", "search-suggestion");
      const link = element("a", entry.title);
      link.href = entry.url ?? "/";
      if (entry.url) {
        link.target = "_blank";
        link.rel = "noreferrer";
      }
      item.append(link);
      list.append(item);
    }
    wrap.append(list);
  } else {
    wrap.append(element("p", "Try a protocol name (WebAuthn, UCP, OAuth) or a topic keyword.", "search-empty-hint"));
  }

  const actions = element("p", "", "search-empty-actions");
  const protocols = element("a", "Browse all protocols");
  protocols.href = "/#protocols";
  const discussions = element("a", "Browse all discussions");
  discussions.href = "/discussions/";
  actions.append(protocols, element("span", "·", "search-empty-sep"), discussions);
  wrap.append(actions);
  return wrap;
}

async function run(query) {
  const status = $("search-status");
  const subtitle = $("search-subtitle");
  const results = $("search-results");
  const protocolList = $("search-protocols");
  const discussionList = $("search-discussions");
  const protocolGroup = $("search-protocols-group");
  const discussionGroup = $("search-discussions-group");
  protocolList.replaceChildren();
  discussionList.replaceChildren();
  results.querySelector(".search-empty")?.remove();
  if (protocolGroup) protocolGroup.hidden = true;
  if (discussionGroup) discussionGroup.hidden = true;
  results.hidden = true;

  const trimmed = (query ?? "").trim();
  if (!trimmed) {
    status.textContent = "Type a query in the search bar above.";
    if (subtitle) subtitle.textContent = "Find protocols, workbenches, and community discussions across ProtocolDev.";
    return;
  }
  if (subtitle) subtitle.textContent = "Results for “" + trimmed + "”.";

  const terms = trimmed.toLowerCase().split(/\s+/).filter(Boolean);
  status.textContent = "Searching…";
  results.hidden = false;

  const protocols = await loadProtocols();
  const matched = protocols
    .map((entry) => ({ entry, score: scoreProtocol(entry, terms) }))
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score)
    .map((item) => item.entry);
  for (const entry of matched) protocolList.append(protocolResult(entry));
  if (protocolGroup) protocolGroup.hidden = protocolList.childElementCount === 0;

  let topics = [];
  let discussionError = null;
  try {
    topics = await searchDiscussions(trimmed);
  } catch (error) {
    discussionError = error.message;
  }
  for (const topic of topics) discussionList.append(discussionResult(topic));
  if (discussionGroup) discussionGroup.hidden = discussionList.childElementCount === 0;

  const total = matched.length + topics.length;
  if (total) {
    if (protocolGroup) protocolGroup.hidden = matched.length === 0;
    if (discussionGroup) discussionGroup.hidden = topics.length === 0;
    const parts = [];
    if (matched.length) parts.push(matched.length + (matched.length === 1 ? " protocol" : " protocols"));
    if (topics.length) parts.push(topics.length + (topics.length === 1 ? " discussion" : " discussions"));
    status.textContent = parts.join(" · ") + " for “" + trimmed + "”.";
    if (discussionError && !topics.length) {
      status.textContent += " Discussion search is temporarily unavailable.";
    }
    return;
  }

  if (discussionError && !matched.length) {
    // Still render the graceful empty state; surface the API problem as a note.
    status.textContent = "";
    const suggestions = protocols
      .map((entry) => ({ entry, overlap: suggestProtocols(entry, terms) }))
      .filter((item) => item.overlap > 0)
      .sort((a, b) => b.overlap - a.overlap)
      .map((item) => item.entry);
    const empty = emptyState(trimmed, suggestions);
    empty.append(element("p", discussionError, "search-empty-note"));
    results.append(empty);
    return;
  }

  status.textContent = "";
  const suggestions = protocols
    .map((entry) => ({ entry, overlap: suggestProtocols(entry, terms) }))
    .filter((item) => item.overlap > 0)
    .sort((a, b) => b.overlap - a.overlap)
    .map((item) => item.entry);
  results.append(emptyState(trimmed, suggestions));
}

const input = document.querySelector(".pd-global-search-input");
const initial = params.get("q") ?? "";
if (input) {
  input.value = initial;
  input.focus();
  input.setSelectionRange(initial.length, initial.length);
}
if (initial) void run(initial);
else {
  const status = $("search-status");
  if (status) status.textContent = "Type a query in the search bar above.";
}
