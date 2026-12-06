const list = document.querySelector("#protocol-list");
const standardFilters = document.querySelector("#protocol-standards");
const searchInput = document.querySelector("#protocol-search");
const heroSearchInput = document.querySelector("#hero-search");
const heroSearchForm = document.querySelector("#hero-search-form");
const heroShortcutHint = document.querySelector("#hero-shortcut-hint");
const resultCount = document.querySelector("#protocol-count");
const index = document.querySelector("#protocol-index");

let protocols = [];
let selectedStandard = "all";

if (heroShortcutHint && !/Mac|iPhone|iPad|iPod/i.test(navigator.platform || "")) {
  heroShortcutHint.textContent = "Ctrl K";
}

function makeText(tag, className, value) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.textContent = value;
  return element;
}

function makeProtocolEntry(protocolEntry) {
  const article = document.createElement("article");
  article.className = "protocol-row";

  const identity = document.createElement("div");
  identity.className = "protocol-identity";
  identity.append(makeText("span", "protocol-area-label", protocolEntry.area || "Other"));
  const title = makeText("h3", "protocol-title", protocolEntry.title || protocolEntry.standard || "Protocol");
  const protocol = makeText("p", "protocol-name", protocolEntry.protocol || protocolEntry.standard || "Protocol");
  identity.append(title, protocol);

  if (protocolEntry.summary) identity.append(makeText("p", "protocol-summary", protocolEntry.summary));

  const action = makeText("span", "protocol-status", "Open workbench");
  const arrow = makeText("span", "protocol-arrow", "→");
  arrow.setAttribute("aria-hidden", "true");
  action.append(arrow);
  article.append(identity, action);
  const link = document.createElement("a");
  link.href = protocolEntry.url;
  link.className = "catalog-row-link pd-silk-panel";
  link.append(article);
  return link;
}

function makeStandardFilter(standard, count, active = false) {
  const button = document.createElement("button");
  button.className = "protocol-standard-filter" + (active ? " is-active" : "");
  button.type = "button";
  button.dataset.standard = standard;
  button.setAttribute("aria-pressed", String(active));
  button.append(
    makeText("span", "protocol-standard-name", standard === "all" ? "All standards" : standard),
    makeText("span", "protocol-standard-count", String(count))
  );
  return button;
}

function renderStandardFilters() {
  const counts = new Map();
  for (const protocol of protocols) {
    const standard = protocol.standard || protocol.protocol || protocol.title || "Protocol";
    counts.set(standard, (counts.get(standard) || 0) + 1);
  }

  const filters = [makeStandardFilter("all", protocols.length, selectedStandard === "all")];
  for (const [standard, count] of [...counts.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    filters.push(makeStandardFilter(standard, count, selectedStandard === standard));
  }
  standardFilters.replaceChildren(...filters);
}

function renderProtocols() {
  const query = (searchInput?.value || "").trim().toLocaleLowerCase();
  const visible = protocols.filter(protocol => {
    const standard = protocol.standard || protocol.protocol || protocol.title || "Protocol";
    if (selectedStandard !== "all" && standard !== selectedStandard) return false;
    if (!query) return true;
    return [protocol.standard, protocol.title, protocol.protocol, protocol.area, protocol.summary]
      .filter(Boolean)
      .join(" ")
      .toLocaleLowerCase()
      .includes(query);
  });

  resultCount.textContent = query || selectedStandard !== "all"
    ? `Showing ${visible.length} of ${protocols.length} protocols`
    : `${protocols.length} protocols`;

  if (visible.length === 0) {
    list.replaceChildren(makeText("p", "catalog-message", "No standards match those filters. Try another name."));
    return;
  }

  list.replaceChildren(...visible.map(makeProtocolEntry));
}

standardFilters.addEventListener("click", event => {
  const button = event.target.closest("button[data-standard]");
  if (!button) return;
  const retainFocus = document.activeElement === button;
  selectedStandard = button.dataset.standard || "all";
  renderStandardFilters();
  if (retainFocus) standardFilters.querySelector("[aria-pressed='true']")?.focus();
  renderProtocols();
});

searchInput.addEventListener("input", () => {
  if (heroSearchInput && heroSearchInput.value !== searchInput.value) {
    heroSearchInput.value = searchInput.value;
  }
  renderProtocols();
});

if (heroSearchInput) {
  heroSearchInput.addEventListener("input", () => {
    if (selectedStandard !== "all") {
      selectedStandard = "all";
      renderStandardFilters();
    }
    if (searchInput.value !== heroSearchInput.value) {
      searchInput.value = heroSearchInput.value;
    }
    renderProtocols();
  });
}

if (heroSearchForm) {
  heroSearchForm.addEventListener("submit", event => {
    event.preventDefault();
    const target = document.getElementById("protocols");
    target?.scrollIntoView({ block: "start" });
    document.getElementById("catalog-title")?.focus({ preventScroll: true });
  });
}

window.addEventListener("keydown", event => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    const targetInput = heroSearchInput && (index.hidden || window.scrollY < 320) ? heroSearchInput : searchInput;
    targetInput?.focus();
  }
});

async function loadCatalog() {
  try {
    const response = await fetch("/protocols.json", { cache: "no-cache" });
    if (!response.ok) throw new Error("Catalog request failed");
    const catalog = await response.json();
    if (!Array.isArray(catalog.protocols)) throw new Error("Catalog format is invalid");

    protocols = catalog.protocols.filter((entry) => {
      if (entry?.status !== "Live") return false;
      try {
        const url = new URL(entry.url);
        return url.protocol === "https:" && !url.username && !url.password;
      } catch {
        return false;
      }
    });
    const showFilters = protocols.length > 1;
    index.hidden = !showFilters;
    resultCount.hidden = !showFilters;
    index.parentElement.classList.toggle("protocol-directory-simple", !showFilters);
    if (protocols.length === 0) {
      list.replaceChildren(makeText("p", "catalog-message", "More standards are being added."));
      resultCount.textContent = "No protocols yet";
      return;
    }
    renderStandardFilters();
    renderProtocols();
  } catch {
    list.replaceChildren(makeText("p", "catalog-message", "The protocol catalog is temporarily unavailable."));
    resultCount.textContent = "Protocol catalog unavailable";
  }
}

loadCatalog();
