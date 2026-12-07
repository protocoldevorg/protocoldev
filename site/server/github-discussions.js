export const repositoryId = 1486096795;
const owner = "protocoldevorg";
const repository = "protocoldev";
const api = "https://api.github.com";

export class DiscussionError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.status = status;
  }
}

export const encodeBase64Url = (bytes) => btoa(String.fromCharCode(...bytes))
  .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
export const decodeBase64Url = (value) => Uint8Array.from(
  atob(value.replaceAll("-", "+").replaceAll("_", "/")), (character) => character.charCodeAt(0),
);
const encodeJSON = (value) => encodeBase64Url(new TextEncoder().encode(JSON.stringify(value)));

async function github(url, { token, body } = {}) {
  const response = await fetch(url, {
    method: body ? "POST" : "GET",
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": "ProtocolDev-Discussions",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(token && { Authorization: "Bearer " + token }),
      ...(body && { "Content-Type": "application/json" }),
    },
    body: body && JSON.stringify(body),
    redirect: "manual",
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) {
    if (response.status === 401) throw new DiscussionError("GitHub authorization has expired.", 401);
    if (response.status === 403 || response.status === 429) {
      throw new DiscussionError("GitHub limited this request. Try again shortly.", 503);
    }
    throw new DiscussionError("GitHub Discussions is temporarily unavailable.");
  }
  return response.json();
}

async function graphql(token, query, variables = {}) {
  const result = await github(api + "/graphql", { token, body: { query, variables } });
  if (result.errors?.length || !result.data) {
    throw new DiscussionError("GitHub could not complete this discussion request.");
  }
  return result.data;
}

let readToken;
async function installationToken(env) {
  if (!env.DISCUSSIONS_CLIENT_ID || !env.DISCUSSIONS_APP_KEY) {
    throw new DiscussionError("Discussions is being configured.", 503);
  }
  if (readToken?.clientId === env.DISCUSSIONS_CLIENT_ID && readToken.expiry > Date.now() + 60_000) {
    return readToken.token;
  }

  const now = Math.floor(Date.now() / 1000);
  const claims = encodeJSON({ alg: "RS256", typ: "JWT" }) + "." +
    encodeJSON({ iss: env.DISCUSSIONS_CLIENT_ID, iat: now - 60, exp: now + 480 });
  const key = await crypto.subtle.importKey(
    "pkcs8", decodeBase64Url(env.DISCUSSIONS_APP_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"],
  );
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(claims));
  const jwt = claims + "." + encodeBase64Url(new Uint8Array(signature));
  const installation = await github(api + "/repos/" + owner + "/" + repository + "/installation", { token: jwt });
  const { token, expires_at: expiresAt } = await github(api + "/app/installations/" + installation.id + "/access_tokens", {
    token: jwt,
    body: { repository_ids: [repositoryId], permissions: { discussions: "read" } },
  });
  readToken = { clientId: env.DISCUSSIONS_CLIENT_ID, token, expiry: Date.parse(expiresAt) };
  return token;
}

const repoQuery = 'repository(owner: "protocoldevorg", name: "protocoldev")';
const pageInfo = "pageInfo { endCursor hasNextPage }";
const topicFields = `number title createdAt updatedAt author { login avatarUrl(size: 64) } category { name slug }
  comments { totalCount } reactions { totalCount }`;
const postFields = `id bodyHTML createdAt author { login avatarUrl(size: 64) } reactions { totalCount }`;
const reactionContents = new Set(["THUMBS_UP", "THUMBS_DOWN", "HEART", "HOORAY", "ROCKET", "EYES", "LAUGH", "CONFUSED"]);

export async function listDiscussions(env, search, after) {
  const token = await installationToken(env);
  if (search) {
    const scope = "repo:protocoldevorg/protocoldev sort:updated-desc ";
    const { search: discussions } = await graphql(token, `query($query: String!, $after: String) {
      search(type: DISCUSSION, first: 20, after: $after, query: $query) {
        ${pageInfo} nodes { ... on Discussion { ${topicFields} repository { nameWithOwner } } }
      }
    }`, { query: scope + search, after });
    // Only present discussions from the configured public repository.
    discussions.nodes = discussions.nodes.filter((topic) =>
      topic?.repository?.nameWithOwner.toLowerCase() === owner + "/" + repository);
    return discussions;
  }
  const data = await graphql(token, `query($after: String) {
    ${repoQuery} { discussions(first: 20, after: $after, orderBy: {field: UPDATED_AT, direction: DESC}) {
      ${pageInfo} nodes { ${topicFields} }
    } }
  }`, { after });
  return data.repository.discussions;
}

export async function getDiscussion(env, number, after) {
  const token = await installationToken(env);
  const data = await graphql(token, `query($number: Int!, $after: String) {
    ${repoQuery} {
      discussion(number: $number) {
        number title createdAt author { login avatarUrl(size: 64) } category { name slug } bodyHTML reactions { totalCount }
        comments(first: 12, after: $after) {
          totalCount ${pageInfo}
          nodes { ${postFields} isAnswer isMinimized
            replies(first: 8) { totalCount nodes { ${postFields} isMinimized } }
          }
        }
      }
    }
  }`, { number, after });
  const topic = data.repository?.discussion;
  if (!topic) throw new DiscussionError("This discussion could not be found.", 404);
  topic.comments.nodes = topic.comments.nodes.filter((comment) => !comment.isMinimized);
  for (const comment of topic.comments.nodes) {
    comment.replies.nodes = comment.replies.nodes.filter((reply) => !reply.isMinimized);
  }
  return topic;
}

export async function toggleReaction(env, token, subjectId, content, remove) {
  if (!reactionContents.has(content)) throw new DiscussionError("That reaction is not available.", 400);
  const mutation = remove ? "removeReaction" : "addReaction";
  const added = await graphql(token, `mutation($input: ${remove ? "Remove" : "Add"}ReactionInput!) {
    ${mutation}(input: $input) { reaction { content } }
  }`, { input: { subjectId, content } });
  return added[mutation].reaction;
}

export async function getViewer(token) {
  return (await github(api + "/user", { token })).login;
}

export const categories = [
  { slug: "q-a", name: "Q&A" },
  { slug: "general", name: "General" },
  { slug: "ideas", name: "Ideas" },
  { slug: "show-and-tell", name: "Show and tell" },
];

export async function publishDiscussion(env, token, { title, body, category }) {
  const read = await installationToken(env);
  const data = await graphql(read, `query { ${repoQuery} {
    id discussionCategories(first: 25) { nodes { id slug } }
  } }`);
  const categoryId = data.repository.discussionCategories.nodes.find((item) => item.slug === category)?.id;
  if (!categoryId || !categories.some((item) => item.slug === category)) {
    throw new DiscussionError("Choose a discussion category.", 400);
  }
  const published = await graphql(token, `mutation($input: CreateDiscussionInput!) {
    createDiscussion(input: $input) { discussion { number } }
  }`, { input: { repositoryId: data.repository.id, categoryId, title, body } });
  return published.createDiscussion.discussion;
}

export async function addDiscussionComment(env, token, number, body) {
  const read = await installationToken(env);
  const found = await graphql(read, `query($number: Int!) {
    ${repoQuery} { discussion(number: $number) { id } }
  }`, { number });
  const discussionId = found.repository?.discussion?.id;
  if (!discussionId) throw new DiscussionError("This discussion could not be found.", 404);
  const added = await graphql(token, `mutation($input: AddDiscussionCommentInput!) {
    addDiscussionComment(input: $input) { comment { databaseId } }
  }`, { input: { discussionId, body } });
  return added.addDiscussionComment.comment;
}
