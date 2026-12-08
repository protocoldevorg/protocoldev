import { addDiscussionComment, categories, DiscussionError, getDiscussion, listDiscussions, publishDiscussion, toggleReaction } from "../../../server/github-discussions.js";
import { clearDiscussionSession, finishSignIn, getDiscussionSession, postingEnabled, productionOrigin, startSignIn } from "../../../server/discussion-session.js";

const json = (data, status = 200, headers) => Response.json(data, {
  status,
  headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers },
});
const maxBody = 32_768;

async function readJsonBody(request, message) {
  const reader = request.body?.getReader();
  if (!reader) throw new DiscussionError(message.empty, 400);
  let length = 0;
  const decoder = new TextDecoder();
  let raw = "";
  try {
    for (let part = await reader.read(); !part.done; part = await reader.read()) {
      length += part.value.byteLength;
      if (length > maxBody) {
        await reader.cancel();
        throw new DiscussionError(message.tooLong, 413);
      }
      raw += decoder.decode(part.value, { stream: true });
    }
    return JSON.parse(raw + decoder.decode());
  } catch (error) {
    if (error instanceof DiscussionError) throw error;
    throw new DiscussionError(message.invalid, 400);
  } finally {
    reader.releaseLock();
  }
}

async function readDraft(request) {
  const draft = await readJsonBody(request, {
    empty: "Enter a title and message.",
    tooLong: "This discussion draft is too long.",
    invalid: "This discussion draft is invalid.",
  });
  const title = typeof draft?.title === "string" ? draft.title.trim() : "";
  const body = typeof draft?.body === "string" ? draft.body.trim() : "";
  const category = draft?.category;
  if (!title || title.length > 120 || !body || body.length > 12_000 ||
      !categories.some((item) => item.slug === category)) {
    throw new DiscussionError("Choose a category and enter a title and message within the character limits.", 400);
  }
  return { title, body, category };
}

async function readReply(request) {
  const reply = await readJsonBody(request, {
    empty: "Write a reply first.",
    tooLong: "This reply is too long.",
    invalid: "This reply is invalid.",
  });
  const number = Number(reply?.number);
  const body = typeof reply?.body === "string" ? reply.body.trim() : "";
  if (!Number.isSafeInteger(number) || number <= 0 || number > 2147483647) {
    throw new DiscussionError("Choose a discussion to reply to.", 400);
  }
  if (!body || body.length > 12_000) {
    throw new DiscussionError("Write a reply within the character limit.", 400);
  }
  return { number, body };
}

function readReactionInput(value) {
  const subjectId = typeof value?.subjectId === "string" ? value.subjectId : "";
  if (!/^[A-Za-z0-9+/=_-]{8,128}$/u.test(subjectId)) {
    throw new DiscussionError("That post could not be found.", 400);
  }
  const content = value?.content === undefined || value?.content === null ? "HEART" : String(value.content);
  const remove = value?.remove === true;
  const number = value?.number === undefined ? null : Number(value.number);
  if (number !== null && (!Number.isSafeInteger(number) || number <= 0 || number > 2147483647)) {
    throw new DiscussionError("That post could not be found.", 400);
  }
  return { subjectId, content, remove, number };
}

export async function onRequest({ request, env, waitUntil }) {
  const url = new URL(request.url);
  const endpoint = url.pathname.split("/").at(-1);
  const posting = postingEnabled(env, url);
  try {
    if (request.method === "GET") {
      if (endpoint === "session") {
        const session = posting ? await getDiscussionSession(request, env) : null;
        return json({ posting, login: session?.login ?? null, avatarUrl: session?.avatarUrl ?? null, categories });
      }
      if (endpoint === "login" && posting) return await startSignIn(env);
      if (endpoint === "callback" && posting) return await finishSignIn(request, env, url);

      if (endpoint === "list" || endpoint === "topic") {
        const after = url.searchParams.get("after");
        const query = endpoint === "list" ? url.searchParams.get("q") ?? "" : "";
        const search = query.slice(0, 120).match(/[\p{L}\p{N}]+/gu)?.slice(0, 10).join(" ") ?? "";
        const number = Number(url.searchParams.get("number"));
        if ((after && !/^[a-zA-Z0-9+/=_-]{1,256}$/u.test(after)) ||
            (endpoint === "topic" && (!Number.isSafeInteger(number) || number <= 0 || number > 2147483647))) {
          return json({ error: "Invalid discussion link." }, 400);
        }

        const cacheUrl = new URL(url.pathname, url.origin);
        if (after) cacheUrl.searchParams.set("after", after);
        if (endpoint === "topic") cacheUrl.searchParams.set("number", number);
        if (search) cacheUrl.searchParams.set("q", search);
        const cache = globalThis.caches?.default;
        const cached = await cache?.match(cacheUrl.href);
        if (cached) return cached;
        const data = endpoint === "topic"
          ? await getDiscussion(env, number, after)
          : await listDiscussions(env, search, after);
        const result = json(data, 200, { "Cache-Control": "public, max-age=30" });
        if (cache) waitUntil(cache.put(cacheUrl.href, result.clone()));
        return result;
      }
    }

    if (request.method === "POST" && (endpoint === "publish" || endpoint === "reply" || endpoint === "react" || endpoint === "sign-out") && posting) {
      if (request.headers.get("Origin") !== productionOrigin) return json({ error: "Invalid request origin." }, 403);
      if (endpoint === "sign-out") return json({ login: null }, 200, { "Set-Cookie": clearDiscussionSession() });
      if (request.headers.get("Content-Type")?.split(";")[0] !== "application/json") {
        return json({ error: "Expected a JSON draft." }, 415);
      }
      const session = await getDiscussionSession(request, env);
      if (!session) {
        return json({ error: endpoint === "reply" ? "Sign in with GitHub to reply." : "Sign in with GitHub to publish." }, 401);
      }
      if (endpoint === "reply") {
        const reply = await readReply(request);
        const added = await addDiscussionComment(env, session.token, reply.number, reply.body);
        const cache = globalThis.caches?.default;
        if (cache) {
          waitUntil(cache.delete(productionOrigin + "/api/discussions/list"));
          waitUntil(cache.delete(productionOrigin + "/api/discussions/topic?number=" + reply.number));
        }
        return json(added, 201);
      }
      if (endpoint === "react") {
        const reaction = readReactionInput(await readJsonBody(request, {
          empty: "That post could not be found.",
          tooLong: "That post could not be found.",
          invalid: "That post could not be found.",
        }));
        const result = await toggleReaction(env, session.token, reaction.subjectId, reaction.content, reaction.remove);
        if (reaction.number !== null) {
          const cache = globalThis.caches?.default;
          if (cache) waitUntil(cache.delete(productionOrigin + "/api/discussions/topic?number=" + reaction.number));
        }
        return json(result, 200);
      }
      const draft = await readDraft(request);
      const published = await publishDiscussion(env, session.token, draft);
      const cache = globalThis.caches?.default;
      if (cache) waitUntil(cache.delete(productionOrigin + "/api/discussions/list"));
      return json(published, 201);
    }
  } catch (error) {
    return error instanceof DiscussionError
      ? json({ error: error.message }, error.status, error.status === 401 && endpoint === "publish"
        ? { "Set-Cookie": clearDiscussionSession() } : undefined)
      : json({ error: "The discussion service is temporarily unavailable." }, 502);
  }
  return json({ error: "Discussion endpoint unavailable." }, 404);
}
