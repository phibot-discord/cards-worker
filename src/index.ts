import type { Env, R2Object, WaitUntilCtx } from "./env.ts";
import {
	type CardRoute,
	contentTypeForKey,
	signedPath,
	type Verified,
	type VerifiedLink,
	verifyRequest,
} from "./verify.ts";

const ROBOTS = "User-agent: *\nDisallow: /\n";
const DEFAULT_CACHE_CONTROL = "private, max-age=3600";
const CORS_METHODS = "GET, HEAD";
const MAX_BODY_BYTES = 16 * 1024 * 1024;
const PURGE_MAX = 2000;
const PURGE_PAGE = 1000;
const PURGE_MAX_PAGES = 10;

type Path = "robots" | CardRoute;

const ALLOW: Record<Path, string[]> = {
	robots: ["GET", "HEAD"],
	c: ["GET", "HEAD", "PUT", "DELETE"],
	l: ["GET", "HEAD"],
	p: ["DELETE"],
};

const OPERATION: Record<string, string> = {
	"c GET": "read",
	"c HEAD": "read",
	"c PUT": "store",
	"c DELETE": "delete",
	"l GET": "lookup",
	"l HEAD": "lookup",
	"p DELETE": "purge",
};

function allowedOrigin(req: Request, env: Env): string | undefined {
	const origin = req.headers.get("origin");
	if (!origin) return undefined;
	const allowed = (env.ALLOWED_ORIGINS ?? "").split(",").map((o) => o.trim());
	return allowed.includes(origin) ? origin : undefined;
}

function headers(
	req: Request,
	env: Env,
	fields: Record<string, string>,
): Headers {
	const out = new Headers(fields);
	out.set("Vary", "Origin");
	out.set("X-Content-Type-Options", "nosniff");
	out.set("X-Robots-Tag", "noindex");
	const origin = allowedOrigin(req, env);
	if (origin) out.set("Access-Control-Allow-Origin", origin);
	return out;
}

function text(
	req: Request,
	env: Env,
	status: number,
	body: string,
	fields: Record<string, string> = {},
): Response {
	return new Response(req.method === "HEAD" ? null : body, {
		status,
		headers: headers(req, env, {
			"Content-Type": "text/plain; charset=utf-8",
			"Cache-Control": "no-store",
			...fields,
		}),
	});
}

function json(req: Request, env: Env, body: unknown): Response {
	return new Response(req.method === "HEAD" ? null : JSON.stringify(body), {
		status: 200,
		headers: headers(req, env, {
			"Content-Type": "application/json; charset=utf-8",
			"Cache-Control": "no-store",
		}),
	});
}

function notAllowed(req: Request, env: Env, methods: string[]): Response {
	return text(req, env, 405, "method not allowed\n", {
		Allow: [...methods, "OPTIONS"].join(", "),
	});
}

function card(
	req: Request,
	env: Env,
	object: R2Object,
	body: ReadableStream | null,
	link: VerifiedLink,
): Response {
	const fields: Record<string, string> = {
		"Content-Type":
			object.httpMetadata?.contentType || contentTypeForKey(link.key),
		"Content-Length": String(object.size),
		ETag: object.httpEtag,
		"Cache-Control": link.cacheControl ?? DEFAULT_CACHE_CONTROL,
	};
	if (link.disposition) fields["Content-Disposition"] = link.disposition;
	return new Response(body, {
		status: 200,
		headers: headers(req, env, fields),
	});
}

function etagMatches(header: string | null, httpEtag: string): boolean {
	if (!header) return false;
	const norm = (s: string) => s.trim().replace(/^W\//i, "");
	const target = norm(httpEtag);
	return header
		.split(",")
		.some((part) => part.trim() === "*" || norm(part) === target);
}

function notModified(
	req: Request,
	env: Env,
	object: R2Object,
	link: VerifiedLink,
): Response {
	return new Response(null, {
		status: 304,
		headers: headers(req, env, {
			ETag: object.httpEtag,
			"Cache-Control": link.cacheControl ?? DEFAULT_CACHE_CONTROL,
		}),
	});
}

function isPublicCacheControl(cc: string): boolean {
	return /(?:^|,)\s*public\b/i.test(cc) && !/(?:^|,)\s*no-store\b/i.test(cc);
}

function defaultCache(): Cache | undefined {
	if (typeof caches === "undefined") return undefined;
	const c = caches as unknown as { default?: Cache };
	return c.default;
}

function publicCacheKey(req: Request, link: VerifiedLink): Request {
	const u = new URL(req.url);
	const keyUrl = new URL(u.pathname, u.origin);
	if (link.cacheControl) {
		keyUrl.searchParams.set("response-cache-control", link.cacheControl);
	}
	if (link.disposition) {
		keyUrl.searchParams.set("response-content-disposition", link.disposition);
	}
	return new Request(keyUrl.toString(), { method: "GET" });
}

function edgeResponse(
	req: Request,
	env: Env,
	cached: Response,
	link: VerifiedLink,
): Response {
	const etag = cached.headers.get("etag");
	const inm = req.headers.get("if-none-match");
	if (etag && etagMatches(inm, etag)) {
		void cached.body?.cancel().catch(() => undefined);
		return new Response(null, {
			status: 304,
			headers: headers(req, env, {
				ETag: etag,
				"Cache-Control": link.cacheControl ?? DEFAULT_CACHE_CONTROL,
			}),
		});
	}
	const outHeaders = new Headers(cached.headers);
	outHeaders.set("Vary", "Origin");
	outHeaders.set("X-Content-Type-Options", "nosniff");
	outHeaders.set("X-Robots-Tag", "noindex");
	const origin = allowedOrigin(req, env);
	if (origin) outHeaders.set("Access-Control-Allow-Origin", origin);
	if (req.method === "HEAD") {
		void cached.body?.cancel().catch(() => undefined);
		return new Response(null, { status: 200, headers: outHeaders });
	}
	return new Response(cached.body, { status: 200, headers: outHeaders });
}

async function read(
	req: Request,
	env: Env,
	link: VerifiedLink,
	ctx?: WaitUntilCtx,
): Promise<Response> {
	const cc = link.cacheControl ?? DEFAULT_CACHE_CONTROL;
	const cache = isPublicCacheControl(cc) ? defaultCache() : undefined;
	const cacheKey = cache ? publicCacheKey(req, link) : undefined;
	if (cache && cacheKey) {
		try {
			const hit = await cache.match(cacheKey);
			if (hit) return edgeResponse(req, env, hit, link);
		} catch {}
	}
	const inm = req.headers.get("if-none-match");
	if (req.method === "HEAD") {
		const object = await env.CARDS.head(link.key);
		if (!object) return text(req, env, 404, "not found\n");
		return etagMatches(inm, object.httpEtag)
			? notModified(req, env, object, link)
			: card(req, env, object, null, link);
	}
	const object = inm
		? await env.CARDS.get(link.key, {
				onlyIf: new Headers({ "if-none-match": inm }),
			})
		: await env.CARDS.get(link.key);
	if (!object) return text(req, env, 404, "not found\n");
	const body =
		"body" in object && object.body instanceof ReadableStream
			? object.body
			: null;
	if (!body || etagMatches(inm, object.httpEtag)) {
		if (body) await body.cancel();
		return notModified(req, env, object, link);
	}
	if (cache && cacheKey) {
		const [clientBody, cacheBody] = body.tee();
		const cacheHeaders = new Headers({
			"Content-Type":
				object.httpMetadata?.contentType || contentTypeForKey(link.key),
			"Content-Length": String(object.size),
			ETag: object.httpEtag,
			"Cache-Control": cc,
		});
		if (link.disposition) {
			cacheHeaders.set("Content-Disposition", link.disposition);
		}
		const putJob = cache
			.put(cacheKey, new Response(cacheBody, { status: 200, headers: cacheHeaders }))
			.catch(() => undefined);
		if (ctx) ctx.waitUntil(putJob);
		else void putJob;
		return card(req, env, object, clientBody, link);
	}
	return card(req, env, object, body, link);
}

async function readBody(req: Request): Promise<Uint8Array | "empty" | "large"> {
	const declaredRaw = req.headers.get("content-length");
	const declared = declaredRaw !== null ? Number(declaredRaw) : Number.NaN;
	if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
		await req.body?.cancel().catch(() => undefined);
		return "large";
	}
	if (!req.body) return "empty";
	const reader = req.body.getReader();
	let fixed =
		Number.isInteger(declared) && declared > 0 && declared <= MAX_BODY_BYTES
			? new Uint8Array(declared)
			: undefined;
	const chunks: Uint8Array[] = [];
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		if (size + value.byteLength > MAX_BODY_BYTES) {
			await reader.cancel().catch(() => undefined);
			return "large";
		}
		if (fixed) {
			if (size + value.byteLength <= fixed.byteLength) {
				fixed.set(value, size);
			} else {
				if (size > 0) chunks.push(fixed.subarray(0, size));
				fixed = undefined;
				chunks.push(value);
			}
		} else {
			chunks.push(value);
		}
		size += value.byteLength;
	}
	if (size === 0) return "empty";
	if (fixed) return size === fixed.byteLength ? fixed : fixed.subarray(0, size);
	if (chunks.length === 1) return chunks[0]!;
	const out = new Uint8Array(size);
	let at = 0;
	for (const chunk of chunks) {
		out.set(chunk, at);
		at += chunk.byteLength;
	}
	return out;
}

async function store(
	req: Request,
	env: Env,
	link: VerifiedLink,
): Promise<Response> {
	const body = await readBody(req);
	if (body === "large") return text(req, env, 413, "too large\n");
	if (body === "empty") return text(req, env, 400, "no body\n");
	await env.CARDS.put(link.key, body, {
		httpMetadata: {
			contentType: link.storeContentType ?? contentTypeForKey(link.key),
			...(link.storeCacheControl
				? { cacheControl: link.storeCacheControl }
				: {}),
		},
	});
	return json(req, env, { ok: true });
}

async function lookup(
	req: Request,
	env: Env,
	key: string,
): Promise<Response> {
	const saved = await env.CARDS.head(key);
	return json(req, env, {
		card: saved ? { uploaded: saved.uploaded.getTime() } : null,
		partial: null,
	});
}

async function purge(
	req: Request,
	env: Env,
	prefix: string,
	keep: string | undefined,
): Promise<Response> {
	let cursor: string | undefined;
	const seenCursors = new Set<string>();
	let listed = 0;
	let deleted = 0;
	let pages = 0;
	for (;;) {
		pages += 1;
		const page = await env.CARDS.list({
			prefix,
			limit: Math.min(PURGE_PAGE, PURGE_MAX - listed),
			...(cursor ? { cursor } : {}),
		});
		listed += page.objects.length;
		const keys = page.objects
			.map((o) => o.key)
			.filter((k) => k.startsWith(prefix) && !(keep && k.startsWith(keep)));
		if (keys.length) {
			await env.CARDS.delete(keys);
			deleted += keys.length;
		}
		const next = page.cursor;
		const more = page.truncated && Boolean(next);
		if (!more || listed >= PURGE_MAX || pages >= PURGE_MAX_PAGES) {
			return json(req, env, { deleted, truncated: more });
		}
		if (!next || seenCursors.has(next)) {
			return json(req, env, { deleted, truncated: true });
		}
		seenCursors.add(next);
		cursor = next;
	}
}

function answer(
	req: Request,
	env: Env,
	verified: Verified,
	ctx?: WaitUntilCtx,
): Promise<Response> {
	if (verified.route === "l") {
		return lookup(req, env, verified.key);
	}
	if (verified.route === "p") {
		return purge(req, env, verified.prefix, verified.keep);
	}
	if (req.method === "PUT") return store(req, env, verified);
	if (req.method === "DELETE") {
		return env.CARDS.delete(verified.key).then(
			() =>
				new Response(null, {
					status: 204,
					headers: headers(req, env, { "Cache-Control": "no-store" }),
				}),
		);
	}
	return read(req, env, verified, ctx);
}

export async function handle(
	req: Request,
	env: Env,
	now: number,
	ctx?: WaitUntilCtx,
): Promise<Response> {
	if (req.method === "OPTIONS") {
		return new Response(null, {
			status: 204,
			headers: headers(req, env, {
				"Access-Control-Allow-Methods": CORS_METHODS,
				"Access-Control-Max-Age": "86400",
				"Cache-Control": "no-store",
			}),
		});
	}
	if (!ALLOW.c.includes(req.method)) return notAllowed(req, env, ALLOW.c);
	let url: URL;
	try {
		url = new URL(req.url);
	} catch {
		return text(req, env, 400, "bad request\n");
	}
	const path: Path | undefined =
		url.pathname === "/robots.txt" ? "robots" : signedPath(url.pathname)?.route;
	if (!path) return text(req, env, 404, "not found\n");
	if (!ALLOW[path].includes(req.method)) {
		return notAllowed(req, env, ALLOW[path]);
	}
	if (path === "robots") {
		return text(req, env, 200, ROBOTS, {
			"Cache-Control": "public, max-age=86400",
		});
	}
	const id = env.CARD_KEY_ID?.trim();
	const secret = env.CARD_KEY_SECRET?.trim();
	if (!id || !secret) {
		console.error("card key is not configured");
		return text(req, env, 503, "unavailable\n");
	}
	let verified: Verified | undefined;
	try {
		verified = await verifyRequest(url, { id, secret }, now, req.method);
	} catch (err) {
		console.error(
			"card verify failed",
			err instanceof Error ? err.name : "error",
		);
		return text(req, env, 503, "unavailable\n");
	}
	if (!verified) return text(req, env, 403, "forbidden\n");
	try {
		return await answer(req, env, verified, ctx);
	} catch (err) {
		console.error(
			`card ${OPERATION[`${path} ${req.method}`] ?? "request"} failed`,
			err instanceof Error ? err.name : "error",
		);
		return text(req, env, 502, "unavailable\n");
	}
}

export default {
	fetch(req: Request, env: Env, ctx?: WaitUntilCtx): Promise<Response> {
		return handle(req, env, Date.now(), ctx);
	},
};
