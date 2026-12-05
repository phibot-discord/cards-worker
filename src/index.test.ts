import assert from "node:assert/strict";
import test from "node:test";
import type {
	Env,
	R2Bucket,
	R2HTTPMetadata,
	R2ListOptions,
	R2Object,
	R2PutOptions,
} from "./env.ts";
import { handle } from "./index.ts";
import {
	FIXTURE,
	FIXTURE_CARD,
	FIXTURE_KEEP,
	FIXTURE_KEY,
	FIXTURE_PREFIX,
	FIXTURE_STORE_CACHE,
	SIGNED_AT,
	sealKey,
	signLink,
	WRITE_FIXTURES,
} from "./test-sign.ts";

const AT = SIGNED_AT + 60 * 60 * 1000;
const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 0xff, 0xd9]);
const ORIGIN = "https://phibot.dev";

type Stored = {
	bytes: Uint8Array<ArrayBuffer>;
	meta?: R2HTTPMetadata;
	uploaded: number;
};

class FakeCards implements R2Bucket {
	objects = new Map<string, Stored>();
	ops: string[] = [];
	broken = false;
	time = SIGNED_AT - 60_000;

	seed(
		key: string,
		bytes: Uint8Array<ArrayBuffer>,
		meta?: R2HTTPMetadata,
		uploaded = this.time,
	) {
		this.objects.set(key, { bytes, meta, uploaded });
		return this;
	}

	private touch(op: string, key: string) {
		this.ops.push(`${op} ${key}`);
		if (this.broken) throw new Error("r2 down");
	}

	private object(key: string, stored: Stored): R2Object {
		return {
			key,
			size: stored.bytes.length,
			httpEtag: `"etag-${stored.bytes.length}"`,
			uploaded: new Date(stored.uploaded),
			httpMetadata: stored.meta,
		};
	}

	lastOnlyIf: Headers | undefined;

	async get(key: string, options?: { onlyIf?: Headers }) {
		this.touch("get", key);
		this.lastOnlyIf = options?.onlyIf;
		const found = this.objects.get(key);
		if (!found) return null;
		const obj = this.object(key, found);
		const inm = options?.onlyIf?.get("if-none-match");
		const im = options?.onlyIf?.get("if-match");
		if (
			(inm && inm.replace(/^W\//i, "") === obj.httpEtag) ||
			(im && im !== obj.httpEtag)
		) {
			return obj;
		}
		return {
			...obj,
			body: new Blob([found.bytes]).stream(),
		};
	}

	async head(key: string) {
		this.touch("head", key);
		const found = this.objects.get(key);
		return found ? this.object(key, found) : null;
	}

	async put(
		key: string,
		value: ArrayBuffer | Uint8Array,
		options: R2PutOptions = {},
	) {
		this.touch("put", key);
		const kept: Stored = {
			bytes: Uint8Array.from(
				value instanceof ArrayBuffer ? new Uint8Array(value) : value,
			),
			meta: options.httpMetadata,
			uploaded: this.time,
		};
		this.objects.set(key, kept);
		return this.object(key, kept);
	}

	async delete(keys: string | string[]) {
		this.touch("delete", Array.isArray(keys) ? `${keys.length} keys` : keys);
		for (const key of Array.isArray(keys) ? keys : [keys]) {
			this.objects.delete(key);
		}
	}

	async list(options: R2ListOptions = {}) {
		const prefix = options.prefix ?? "";
		this.touch("list", prefix);
		const keys = [...this.objects.keys()]
			.filter((k) => k.startsWith(prefix))
			.sort();
		const after = options.cursor;
		const start = after ? keys.filter((k) => k <= after).length : 0;
		const limit = options.limit ?? 1000;
		const page = keys.slice(start, start + limit);
		const truncated = start + limit < keys.length;
		const objects: R2Object[] = [];
		for (const key of page) {
			const found = this.objects.get(key);
			if (found) objects.push(this.object(key, found));
		}
		return {
			objects,
			truncated,
			...(truncated ? { cursor: page.at(-1) } : {}),
		};
	}
}

const stored = () =>
	new FakeCards().seed(FIXTURE_KEY, JPEG, {
		contentType: "image/jpeg",
		contentDisposition: 'attachment; filename="b30.jpg"',
	});

function envOf(cards = stored(), extra: Partial<Env> = {}): Env {
	return {
		CARDS: cards,
		ALLOWED_ORIGINS: `${ORIGIN}, https://pv.phibot.dev,http://localhost:3000`,
		CARD_KEY_ID: FIXTURE_CARD.id,
		CARD_KEY_SECRET: FIXTURE_CARD.secret,
		...extra,
	};
}

function call(
	url: string,
	init: RequestInit = {},
	env = envOf(),
	now = AT,
): Promise<Response> {
	return handle(new Request(url, init), env, now);
}

const PARTIAL_KEY = FIXTURE_KEY.replace(/^cards\//, "cards-partial/");
const WRITE_AT = SIGNED_AT + 60_000;
const WRITE_LATE = SIGNED_AT + 121_000;

async function signed(
	method: string,
	route: "c" | "l" | "p",
	key: string,
	query: Record<string, string> = {},
): Promise<string> {
	return signLink({
		method,
		path: `/${route}/${await sealKey(key, FIXTURE_CARD.secret)}`,
		query,
	});
}

function quietErrors() {
	const logged: unknown[][] = [];
	const real = console.error;
	console.error = (...args: unknown[]) => {
		logged.push(args);
	};
	return {
		logged,
		restore() {
			console.error = real;
		},
	};
}

const BAD = FIXTURE.replace(/.$/, (c) => (c === "a" ? "b" : "a"));

async function assertRefusal(res: Response, status: number) {
	assert.equal(res.status, status);
	assert.equal(res.headers.get("cache-control"), "no-store");
	assert.equal(res.headers.get("content-type"), "text/plain; charset=utf-8");
	assert.equal(res.headers.get("vary"), "Origin");
	const body = await res.text();
	assert.ok(body.length > 0 && body.length < 40, body);
	assert.doesNotMatch(body, /signature|expire|credential|key|host/i);
}

test("a signed link streams the card with its own headers", async () => {
	const cards = stored();
	const res = await call(FIXTURE, {}, envOf(cards));
	assert.equal(res.status, 200);
	assert.deepEqual(new Uint8Array(await res.arrayBuffer()), JPEG);
	assert.equal(res.headers.get("content-type"), "image/jpeg");
	assert.equal(res.headers.get("content-length"), String(JPEG.length));
	assert.equal(res.headers.get("etag"), `"etag-${JPEG.length}"`);
	assert.equal(res.headers.get("cache-control"), "private, max-age=3600");
	assert.equal(res.headers.get("x-content-type-options"), "nosniff");
	assert.equal(res.headers.get("x-robots-tag"), "noindex");
	assert.equal(res.headers.get("vary"), "Origin");
	assert.equal(res.headers.get("content-disposition"), null);
	assert.deepEqual(cards.ops, [`get ${FIXTURE_KEY}`]);
});

test("the stored content type is used, image/jpeg when there is none", async () => {
	const png = new FakeCards().seed(FIXTURE_KEY, JPEG, {
		contentType: "image/webp",
	});
	assert.equal(
		(await call(FIXTURE, {}, envOf(png))).headers.get("content-type"),
		"image/webp",
	);
	const bare = new FakeCards().seed(FIXTURE_KEY, JPEG);
	assert.equal(
		(await call(FIXTURE, {}, envOf(bare))).headers.get("content-type"),
		"image/jpeg",
	);
});

test("HEAD on a valid link answers the headers without a body", async () => {
	const cards = stored();
	const res = await call(FIXTURE, { method: "HEAD" }, envOf(cards));
	assert.equal(res.status, 200);
	assert.equal(res.body, null);
	assert.equal(res.headers.get("content-length"), String(JPEG.length));
	assert.equal(res.headers.get("content-type"), "image/jpeg");
	assert.equal(res.headers.get("etag"), `"etag-${JPEG.length}"`);
	assert.equal(res.headers.get("content-disposition"), null);
	assert.deepEqual(cards.ops, [`head ${FIXTURE_KEY}`]);
	const missing = await call(
		FIXTURE,
		{ method: "HEAD" },
		envOf(new FakeCards()),
	);
	assert.equal(missing.status, 404);
	assert.equal(missing.body, null);
	assert.equal(missing.headers.get("cache-control"), "no-store");
});

test("a valid link to a card that is not stored is 404", async () => {
	const cards = new FakeCards();
	await assertRefusal(await call(FIXTURE, {}, envOf(cards)), 404);
	assert.deepEqual(cards.ops, [`get ${FIXTURE_KEY}`]);
});

test("a bad or expired link is 403 and never reaches the bucket", async () => {
	const cards = stored();
	await assertRefusal(await call(BAD, {}, envOf(cards)), 403);
	await assertRefusal(
		await call(FIXTURE, {}, envOf(cards), SIGNED_AT + 3 * 60 * 60 * 1000),
		403,
	);
	await assertRefusal(
		await call(FIXTURE.split("?")[0] ?? "", {}, envOf(cards)),
		403,
	);
	const other = new URL(FIXTURE);
	other.host = "evil.example";
	await assertRefusal(await call(other.href, {}, envOf(cards)), 403);
	await assertRefusal(
		await call(FIXTURE, {}, envOf(cards, { CARD_KEY_ID: "other" })),
		403,
	);
	assert.deepEqual(cards.ops, []);
});

test("paths that are not cards are 404 before any check", async () => {
	const cards = stored();
	for (const path of [
		"/",
		"/favicon.ico",
		"/c/",
		"/c/short",
		"/phi-web-cache/chart/x.json",
		"/phi-web-assets/cards/u1/b30/x.jpg",
		"/phi-web-cache/cards/u1/b30/x.png",
		`/phi-web-cache/${FIXTURE_KEY}`,
	]) {
		await assertRefusal(
			await call(`https://cards.phibot.dev${path}`, {}, envOf(cards)),
			404,
		);
	}
	await assertRefusal(
		await call(
			"https://cards.phibot.dev/",
			{},
			envOf(cards, { CARD_KEY_ID: undefined }),
		),
		404,
	);
	assert.deepEqual(cards.ops, []);
});

test("CORS: an allowed origin is echoed on success and on refusal", async () => {
	for (const origin of [
		ORIGIN,
		"https://pv.phibot.dev",
		"http://localhost:3000",
	]) {
		const ok = await call(FIXTURE, { headers: { origin } });
		assert.equal(ok.status, 200);
		assert.equal(ok.headers.get("access-control-allow-origin"), origin);
		assert.equal(ok.headers.get("vary"), "Origin");
		const refused = await call(BAD, { headers: { origin } });
		assert.equal(refused.status, 403);
		assert.equal(refused.headers.get("access-control-allow-origin"), origin);
		assert.equal(refused.headers.get("vary"), "Origin");
	}
	const missing = await call(
		FIXTURE,
		{ headers: { origin: ORIGIN } },
		envOf(new FakeCards()),
	);
	assert.equal(missing.status, 404);
	assert.equal(missing.headers.get("access-control-allow-origin"), ORIGIN);
});

test("CORS: an unknown or absent origin gets no allow header, still Vary", async () => {
	for (const headers of [
		{ origin: "https://evil.example" },
		{ origin: "https://phibot.dev.evil.example" },
		{ origin: "null" },
		{ origin: "" },
		{},
	] as Record<string, string>[]) {
		for (const link of [FIXTURE, BAD]) {
			const res = await call(link, { headers });
			assert.equal(res.headers.get("access-control-allow-origin"), null);
			assert.equal(res.headers.get("vary"), "Origin");
		}
	}
	const none = await call(
		FIXTURE,
		{ headers: { origin: ORIGIN } },
		envOf(stored(), { ALLOWED_ORIGINS: undefined }),
	);
	assert.equal(none.status, 200);
	assert.equal(none.headers.get("access-control-allow-origin"), null);
});

test("OPTIONS answers the preflight", async () => {
	const res = await call(FIXTURE, {
		method: "OPTIONS",
		headers: { origin: ORIGIN, "access-control-request-method": "GET" },
	});
	assert.equal(res.status, 204);
	assert.equal(res.body, null);
	assert.equal(res.headers.get("access-control-allow-origin"), ORIGIN);
	assert.equal(res.headers.get("access-control-allow-methods"), "GET, HEAD");
	assert.equal(res.headers.get("access-control-max-age"), "86400");
	assert.equal(res.headers.get("vary"), "Origin");
	assert.equal(res.headers.get("cache-control"), "no-store");
	const unknown = await call(FIXTURE, {
		method: "OPTIONS",
		headers: { origin: "https://evil.example" },
	});
	assert.equal(unknown.status, 204);
	assert.equal(unknown.headers.get("access-control-allow-origin"), null);
});

test("each path answers only its own methods, 405 with Allow otherwise", async () => {
	const cards = stored();
	const lookup = await signed("GET", "l", FIXTURE_KEY);
	const purge = await signed("DELETE", "p", FIXTURE_PREFIX);
	const cases: [string, string, string][] = [
		[FIXTURE, "POST", "GET, HEAD, PUT, DELETE, OPTIONS"],
		[FIXTURE, "PATCH", "GET, HEAD, PUT, DELETE, OPTIONS"],
		[lookup, "PUT", "GET, HEAD, OPTIONS"],
		[lookup, "DELETE", "GET, HEAD, OPTIONS"],
		[purge, "GET", "DELETE, OPTIONS"],
		[purge, "PUT", "DELETE, OPTIONS"],
		["https://cards.phibot.dev/robots.txt", "DELETE", "GET, HEAD, OPTIONS"],
	];
	for (const [url, method, allow] of cases) {
		const res = await call(
			url,
			{ method, body: method === "GET" || method === "DELETE" ? null : "x" },
			envOf(cards),
		);
		await assertRefusal(res, 405);
		assert.equal(res.headers.get("allow"), allow, `${method} ${allow}`);
	}
	assert.deepEqual(cards.ops, []);
});

test("without the card key every card link is 503", async () => {
	const cards = stored();
	const quiet = console.error;
	console.error = () => {};
	try {
		for (const extra of [
			{ CARD_KEY_ID: undefined },
			{ CARD_KEY_SECRET: undefined },
			{ CARD_KEY_SECRET: " " },
		]) {
			await assertRefusal(await call(FIXTURE, {}, envOf(cards, extra)), 503);
		}
	} finally {
		console.error = quiet;
	}
	assert.deepEqual(cards.ops, []);
});

test("a failing bucket is a 502 that is not cached", async () => {
	const cards = stored();
	cards.broken = true;
	const quiet = console.error;
	const logged: unknown[][] = [];
	console.error = (...args: unknown[]) => {
		logged.push(args);
	};
	try {
		await assertRefusal(await call(FIXTURE, {}, envOf(cards)), 502);
	} finally {
		console.error = quiet;
	}
	assert.equal(logged.length, 1);
	assert.doesNotMatch(JSON.stringify(logged), /X-Amz|phibot|cards\//);
});

test("robots.txt keeps crawlers out", async () => {
	const res = await call("https://cards.phibot.dev/robots.txt");
	assert.equal(res.status, 200);
	assert.equal(await res.text(), "User-agent: *\nDisallow: /\n");
	assert.equal(res.headers.get("content-type"), "text/plain; charset=utf-8");
	const head = await call("https://cards.phibot.dev/robots.txt", {
		method: "HEAD",
	});
	assert.equal(head.status, 200);
	assert.equal(head.body, null);
});

test("a signed response-content-disposition is sent as Content-Disposition", async () => {
	const link = await signLink({
		query: {
			"response-cache-control": "private, max-age=3600",
			"response-content-disposition": 'attachment; filename="b30.jpg"',
		},
	});
	for (const method of ["GET", "HEAD"]) {
		const res = await call(link, { method });
		assert.equal(res.status, 200, method);
		assert.equal(
			res.headers.get("content-disposition"),
			'attachment; filename="b30.jpg"',
			method,
		);
	}
	const plain = await call(FIXTURE);
	assert.equal(plain.headers.get("content-disposition"), null);
});

test("a partial card under cards-partial/ is served like a saved one", async () => {
	const key = FIXTURE_KEY.replace(/^cards\//, "cards-partial/");
	const cards = new FakeCards().seed(key, JPEG, { contentType: "image/jpeg" });
	const link = await signLink({
		key,
		query: { "response-cache-control": "no-store" },
	});
	const res = await call(link, {}, envOf(cards));
	assert.equal(res.status, 200);
	assert.deepEqual(new Uint8Array(await res.arrayBuffer()), JPEG);
	assert.equal(res.headers.get("cache-control"), "no-store");
	assert.deepEqual(cards.ops, [`get ${key}`]);
	const other = await signLink({
		key: key.replace("cards-partial/", "cards-other/"),
		query: { "response-cache-control": "no-store" },
	});
	await assertRefusal(await call(other, {}, envOf(cards)), 403);
	assert.deepEqual(cards.ops, [`get ${key}`]);
});

test("the old plain path is 404 even when validly signed, and never reaches the bucket", async () => {
	const cards = stored();
	for (const path of [
		`/phi-web-cache/${FIXTURE_KEY}`,
		`/phi-web-cache/${FIXTURE_KEY.replace(/^cards\//, "cards-partial/")}`,
	]) {
		const link = await signLink({
			path,
			query: { "response-cache-control": "private, max-age=3600" },
		});
		for (const method of ["GET", "HEAD"]) {
			const res = await call(link, { method }, envOf(cards));
			assert.equal(res.status, 404, `${method} ${path}`);
		}
	}
	assert.deepEqual(cards.ops, []);
});

test("a validly signed link whose token does not open, or opens outside the card folders, is 403", async () => {
	const cards = stored();
	for (const opts of [
		{ sealWith: "othersecret" },
		{ token: FIXTURE.split("?")[0]?.slice(-40) },
		{ key: "chart/u1/b30/x.jpg" },
		{ key: "cards/u1/b30/x.png" },
		{ key: "cards/../x.jpg" },
	]) {
		const res = await call(await signLink(opts), {}, envOf(cards));
		await assertRefusal(res, 403);
	}
	assert.deepEqual(cards.ops, []);
});

test("no answer echoes the object key or the user id", async () => {
	const partial = FIXTURE_KEY.replace(/^cards\//, "cards-partial/");
	const cards = stored();
	const missing = await signLink({ key: partial });
	const answers = [
		await call(FIXTURE, {}, envOf(cards)),
		await call(FIXTURE, { method: "HEAD" }, envOf(cards)),
		await call(FIXTURE, { headers: { origin: ORIGIN } }, envOf(cards)),
		await call(BAD, {}, envOf(cards)),
		await call(missing, {}, envOf(cards)),
		await call(FIXTURE, {}, envOf(new FakeCards())),
	];
	assert.deepEqual(
		answers.map((r) => r.status),
		[200, 200, 200, 403, 404, 404],
	);
	for (const res of answers) {
		const body = new TextDecoder().decode(await res.arrayBuffer());
		for (const text of [body, ...[...res.headers].flat()]) {
			for (const hidden of [FIXTURE_KEY, partial, "u1/", "cards/"]) {
				assert.ok(!text.includes(hidden), `${res.status} ${text}`);
			}
		}
	}
});

test("the signed response-cache-control is honoured, the default otherwise", async () => {
	const custom = await signLink({
		query: { "response-cache-control": "private, max-age=600, immutable" },
	});
	const res = await call(custom);
	assert.equal(res.status, 200);
	assert.equal(
		res.headers.get("cache-control"),
		"private, max-age=600, immutable",
	);
	const plain = await call(await signLink());
	assert.equal(plain.status, 200);
	assert.equal(plain.headers.get("cache-control"), "private, max-age=3600");
});

test("a link signed for a local host works on that host", async () => {
	const link = await signLink({ origin: "http://localhost:8787" });
	assert.equal((await call(link)).status, 200);
	assert.equal(
		(await call(link.replace("localhost:8787", "localhost:8788"))).status,
		403,
	);
});

test("nothing is logged on the success path", async () => {
	const seen: unknown[] = [];
	const saved = {
		log: console.log,
		info: console.info,
		warn: console.warn,
		error: console.error,
	};
	console.log =
		console.info =
		console.warn =
		console.error =
			(...args: unknown[]) => {
				seen.push(args);
			};
	try {
		assert.equal((await call(FIXTURE)).status, 200);
		assert.equal((await call(BAD)).status, 403);
		const cards = stored();
		const writes: [string, RequestInit, number][] = [
			[await signed("GET", "l", FIXTURE_KEY), {}, 200],
			[
				await signed("PUT", "c", PARTIAL_KEY, {
					"x-cache-control": FIXTURE_STORE_CACHE,
				}),
				{ method: "PUT", body: JPEG },
				200,
			],
			[await signed("DELETE", "c", PARTIAL_KEY), { method: "DELETE" }, 204],
			[await signed("DELETE", "p", FIXTURE_PREFIX), { method: "DELETE" }, 200],
		];
		for (const [url, init, status] of writes) {
			assert.equal((await call(url, init, envOf(cards))).status, status);
		}
	} finally {
		Object.assign(console, saved);
	}
	assert.deepEqual(seen, []);
});

test("a lookup checks only the saved card key in one R2 head and never caches", async () => {
	const savedAt = SIGNED_AT - 30 * 60_000;
	const jpeg = { contentType: "image/jpeg" };
	const link = await signed("GET", "l", FIXTURE_KEY);
	const cases: [string, FakeCards, unknown][] = [
		["none", new FakeCards(), { card: null, partial: null }],
		[
			"card",
			new FakeCards().seed(FIXTURE_KEY, JPEG, jpeg, savedAt),
			{ card: { uploaded: savedAt }, partial: null },
		],
	];
	for (const [name, cards, want] of cases) {
		const res = await call(link, { headers: { origin: ORIGIN } }, envOf(cards));
		assert.equal(res.status, 200, name);
		assert.equal(
			res.headers.get("content-type"),
			"application/json; charset=utf-8",
		);
		assert.equal(res.headers.get("cache-control"), "no-store");
		assert.equal(res.headers.get("vary"), "Origin");
		assert.equal(res.headers.get("access-control-allow-origin"), ORIGIN);
		const body = await res.text();
		assert.deepEqual(JSON.parse(body), want, name);
		assert.doesNotMatch(body, /u1|cards/);
		assert.deepEqual(cards.ops, [`head ${FIXTURE_KEY}`], name);
	}
});

test("public card links use caches.default without leaking Vary: Origin into the cache entry, while private links bypass edge cache", async () => {
	const cards = stored();
	const store = new Map<string, Response>();
	const pending: Promise<unknown>[] = [];
	const origCaches = globalThis.caches;
	(globalThis as Record<string, unknown>).caches = {
		default: {
			match: async (req: Request) => store.get(req.url)?.clone(),
			put: async (req: Request, res: Response) => {
				const bytes = new Uint8Array(await res.arrayBuffer());
				store.set(
					req.url,
					new Response(bytes, { status: res.status, headers: res.headers }),
				);
			},
		},
	};
	const ctx = {
		waitUntil(p: Promise<unknown>) {
			pending.push(p);
		},
	};
	try {
		const pub1 = await signLink({
			query: { "response-cache-control": "public, max-age=3600" },
			date: "20261201T060000Z",
		});
		const pub2 = await signLink({
			query: { "response-cache-control": "public, max-age=3600" },
			date: "20261201T070000Z",
		});
		const first = await handle(
			new Request(pub1, { headers: { origin: ORIGIN } }),
			envOf(cards),
			SIGNED_AT,
			ctx,
		);
		assert.equal(first.status, 200);
		assert.deepEqual(new Uint8Array(await first.arrayBuffer()), JPEG);
		assert.equal(first.headers.get("access-control-allow-origin"), ORIGIN);
		await Promise.all(pending);
		assert.equal(store.size, 1);
		const cached = [...store.values()][0]!;
		assert.equal(cached.headers.get("vary"), null);
		assert.equal(cached.headers.get("access-control-allow-origin"), null);

		const second = await handle(
			new Request(pub2, { headers: { origin: ORIGIN } }),
			envOf(cards),
			SIGNED_AT + 3_600_000,
			ctx,
		);
		assert.equal(second.status, 200);
		assert.deepEqual(new Uint8Array(await second.arrayBuffer()), JPEG);
		assert.equal(second.headers.get("access-control-allow-origin"), ORIGIN);
		assert.equal(second.headers.get("vary"), "Origin");
		assert.deepEqual(cards.ops, [`get ${FIXTURE_KEY}`]);

		const etag = first.headers.get("etag");
		assert.ok(etag);
		const notMod = await handle(
			new Request(pub2, {
				headers: { origin: ORIGIN, "if-none-match": etag },
			}),
			envOf(cards),
			SIGNED_AT + 3_600_000,
			ctx,
		);
		assert.equal(notMod.status, 304);
		assert.equal(notMod.headers.get("access-control-allow-origin"), ORIGIN);
		assert.deepEqual(cards.ops, [`get ${FIXTURE_KEY}`]);

		const priv = await handle(
			new Request(FIXTURE),
			envOf(cards),
			SIGNED_AT,
			ctx,
		);
		assert.equal(priv.status, 200);
		await priv.arrayBuffer();
		assert.equal(store.size, 1);
	} finally {
		(globalThis as Record<string, unknown>).caches = origCaches;
	}
});

test("a lookup takes only a saved card's key", async () => {
	const cards = stored();
	for (const key of [
		PARTIAL_KEY,
		FIXTURE_PREFIX,
		"cards/u1/b30/x.png",
		"chart/u1/b30/x.jpg",
	]) {
		const res = await call(await signed("GET", "l", key), {}, envOf(cards));
		await assertRefusal(res, 403);
	}
	assert.deepEqual(cards.ops, []);
});

test("PUT stores the body as a JPEG with the signed x-cache-control and ignores headers", async () => {
	const cards = new FakeCards();
	cards.time = SIGNED_AT + 5_000;
	const body = new Uint8Array([...JPEG, 9, 9]);
	const headers = {
		"cache-control": "max-age=999",
		"x-cache-control": "max-age=999",
		"content-type": "text/html",
		"content-disposition": "attachment",
	};
	const link = await signed("PUT", "c", PARTIAL_KEY, {
		"x-cache-control": FIXTURE_STORE_CACHE,
	});
	const res = await call(link, { method: "PUT", body, headers }, envOf(cards));
	assert.equal(res.status, 200);
	assert.equal(res.headers.get("cache-control"), "no-store");
	assert.deepEqual(await res.json(), { ok: true });
	assert.deepEqual(cards.objects.get(PARTIAL_KEY), {
		bytes: body,
		meta: { contentType: "image/jpeg", cacheControl: FIXTURE_STORE_CACHE },
		uploaded: SIGNED_AT + 5_000,
	});
	const plain = await signed("PUT", "c", FIXTURE_KEY);
	const saved = await call(
		plain,
		{ method: "PUT", body, headers },
		envOf(cards),
	);
	assert.equal(saved.status, 200);
	assert.deepEqual(cards.objects.get(FIXTURE_KEY)?.meta, {
		contentType: "image/jpeg",
	});
	const changed = link.replace("1800", "9999");
	assert.notEqual(changed, link);
	await assertRefusal(
		await call(changed, { method: "PUT", body }, envOf(cards)),
		403,
	);
	assert.deepEqual(cards.ops, [`put ${PARTIAL_KEY}`, `put ${FIXTURE_KEY}`]);
});

test("PUT refuses a missing body with 400 and a body over 16 MB with 413", async () => {
	const cards = new FakeCards();
	const link = await signed("PUT", "c", FIXTURE_KEY);
	const limit = 16 * 1024 * 1024;
	await assertRefusal(await call(link, { method: "PUT" }, envOf(cards)), 400);
	await assertRefusal(
		await call(link, { method: "PUT", body: new Uint8Array(0) }, envOf(cards)),
		400,
	);
	await assertRefusal(
		await call(
			link,
			{ method: "PUT", body: new Uint8Array(limit + 1) },
			envOf(cards),
		),
		413,
	);
	await assertRefusal(
		await call(
			link,
			{
				method: "PUT",
				body: new Uint8Array(8),
				headers: { "content-length": String(limit + 1) },
			},
			envOf(cards),
		),
		413,
	);
	assert.deepEqual(cards.ops, []);
	const full = await call(
		link,
		{ method: "PUT", body: new Uint8Array(limit) },
		envOf(cards),
	);
	assert.equal(full.status, 200);
	assert.equal(cards.objects.get(FIXTURE_KEY)?.bytes.length, limit);
});

test("DELETE removes one object, 204 whether or not it was there", async () => {
	const cards = stored().seed(PARTIAL_KEY, JPEG);
	const link = await signed("DELETE", "c", FIXTURE_KEY);
	for (let i = 0; i < 2; i++) {
		const res = await call(link, { method: "DELETE" }, envOf(cards));
		assert.equal(res.status, 204);
		assert.equal(res.body, null);
		assert.equal(res.headers.get("cache-control"), "no-store");
		assert.equal(res.headers.get("vary"), "Origin");
	}
	assert.deepEqual([...cards.objects.keys()], [PARTIAL_KEY]);
	assert.deepEqual(cards.ops, [
		`delete ${FIXTURE_KEY}`,
		`delete ${FIXTURE_KEY}`,
	]);
});

test("a purge empties a user's folder, keeps the signed keep prefix and touches nothing else", async () => {
	const kept = [
		"cards/u1/b30/0123456789abcdef-a.jpg",
		"cards/u1/b30/0123456789abcdef-b.jpg",
	];
	const stale = [
		"cards/u1/b30/fedcba9876543210-a.jpg",
		"cards/u1/b30/1111111111111111-a.jpg",
	];
	const others = [
		"cards/u1/x30/fedcba9876543210-a.jpg",
		"cards/u10/b30/fedcba9876543210-a.jpg",
		"cards/u2/b30/fedcba9876543210-a.jpg",
		"cards-partial/u1/b30/fedcba9876543210-a.jpg",
	];
	const cards = new FakeCards();
	for (const key of [...kept, ...stale, ...others]) cards.seed(key, JPEG);
	const keep = await sealKey(FIXTURE_KEEP, FIXTURE_CARD.secret);
	const link = await signed("DELETE", "p", FIXTURE_PREFIX, { keep });
	const res = await call(link, { method: "DELETE" }, envOf(cards));
	assert.equal(res.status, 200);
	assert.equal(res.headers.get("cache-control"), "no-store");
	assert.deepEqual(await res.json(), { deleted: 2, truncated: false });
	assert.deepEqual(
		[...cards.objects.keys()].sort(),
		[...kept, ...others].sort(),
	);
	const folder = await signed("DELETE", "p", "cards/u1/");
	const all = await call(folder, { method: "DELETE" }, envOf(cards));
	assert.deepEqual(await all.json(), { deleted: 3, truncated: false });
	assert.deepEqual(
		[...cards.objects.keys()].sort(),
		others.filter((k) => !k.startsWith("cards/u1/")).sort(),
	);
});

test("a purge stops after 2,000 objects and says so; the next one finishes", async () => {
	const cards = new FakeCards();
	for (let i = 0; i < 2500; i++) {
		cards.seed(`cards-partial/u1/b30/${String(i).padStart(4, "0")}.jpg`, JPEG);
	}
	const link = await signed("DELETE", "p", "cards-partial/u1/");
	const first = await call(link, { method: "DELETE" }, envOf(cards));
	assert.deepEqual(await first.json(), { deleted: 2000, truncated: true });
	assert.equal(cards.objects.size, 500);
	assert.deepEqual(
		cards.ops.filter((op) => op.startsWith("delete")),
		["delete 1000 keys", "delete 1000 keys"],
	);
	const second = await call(link, { method: "DELETE" }, envOf(cards));
	assert.deepEqual(await second.json(), { deleted: 500, truncated: false });
	assert.equal(cards.objects.size, 0);
	const empty = await call(link, { method: "DELETE" }, envOf(cards));
	assert.deepEqual(await empty.json(), { deleted: 0, truncated: false });
});

test("a purge refuses a prefix outside a user's folder and a keep outside the prefix", async () => {
	const cards = stored().seed("cards/u1/b30/a.jpg", JPEG);
	for (const prefix of [
		"cards/",
		"cards-partial/",
		"cards",
		"cards/u1",
		"cards//",
		"cards/./",
		"cards/u1/../",
		"chart/u1/",
		"cards-other/u1/",
		"cards/u1/b30/x.jpg",
	]) {
		const link = await signed("DELETE", "p", prefix);
		await assertRefusal(
			await call(link, { method: "DELETE" }, envOf(cards)),
			403,
		);
	}
	for (const keep of [
		await sealKey("cards/u2/b30/", FIXTURE_CARD.secret),
		await sealKey("cards-partial/u1/b30/0", FIXTURE_CARD.secret),
		await sealKey(FIXTURE_KEEP, "othersecret"),
		"short",
	]) {
		const link = await signed("DELETE", "p", FIXTURE_PREFIX, { keep });
		await assertRefusal(
			await call(link, { method: "DELETE" }, envOf(cards)),
			403,
		);
	}
	assert.deepEqual(cards.ops, []);
	assert.equal(cards.objects.size, 2);
});

test("a GET-signed link is refused for PUT, DELETE and purge, and never reaches the bucket", async () => {
	const cards = stored();
	await assertRefusal(
		await call(FIXTURE, { method: "PUT", body: JPEG }, envOf(cards)),
		403,
	);
	await assertRefusal(
		await call(FIXTURE, { method: "DELETE" }, envOf(cards)),
		403,
	);
	const getPurge = await signed("GET", "p", FIXTURE_PREFIX);
	await assertRefusal(
		await call(getPurge, { method: "DELETE" }, envOf(cards)),
		403,
	);
	for (const route of ["/p/", "/l/"]) {
		const moved = FIXTURE.replace("/c/", route);
		const method = route === "/p/" ? "DELETE" : "GET";
		await assertRefusal(await call(moved, { method }, envOf(cards)), 403);
	}
	const deleteSigned = await signed("DELETE", "c", FIXTURE_KEY);
	await assertRefusal(
		await call(deleteSigned, { method: "PUT", body: JPEG }, envOf(cards)),
		403,
	);
	const putSigned = await signed("PUT", "c", FIXTURE_KEY);
	await assertRefusal(
		await call(putSigned, { method: "DELETE" }, envOf(cards)),
		403,
	);
	assert.deepEqual(cards.ops, []);
	assert.deepEqual(cards.objects.get(FIXTURE_KEY)?.bytes, JPEG);
});

test("a PUT- or DELETE-signed link is refused for GET and HEAD", async () => {
	const cards = stored();
	for (const method of ["PUT", "DELETE"]) {
		const link = await signed(method, "c", FIXTURE_KEY);
		await assertRefusal(await call(link, {}, envOf(cards)), 403);
		const head = await call(link, { method: "HEAD" }, envOf(cards));
		assert.equal(head.status, 403);
		assert.equal(head.body, null);
	}
	const lookup = await signed("DELETE", "l", FIXTURE_KEY);
	await assertRefusal(await call(lookup, {}, envOf(cards)), 403);
	assert.deepEqual(cards.ops, []);
});

test("the webui's write fixtures work a minute after signing and are refused after two", async () => {
	const put = new FakeCards();
	put.time = WRITE_AT;
	const storedPut = await call(
		WRITE_FIXTURES.put,
		{ method: "PUT", body: JPEG },
		envOf(put),
		WRITE_AT,
	);
	assert.equal(storedPut.status, 200);
	assert.deepEqual(put.objects.get(FIXTURE_KEY)?.meta, {
		contentType: "image/jpeg",
		cacheControl: FIXTURE_STORE_CACHE,
	});
	const lookup = await call(WRITE_FIXTURES.lookup, {}, envOf(put), WRITE_AT);
	assert.deepEqual(await lookup.json(), {
		card: { uploaded: WRITE_AT },
		partial: null,
	});
	const purgeCards = new FakeCards()
		.seed(`${FIXTURE_KEEP}a.jpg`, JPEG)
		.seed("cards/u1/b30/fedcba9876543210-a.jpg", JPEG);
	const purged = await call(
		WRITE_FIXTURES.purge,
		{ method: "DELETE" },
		envOf(purgeCards),
		WRITE_AT,
	);
	assert.deepEqual(await purged.json(), { deleted: 1, truncated: false });
	assert.deepEqual([...purgeCards.objects.keys()], [`${FIXTURE_KEEP}a.jpg`]);
	const removed = await call(
		WRITE_FIXTURES.delete,
		{ method: "DELETE" },
		envOf(put),
		WRITE_AT,
	);
	assert.equal(removed.status, 204);
	assert.equal(put.objects.size, 0);
	const late = stored();
	const requests: [string, RequestInit][] = [
		[WRITE_FIXTURES.put, { method: "PUT", body: JPEG }],
		[WRITE_FIXTURES.delete, { method: "DELETE" }],
		[WRITE_FIXTURES.lookup, {}],
		[WRITE_FIXTURES.purge, { method: "DELETE" }],
	];
	for (const [url, init] of requests) {
		await assertRefusal(await call(url, init, envOf(late), WRITE_LATE), 403);
	}
	assert.deepEqual(late.ops, []);
});

test("a failing bucket on a write, lookup or purge is a 502 that logs only the error name", async () => {
	const cards = stored();
	cards.broken = true;
	const errors = quietErrors();
	try {
		const requests: [string, RequestInit][] = [
			[await signed("PUT", "c", FIXTURE_KEY), { method: "PUT", body: JPEG }],
			[await signed("DELETE", "c", FIXTURE_KEY), { method: "DELETE" }],
			[await signed("GET", "l", FIXTURE_KEY), {}],
			[await signed("DELETE", "p", FIXTURE_PREFIX), { method: "DELETE" }],
		];
		for (const [url, init] of requests) {
			await assertRefusal(await call(url, init, envOf(cards)), 502);
		}
	} finally {
		errors.restore();
	}
	assert.deepEqual(errors.logged, [
		["card store failed", "Error"],
		["card delete failed", "Error"],
		["card lookup failed", "Error"],
		["card purge failed", "Error"],
	]);
});

test("WebP cards are stored and served as image/webp", async () => {
	const webpKey = FIXTURE_KEY.replace(/\.jpg$/, ".webp");
	const webpBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 1, 2, 3, 4]);
	const cards = new FakeCards();
	const putUrl = await signed("PUT", "c", webpKey);
	const putRes = await call(
		putUrl,
		{ method: "PUT", body: webpBytes },
		envOf(cards),
	);
	assert.equal(putRes.status, 200);
	assert.equal(cards.objects.get(webpKey)?.meta?.contentType, "image/webp");
	const getUrl = await signed("GET", "c", webpKey, {
		"response-cache-control": "private, max-age=3600",
	});
	const getRes = await call(getUrl, {}, envOf(cards));
	assert.equal(getRes.status, 200);
	assert.equal(getRes.headers.get("content-type"), "image/webp");
	assert.deepEqual(new Uint8Array(await getRes.arrayBuffer()), webpBytes);
});

test("matching If-None-Match returns 304 without body", async () => {
	const cards = new FakeCards();
	cards.seed(FIXTURE_KEY, JPEG);
	const first = await call(FIXTURE, {}, envOf(cards));
	assert.equal(first.status, 200);
	const etag = first.headers.get("etag") ?? "";
	assert.ok(etag.length > 0);
	const hit = await call(
		FIXTURE,
		{ headers: { "if-none-match": etag } },
		envOf(cards),
	);
	assert.equal(hit.status, 304);
	assert.equal(hit.headers.get("etag"), etag);
	assert.equal(await hit.text(), "");
	const headHit = await call(
		FIXTURE,
		{ method: "HEAD", headers: { "if-none-match": `W/${etag}` } },
		envOf(cards),
	);
	assert.equal(headHit.status, 304);
	const mismatchWithIfMatch = await call(
		FIXTURE,
		{ headers: { "if-none-match": '"other"', "if-match": '"wrong"' } },
		envOf(cards),
	);
	assert.equal(mismatchWithIfMatch.status, 200);
	assert.equal(cards.lastOnlyIf?.get("if-match"), null);
	assert.equal(cards.lastOnlyIf?.get("if-none-match"), '"other"');
});
