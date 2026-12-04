import assert from "node:assert/strict";
import test from "node:test";
import {
	FIXTURE,
	FIXTURE_CACHE,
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
import {
	amzTime,
	type CardKey,
	cardKeyAllowed,
	cardPrefixAllowed,
	cardToken,
	equalText,
	MAX_EXPIRES_SEC,
	openCardToken,
	signedPath,
	uriEncode,
	verifyCardLink,
	verifyRequest,
} from "./verify.ts";

const HOUR = 60 * 60 * 1000;
const AT = SIGNED_AT + HOUR;

const check = (link: string, now = AT, card: CardKey = FIXTURE_CARD) =>
	verifyCardLink(new URL(link), card, now);

function swap(c: string): string {
	return c === "a" ? "b" : "a";
}

function without(link: string, name: string): string {
	const [base, query = ""] = link.split("?");
	const kept = query.split("&").filter((p) => !p.startsWith(`${name}=`));
	return `${base}?${kept.join("&")}`;
}

const TOKEN = new URL(FIXTURE).pathname.slice(3);

function swapAt(text: string, i: number): string {
	return text.slice(0, i) + swap(text[i] ?? "") + text.slice(i + 1);
}

test("the webui fixture verifies within its window and opens to its object key", async () => {
	assert.deepEqual(await check(FIXTURE), {
		key: FIXTURE_KEY,
		cacheControl: FIXTURE_CACHE,
	});
	assert.equal(new URL(FIXTURE).pathname, `/c/${TOKEN}`);
	assert.equal(cardToken(new URL(FIXTURE).pathname), TOKEN);
	assert.equal(await openCardToken(TOKEN, FIXTURE_CARD.secret), FIXTURE_KEY);
	assert.equal(await sealKey(FIXTURE_KEY, FIXTURE_CARD.secret), TOKEN);
	for (const hidden of [FIXTURE_KEY, "u1", "cards/", "phi-web-cache"]) {
		assert.ok(!FIXTURE.includes(hidden), hidden);
	}
	assert.ok(await check(FIXTURE, SIGNED_AT));
	assert.ok(await check(FIXTURE, SIGNED_AT + 2 * HOUR));
});

test("the test signer reproduces the webui fixture", async () => {
	assert.equal(
		await signLink({ query: { "response-cache-control": FIXTURE_CACHE } }),
		FIXTURE,
	);
});

test("the fixture is refused once expired", async () => {
	assert.equal(await check(FIXTURE, SIGNED_AT + 2 * HOUR + 1000), undefined);
	assert.equal(await check(FIXTURE, SIGNED_AT + 30 * 24 * HOUR), undefined);
});

test("any changed character of the signature is refused", async () => {
	const url = new URL(FIXTURE);
	const signature = url.searchParams.get("X-Amz-Signature") ?? "";
	assert.equal(signature.length, 64);
	for (let i = 0; i < signature.length; i++) {
		const changed =
			signature.slice(0, i) + swap(signature[i] ?? "") + signature.slice(i + 1);
		const link = FIXTURE.replace(signature, changed);
		assert.equal(await check(link), undefined, `signature char ${i}`);
	}
});

test("a token changed by one character is refused, even when the link is signed again", async () => {
	for (let i = 0; i < TOKEN.length; i++) {
		const token = swapAt(TOKEN, i);
		const link = FIXTURE.replace(TOKEN, token);
		assert.notEqual(link, FIXTURE);
		assert.equal(await check(link), undefined, `token char ${i}`);
		const resigned = await signLink({
			token,
			query: { "response-cache-control": FIXTURE_CACHE },
		});
		assert.equal(await check(resigned), undefined, `signed token char ${i}`);
		assert.equal(await openCardToken(token, FIXTURE_CARD.secret), undefined);
	}
});

test("a token sealed with another secret does not open, though the link is validly signed", async () => {
	const link = await signLink({ sealWith: "othersecret" });
	assert.equal(await check(link), undefined);
	const token = new URL(link).pathname.slice(3);
	assert.notEqual(token, await sealKey(FIXTURE_KEY, FIXTURE_CARD.secret));
	assert.equal(await openCardToken(token, FIXTURE_CARD.secret), undefined);
	assert.equal(await openCardToken(token, "othersecret"), FIXTURE_KEY);
	assert.equal(await openCardToken(TOKEN, "othersecret"), undefined);
});

test("a token is the same for one key and differs between keys", async () => {
	const partial = FIXTURE_KEY.replace(/^cards\//, "cards-partial/");
	assert.equal(await sealKey(FIXTURE_KEY, FIXTURE_CARD.secret), TOKEN);
	assert.notEqual(await sealKey(partial, FIXTURE_CARD.secret), TOKEN);
	assert.notEqual(
		await sealKey(FIXTURE_KEY.replace("/u1/", "/u2/"), FIXTURE_CARD.secret),
		TOKEN,
	);
});

test("any changed character of the cache-control value is refused", async () => {
	const encoded = uriEncode(FIXTURE_CACHE);
	assert.ok(FIXTURE.includes(encoded));
	for (let i = 0; i < FIXTURE_CACHE.length; i++) {
		const value =
			FIXTURE_CACHE.slice(0, i) +
			swap(FIXTURE_CACHE[i] ?? "") +
			FIXTURE_CACHE.slice(i + 1);
		const link = FIXTURE.replace(encoded, uriEncode(value));
		assert.equal(await check(link), undefined, `cache-control char ${i}`);
	}
	assert.equal(
		await check(without(FIXTURE, "response-cache-control")),
		undefined,
		"dropping the parameter breaks the signature too",
	);
});

test("another host, key id or secret is refused", async () => {
	const evil = new URL(FIXTURE);
	evil.host = "evil.example";
	assert.equal(await check(evil.href), undefined);
	const port = new URL(FIXTURE);
	port.port = "8443";
	assert.equal(await check(port.href), undefined);
	assert.equal(
		await check(FIXTURE, AT, { ...FIXTURE_CARD, id: "other" }),
		undefined,
	);
	assert.equal(
		await check(FIXTURE, AT, { ...FIXTURE_CARD, secret: "testsecres" }),
		undefined,
	);
	assert.equal(await check(FIXTURE, AT, { id: "", secret: "" }), undefined);
});

test("a validly signed link outside cards/ is refused", async () => {
	for (const key of [
		"chart/u1/b30/x.jpg",
		"cardsx/u1/x.jpg",
		"cards/u1/b30/x.png",
		"cards/x.jpg.json",
	]) {
		const link = await signLink({ key });
		assert.equal(await check(link), undefined, key);
	}
	assert.ok(await check(await signLink()), "the same signer works for a card");
});

test("the old plain path is refused even when validly signed", async () => {
	for (const path of [
		`/phi-web-cache/${FIXTURE_KEY}`,
		`/phi-web-assets/${FIXTURE_KEY}`,
		`/${FIXTURE_KEY}`,
		`/c/${FIXTURE_KEY}`,
		`/c/${TOKEN}/`,
		`/c/${TOKEN}/x.jpg`,
	]) {
		assert.equal(cardToken(path), undefined, path);
		assert.equal(await check(await signLink({ path })), undefined, path);
	}
});

test("partial cards under cards-partial/ are cards too; other folders are not", async () => {
	const partial =
		"cards-partial/u1/b30/0123456789abcdef-0123456789abcdef0123456789abcdef.jpg";
	assert.equal(cardKeyAllowed(partial), true);
	assert.deepEqual(await check(await signLink({ key: partial })), {
		key: partial,
	});
	for (const key of [
		"cards-partials/u1/b30/x.jpg",
		"cards-partial-old/u1/x.jpg",
		"partial/u1/b30/x.jpg",
		"cards-partial/u1/b30/x.png",
		"cards-partial",
		"cards-partial/",
		"cards-partial/../cards/x.jpg",
		"cards-partial//x.jpg",
	]) {
		assert.equal(cardKeyAllowed(key), false, key);
		assert.equal(await check(await signLink({ key })), undefined, key);
	}
});

test("a link for one user's card does not open another user's card", async () => {
	const mine = await signLink({ key: "cards/u1/b30/a-b.jpg" });
	const token = new URL(mine).pathname.slice(3);
	assert.deepEqual(await check(mine), { key: "cards/u1/b30/a-b.jpg" });
	for (const key of [
		"cards/u2/b30/a-b.jpg",
		"cards/u1/x30/a-b.jpg",
		"cards-partial/u1/b30/a-b.jpg",
	]) {
		const other = await sealKey(key, FIXTURE_CARD.secret);
		const moved = mine.replace(token, other);
		assert.notEqual(moved, mine);
		assert.equal(await check(moved), undefined, key);
		assert.deepEqual(await check(await signLink({ key })), { key });
	}
});

test("a signed response-content-disposition comes back; a changed one is refused", async () => {
	const disposition = 'attachment; filename="b30.jpg"';
	const link = await signLink({
		query: { "response-content-disposition": disposition },
	});
	assert.deepEqual(await check(link), { key: FIXTURE_KEY, disposition });
	const swapped = link.replace(
		uriEncode(disposition),
		uriEncode('attachment; filename="x30.jpg"'),
	);
	assert.notEqual(swapped, link);
	assert.equal(await check(swapped), undefined);
	assert.equal(
		await check(without(link, "response-content-disposition")),
		undefined,
	);
	const broken = await signLink({
		query: { "response-content-disposition": "attachment\r\nX-Evil: 1" },
	});
	assert.equal(await check(broken), undefined);
});

test("card paths are /c/ and a base64url token of sensible length", () => {
	assert.equal(cardToken(`/c/${"A".repeat(40)}`), "A".repeat(40));
	assert.equal(cardToken(`/c/${"_-".repeat(512)}`), "_-".repeat(512));
	for (const path of [
		"/",
		"/robots.txt",
		"/c",
		"/c/",
		`/c/${"A".repeat(39)}`,
		`/c/${"A".repeat(1025)}`,
		`/c/${TOKEN}=`,
		`/c/${TOKEN.slice(0, 40)}+${TOKEN.slice(41)}`,
		`/c/${TOKEN.slice(0, 40)}/${TOKEN.slice(41)}`,
		`/c/${TOKEN.slice(0, 40)}%41${TOKEN.slice(41)}`,
		`/C/${TOKEN}`,
		`/c//${TOKEN}`,
		`/x/c/${TOKEN}`,
		`/phi-web-cache/${FIXTURE_KEY}`,
	]) {
		assert.equal(cardToken(path), undefined, path);
	}
});

test("a token that is not canonical base64url, or too short, does not open", async () => {
	const last = TOKEN.at(-1) ?? "";
	for (const token of [
		`${TOKEN.slice(0, -1)}${last === "A" ? "B" : "A"}`,
		`${TOKEN}A`,
		TOKEN.slice(0, -2),
		"A".repeat(38),
	]) {
		assert.equal(await openCardToken(token, FIXTURE_CARD.secret), undefined);
	}
});

test("decrypted keys need cards/ or cards-partial/, .jpg and clean segments", () => {
	assert.equal(cardKeyAllowed(FIXTURE_KEY), true);
	assert.equal(cardKeyAllowed("cards/a b/x.jpg"), true);
	for (const key of [
		"",
		"cards",
		"cards/",
		"cards/x.png",
		"chart/x.jpg",
		"phi-web-cache/cards/x.jpg",
		"cards//x.jpg",
		"cards/./x.jpg",
		"cards/../x.jpg",
		"/cards/x.jpg",
		"cards/x.jpg/",
	]) {
		assert.equal(cardKeyAllowed(key), false, key);
	}
});

test("malformed parameters are refused even when signed", async () => {
	const cases: [string, Parameters<typeof signLink>[0]][] = [
		["algorithm", { params: { "X-Amz-Algorithm": "AWS4-HMAC-SHA512" } }],
		[
			"credential region",
			{
				params: {
					"X-Amz-Credential": "testkeyid/20261201/us-east-1/s3/aws4_request",
				},
			},
		],
		[
			"credential service",
			{
				params: {
					"X-Amz-Credential": "testkeyid/20261201/auto/s4/aws4_request",
				},
			},
		],
		[
			"credential terminator",
			{
				params: {
					"X-Amz-Credential": "testkeyid/20261201/auto/s3/aws5_request",
				},
			},
		],
		[
			"credential day",
			{
				params: {
					"X-Amz-Credential": "testkeyid/20261130/auto/s3/aws4_request",
				},
			},
		],
		[
			"credential extra part",
			{
				params: {
					"X-Amz-Credential": "testkeyid/x/20261201/auto/s3/aws4_request",
				},
			},
		],
		["date format", { date: "2026-12-01T06:00:00Z" }],
		["date without zone", { date: "20261201T060000" }],
		["date month", { date: "20261301T060000Z" }],
		["date day", { date: "20260230T060000Z" }],
		["date hour", { date: "20261201T250000Z" }],
		["expires zero", { expires: "0" }],
		["expires negative", { expires: "-1" }],
		["expires too long", { expires: String(MAX_EXPIRES_SEC + 1) }],
		["expires fraction", { expires: "7200.5" }],
		["expires leading zero", { expires: "07200" }],
		["expires text", { expires: "soon" }],
		[
			"signed headers",
			{ params: { "X-Amz-SignedHeaders": "host;x-amz-date" } },
		],
		[
			"cache-control control char",
			{ query: { "response-cache-control": "a\nb" } },
		],
		["cache-control empty", { query: { "response-cache-control": "" } }],
	];
	for (const [name, opts] of cases) {
		const link = await signLink(opts);
		assert.equal(await check(link), undefined, name);
	}
	assert.ok(await check(await signLink({ expires: String(MAX_EXPIRES_SEC) })));
	assert.ok(await check(await signLink({ expires: "3601" })));
});

test("missing, repeated or undecodable parameters are refused", async () => {
	for (const name of [
		"X-Amz-Algorithm",
		"X-Amz-Credential",
		"X-Amz-Date",
		"X-Amz-Expires",
		"X-Amz-SignedHeaders",
		"X-Amz-Signature",
	]) {
		const link = without(FIXTURE, name);
		assert.notEqual(link, FIXTURE);
		assert.equal(await check(link), undefined, `without ${name}`);
	}
	const signature = new URL(FIXTURE).searchParams.get("X-Amz-Signature") ?? "";
	for (const link of [
		FIXTURE.split("?")[0] ?? "",
		FIXTURE.replace(signature, signature.toUpperCase()),
		FIXTURE.replace(signature, signature.slice(1)),
		FIXTURE.replace(signature, `${signature}0`),
		`${FIXTURE}&X-Amz-Signature=${signature}`,
		`${FIXTURE}&X-Amz-Expires=7200`,
		`${FIXTURE}&`,
		`${FIXTURE}&extra=%ZZ`,
		FIXTURE.replace(
			"X-Amz-Expires=7200",
			"X-Amz-Expires=7200&X-Amz-Expires=7200",
		),
	]) {
		assert.equal(await check(link), undefined, link.slice(-90));
	}
});

test("an extra signed parameter is covered by the signature", async () => {
	const link = await signLink({ query: { "x-id": "GetObject" } });
	assert.deepEqual(await check(link), { key: FIXTURE_KEY });
	assert.equal(await check(link.replace("GetObject", "PutObject")), undefined);
	assert.equal(await check(`${link}&x-extra=1`), undefined);
});

test("a link dated more than five minutes ahead is refused", async () => {
	const now = SIGNED_AT - 5 * 60 * 1000;
	assert.ok(await check(FIXTURE, now));
	assert.equal(await check(FIXTURE, now - 1000), undefined);
	assert.equal(await check(FIXTURE, SIGNED_AT - HOUR), undefined);
});

test("amz dates must be real UTC times", () => {
	assert.equal(amzTime("20261201T060000Z"), SIGNED_AT);
	assert.equal(amzTime("20240229T000000Z"), Date.UTC(2024, 1, 29));
	for (const bad of [
		"20250229T000000Z",
		"20261201T240000Z",
		"20261201T006000Z",
		"20261201T000060Z",
		"20261200T000000Z",
		"2026121T060000Z",
		" 20261201T060000Z",
		"",
	]) {
		assert.equal(amzTime(bad), undefined, bad);
	}
});

test("equalText compares whole strings", () => {
	assert.equal(equalText("abc", "abc"), true);
	assert.equal(equalText("abc", "abd"), false);
	assert.equal(equalText("abc", "ab"), false);
	assert.equal(equalText("", ""), true);
});

const PARTIAL_KEY = FIXTURE_KEY.replace(/^cards\//, "cards-partial/");
const WRITE_AT = SIGNED_AT + 60_000;
const WRITE_LATE = SIGNED_AT + 121_000;

const verify = (link: string, method: string, now = WRITE_AT) =>
	verifyRequest(new URL(link), FIXTURE_CARD, now, method);

test("the webui's write fixtures verify for their own method within two minutes", async () => {
	assert.deepEqual(await verify(WRITE_FIXTURES.put, "PUT"), {
		route: "c",
		key: FIXTURE_KEY,
		storeCacheControl: FIXTURE_STORE_CACHE,
	});
	assert.deepEqual(await verify(WRITE_FIXTURES.delete, "DELETE"), {
		route: "c",
		key: FIXTURE_KEY,
	});
	assert.deepEqual(await verify(WRITE_FIXTURES.lookup, "GET"), {
		route: "l",
		key: FIXTURE_KEY,
		partial: PARTIAL_KEY,
	});
	assert.deepEqual(await verify(WRITE_FIXTURES.purge, "DELETE"), {
		route: "p",
		prefix: FIXTURE_PREFIX,
		keep: FIXTURE_KEEP,
	});
	assert.ok(await verify(WRITE_FIXTURES.lookup, "HEAD"));
	assert.ok(await verify(WRITE_FIXTURES.put, "PUT", SIGNED_AT));
	assert.ok(await verify(WRITE_FIXTURES.put, "PUT", SIGNED_AT + 120_000));
	for (const link of Object.values(WRITE_FIXTURES)) {
		for (const hidden of [FIXTURE_KEY, "u1", "cards/", "cards-partial/"]) {
			assert.ok(!link.includes(hidden), hidden);
			assert.ok(!decodeURIComponent(link).includes(hidden), hidden);
		}
	}
});

test("the webui's write fixtures are refused after two minutes or for another method", async () => {
	const cases: [string, string][] = [
		[WRITE_FIXTURES.put, "PUT"],
		[WRITE_FIXTURES.delete, "DELETE"],
		[WRITE_FIXTURES.lookup, "GET"],
		[WRITE_FIXTURES.purge, "DELETE"],
	];
	for (const [link, method] of cases) {
		assert.equal(await verify(link, method, WRITE_LATE), undefined, method);
		for (const other of ["GET", "HEAD", "PUT", "DELETE", "POST"]) {
			if (other === method || (method === "GET" && other === "HEAD")) continue;
			assert.equal(
				await verify(link, other),
				undefined,
				`${method} as ${other}`,
			);
		}
	}
	assert.equal(
		await verifyCardLink(new URL(WRITE_FIXTURES.put), FIXTURE_CARD, WRITE_AT),
		undefined,
		"a store link is no read link",
	);
});

test("the test signer reproduces the webui's write fixtures", async () => {
	const at = async (route: string, key: string) =>
		`/${route}/${await sealKey(key, FIXTURE_CARD.secret)}`;
	const write = async (
		method: string,
		path: string,
		query: Record<string, string> = {},
	) => signLink({ method, path, expires: "120", query });
	assert.equal(
		await write("PUT", await at("c", FIXTURE_KEY), {
			"x-cache-control": FIXTURE_STORE_CACHE,
		}),
		WRITE_FIXTURES.put,
	);
	assert.equal(
		await write("DELETE", await at("c", FIXTURE_KEY)),
		WRITE_FIXTURES.delete,
	);
	assert.equal(
		await write("GET", await at("l", FIXTURE_KEY)),
		WRITE_FIXTURES.lookup,
	);
	assert.equal(
		await write("DELETE", await at("p", FIXTURE_PREFIX), {
			keep: await sealKey(FIXTURE_KEEP, FIXTURE_CARD.secret),
		}),
		WRITE_FIXTURES.purge,
	);
});

test("a changed or malformed x-cache-control is refused", async () => {
	const encoded = uriEncode(FIXTURE_STORE_CACHE);
	assert.ok(WRITE_FIXTURES.put.includes(encoded));
	const changed = WRITE_FIXTURES.put.replace(
		encoded,
		uriEncode("max-age=0, phi-tries=1"),
	);
	assert.equal(await verify(changed, "PUT"), undefined);
	const path = new URL(WRITE_FIXTURES.put).pathname;
	for (const value of ["", "a\nb", "max-age=1\r\nX-Evil: 1"]) {
		const link = await signLink({
			method: "PUT",
			path,
			query: { "x-cache-control": value },
		});
		assert.equal(await verify(link, "PUT", SIGNED_AT), undefined, value);
	}
});

test("signed paths are /c/, /l/ or /p/ with a token; only /c/ is a card link", () => {
	const token = "A".repeat(40);
	for (const route of ["c", "l", "p"] as const) {
		assert.deepEqual(signedPath(`/${route}/${token}`), { route, token });
	}
	assert.equal(cardToken(`/c/${token}`), token);
	for (const path of [
		`/l/${token}`,
		`/p/${token}`,
		`/x/${token}`,
		`/L/${token}`,
		`/p/${token}/`,
		"/p/",
	]) {
		assert.equal(cardToken(path), undefined, path);
	}
	assert.equal(signedPath(`/x/${token}`), undefined);
	assert.equal(signedPath(`/p/${"A".repeat(39)}`), undefined);
});

test("purge prefixes are a user's folder or below it, ending in a slash", () => {
	for (const prefix of [
		"cards/u1/",
		"cards-partial/u1/",
		"cards/u1/b30/",
		"cards/a b/",
	]) {
		assert.equal(cardPrefixAllowed(prefix), true, prefix);
	}
	for (const prefix of [
		"",
		"/",
		"cards",
		"cards/",
		"cards-partial/",
		"cards/u1",
		"cards//",
		"cards/u1//",
		"cards/./",
		"cards/../",
		"cards/u1/../",
		"/cards/u1/",
		"chart/u1/",
		"cards-partials/u1/",
		"cards/u1/b30/x.jpg",
	]) {
		assert.equal(cardPrefixAllowed(prefix), false, prefix);
	}
});

test("a lookup or purge token is refused on the wrong path, and a purge needs its signed keep", async () => {
	const lookupToken = await sealKey(FIXTURE_KEY, FIXTURE_CARD.secret);
	const asRead = await signLink({ path: `/c/${lookupToken}` });
	assert.deepEqual(await verify(asRead, "GET"), {
		route: "c",
		key: FIXTURE_KEY,
	});
	const prefixToken = await sealKey(FIXTURE_PREFIX, FIXTURE_CARD.secret);
	for (const route of ["c", "l"]) {
		const link = await signLink({ path: `/${route}/${prefixToken}` });
		assert.equal(await verify(link, "GET"), undefined, route);
	}
	const keepless = WRITE_FIXTURES.purge.replace(/&keep=[^&]+/, "");
	assert.notEqual(keepless, WRITE_FIXTURES.purge);
	assert.equal(await verify(keepless, "DELETE"), undefined);
});

test("WebP card keys and x-content-type are allowed; unknown content types are refused", async () => {
	const webp = FIXTURE_KEY.replace(/\.jpg$/, ".webp");
	assert.equal(cardKeyAllowed(webp), true);
	assert.equal(
		cardKeyAllowed(webp.replace(/^cards\//, "cards-partial/")),
		true,
	);
	assert.deepEqual(await check(await signLink({ key: webp })), { key: webp });
	const put = await signLink({
		method: "PUT",
		key: webp,
		expires: "120",
		query: { "x-content-type": "image/webp" },
	});
	assert.deepEqual(await verify(put, "PUT"), {
		route: "c",
		key: webp,
		storeContentType: "image/webp",
	});
	for (const bad of ["image/png", "text/html", ""]) {
		const link = await signLink({
			method: "PUT",
			key: webp,
			expires: "120",
			query: { "x-content-type": bad },
		});
		assert.equal(await verify(link, "PUT"), undefined, bad);
	}
});
