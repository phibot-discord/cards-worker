export const ALGORITHM = "AWS4-HMAC-SHA256";
export const REGION = "auto";
export const SERVICE = "s3";
export const MAX_EXPIRES_SEC = 604800;
export const MAX_SKEW_MS = 5 * 60 * 1000;

const AMZ_DATE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;
const EXPIRES = /^[1-9]\d{0,5}$/;
const SIGNATURE = /^[0-9a-f]{64}$/;
const HEADER_VALUE = /^[\x20-\x7e]+$/;
const SIGNED_PATH = /^\/([clp])\/([A-Za-z0-9_-]{40,1024})$/;
const TOKEN = /^[A-Za-z0-9_-]{40,1024}$/;
const SAVED = "cards/";
const PARTIAL = "cards-partial/";
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export type CardKey = { id: string; secret: string };

export type VerifiedLink = {
	key: string;
	cacheControl?: string;
	disposition?: string;
	storeCacheControl?: string;
	storeContentType?: string;
};

export type CardRoute = "c" | "l" | "p";

export type Verified =
	| ({ route: "c" } & VerifiedLink)
	| { route: "l"; key: string; partial: string }
	| { route: "p"; prefix: string; keep?: string };

const FOLDERS = new Set(["cards", "cards-partial"]);
const CONTENT_TYPES = new Set(["image/webp", "image/jpeg"]);

export function uriEncode(value: string): string {
	return encodeURIComponent(value).replace(
		/[!'()*]/g,
		(c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
	);
}

export function canonicalQuery(params: Iterable<[string, string]>): string {
	return [...params]
		.map(([k, v]) => [uriEncode(k), uriEncode(v)] as const)
		.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
		.map(([k, v]) => `${k}=${v}`)
		.join("&");
}

export function signingMethod(method: string): string {
	return method === "HEAD" ? "GET" : method;
}

export function canonicalRequest(
	method: string,
	path: string,
	query: string,
	host: string,
): string {
	return [
		signingMethod(method),
		path,
		query,
		`host:${host}\n`,
		"host",
		"UNSIGNED-PAYLOAD",
	].join("\n");
}

export function credentialScope(amzDate: string): string {
	return `${amzDate.slice(0, 8)}/${REGION}/${SERVICE}/aws4_request`;
}

function hex(bytes: ArrayBuffer): string {
	return [...new Uint8Array(bytes)]
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

async function hmac(
	key: Uint8Array<ArrayBuffer>,
	data: string,
): Promise<Uint8Array<ArrayBuffer>> {
	const imported = await crypto.subtle.importKey(
		"raw",
		key,
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	return new Uint8Array(
		await crypto.subtle.sign("HMAC", imported, encoder.encode(data)),
	);
}

type TokenKeyPair = {
	aes: CryptoKey;
	mac: CryptoKey;
	sepAes: CryptoKey;
	sepMac: CryptoKey;
};

const signingKeyCache = new Map<string, CryptoKey>();
const tokenKeyCache = new Map<string, TokenKeyPair>();
const KEY_CACHE_MAX = 16;

function boundedSet<K, V>(map: Map<K, V>, k: K, v: V): V {
	if (map.size >= KEY_CACHE_MAX) {
		const oldest = map.keys().next().value;
		if (oldest !== undefined) map.delete(oldest);
	}
	map.set(k, v);
	return v;
}

async function dailySigningKey(
	secret: string,
	day: string,
): Promise<CryptoKey> {
	const cacheKey = `${day}\0${secret}`;
	const hit = signingKeyCache.get(cacheKey);
	if (hit) return hit;
	let key = await hmac(encoder.encode(`AWS4${secret}`), day);
	for (const part of [REGION, SERVICE, "aws4_request"]) {
		key = await hmac(key, part);
	}
	const imported = await crypto.subtle.importKey(
		"raw",
		key,
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	return boundedSet(signingKeyCache, cacheKey, imported);
}

export async function signCanonical(
	canonical: string,
	secret: string,
	amzDate: string,
): Promise<string> {
	const [digest, key] = await Promise.all([
		crypto.subtle.digest("SHA-256", encoder.encode(canonical)),
		dailySigningKey(secret, amzDate.slice(0, 8)),
	]);
	const toSign = [ALGORITHM, amzDate, credentialScope(amzDate), hex(digest)];
	const sig = await crypto.subtle.sign(
		"HMAC",
		key,
		encoder.encode(toSign.join("\n")),
	);
	return hex(sig);
}

export function equalText(a: string, b: string): boolean {
	const n = Math.max(a.length, b.length);
	let diff = a.length ^ b.length;
	for (let i = 0; i < n; i++) {
		diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
	}
	return diff === 0;
}

function decode(part: string): string | undefined {
	try {
		return decodeURIComponent(part);
	} catch {
		return undefined;
	}
}

export function toBase64Url(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> | undefined {
	let binary: string;
	try {
		binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
	} catch {
		return undefined;
	}
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return toBase64Url(bytes) === text ? bytes : undefined;
}

export function signedPath(
	pathname: string,
): { route: CardRoute; token: string } | undefined {
	const m = SIGNED_PATH.exec(pathname);
	if (!m) return undefined;
	return { route: m[1] as CardRoute, token: m[2] ?? "" };
}

export function cardToken(pathname: string): string | undefined {
	const path = signedPath(pathname);
	return path?.route === "c" ? path.token : undefined;
}

export function cardKeyAllowed(key: string): boolean {
	const segments = key.split("/");
	return (
		segments.length >= 2 &&
		FOLDERS.has(segments[0] ?? "") &&
		segments.every((s) => s !== "" && s !== "." && s !== "..") &&
		(key.endsWith(".webp") || key.endsWith(".jpg"))
	);
}

export function contentTypeForKey(key: string): string {
	return key.endsWith(".webp") ? "image/webp" : "image/jpeg";
}

export function cardPrefixAllowed(prefix: string): boolean {
	const segments = prefix.split("/");
	return (
		segments.length >= 3 &&
		FOLDERS.has(segments[0] ?? "") &&
		segments.at(-1) === "" &&
		segments.slice(1, -1).every((s) => s !== "" && s !== "." && s !== "..")
	);
}

export function partialKeyOf(key: string): string | undefined {
	return key.startsWith(SAVED) ? PARTIAL + key.slice(SAVED.length) : undefined;
}

async function derivedKey(
	domain: string,
	secret: string,
): Promise<Uint8Array<ArrayBuffer>> {
	return new Uint8Array(
		await crypto.subtle.digest(
			"SHA-256",
			encoder.encode(`${domain}\n${secret}`),
		),
	);
}

export async function pathKey(
	secret: string,
): Promise<Uint8Array<ArrayBuffer>> {
	return derivedKey("phi-card-path", secret);
}

async function tokenKeys(secret: string): Promise<TokenKeyPair> {
	const hit = tokenKeyCache.get(secret);
	if (hit) return hit;
	const [legacyBytes, encBytes, macBytes] = await Promise.all([
		pathKey(secret),
		derivedKey("phi-card-enc", secret),
		derivedKey("phi-card-mac", secret),
	]);
	const [aes, mac, sepAes, sepMac] = await Promise.all([
		crypto.subtle.importKey("raw", legacyBytes, "AES-GCM", false, ["decrypt"]),
		crypto.subtle.importKey(
			"raw",
			legacyBytes,
			{ name: "HMAC", hash: "SHA-256" },
			false,
			["sign"],
		),
		crypto.subtle.importKey("raw", encBytes, "AES-GCM", false, ["decrypt"]),
		crypto.subtle.importKey(
			"raw",
			macBytes,
			{ name: "HMAC", hash: "SHA-256" },
			false,
			["sign"],
		),
	]);
	return boundedSet(tokenKeyCache, secret, { aes, mac, sepAes, sepMac });
}

async function openWithKeys(
	raw: Uint8Array<ArrayBuffer>,
	aes: CryptoKey,
	mac: CryptoKey,
): Promise<string | undefined> {
	const nonce = raw.slice(0, NONCE_BYTES);
	let key: string;
	try {
		key = decoder.decode(
			await crypto.subtle.decrypt(
				{ name: "AES-GCM", iv: nonce, tagLength: TAG_BYTES * 8 },
				aes,
				raw.slice(NONCE_BYTES),
			),
		);
	} catch {
		return undefined;
	}
	const expected = new Uint8Array(
		await crypto.subtle.sign("HMAC", mac, encoder.encode(key)),
	).slice(0, NONCE_BYTES);
	return equalText(hex(expected.buffer), hex(nonce.buffer)) ? key : undefined;
}

export async function openCardToken(
	token: string,
	secret: string,
): Promise<string | undefined> {
	const raw = fromBase64Url(token);
	if (!raw || raw.length <= NONCE_BYTES + TAG_BYTES) return undefined;
	const keys = await tokenKeys(secret);
	return (
		(await openWithKeys(raw, keys.aes, keys.mac)) ??
		(await openWithKeys(raw, keys.sepAes, keys.sepMac))
	);
}

function queryParams(search: string): Map<string, string> | undefined {
	const params = new Map<string, string>();
	const raw = search.startsWith("?") ? search.slice(1) : search;
	if (!raw) return params;
	for (const pair of raw.split("&")) {
		const at = pair.indexOf("=");
		const name = decode(at < 0 ? pair : pair.slice(0, at));
		const value = decode(at < 0 ? "" : pair.slice(at + 1));
		if (!name || value === undefined || params.has(name)) return undefined;
		params.set(name, value);
	}
	return params;
}

export function amzTime(value: string): number | undefined {
	const m = AMZ_DATE.exec(value);
	if (!m) return undefined;
	const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.000Z`;
	const time = Date.parse(iso);
	if (!Number.isFinite(time)) return undefined;
	return new Date(time).toISOString() === iso ? time : undefined;
}

function headerValue(value: string | undefined): boolean {
	return value === undefined || HEADER_VALUE.test(value);
}

export async function verifyRequest(
	url: URL,
	card: CardKey,
	now: number,
	method: string,
): Promise<Verified | undefined> {
	const path = signedPath(url.pathname);
	const params = queryParams(url.search);
	if (!path || !params || !card.id || !card.secret) return undefined;
	const date = params.get("X-Amz-Date") ?? "";
	const signedAt = amzTime(date);
	const expires = params.get("X-Amz-Expires") ?? "";
	const signature = params.get("X-Amz-Signature") ?? "";
	const cacheControl = params.get("response-cache-control");
	const disposition = params.get("response-content-disposition");
	const storeCacheControl = params.get("x-cache-control");
	const storeContentType = params.get("x-content-type");
	const keep = params.get("keep");
	if (
		signedAt === undefined ||
		params.get("X-Amz-Algorithm") !== ALGORITHM ||
		params.get("X-Amz-Credential") !== `${card.id}/${credentialScope(date)}` ||
		params.get("X-Amz-SignedHeaders") !== "host" ||
		!EXPIRES.test(expires) ||
		Number(expires) > MAX_EXPIRES_SEC ||
		!SIGNATURE.test(signature) ||
		!headerValue(cacheControl) ||
		!headerValue(disposition) ||
		!headerValue(storeCacheControl) ||
		(storeContentType !== undefined && !CONTENT_TYPES.has(storeContentType)) ||
		(keep !== undefined && !TOKEN.test(keep))
	) {
		return undefined;
	}
	if (now > signedAt + Number(expires) * 1000) return undefined;
	if (signedAt > now + MAX_SKEW_MS) return undefined;
	params.delete("X-Amz-Signature");
	const canonical = canonicalRequest(
		method,
		url.pathname,
		canonicalQuery(params),
		url.host,
	);
	const expected = await signCanonical(canonical, card.secret, date);
	if (!equalText(expected, signature)) return undefined;
	const key = await openCardToken(path.token, card.secret);
	if (!key) return undefined;
	if (path.route === "p") {
		if (!cardPrefixAllowed(key)) return undefined;
		if (keep === undefined) return { route: "p", prefix: key };
		const kept = await openCardToken(keep, card.secret);
		if (!kept?.startsWith(key)) return undefined;
		return { route: "p", prefix: key, keep: kept };
	}
	if (!cardKeyAllowed(key)) return undefined;
	if (path.route === "l") {
		const partial = partialKeyOf(key);
		return partial ? { route: "l", key, partial } : undefined;
	}
	return {
		route: "c",
		key,
		...(cacheControl === undefined ? {} : { cacheControl }),
		...(disposition === undefined ? {} : { disposition }),
		...(storeCacheControl === undefined ? {} : { storeCacheControl }),
		...(storeContentType === undefined ? {} : { storeContentType }),
	};
}

export async function verifyCardLink(
	url: URL,
	card: CardKey,
	now: number,
	method = "GET",
): Promise<VerifiedLink | undefined> {
	const verified = await verifyRequest(url, card, now, method);
	if (verified?.route !== "c") return undefined;
	const { route: _, ...link } = verified;
	return link;
}
