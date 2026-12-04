import {
	ALGORITHM,
	type CardKey,
	canonicalQuery,
	canonicalRequest,
	credentialScope,
	pathKey,
	signCanonical,
	toBase64Url,
} from "./verify.ts";

export const FIXTURE =
	"https://cards.phibot.dev/c/gKXMCZEflaEtxShx3pKw30o2l5m_RhGRYub9jIh5Ld5ruazNv2XVNsK1YzoWN67PdjzRUGwPmZfpLGeX-4sk-Ed_eln12msjaOm8Z0RUw1DNUTPmPCTqDu_NG-zd1w?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=testkeyid%2F20261201%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261201T060000Z&X-Amz-Expires=7200&X-Amz-SignedHeaders=host&response-cache-control=private%2C%20max-age%3D3600&X-Amz-Signature=635892512ac3dd3b932b162f5ef01a67649e02ea38accd29b32cf25cfd41c2d6";
export const FIXTURE_KEY =
	"cards/u1/b30/0123456789abcdef-0123456789abcdef0123456789abcdef.jpg";
export const FIXTURE_CARD: CardKey = { id: "testkeyid", secret: "testsecret" };
export const FIXTURE_CACHE = "private, max-age=3600";
export const SIGNED_AT = Date.UTC(2026, 11, 1, 6);

export const WRITE_FIXTURES = {
	put: "https://cards.phibot.dev/c/gKXMCZEflaEtxShx3pKw30o2l5m_RhGRYub9jIh5Ld5ruazNv2XVNsK1YzoWN67PdjzRUGwPmZfpLGeX-4sk-Ed_eln12msjaOm8Z0RUw1DNUTPmPCTqDu_NG-zd1w?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=testkeyid%2F20261201%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261201T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host&x-cache-control=max-age%3D1800%2C%20phi-tries%3D3&X-Amz-Signature=d860855dd7ad5f41c44b9711d9f32eb411293b154485ecd69469068ed745134f",
	delete:
		"https://cards.phibot.dev/c/gKXMCZEflaEtxShx3pKw30o2l5m_RhGRYub9jIh5Ld5ruazNv2XVNsK1YzoWN67PdjzRUGwPmZfpLGeX-4sk-Ed_eln12msjaOm8Z0RUw1DNUTPmPCTqDu_NG-zd1w?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=testkeyid%2F20261201%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261201T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host&X-Amz-Signature=b2392c236e390c27c56b7eaa7cb9f59d2ee46448e4531a274355b9067ac29b49",
	lookup:
		"https://cards.phibot.dev/l/gKXMCZEflaEtxShx3pKw30o2l5m_RhGRYub9jIh5Ld5ruazNv2XVNsK1YzoWN67PdjzRUGwPmZfpLGeX-4sk-Ed_eln12msjaOm8Z0RUw1DNUTPmPCTqDu_NG-zd1w?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=testkeyid%2F20261201%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261201T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host&X-Amz-Signature=df388e40ec4e58e4c2bee91ee89df1fc181533fdc3dfc566cbb930776c4203a8",
	purge:
		"https://cards.phibot.dev/p/jM5YGMAFJpZSxp9LV_M72y2-SeYkG0HTalcVZpBLhGHQx6izTVgSdLU?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=testkeyid%2F20261201%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261201T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host&keep=q4AQ1ZhWo8Jmq4MLF31OM_EVO8dRYXkdpS_9QGEcOD7BxX2HsH-npzh80t2bPKUIboETBjhvhjMRKQ&X-Amz-Signature=5b3fb633cba166eafc056b60caf09ae3c766625dfb0d464e5f1b43ecd9be3dd1",
};
export const FIXTURE_STORE_CACHE = "max-age=1800, phi-tries=3";
export const FIXTURE_PREFIX = "cards/u1/b30/";
export const FIXTURE_KEEP = "cards/u1/b30/0123456789abcdef-";

const encoder = new TextEncoder();

export async function sealKey(key: string, secret: string): Promise<string> {
	const bytes = await pathKey(secret);
	const mac = await crypto.subtle.importKey(
		"raw",
		bytes,
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const nonce = new Uint8Array(
		await crypto.subtle.sign("HMAC", mac, encoder.encode(key)),
	).slice(0, 12);
	const aes = await crypto.subtle.importKey("raw", bytes, "AES-GCM", false, [
		"encrypt",
	]);
	const sealed = new Uint8Array(
		await crypto.subtle.encrypt(
			{ name: "AES-GCM", iv: nonce },
			aes,
			encoder.encode(key),
		),
	);
	const out = new Uint8Array(nonce.length + sealed.length);
	out.set(nonce);
	out.set(sealed, nonce.length);
	return toBase64Url(out);
}

export type LinkOpts = {
	method?: string;
	origin?: string;
	key?: string;
	token?: string;
	sealWith?: string;
	path?: string;
	id?: string;
	secret?: string;
	date?: string;
	expires?: string;
	query?: Record<string, string>;
	params?: Record<string, string>;
};

export async function signLink(opts: LinkOpts = {}): Promise<string> {
	const origin = opts.origin ?? "https://cards.phibot.dev";
	const secret = opts.secret ?? FIXTURE_CARD.secret;
	const token =
		opts.token ??
		(await sealKey(opts.key ?? FIXTURE_KEY, opts.sealWith ?? secret));
	const path = opts.path ?? `/c/${token}`;
	const date = opts.date ?? "20261201T060000Z";
	const query = canonicalQuery(
		Object.entries({
			...opts.query,
			"X-Amz-Algorithm": ALGORITHM,
			"X-Amz-Credential": `${opts.id ?? FIXTURE_CARD.id}/${credentialScope(date)}`,
			"X-Amz-Date": date,
			"X-Amz-Expires": opts.expires ?? "7200",
			"X-Amz-SignedHeaders": "host",
			...opts.params,
		}),
	);
	const signature = await signCanonical(
		canonicalRequest(opts.method ?? "GET", path, query, new URL(origin).host),
		secret,
		date,
	);
	return `${origin}${path}?${query}&X-Amz-Signature=${signature}`;
}
