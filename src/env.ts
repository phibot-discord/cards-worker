export type R2HTTPMetadata = {
	contentType?: string;
	contentDisposition?: string;
	cacheControl?: string;
};

export type R2Object = {
	key: string;
	size: number;
	httpEtag: string;
	uploaded: Date;
	httpMetadata?: R2HTTPMetadata;
};

export type R2ObjectBody = R2Object & {
	body: ReadableStream;
};

export type R2PutOptions = {
	httpMetadata?: R2HTTPMetadata;
};

export type R2ListOptions = {
	prefix?: string;
	cursor?: string;
	limit?: number;
};

export type R2Objects = {
	objects: R2Object[];
	truncated: boolean;
	cursor?: string;
};

export type R2Bucket = {
	get(
		key: string,
		options?: { onlyIf?: Headers },
	): Promise<R2ObjectBody | R2Object | null>;
	head(key: string): Promise<R2Object | null>;
	put(
		key: string,
		value: ArrayBuffer | Uint8Array,
		options?: R2PutOptions,
	): Promise<R2Object | null>;
	delete(keys: string | string[]): Promise<void>;
	list(options?: R2ListOptions): Promise<R2Objects>;
};

export type Env = {
	CARDS: R2Bucket;
	ALLOWED_ORIGINS?: string;
	CARD_KEY_ID?: string;
	CARD_KEY_SECRET?: string;
};

export type WaitUntilCtx = {
	waitUntil(promise: Promise<unknown>): void;
};
