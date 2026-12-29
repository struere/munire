export type BenchPlatform = 'windows-x64' | 'macos-arm64';
export type BenchMode = 'native' | 'interpreted';
export type BenchGroup =
	| 'hash'
	| 'mac'
	| 'kdf'
	| 'aead'
	| 'envelope'
	| 'curve'
	| 'encoding'
	| 'random'
	| 'startup';
export type BenchMetric = 'throughput' | 'latency';
export type BenchVerdict = 'win' | 'tie' | 'loss' | '';

export interface PublishedRow {
	platform: BenchPlatform;
	mode: BenchMode;
	group: BenchGroup;
	operation: string;
	bytes: number | null;
	metric: BenchMetric;
	munire_ns: number;
	munire_spread: number;
	reference_ns: number | null;
	reference_spread: number | null;
	lead: number | null;
	verdict: BenchVerdict;
	runs: number;
	source: string[];
	sourceLinks: { path: string; href: string; githubHref: string }[];
}

export interface PlatformMeta {
	label: string;
	cpu: string;
	os: string;
	runtime: string;
	commit: string;
	date: string;
	method: string;
	files: string[];
	[key: string]: unknown;
}

export interface PublishedMeta {
	generated_by: string;
	reference: {
		name: string;
		version: string;
		url: string;
		[key: string]: unknown;
	};
	platforms: Record<string, PlatformMeta>;
	units: Record<string, unknown>;
	notes: string[];
	[key: string]: unknown;
}

export interface DownloadItem {
	filename: string;
	repoPath: string;
	href: string;
	githubHref: string;
	label: string;
	description: string;
	rows?: number;
	bytes: number;
}

export interface BenchmarksData {
	version: string;
	repoUrl: string;
	meta: PublishedMeta;
	platforms: BenchPlatform[];
	modes: BenchMode[];
	groups: BenchGroup[];
	sizes: number[];
	rows: PublishedRow[];
	downloads: DownloadItem[];
	rawDownloads: DownloadItem[];
}

export interface QuickStartTab {
	id: string;
	label: string;
	title: string;
	code: string;
	note: string;
}

export interface QuickStartData {
	tabs: QuickStartTab[];
	lead: string;
}

export interface HomeData {
	version: string;
	repoUrl: string;
	tagline: string;
	statusNote: string;
}

export interface EnvelopeCase {
	id: string;
	label: string;
	description: string;
	aad: string;
	aadHex: string;
	keyName: string;
	keyHex: string;
	sealedHex: string;
	alteredOffset: number | null;
	alteredByteBefore: string | null;
	alteredByteAfter: string | null;
	outcome: 'ok' | 'nil';
	plaintext: string | null;
	note: string;
}

export interface AeadCase {
	id: string;
	label: string;
	keyHex: string;
	nonceHex: string;
	aad: string;
	aadHex: string;
	plaintext: string;
	plaintextHex: string;
	sealedHex: string;
	ciphertextHex: string;
	tagHex: string;
	openWithRightAad: string;
	openWithWrongAad: null;
	openWithFlippedBit: null;
	openWithWrongKey: null;
}

export interface EnvelopeFixture {
	schema: number;
	recordedWith: string;
	note: string;
	publicTestKeyLabel: string;
	publicTestKeyHex: string;
	wrongKeyHex: string;
	envelope: {
		plaintext: string;
		plaintextHex: string;
		aad: string;
		aadHex: string;
		versionByte: number;
		versionHex: string;
		nonceHex: string;
		ciphertextHex: string;
		tagHex: string;
		sealedHex: string;
		totalBytes: number;
		cases: EnvelopeCase[];
	};
	deterministicAead: AeadCase[];
}
