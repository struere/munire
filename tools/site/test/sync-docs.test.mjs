import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
	createLinkRewriter,
	parsePublishedBenchmarks,
	parseReadme,
	slugify,
	syncDocs,
} from '../scripts/sync-docs.mjs';
import { checkLinks } from '../scripts/check-links.mjs';

const VALID_README = `# Munire

*Munire*, Latin "to fortify". Zero-dependency cryptography for Roblox and standalone Luau.

> **Experimental and unaudited.** No independent expert has reviewed Munire.
> Do not rely on it for high-value secrets where audited platform crypto exists.

## Install

### Roblox Studio

Import \`Munire.rbxm\`.

### Rojo or Argon

Point \`$path\` at \`src\`.

### Standalone Luau and Lune

Require \`src\`.

### Smaller import

Require \`src/Lite.luau\`.

## Quick start

### Encrypt data

\`\`\`luau
local sealed = Munire.encrypt(key, "hi", "ctx")
\`\`\`

### Hash data

\`\`\`luau
local digest = Munire.sha256("abc")
\`\`\`

## What is included

| Purpose | Functions |
| --- | --- |
| Encryption | \`encrypt\`, \`decrypt\` |

See [API](docs/API.md#encrypting-data), [safe usage](docs/SAFE_USAGE.md), and [license](LICENSE).

## Performance

See [benchmarks](benchmarks/README.md#methodology).

## Contributing

Run \`lune run tools/verify.luau\`.
`;

const VALID_API = `# Munire API

## Encrypting data

Use \`encrypt\` and \`decrypt\`. See [Safe usage](SAFE_USAGE.md#threat-model) and [Design](DESIGN.md#envelope).
`;

const VALID_SAFE = `# Safe usage and limitations

## Threat model

Keep secret keys on the server. See [README](${'../README.md#smaller-import'}).
`;

const VALID_DESIGN = `# Munire design

## Envelope

Version, nonce, ciphertext, tag. See [src/](../src/).
`;

const VALID_BENCH = `# Munire benchmarks

## Methodology

Nothing measures Roblox itself. See [LICENSE](../LICENSE).
`;

const VALID_CHANGELOG = `# Changelog

## Unreleased

- Next changes.

## 0.1.0 - 27 December 2026

- Initial release.
`;

const FIXTURE_CSV = [
	'platform,mode,group,operation,bytes,metric,munire_ns,munire_spread,reference_ns,reference_spread,lead,verdict,runs,source',
	'windows-x64,native,hash,SHA-256,65536,throughput,182000,0.015,165000,0.012,0.907,loss,3,benchmarks/results/sample-win.csv',
	'windows-x64,native,envelope,encrypt,1024,throughput,32000,0.020,,,, ,3,benchmarks/results/sample-win.csv'.replace(', ,', ',,'),
	'windows-x64,interpreted,aead,ChaCha20-Poly1305,65536,throughput,8000000,0.018,10200000,0.021,1.275,win,3,benchmarks/results/sample-win.csv',
	'macos-arm64,native,startup,Load (full import),,latency,1400000,0.025,,,,,3,benchmarks/results/sample-mac.csv',
].join('\n');

const FIXTURE_META = readFileSync(new URL('./fixtures/published.meta.json', import.meta.url), 'utf8');

function writeFile(root, rel, content) {
	const abs = path.join(root, rel);
	mkdirSync(path.dirname(abs), { recursive: true });
	writeFileSync(abs, content, 'utf8');
}

function makeTempRepo() {
	const dir = mkdtempSync(path.join(os.tmpdir(), 'munire-site-test-'));
	const root = path.join(dir, 'repo');
	const siteDir = path.join(root, 'tools/site');
	mkdirSync(siteDir, { recursive: true });

	writeFile(root, 'LICENSE', 'MIT');
	writeFile(root, 'src/Lite.luau', 'local VERSION = "0.1.0"\nreturn { VERSION = VERSION }\n');
	writeFile(root, 'README.md', VALID_README);
	writeFile(root, 'docs/API.md', VALID_API);
	writeFile(root, 'docs/SAFE_USAGE.md', VALID_SAFE);
	writeFile(root, 'docs/DESIGN.md', VALID_DESIGN);
	writeFile(root, 'benchmarks/README.md', VALID_BENCH);
	writeFile(root, 'CHANGELOG.md', VALID_CHANGELOG);
	writeFile(root, 'benchmarks/results/published.csv', FIXTURE_CSV);
	writeFile(root, 'benchmarks/results/published.meta.json', FIXTURE_META);
	writeFile(root, 'benchmarks/results/sample-win.csv', 'operation,median_ns\nSHA-256,182000\n');
	writeFile(root, 'benchmarks/results/sample-mac.csv', 'operation,median_ns\nLoad,1400000\n');
	return { dir, root, siteDir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function snapshotTree(dir, prefix = '', out = {}) {
	for (const name of readdirSync(dir).sort()) {
		const abs = path.join(dir, name);
		const rel = prefix ? `${prefix}/${name}` : name;
		if (statSync(abs).isDirectory()) snapshotTree(abs, rel, out);
		else out[rel] = readFileSync(abs, 'utf8');
	}
	return out;
}

test('slugify matches GitHub heading slugs', () => {
	assert.equal(slugify('Safe usage and limitations'), 'safe-usage-and-limitations');
	assert.equal(slugify('`encrypt` / `decrypt`'), 'encrypt--decrypt');
	assert.equal(slugify('Rojo or Argon'), 'rojo-or-argon');
});

test('parseReadme extracts tagline, verbatim status note, quickstart tabs, and install subsections', () => {
	const parsed = parseReadme(VALID_README);
	assert.match(parsed.tagline, /Zero-dependency cryptography/);
	assert.match(parsed.statusNoteText, /^Experimental and unaudited\./);
	assert.match(parsed.statusNoteText, /high-value secrets/);
	assert.equal(parsed.quickstart.tabs.length, 2);
	assert.ok(parsed.gettingStartedSlugs.has('smaller-import'));
});

test('link rewriter maps canonical routes, README install anchors, repo files, and directories', () => {
	const env = makeTempRepo();
	try {
		const readme = parseReadme(VALID_README);
		const rw = createLinkRewriter({ root: env.root, gettingStartedSlugs: readme.gettingStartedSlugs });
		const out = rw.transform(
			'See [api](docs/API.md#encrypting-data), [lite](README.md#smaller-import), [lic](LICENSE), [src](src/).',
			{ srcFile: 'README.md', currentRoute: '/' }
		);
		assert.match(out, /\(\/munire\/api\/#encrypting-data\)/);
		assert.match(out, /\(\/munire\/getting-started\/#smaller-import\)/);
		assert.match(out, /\(https:\/\/github\.com\/struere\/munire\/blob\/main\/LICENSE\)/);
		assert.match(out, /\(https:\/\/github\.com\/struere\/munire\/tree\/main\/src\/\)/);
	} finally {
		env.cleanup();
	}
});

test('syncDocs succeeds cleanly and is byte-identical across repeated runs', () => {
	const env = makeTempRepo();
	try {
		const first = syncDocs({ root: env.root, siteDir: env.siteDir });
		assert.equal(first.version, '0.1.0');
		assert.equal(first.pages, 7);
		assert.equal(first.benchmarkRows, 4);

		const snap1 = {
			docs: snapshotTree(path.join(env.siteDir, 'src/content')),
			data: snapshotTree(path.join(env.siteDir, 'src/data')),
			pub: snapshotTree(path.join(env.siteDir, 'public/data')),
		};

		// Re-run from scratch (syncDocs deletes generated dirs itself)
		syncDocs({ root: env.root, siteDir: env.siteDir });
		const snap2 = {
			docs: snapshotTree(path.join(env.siteDir, 'src/content')),
			data: snapshotTree(path.join(env.siteDir, 'src/data')),
			pub: snapshotTree(path.join(env.siteDir, 'public/data')),
		};
		assert.deepEqual(snap2, snap1);

		// Verify Getting started order: Install -> Quick start -> What is included
		const gs = snap1.docs['docs/getting-started.md'];
		const iInstall = gs.indexOf('## Install');
		const iQuick = gs.indexOf('## Quick start');
		const iInc = gs.indexOf('## What is included');
		assert.ok(iInstall > 0 && iQuick > iInstall && iInc > iQuick);
		assert.match(snap1.docs['fragments/status-note.md'], /Experimental and unaudited\./);
	} finally {
		env.cleanup();
	}
});

test('syncDocs fails on missing input file', () => {
	const env = makeTempRepo();
	try {
		rmSync(path.join(env.root, 'docs/SAFE_USAGE.md'));
		assert.throws(() => syncDocs({ root: env.root, siteDir: env.siteDir }), /missing input file: docs\/SAFE_USAGE\.md/);
	} finally {
		env.cleanup();
	}
});

test('syncDocs fails on missing required heading or wrong H1', () => {
	const env = makeTempRepo();
	try {
		writeFile(env.root, 'docs/API.md', '# Wrong title\n');
		assert.throws(() => syncDocs({ root: env.root, siteDir: env.siteDir }), /expected H1 "# Munire API"/);

		writeFile(env.root, 'docs/API.md', VALID_API);
		writeFile(env.root, 'README.md', VALID_README.replace('### Rojo or Argon', '### Other tool'));
		assert.throws(() => syncDocs({ root: env.root, siteDir: env.siteDir }), /missing required subsection "### Rojo or Argon"/);
	} finally {
		env.cleanup();
	}
});

test('syncDocs fails on broken internal anchor and missing repository file', () => {
	const env = makeTempRepo();
	try {
		writeFile(env.root, 'docs/API.md', VALID_API + '\n[broken](DESIGN.md#no-such-heading)\n');
		assert.throws(() => syncDocs({ root: env.root, siteDir: env.siteDir }), /no-such-heading/);

		writeFile(env.root, 'docs/API.md', VALID_API + '\n[missing](../docs/DOES_NOT_EXIST.md)\n');
		assert.throws(() => syncDocs({ root: env.root, siteDir: env.siteDir }), /does not exist/);
	} finally {
		env.cleanup();
	}
});

test('parsePublishedBenchmarks validates schema and preserves verdicts verbatim without recomputing', () => {
	const env = makeTempRepo();
	try {
		// Deliberately give a verdict that disagrees with the raw ratio to prove JS never recomputes it.
		const csv = [
			'platform,mode,group,operation,bytes,metric,munire_ns,munire_spread,reference_ns,reference_spread,lead,verdict,runs,source',
			'windows-x64,native,hash,SHA-256,65536,throughput,100000,0.02,50000,0.02,0.5,tie,3,benchmarks/results/sample-win.csv',
		].join('\n');
		writeFile(env.root, 'benchmarks/results/published.csv', csv);
		const parsed = parsePublishedBenchmarks(env.root);
		assert.equal(parsed.rows[0].verdict, 'tie');

		// Bad header
		writeFile(env.root, 'benchmarks/results/published.csv', 'bad,header\n1,2\n');
		assert.throws(() => parsePublishedBenchmarks(env.root), /invalid header/);

		// Missing source file
		writeFile(
			env.root,
			'benchmarks/results/published.csv',
			[
				'platform,mode,group,operation,bytes,metric,munire_ns,munire_spread,reference_ns,reference_spread,lead,verdict,runs,source',
				'windows-x64,native,hash,SHA-256,65536,throughput,100000,0.02,50000,0.02,0.5,loss,3,benchmarks/results/missing.csv',
			].join('\n')
		);
		assert.throws(() => parsePublishedBenchmarks(env.root), /does not exist/);

		// Invalid verdict enum
		writeFile(
			env.root,
			'benchmarks/results/published.csv',
			[
				'platform,mode,group,operation,bytes,metric,munire_ns,munire_spread,reference_ns,reference_spread,lead,verdict,runs,source',
				'windows-x64,native,hash,SHA-256,65536,throughput,100000,0.02,50000,0.02,0.5,faster,3,benchmarks/results/sample-win.csv',
			].join('\n')
		);
		assert.throws(() => parsePublishedBenchmarks(env.root), /invalid verdict/);
	} finally {
		env.cleanup();
	}
});

test('checkLinks detects missing base prefix and broken anchor', () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), 'munire-links-test-'));
	try {
		const routes = [
			'index.html',
			'getting-started/index.html',
			'api/index.html',
			'safe-usage/index.html',
			'design/index.html',
			'benchmarks/index.html',
			'changelog/index.html',
		];
		for (const r of routes) {
			writeFile(dir, r, '<html><body><h2 id="ok">Ok</h2><a href="/munire/api/#ok">api</a></body></html>');
		}
		assert.equal(checkLinks(dir).broken.length, 0);

		writeFile(dir, 'index.html', '<html><body><a href="/api/#ok">no base</a><a href="/munire/api/#missing">bad</a></body></html>');
		const res = checkLinks(dir);
		assert.equal(res.broken.length, 2);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
