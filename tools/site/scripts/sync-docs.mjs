#!/usr/bin/env node
// Generates the Munire Starlight documentation pages, fragments, and benchmark
// data from the repository's canonical Markdown files and published CSV/JSON.
// Nothing generated is committed; run before `astro dev` or `astro build`.

import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { REPO_BRANCH, REPO_URL, withBase } from '../src/lib/site.mjs';

const DEFAULT_SITE_DIR = path.resolve(fileURLToPath(new URL('../', import.meta.url)));
const DEFAULT_ROOT = path.resolve(DEFAULT_SITE_DIR, '../..');

export const EXPECTED_CSV_HEADER = [
	'platform',
	'mode',
	'group',
	'operation',
	'bytes',
	'metric',
	'munire_ns',
	'munire_spread',
	'reference_ns',
	'reference_spread',
	'lead',
	'verdict',
	'runs',
	'source',
];

export const VALID_PLATFORMS = new Set(['windows-x64', 'macos-arm64']);
export const VALID_MODES = new Set(['native', 'interpreted']);
export const VALID_GROUPS = new Set([
	'hash',
	'mac',
	'kdf',
	'aead',
	'envelope',
	'curve',
	'encoding',
	'random',
	'startup',
]);
export const VALID_METRICS = new Set(['throughput', 'latency']);
export const VALID_VERDICTS = new Set(['win', 'tie', 'loss', '']);

export const CANONICAL_ROUTES = {
	'README.md': '/',
	'docs/API.md': '/api/',
	'docs/SAFE_USAGE.md': '/safe-usage/',
	'docs/DESIGN.md': '/design/',
	'benchmarks/README.md': '/benchmarks/',
	'CHANGELOG.md': '/changelog/',
};

const README_GETTING_STARTED_SECTIONS = ['Install', 'Quick start', 'What is included'];
const README_REQUIRED_SECTIONS = ['Install', 'Quick start', 'What is included', 'Performance', 'Contributing'];
const README_REQUIRED_INSTALL_SUBSECTIONS = ['Roblox Studio', 'Rojo or Argon', 'Standalone Luau and Lune'];

const FRIENDLY_LABELS = {
	'docs/API.md': 'the API reference',
	'docs/SAFE_USAGE.md': 'safe usage and limitations',
	'docs/DESIGN.md': 'the design notes',
	'benchmarks/README.md': 'the benchmarks',
	'CHANGELOG.md': 'the changelog',
};

function fail(message) {
	throw new Error(message);
}

function assert(condition, message) {
	if (!condition) fail(message);
}

function ensureDir(abs) {
	mkdirSync(abs, { recursive: true });
}

function writeOut(abs, text) {
	ensureDir(path.dirname(abs));
	const normalized = text.replace(/\r\n?/g, '\n');
	writeFileSync(abs, normalized.endsWith('\n') ? normalized : `${normalized}\n`, 'utf8');
}

function readTextAt(root, rel) {
	const abs = path.join(root, rel);
	assert(existsSync(abs), `missing input file: ${rel}`);
	assert(statSync(abs).isFile(), `expected file, found directory: ${rel}`);
	return readFileSync(abs, 'utf8').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
}

// ---------------------------------------------------------------------------
// Markdown structure (fence-aware)
// ---------------------------------------------------------------------------

const FENCE = /^(\s*(?:>\s?)*)(`{3,}|~{3,})(.*)$/;
const HEADING = /^ {0,3}(#{1,6})[ \t]+(.+?)[ \t]*$/;

export function classifyLines(lines) {
	const kinds = new Array(lines.length);
	let open = null;
	for (let i = 0; i < lines.length; i++) {
		const m = FENCE.exec(lines[i]);
		if (!open) {
			if (m && !(m[2][0] === '`' && m[3].includes('`'))) {
				open = { ch: m[2][0], len: m[2].length };
				kinds[i] = 'open';
			} else {
				kinds[i] = 'text';
			}
		} else if (m && m[2][0] === open.ch && m[2].length >= open.len && m[3].trim() === '') {
			open = null;
			kinds[i] = 'close';
		} else {
			kinds[i] = 'code';
		}
	}
	assert(open === null, 'unterminated code fence');
	return kinds;
}

export function headingsOf(markdown) {
	const lines = Array.isArray(markdown) ? markdown : markdown.split('\n');
	const kinds = classifyLines(lines);
	const out = [];
	for (let i = 0; i < lines.length; i++) {
		if (kinds[i] !== 'text') continue;
		const m = HEADING.exec(lines[i]);
		if (m) {
			out.push({
				index: i,
				level: m[1].length,
				text: m[2].replace(/\s+#+\s*$/, '').trim(),
			});
		}
	}
	return out;
}

export function headingPlainText(text) {
	return text
		.replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
		.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
		.replace(/`/g, '')
		.replace(/[*]/g, '')
		.replace(/<[^>]+>/g, '');
}

/** GitHub-style heading slugger matching Astro/rehype-slug. */
export function slugify(text) {
	return headingPlainText(text)
		.toLowerCase()
		.replace(/[^\p{L}\p{M}\p{N}\p{Pc}\- ]/gu, '')
		.replace(/ /g, '-');
}

export function slugSetOf(markdown) {
	const seen = new Map();
	const slugs = new Set();
	for (const h of headingsOf(markdown)) {
		const base = slugify(h.text);
		const count = seen.get(base) ?? 0;
		seen.set(base, count + 1);
		slugs.add(count === 0 ? base : `${base}-${count}`);
	}
	return slugs;
}

function trimBlank(lines) {
	let a = 0;
	let b = lines.length;
	while (a < b && lines[a].trim() === '') a++;
	while (b > a && lines[b - 1].trim() === '') b--;
	return lines.slice(a, b);
}

export function sectionOf(markdown, level, matcher, label) {
	const lines = markdown.split('\n');
	const heads = headingsOf(lines);
	const found = heads.filter(
		(h) => h.level === level && (typeof matcher === 'string' ? h.text === matcher : matcher(h.text))
	);
	assert(
		found.length === 1,
		`expected exactly one ${'#'.repeat(level)} heading "${label ?? matcher}", found ${found.length}`
	);
	const head = found[0];
	const next = heads.find((h) => h.index > head.index && h.level <= level);
	const end = next ? next.index : lines.length;
	return {
		title: head.text,
		level,
		index: head.index,
		end,
		body: trimBlank(lines.slice(head.index + 1, end)).join('\n'),
	};
}

export function assertExactH1(markdown, file, expectedH1) {
	const lines = markdown.split('\n');
	let first = 0;
	while (first < lines.length && lines[first].trim() === '') first++;
	const firstLine = lines[first] ?? '';
	assert(/^# \S/.test(firstLine), `${file} does not start with a "# Title" heading`);
	const actual = firstLine.replace(/^# /, '').replace(/\s+#+\s*$/, '').trim();
	assert(
		actual === expectedH1,
		`${file}: expected H1 "# ${expectedH1}", found "# ${actual}"`
	);
	const rest = lines.slice(first + 1);
	const others = headingsOf(rest).filter((h) => h.level === 1);
	assert(others.length === 0, `${file} has a second level-1 heading: "${others[0]?.text}"`);
	return trimBlank(rest).join('\n');
}

export function fencedBlocks(markdown) {
	const lines = markdown.split('\n');
	const kinds = classifyLines(lines);
	const blocks = [];
	let current = null;
	for (let i = 0; i < lines.length; i++) {
		if (kinds[i] === 'open') {
			const info = FENCE.exec(lines[i])[3].trim();
			const lang = info.split(/\s+/)[0] ?? '';
			current = { info, lang, lines: [], start: i };
		} else if (kinds[i] === 'code') {
			current.lines.push(lines[i]);
		} else if (kinds[i] === 'close') {
			blocks.push({ info: current.info, lang: current.lang, code: current.lines.join('\n'), start: current.start, end: i });
			current = null;
		}
	}
	return { blocks, lines };
}

function maskCode(line) {
	const spans = [];
	let out = '';
	let i = 0;
	while (i < line.length) {
		if (line[i] !== '`') {
			out += line[i++];
			continue;
		}
		let n = 0;
		while (line[i + n] === '`') n++;
		let found = -1;
		let j = i + n;
		while (j < line.length) {
			const k = line.indexOf('`', j);
			if (k < 0) break;
			let m = 0;
			while (line[k + m] === '`') m++;
			if (m === n) {
				found = k;
				break;
			}
			j = k + m;
		}
		if (found < 0) {
			out += line.slice(i, i + n);
			i += n;
		} else {
			spans.push(line.slice(i, found + n));
			out += `\u0000${spans.length - 1}\u0000`;
			i = found + n;
		}
	}
	return { out, spans };
}

function unmask(text, spans) {
	return text.replace(/\u0000(\d+)\u0000/g, (_, k) => spans[Number(k)]);
}

function plainText(markdown) {
	return markdown
		.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
		.replace(/`([^`]*)`/g, '$1')
		.replace(/\*\*([^*]+)\*\*/g, '$1')
		.replace(/\*([^*]+)\*/g, '$1')
		.replace(/\s+/g, ' ')
		.trim();
}

// ---------------------------------------------------------------------------
// README contract extraction
// ---------------------------------------------------------------------------

export function parseReadme(readme) {
	const bodyAfterH1 = assertExactH1(readme, 'README.md', 'Munire');
	const lines = bodyAfterH1.split('\n');
	const firstHeading = headingsOf(lines).find((h) => h.level >= 2);
	const preambleLines = firstHeading ? lines.slice(0, firstHeading.index) : lines;

	// Find the required status blockquote starting with "> **Experimental and unaudited.**"
	let statusStart = -1;
	for (let i = 0; i < preambleLines.length; i++) {
		if (/^>\s*\*\*Experimental and unaudited\.\*\*/.test(preambleLines[i])) {
			statusStart = i;
			break;
		}
	}
	assert(
		statusStart >= 0,
		'README.md: missing status blockquote beginning with "> **Experimental and unaudited.**"'
	);

	let statusEnd = statusStart;
	while (statusEnd < preambleLines.length && /^>/.test(preambleLines[statusEnd])) {
		statusEnd++;
	}
	const statusNoteMarkdown = preambleLines
		.slice(statusStart, statusEnd)
		.map((l) => l.replace(/^>\s?/, ''))
		.join('\n')
		.trim();
	const statusNoteText = plainText(statusNoteMarkdown);

	// Intro paragraph(s): everything before the status blockquote, trimmed, dropping bare nav link lines.
	const introBlock = trimBlank(preambleLines.slice(0, statusStart)).join('\n');
	const introParagraphs = introBlock
		.split(/\n{2,}/)
		.map((p) => p.trim())
		.filter((p) => p.length > 0);
	assert(introParagraphs.length >= 1, 'README.md: missing intro paragraph before status blockquote');
	const tagline = plainText(introParagraphs[0]);

	// Verify required ## sections appear exactly once each.
	const sections = {};
	for (const name of README_REQUIRED_SECTIONS) {
		sections[name] = sectionOf(readme, 2, name, `README.md ## ${name}`);
	}

	// Verify ## Install subsections.
	const installHeads = headingsOf(sections.Install.body).filter((h) => h.level === 3);
	const installNames = new Set(installHeads.map((h) => h.text));
	for (const required of README_REQUIRED_INSTALL_SUBSECTIONS) {
		assert(
			installNames.has(required),
			`README.md ## Install: missing required subsection "### ${required}"`
		);
	}

	// Verify ## Quick start has at least two ### subsections, each with at least one ```luau fence.
	const qsBody = sections['Quick start'].body;
	const qsHeads = headingsOf(qsBody).filter((h) => h.level === 3);
	assert(
		qsHeads.length >= 2,
		`README.md ## Quick start: expected at least two ### subsections, found ${qsHeads.length}`
	);
	const tabs = qsHeads.map((h) => {
		const sub = sectionOf(qsBody, 3, h.text, `README.md ## Quick start / ### ${h.text}`).body;
		const { blocks } = fencedBlocks(sub);
		const luauBlocks = blocks.filter((b) => b.lang === 'luau');
		assert(
			luauBlocks.length >= 1,
			`README.md ## Quick start / ### ${h.text}: expected at least one \`\`\`luau code block`
		);
		// The prose after the tab's first example belongs to that tab, not to the whole section.
		const note = plainText(trimBlank(sub.split('\n').slice(luauBlocks[0].end + 1)).join('\n'));
		return {
			id: slugify(h.text),
			label: h.text,
			title: `${slugify(h.text)}.luau`,
			code: luauBlocks[0].code,
			note,
		};
	});

	// Track which README heading slugs land on /getting-started/ so links to README#anchor route right.
	const gettingStartedSlugs = new Set();
	for (const name of README_GETTING_STARTED_SECTIONS) {
		gettingStartedSlugs.add(slugify(name));
		for (const slug of slugSetOf(sections[name].body)) {
			gettingStartedSlugs.add(slug);
		}
	}

	return {
		tagline,
		introMarkdown: introBlock,
		statusNoteMarkdown,
		statusNoteText,
		sections,
		gettingStartedSlugs,
		quickstart: {
			tabs,
			lead: '',
		},
	};
}

// ---------------------------------------------------------------------------
// Link rewriting and anchor validation
// ---------------------------------------------------------------------------

const LINK = /(!?)\[((?:[^\[\]]|\[[^\]]*\])*)\]\(\s*(<[^>]*>|[^)\s]*)(\s+(?:"[^"]*"|'[^']*'))?\s*\)/g;

export function createLinkRewriter({ root, repoUrl = REPO_URL, branch = REPO_BRANCH, gettingStartedSlugs = new Set(), log }) {
	const blobUrl = `${repoUrl}/blob/${branch}/`;
	const treeUrl = `${repoUrl}/tree/${branch}/`;
	const slugCache = new Map();

	function slugsOfFile(rel) {
		if (!slugCache.has(rel)) {
			slugCache.set(rel, slugSetOf(readTextAt(root, rel)));
		}
		return slugCache.get(rel);
	}

	function resolveRouteForFile(rel, anchor) {
		if (rel === 'README.md' && anchor && gettingStartedSlugs.has(anchor)) {
			return '/getting-started/';
		}
		return CANONICAL_ROUTES[rel];
	}

	function rewriteTarget(raw, ctx) {
		if (/^(?:https?:|mailto:|tel:)/i.test(raw) || raw.startsWith('//')) return raw;

		if (raw.startsWith('#')) {
			const anchor = raw.slice(1);
			if (anchor) {
				assert(
					slugsOfFile(ctx.srcFile).has(anchor),
					`${ctx.srcFile}: link "${raw}" points at a heading that does not exist`
				);
			}
			const baseRoute = ctx.anchorBase ?? resolveRouteForFile(ctx.srcFile, anchor);
			if (ctx.srcFile === 'README.md' && baseRoute && baseRoute !== ctx.currentRoute) {
				return `${withBase(baseRoute)}${raw}`;
			}
			return ctx.anchorBase ? `${withBase(ctx.anchorBase)}${raw}` : raw;
		}

		const hash = raw.indexOf('#');
		const rel = hash < 0 ? raw : raw.slice(0, hash);
		const anchor = hash < 0 ? '' : raw.slice(hash + 1);
		assert(rel !== '', `${ctx.srcFile}: empty link target "${raw}"`);
		assert(!/^[a-z][a-z0-9+.-]*:/i.test(rel), `${ctx.srcFile}: unsupported link scheme in "${raw}"`);

		const decodedRel = decodeURI(rel);
		const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(ctx.srcFile), decodedRel));
		assert(
			!resolved.startsWith('..') && !path.posix.isAbsolute(resolved),
			`${ctx.srcFile}: link "${raw}" leaves the repository`
		);
		const abs = path.join(root, resolved);
		assert(existsSync(abs), `${ctx.srcFile}: link "${raw}" points at ${resolved}, which does not exist`);

		if (CANONICAL_ROUTES[resolved]) {
			if (anchor) {
				assert(
					slugsOfFile(resolved).has(anchor),
					`${ctx.srcFile}: link "${raw}" points at "#${anchor}", which is not a heading of ${resolved}`
				);
			}
			const route = resolveRouteForFile(resolved, anchor);
			return anchor ? `${withBase(route)}#${anchor}` : withBase(route);
		}

		const isDir = statSync(abs).isDirectory();
		const encodedPath = resolved
			.split('/')
			.map((segment) => encodeURIComponent(segment))
			.join('/');
		return `${isDir ? treeUrl : blobUrl}${encodedPath}${anchor ? `#${anchor}` : ''}`;
	}

	function rewriteLine(line, ctx) {
		const { out, spans } = maskCode(line);
		const replaced = out.replace(LINK, (match, bang, label, rawTarget, title, offset) => {
			let target = rawTarget;
			if (target.startsWith('<')) target = target.slice(1, -1);
			if (bang) {
				assert(/^(?:https?:|data:)/i.test(target), `${ctx.srcFile}: relative image "${target}" is not supported`);
				return match;
			}
			const next = rewriteTarget(target, ctx);
			if (next === target) return match;

			let text = unmask(label, spans);
			const bare = target.split('#')[0];
			if (bare) {
				const normalized = path.posix.normalize(path.posix.join(path.posix.dirname(ctx.srcFile), bare));
				if (text.trim() === bare && FRIENDLY_LABELS[normalized]) {
					let friendly = FRIENDLY_LABELS[normalized];
					const prefix = out.slice(0, offset).replace(/^\s*(?:[-*+]\s+|>\s*|\d+\.\s+)*/, '');
					if (prefix === '' || /[.!?]\s+$/.test(prefix)) {
						friendly = friendly[0].toUpperCase() + friendly.slice(1);
					}
					text = friendly;
				}
			}
			if (log) log.push(`${ctx.srcFile}: ${target} -> ${next}  [${text}]`);
			return `[${text}](${next}${title ?? ''})`;
		});
		return unmask(replaced, spans);
	}

	function transform(markdown, ctx) {
		const lines = markdown.split('\n');
		const kinds = classifyLines(lines);
		const shift = ctx.shift ?? 0;
		for (let i = 0; i < lines.length; i++) {
			if (kinds[i] === 'open') {
				const m = FENCE.exec(lines[i]);
				const words = m[3].trim().split(/\s+/);
				if (words[0] === 'lua') {
					words[0] = 'luau';
					lines[i] = `${m[1]}${m[2]}${words.join(' ')}`;
				}
			} else if (kinds[i] === 'text') {
				const h = HEADING.exec(lines[i]);
				if (h && shift !== 0) {
					const level = h[1].length + shift;
					assert(level >= 1 && level <= 6, `${ctx.srcFile}: heading "${h[2]}" would move to level ${level}`);
					lines[i] = `${'#'.repeat(level)} ${h[2]}`;
				}
				lines[i] = rewriteLine(lines[i], ctx);
			}
		}
		return lines.join('\n');
	}

	return { transform, rewriteTarget, slugsOfFile };
}

// ---------------------------------------------------------------------------
// Benchmark CSV and metadata parsing / validation
// ---------------------------------------------------------------------------

export function parseCsvRecords(text, file) {
	const records = [];
	let row = [];
	let field = '';
	let inQuotes = false;
	let i = 0;

	while (i < text.length) {
		const ch = text[i];
		if (inQuotes) {
			if (ch === '"') {
				if (text[i + 1] === '"') {
					field += '"';
					i += 2;
				} else {
					inQuotes = false;
					i++;
				}
			} else {
				field += ch;
				i++;
			}
		} else if (ch === '"') {
			assert(field === '', `${file}: unexpected quote inside unquoted field`);
			inQuotes = true;
			i++;
		} else if (ch === ',') {
			row.push(field);
			field = '';
			i++;
		} else if (ch === '\n') {
			row.push(field);
			field = '';
			if (!(row.length === 1 && row[0] === '')) records.push(row);
			row = [];
			i++;
		} else if (ch === '\r') {
			i++;
		} else {
			field += ch;
			i++;
		}
	}
	assert(!inQuotes, `${file}: unterminated quoted CSV field`);
	if (field !== '' || row.length > 0) {
		row.push(field);
		if (!(row.length === 1 && row[0] === '')) records.push(row);
	}
	return records;
}

function parseFinite(text, what, { allowEmpty = false, positive = false, nonNegative = false, integer = false } = {}) {
	if (text === '') {
		assert(allowEmpty, `${what}: value must not be empty`);
		return null;
	}
	assert(!/\s/.test(text), `${what}: "${text}" contains whitespace`);
	const value = Number(text);
	assert(Number.isFinite(value), `${what}: "${text}" is not a finite number`);
	if (integer) assert(Number.isInteger(value), `${what}: "${text}" must be an integer`);
	if (positive) assert(value > 0, `${what}: ${value} must be > 0`);
	if (nonNegative) assert(value >= 0, `${what}: ${value} must be >= 0`);
	return value;
}

export function parsePublishedBenchmarks(root, { repoUrl = REPO_URL, branch = REPO_BRANCH } = {}) {
	const csvRel = 'benchmarks/results/published.csv';
	const metaRel = 'benchmarks/results/published.meta.json';

	const csvText = readTextAt(root, csvRel);
	const metaText = readTextAt(root, metaRel);

	let meta;
	try {
		meta = JSON.parse(metaText);
	} catch (err) {
		fail(`${metaRel}: invalid JSON (${err.message})`);
	}
	assert(meta && typeof meta === 'object' && !Array.isArray(meta), `${metaRel}: must be a JSON object`);
	assert(typeof meta.generated_by === 'string' && meta.generated_by.length > 0, `${metaRel}: missing generated_by`);
	assert(meta.reference && typeof meta.reference === 'object', `${metaRel}: missing reference object`);
	for (const key of ['name', 'version', 'url']) {
		assert(typeof meta.reference[key] === 'string' && meta.reference[key].length > 0, `${metaRel}: reference.${key} must be a non-empty string`);
	}
	assert(meta.platforms && typeof meta.platforms === 'object' && !Array.isArray(meta.platforms), `${metaRel}: missing platforms object`);
	for (const [plat, info] of Object.entries(meta.platforms)) {
		assert(VALID_PLATFORMS.has(plat), `${metaRel}: unknown platform "${plat}"`);
		assert(info && typeof info === 'object', `${metaRel}: platforms.${plat} must be an object`);
		for (const key of ['label', 'cpu', 'os', 'runtime', 'commit', 'date', 'method']) {
			assert(typeof info[key] === 'string' && info[key].length > 0, `${metaRel}: platforms.${plat}.${key} must be a non-empty string`);
		}
		assert(Array.isArray(info.files), `${metaRel}: platforms.${plat}.files must be an array`);
	}
	assert(meta.units && typeof meta.units === 'object' && !Array.isArray(meta.units), `${metaRel}: missing units object`);
	assert(Array.isArray(meta.notes), `${metaRel}: notes must be an array`);

	const records = parseCsvRecords(csvText, csvRel);
	assert(records.length >= 2, `${csvRel}: must contain a header and at least one data row`);
	const header = records[0];
	assert(
		header.length === EXPECTED_CSV_HEADER.length &&
			EXPECTED_CSV_HEADER.every((col, idx) => header[idx] === col),
		`${csvRel}: invalid header "${header.join(',')}" (expected "${EXPECTED_CSV_HEADER.join(',')}")`
	);

	const rawSources = new Set();
	const rows = records.slice(1).map((cells, idx) => {
		const rowNum = idx + 2;
		assert(
			cells.length === header.length,
			`${csvRel}:${rowNum}: expected ${header.length} columns, found ${cells.length}`
		);
		const raw = Object.fromEntries(header.map((col, i) => [col, cells[i]]));
		const where = `${csvRel}:${rowNum}`;

		assert(VALID_PLATFORMS.has(raw.platform), `${where}: invalid platform "${raw.platform}"`);
		assert(meta.platforms[raw.platform], `${where}: platform "${raw.platform}" missing from ${metaRel}`);
		assert(VALID_MODES.has(raw.mode), `${where}: invalid mode "${raw.mode}"`);
		assert(VALID_GROUPS.has(raw.group), `${where}: invalid group "${raw.group}"`);
		assert(raw.operation.trim().length > 0, `${where}: operation must not be empty`);
		assert(VALID_METRICS.has(raw.metric), `${where}: invalid metric "${raw.metric}"`);

		const bytes = parseFinite(raw.bytes, `${where} bytes`, { allowEmpty: true, nonNegative: true, integer: true });
		if (raw.metric === 'throughput') {
			assert(bytes !== null && bytes > 0, `${where}: throughput metric requires positive integer bytes`);
		}

		const munire_ns = parseFinite(raw.munire_ns, `${where} munire_ns`, { positive: true });
		const munire_spread = parseFinite(raw.munire_spread, `${where} munire_spread`, { nonNegative: true });
		const reference_ns = parseFinite(raw.reference_ns, `${where} reference_ns`, { allowEmpty: true, positive: true });
		const reference_spread = parseFinite(raw.reference_spread, `${where} reference_spread`, {
			allowEmpty: true,
			nonNegative: true,
		});
		const lead = parseFinite(raw.lead, `${where} lead`, { allowEmpty: true, positive: true });

		// Never recompute verdicts in JS; only validate against the allowed enum.
		assert(VALID_VERDICTS.has(raw.verdict), `${where}: invalid verdict "${raw.verdict}"`);
		if (reference_ns === null) {
			assert(raw.verdict === '', `${where}: verdict must be empty when reference_ns is empty`);
		}

		const runs = parseFinite(raw.runs, `${where} runs`, { positive: true, integer: true });
		const sources = raw.source
			.split(';')
			.map((s) => s.trim())
			.filter(Boolean);
		assert(sources.length >= 1, `${where}: source must list at least one raw CSV path`);
		for (const s of sources) {
			const norm = path.posix.normalize(s.replace(/\\/g, '/'));
			assert(!norm.startsWith('..') && !path.posix.isAbsolute(norm), `${where}: source "${s}" leaves repository`);
			const abs = path.join(root, norm);
			assert(existsSync(abs) && statSync(abs).isFile(), `${where}: source file "${norm}" does not exist`);
			rawSources.add(norm);
		}

		const normalizedSources = sources.map((s) => path.posix.normalize(s.replace(/\\/g, '/')));
		return {
			platform: raw.platform,
			mode: raw.mode,
			group: raw.group,
			operation: raw.operation,
			bytes,
			metric: raw.metric,
			munire_ns,
			munire_spread,
			reference_ns,
			reference_spread,
			lead,
			verdict: raw.verdict,
			runs,
			source: normalizedSources,
		};
	});

	// Check for duplicate (platform, mode, group, operation, bytes) keys.
	const seenKeys = new Set();
	for (const r of rows) {
		const key = `${r.platform}|${r.mode}|${r.group}|${r.operation}|${r.bytes ?? ''}`;
		assert(!seenKeys.has(key), `${csvRel}: duplicate row for ${key}`);
		seenKeys.add(key);
	}

	const rawList = [...rawSources].sort();
	const rawBasenames = new Map();
	for (const rel of rawList) {
		const base = path.posix.basename(rel);
		assert(
			!rawBasenames.has(base),
			`${csvRel}: raw source basename collision for "${base}" (${rawBasenames.get(base)} and ${rel})`
		);
		rawBasenames.set(base, rel);
	}

	const blobUrl = `${repoUrl}/blob/${branch}/`;
	const sourceLinkMap = new Map(
		rawList.map((rel) => {
			const base = path.posix.basename(rel);
			return [
				rel,
				{
					path: rel,
					href: withBase(`/data/raw/${base}`),
					githubHref: `${blobUrl}${rel.split('/').map(encodeURIComponent).join('/')}`,
				},
			];
		})
	);

	const enrichedRows = rows.map((r) => ({
		...r,
		sourceLinks: r.source.map((s) => sourceLinkMap.get(s)),
	}));

	const platforms = ['windows-x64', 'macos-arm64'].filter((p) => rows.some((r) => r.platform === p));
	const modes = ['native', 'interpreted'].filter((m) => rows.some((r) => r.mode === m));
	const groupOrder = ['hash', 'mac', 'kdf', 'aead', 'envelope', 'curve', 'encoding', 'random', 'startup'];
	const groups = groupOrder.filter((g) => rows.some((r) => r.group === g));
	const sizes = [...new Set(rows.map((r) => r.bytes).filter((b) => b !== null))].sort((a, b) => a - b);

	const rawDownloads = rawList.map((rel) => {
		const abs = path.join(root, rel);
		const text = readFileSync(abs, 'utf8').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
		const lineCount = text.trim() ? text.trim().split('\n').length - 1 : 0;
		const base = path.posix.basename(rel);
		return {
			filename: base,
			repoPath: rel,
			href: withBase(`/data/raw/${base}`),
			githubHref: `${blobUrl}${rel.split('/').map(encodeURIComponent).join('/')}`,
			label: base,
			description: `Raw benchmark source referenced by published.csv.`,
			rows: lineCount,
			bytes: statSync(abs).size,
		};
	});

	const downloads = [
		{
			filename: 'published.csv',
			repoPath: csvRel,
			href: withBase('/data/published.csv'),
			githubHref: `${blobUrl}${csvRel}`,
			label: 'Published benchmark dataset',
			description: 'Normalized medians, spreads, competitive leads, and noise-rule verdicts across platforms and execution modes.',
			rows: rows.length,
			bytes: statSync(path.join(root, csvRel)).size,
		},
		{
			filename: 'published.meta.json',
			repoPath: metaRel,
			href: withBase('/data/published.meta.json'),
			githubHref: `${blobUrl}${metaRel}`,
			label: 'Benchmark methodology metadata',
			description: 'Platform hardware, Luau runtime versions, reference library commit, units, and methodological notes.',
			bytes: statSync(path.join(root, metaRel)).size,
		},
	];

	return {
		meta,
		platforms,
		modes,
		groups,
		sizes,
		rows: enrichedRows,
		downloads,
		rawDownloads,
		rawList,
	};
}

// ---------------------------------------------------------------------------
// Frontmatter & MDX safety
// ---------------------------------------------------------------------------

function frontmatter({ title, description, template, toc }) {
	const lines = ['---', `title: ${JSON.stringify(title)}`, `description: ${JSON.stringify(description)}`];
	if (template) lines.push(`template: ${template}`);
	lines.push('editUrl: false');
	if (toc) lines.push(`tableOfContents: { minHeadingLevel: ${toc.min}, maxHeadingLevel: ${toc.max} }`);
	lines.push('---', '');
	return lines.join('\n');
}

function assertMdxSafe(name, text) {
	const lines = text.replace(/^---\n[\s\S]*?\n---\n/, '').split('\n');
	const kinds = classifyLines(lines);
	lines.forEach((line, i) => {
		if (kinds[i] !== 'text') return;
		if (/^\s*(?:import\s|<\/?[A-Z][A-Za-z]*[\s/>])/.test(line)) return;
		const prose = maskCode(line).out;
		assert(!/[{}<]/.test(prose), `${name}:${i + 1}: raw "{", "}" or "<" in MDX prose: ${line.trim()}`);
	});
}

function readVersion(root) {
	// Lite holds the version; the full import re-exports it.
	const src = readTextAt(root, 'src/Lite.luau');
	const m = /\blocal\s+VERSION\s*=\s*"([^"]+)"/.exec(src);
	assert(m, 'src/Lite.luau: missing `local VERSION = "..."`');
	return m[1];
}

// ---------------------------------------------------------------------------
// Full sync pipeline
// ---------------------------------------------------------------------------

export function syncDocs({ root = DEFAULT_ROOT, siteDir = DEFAULT_SITE_DIR, verbose = false } = {}) {
	// Clean generated directories before rewriting.
	for (const rel of ['src/content/docs', 'src/content/fragments', 'public/data']) {
		rmSync(path.join(siteDir, rel), { recursive: true, force: true });
	}

	const version = readVersion(root);
	const readmeRaw = readTextAt(root, 'README.md');
	const apiRaw = readTextAt(root, 'docs/API.md');
	const safeUsageRaw = readTextAt(root, 'docs/SAFE_USAGE.md');
	const designRaw = readTextAt(root, 'docs/DESIGN.md');
	const benchmarksRaw = readTextAt(root, 'benchmarks/README.md');
	const changelogRaw = readTextAt(root, 'CHANGELOG.md');

	// Validate canonical headings and extract structured README data.
	const readme = parseReadme(readmeRaw);
	const apiBody = assertExactH1(apiRaw, 'docs/API.md', 'Munire API');
	const safeUsageBody = assertExactH1(safeUsageRaw, 'docs/SAFE_USAGE.md', 'Safe usage and limitations');
	const designBody = assertExactH1(designRaw, 'docs/DESIGN.md', 'Munire design');
	const benchmarksBody = assertExactH1(benchmarksRaw, 'benchmarks/README.md', 'Munire benchmarks');
	const changelogBody = assertExactH1(changelogRaw, 'CHANGELOG.md', 'Changelog');

	// Required CHANGELOG headings.
	sectionOf(changelogRaw, 2, 'Unreleased', 'CHANGELOG.md ## Unreleased');
	const releaseHeading = `${version} - 27 December 2026`;
	const hasExact010 = headingsOf(changelogRaw).some((h) => h.level === 2 && h.text === releaseHeading);
	assert(
		hasExact010 || headingsOf(changelogRaw).some((h) => h.level === 2 && h.text.startsWith(`${version} `)),
		`CHANGELOG.md: missing release heading "## ${releaseHeading}"`
	);

	// Parse and validate published benchmarks + copy downloadable files.
	const bench = parsePublishedBenchmarks(root);
	const dataOutDir = path.join(siteDir, 'public/data');
	ensureDir(dataOutDir);
	copyFileSync(path.join(root, 'benchmarks/results/published.csv'), path.join(dataOutDir, 'published.csv'));
	copyFileSync(path.join(root, 'benchmarks/results/published.meta.json'), path.join(dataOutDir, 'published.meta.json'));
	if (bench.rawList.length > 0) {
		const rawOutDir = path.join(dataOutDir, 'raw');
		ensureDir(rawOutDir);
		for (const rel of bench.rawList) {
			copyFileSync(path.join(root, rel), path.join(rawOutDir, path.posix.basename(rel)));
		}
	}

	const benchmarksData = {
		version,
		repoUrl: REPO_URL,
		meta: bench.meta,
		platforms: bench.platforms,
		modes: bench.modes,
		groups: bench.groups,
		sizes: bench.sizes,
		rows: bench.rows,
		downloads: bench.downloads,
		rawDownloads: bench.rawDownloads,
	};

	const rewrittenLinks = [];
	const rewriter = createLinkRewriter({
		root,
		repoUrl: REPO_URL,
		branch: REPO_BRANCH,
		gettingStartedSlugs: readme.gettingStartedSlugs,
		log: rewrittenLinks,
	});

	// Write JSON data files.
	writeOut(path.join(siteDir, 'src/data/benchmarks.json'), JSON.stringify(benchmarksData, null, 2));
	writeOut(path.join(siteDir, 'src/data/quickstart.json'), JSON.stringify(readme.quickstart, null, 2));
	writeOut(
		path.join(siteDir, 'src/data/home.json'),
		JSON.stringify(
			{
				version,
				repoUrl: REPO_URL,
				tagline: readme.tagline,
				statusNote: readme.statusNoteText,
			},
			null,
			2
		)
	);

	// Fragments (pure Markdown rendered cleanly inside MDX pages).
	writeOut(
		path.join(siteDir, 'src/content/fragments/status-note.md'),
		rewriter.transform(readme.statusNoteMarkdown, { srcFile: 'README.md', currentRoute: '/' })
	);
	writeOut(
		path.join(siteDir, 'src/content/fragments/benchmarks-body.md'),
		rewriter.transform(benchmarksBody, { srcFile: 'benchmarks/README.md', currentRoute: '/benchmarks/' })
	);

	// 1. Homepage (/)
	const indexMdx = [
		frontmatter({
			title: 'Munire',
			description: readme.tagline,
			template: 'splash',
		}),
		"import HomeLanding from '../../components/HomeLanding.astro';",
		"import MdFragment from '../../components/MdFragment.astro';",
		"import home from '../../data/home.json';",
		"import quickstart from '../../data/quickstart.json';",
		"import envelopeFixture from '../../../fixtures/envelope.json';",
		'',
		'<HomeLanding home={home} quickstart={quickstart} envelopeFixture={envelopeFixture}>',
		'\t<MdFragment slot="status-note" id="status-note" />',
		'</HomeLanding>',
	].join('\n');
	assertMdxSafe('index.mdx', indexMdx);
	writeOut(path.join(siteDir, 'src/content/docs/index.mdx'), indexMdx);

	// 2. Getting started (/getting-started/) = Install + Quick start + What is included
	const gettingStartedParts = [
		frontmatter({
			title: 'Getting started',
			description: 'Install Munire, run quick-start examples, and review every included primitive.',
		}),
		'## Install\n\n' +
			rewriter.transform(readme.sections.Install.body, {
				srcFile: 'README.md',
				currentRoute: '/getting-started/',
			}),
		'\n## Quick start\n\n' +
			rewriter.transform(readme.sections['Quick start'].body, {
				srcFile: 'README.md',
				currentRoute: '/getting-started/',
			}),
		'\n## What is included\n\n' +
			rewriter.transform(readme.sections['What is included'].body, {
				srcFile: 'README.md',
				currentRoute: '/getting-started/',
			}),
		`\n## Next steps\n\n- Read [Safe usage and limitations](${withBase('/safe-usage/')}) before handling secrets.\n- Browse [the API reference](${withBase('/api/')}) for signatures, key sizes and errors.\n- Read [the design notes](${withBase('/design/')}) or [explore the benchmarks](${withBase('/benchmarks/')}).`,
	];
	writeOut(path.join(siteDir, 'src/content/docs/getting-started.md'), gettingStartedParts.join('\n'));

	// 3. API reference (/api/)
	writeOut(
		path.join(siteDir, 'src/content/docs/api.md'),
		frontmatter({
			title: 'API reference',
			description: 'Complete API reference for Munire: functions, key sizes, errors, and exported types.',
		}) + rewriter.transform(apiBody, { srcFile: 'docs/API.md', currentRoute: '/api/' })
	);

	// 4. Safe usage and limitations (/safe-usage/)
	writeOut(
		path.join(siteDir, 'src/content/docs/safe-usage.md'),
		frontmatter({
			title: 'Safe usage and limitations',
			description: 'Threat model, randomness, constant-time caveats, and limitations of Munire on Luau and Roblox.',
		}) + rewriter.transform(safeUsageBody, { srcFile: 'docs/SAFE_USAGE.md', currentRoute: '/safe-usage/' })
	);

	// 5. Design (/design/)
	writeOut(
		path.join(siteDir, 'src/content/docs/design.md'),
		frontmatter({
			title: 'Design',
			description: 'Envelope format, exact floating-point arithmetic, generated kernels, curve math, and side-channel choices.',
		}) + rewriter.transform(designBody, { srcFile: 'docs/DESIGN.md', currentRoute: '/design/' })
	);

	// 6. Benchmarks (/benchmarks/)
	const benchmarksMdx = [
		frontmatter({
			title: 'Benchmarks',
			description: 'Platform-separated benchmarks in native and interpreted standalone Luau, with raw CSV downloads.',
		}),
		"import BenchmarkExplorer from '../../components/BenchmarkExplorer.astro';",
		"import CsvDownloads from '../../components/CsvDownloads.astro';",
		"import MdFragment from '../../components/MdFragment.astro';",
		"import benchmarks from '../../data/benchmarks.json';",
		'',
		'Nothing here measures Roblox itself or its EncodingService. Windows x64 and Apple Silicon results are kept strictly separate and must not be compared with each other.',
		'',
		'## Interactive explorer',
		'',
		'<BenchmarkExplorer data={benchmarks} />',
		'',
		'## Raw data',
		'',
		'<CsvDownloads data={benchmarks} />',
		'',
		'<MdFragment id="benchmarks-body" />',
	].join('\n');
	assertMdxSafe('benchmarks.mdx', benchmarksMdx);
	writeOut(path.join(siteDir, 'src/content/docs/benchmarks.mdx'), benchmarksMdx);

	// 7. Changelog (/changelog/)
	writeOut(
		path.join(siteDir, 'src/content/docs/changelog.md'),
		frontmatter({
			title: 'Changelog',
			description: 'Release history for Munire.',
		}) + rewriter.transform(changelogBody, { srcFile: 'CHANGELOG.md', currentRoute: '/changelog/' })
	);

	// Validate links in the Performance and Contributing sections of README too (even though they are not emitted standalone).
	rewriter.transform(readme.sections.Performance.body, { srcFile: 'README.md', currentRoute: '/' });
	rewriter.transform(readme.sections.Contributing.body, { srcFile: 'README.md', currentRoute: '/' });

	if (verbose && rewrittenLinks.length) {
		for (const entry of rewrittenLinks) console.log(`  link: ${entry}`);
	}

	return {
		version,
		pages: 7,
		benchmarkRows: benchmarksData.rows.length,
		rewrittenLinks: rewrittenLinks.length,
	};
}

function parseCliArgs(argv) {
	const opts = { verbose: false };
	for (let i = 0; i < argv.length; i++) {
		if (argv[i] === '--verbose') opts.verbose = true;
		else if (argv[i] === '--root' && argv[i + 1]) opts.root = path.resolve(argv[++i]);
		else if (argv[i] === '--site-dir' && argv[i + 1]) opts.siteDir = path.resolve(argv[++i]);
		else fail(`unknown argument: ${argv[i]}`);
	}
	return opts;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
	try {
		const res = syncDocs(parseCliArgs(process.argv.slice(2)));
		console.log(
			`sync-docs: v${res.version}, ${res.pages} pages, ${res.benchmarkRows} benchmark rows, ${res.rewrittenLinks} rewritten link(s)`
		);
	} catch (err) {
		console.error(`sync-docs: ${err.message}`);
		process.exit(1);
	}
}
