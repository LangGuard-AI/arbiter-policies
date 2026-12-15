#!/usr/bin/env node
import { readFileSync, existsSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { TIERS, isPolicyId, sha256, snake, validate, listPolicies, runOpa, ruleNames, readText } from './lib.mjs';

// The contributor sees these texts as review notes. Keep them free of hosting-service words.
const MESSAGES = {
	opa_version: () => 'The policy engine version of the check is not the version that library.json names.',
	library: () => 'library.json is not valid.',
	json: () => 'policy.json is not valid JSON.',
	schema: (d) => 'policy.json has a field that is missing or not valid: ' + d + '.',
	tier_fields: (d) => 'policy.json has a field that is not correct for this kind of policy: ' + d + '.',
	id: () => 'The policy name must use only a-z, 0-9 and "-", and must start with a letter or a digit. The name "submissions" is reserved.',
	id_taken: () => 'Another policy has the same name. Choose a different name.',
	package: (d) => 'The package line must be "package ' + d + '".',
	description: () => 'The "# description:" comment at the top of the policy must be the same text as the description.',
	compile: () => 'The policy does not compile, or it uses a builtin that the library does not permit (for example http.send).',
	data_ref: () => 'The policy reads data other than data.arbiter.config.',
	size: () => 'The policy is larger than 64 KiB.',
	control: () => 'The policy contains a control character. Only tab, line feed and carriage return are permitted.',
	rule_form: () => 'A library policy must define a deny or an ask rule, and must not define an allow rule.',
	examples: () => 'Give at least one example that expects a match and one example that expects no match.',
	test_failed: (d) => (d ? 'An example does not give the expected result: ' + d + '.' : 'A test of the policy does not pass.'),
	version: (d) => 'The version must be ' + d + '.',
	history: () => 'history.json must list each version of policy.rego with its SHA-256, from version 1 to the current version, and keep each earlier entry.',
	path_gate: () => 'A submission can change the files of one community policy only.',
};

const readJson = (path) => JSON.parse(readText(path));

function readHistory(dir) {
	try {
		return readJson(join(dir, 'history.json'));
	} catch {
		return null;
	}
}

const sameEntry = (a, b) => a?.version === b.version && a?.sha256 === b.sha256;

const problem = (code, where, detail = '', log = '') => ({ code, where, message: MESSAGES[code](detail), log });

function filesOf(dir) {
	const out = new Map();
	if (!dir || !existsSync(dir)) return out;
	const walk = (d) => {
		for (const e of readdirSync(d, { withFileTypes: true })) {
			if (e.name === '.git' || e.name === 'node_modules') continue;
			const p = join(d, e.name);
			if (e.isDirectory()) walk(p);
			else out.set(relative(dir, p).split('\\').join('/'), readFileSync(p));
		}
	};
	walk(dir);
	return out;
}

function changedPaths(tree, base) {
	const a = filesOf(tree);
	const b = filesOf(base);
	return [...new Set([...a.keys(), ...b.keys()])].filter((p) => !a.has(p) || !b.has(p) || !a.get(p).equals(b.get(p)));
}

function leadingDescription(source) {
	for (const line of source.split(/\r?\n/)) {
		const t = line.trim();
		const m = /^#\s*description:\s*(.*)$/i.exec(t);
		if (m) return m[1].trim();
		if (t !== '' && !t.startsWith('#')) break;
	}
	return null;
}

function dataRefs(node, found = []) {
	if (Array.isArray(node)) node.forEach((n) => dataRefs(n, found));
	else if (node && typeof node === 'object') {
		if (node.type === 'ref' && node.value?.[0]?.type === 'var' && node.value[0].value === 'data') {
			const path = node.value.slice(1).map((t) => (t.type === 'string' ? t.value : null));
			if (path[0] !== 'arbiter' || path[1] !== 'config') found.push(node);
		}
		Object.values(node).forEach((n) => dataRefs(n, found));
	}
	return found;
}

// Each "# example: <name>  (expect ASK|BLOCK|no match)" line, with the name of the test rule after it.
function examplesOf(testSource) {
	const lines = testSource.split(/\r?\n/);
	const out = [];
	lines.forEach((line, i) => {
		const m = /^# example: (.+?)\s+\(expect (ASK|BLOCK|no match)\)\s*$/.exec(line);
		const rule = m && /^(test_[A-Za-z0-9_]+)\b/.exec(lines[i + 1] ?? '');
		if (rule) out.push({ name: m[1], match: m[2] !== 'no match', rule: rule[1] });
	});
	return out;
}

function opaTest(opaPath, caps, files) {
	const r = runOpa(opaPath, ['test', '--format', 'json', '--capabilities', caps, ...files]);
	try {
		return { results: JSON.parse(r.stdout), out: r.out };
	} catch {
		return { results: null, out: r.out };
	}
}

const failed = (t) => t.fail || t.error || t.skip;

export function check({ tree, base, communityPr = false, opaPath = 'opa' }) {
	const problems = [];
	const caps = join(tree, 'capabilities.json');
	const schema = JSON.parse(readText(join(tree, 'schema/policy.schema.json')));
	const historySchema = JSON.parse(readText(join(tree, 'schema/history.schema.json')));

	let library;
	try {
		library = readJson(join(tree, 'library.json'));
	} catch (e) {
		return [problem('library', 'library.json', '', String(e))];
	}
	const minEngine = schema.properties.min_engine.pattern;
	const versionOk = library?.min_engine === undefined || (typeof library.min_engine === 'string' && new RegExp(minEngine).test(library.min_engine));
	if (library?.schema !== 1 || typeof library.opa !== 'string' || !versionOk) problems.push(problem('library', 'library.json'));
	const version = /Version: (\S+)/.exec(runOpa(opaPath, ['version']).out)?.[1];
	if (version !== library.opa) return [...problems, problem('opa_version', 'library.json', '', 'opa ' + version + ', pin ' + library.opa)];

	if (communityPr) {
		const dirs = new Set(changedPaths(tree, base).map((p) => /^community\/([^/]+)\//.exec(p)?.[1] ?? '\0'));
		if (dirs.size !== 1 || dirs.has('\0')) problems.push(problem('path_gate', '.', '', [...changedPaths(tree, base)].join(', ')));
	}

	const policies = listPolicies(tree);
	const basePolicies = new Map(base ? listPolicies(base).map((p) => [p.rel, p]) : []);
	const seen = new Map();
	for (const p of policies) {
		if (!isPolicyId(p.id)) problems.push(problem('id', p.rel));
		if (seen.has(p.id)) problems.push(problem('id_taken', p.rel, '', 'also ' + seen.get(p.id)));
		seen.set(p.id, p.rel);
	}

	const defaultRego = [];
	for (const p of policies) {
		if (!isPolicyId(p.id)) continue;
		const regoPath = join(p.dir, 'policy.rego');
		const source = existsSync(regoPath) ? readText(regoPath) : '';
		let meta;
		try {
			meta = readJson(join(p.dir, 'policy.json'));
		} catch (e) {
			problems.push(problem('json', p.rel, '', String(e)));
			continue;
		}
		const errors = validate(schema, meta);
		if (errors.length) problems.push(problem('schema', p.rel, errors.map((e) => e.slice(1)).join('; ')));
		if (meta === null || typeof meta !== 'object' || Array.isArray(meta)) continue;
		const tierErrors = p.tier === 'default'
			? [!('default_on' in meta) && 'default_on is required', 'author' in meta && meta.author !== null && 'author is not permitted']
			: [typeof meta.author !== 'string' && 'author is required', 'default_on' in meta && 'default_on is not permitted'];
		if (tierErrors.some(Boolean)) problems.push(problem('tier_fields', p.rel, tierErrors.filter(Boolean).join('; ')));

		const old = basePolicies.get(p.rel);
		const history = readHistory(p.dir);
		const baseHistory = old ? readHistory(old.dir) : null;
		const current = { version: meta.version, sha256: existsSync(regoPath) ? sha256(readFileSync(regoPath)) : null };
		const historyOk = Array.isArray(history) && history.length > 0 && validate(historySchema, history).length === 0
			&& history.every((e, i) => e.version === i + 1)
			&& sameEntry(history.at(-1), current)
			&& (!Array.isArray(baseHistory) || baseHistory.every((e, i) => sameEntry(history[i], e)));
		if (!historyOk) problems.push(problem('history', p.rel));

		const pkg = TIERS[p.tier] + snake(p.id);
		if (/^\s*package\s+([A-Za-z0-9_.]+)/m.exec(source)?.[1] !== pkg) {
			problems.push(problem('package', p.rel, pkg));
			continue;
		}
		if (Buffer.byteLength(source) > 64 * 1024) problems.push(problem('size', p.rel));
		if (!/^[\t\n\r\P{C}]*$/u.test(source)) problems.push(problem('control', p.rel));

		if (base) {
			const oldMeta = old && existsSync(join(old.dir, 'policy.json')) ? readJson(join(old.dir, 'policy.json')) : null;
			const oldSource = old && existsSync(join(old.dir, 'policy.rego')) ? readText(join(old.dir, 'policy.rego')) : null;
			const want = oldMeta === null ? 1 : oldSource === source ? oldMeta.version : oldMeta.version + 1;
			if (meta.version !== want) problems.push(problem('version', p.rel, String(want)));
		}

		if (p.tier === 'default') {
			defaultRego.push(regoPath, join(p.dir, 'policy_test.rego'));
			continue;
		}

		if (leadingDescription(source) !== meta.description) problems.push(problem('description', p.rel));
		const compiled = runOpa(opaPath, ['check', '--strict', '--v1-compatible', '--capabilities', caps, regoPath]);
		if (!compiled.ok) {
			problems.push(problem('compile', p.rel, '', compiled.out));
			continue;
		}
		const ast = JSON.parse(runOpa(opaPath, ['parse', '--format', 'json', '--v1-compatible', regoPath]).stdout);
		if (dataRefs(ast).length) problems.push(problem('data_ref', p.rel));
		const rules = ruleNames(ast);
		if (rules.has('allow') || !(rules.has('deny') || rules.has('ask'))) problems.push(problem('rule_form', p.rel));

		const testPath = join(p.dir, 'policy_test.rego');
		const testSource = existsSync(testPath) ? readText(testPath) : '';
		const { results, out } = opaTest(opaPath, caps, [regoPath, testPath]);
		if (!results) {
			problems.push(problem('test_failed', p.rel, '', out));
			continue;
		}
		const examples = examplesOf(testSource);
		for (const t of results.filter(failed)) {
			problems.push(problem('test_failed', p.rel, examples.find((e) => e.rule === t.name)?.name ?? '', t.name + ' ' + JSON.stringify(t.error ?? 'fail')));
		}
		const ran = new Set(results.map((t) => t.name));
		const good = examples.filter((e) => ran.has(e.rule));
		if (!good.some((e) => e.match) || !good.some((e) => !e.match)) problems.push(problem('examples', p.rel));
	}

	const engineDir = join(tree, 'default/_engine');
	if (existsSync(engineDir)) for (const f of readdirSync(engineDir)) if (f.endsWith('.rego')) defaultRego.push(join(engineDir, f));
	const present = defaultRego.filter((f) => existsSync(f) && statSync(f).isFile());
	if (present.length) {
		const compiled = runOpa(opaPath, ['check', '--strict', '--v1-compatible', '--capabilities', caps, ...present]);
		if (!compiled.ok) problems.push(problem('compile', 'default', '', compiled.out));
		else {
			const { results, out } = opaTest(opaPath, caps, present);
			if (!results) problems.push(problem('test_failed', 'default', '', out));
			else for (const t of results.filter(failed)) problems.push(problem('test_failed', 'default', '', t.package + '.' + t.name));
		}
	}
	return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	const { values } = parseArgs({
		options: {
			tree: { type: 'string', default: '.' },
			base: { type: 'string' },
			'community-pr': { type: 'boolean', default: false },
			opa: { type: 'string', default: process.env.OPA ?? 'opa' },
			'review-out': { type: 'string' },
		},
	});
	if (values['community-pr'] && !values.base) {
		console.error('check: --community-pr needs --base');
		process.exit(2);
	}
	const problems = check({ tree: values.tree, base: values.base, communityPr: values['community-pr'], opaPath: values.opa });
	for (const p of problems) console.log(p.where + ': ' + p.code + ': ' + p.message + (p.log ? '\n  ' + p.log.trim().split('\n').join('\n  ') : ''));
	if (values['review-out'] && problems.length) {
		const lines = [...new Set(problems.map((p) => '- ' + p.message))];
		writeFileSync(values['review-out'], 'The automatic check found these problems:\n\n' + lines.join('\n') + '\n');
	}
	console.log(problems.length ? problems.length + ' problem(s)' : 'check: all rules pass');
	process.exit(problems.length ? 1 : 0);
}
