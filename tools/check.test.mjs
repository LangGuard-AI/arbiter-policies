import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { check } from './check.mjs';
import { runOpa } from './lib.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const opaPath = process.env.OPA ?? 'opa';
const pin = JSON.parse(readFileSync(join(root, 'library.json'), 'utf8')).opa;
const json = (value) => JSON.stringify(value, null, 2) + '\n';
const sha = (text) => createHash('sha256').update(text).digest('hex');

const DEFAULT_REGO = 'package arbiter.starter.sample_ask\n\nimport rego.v1\n\nask contains {"id": "sample-ask", "msg": "a shell call"} if input.tool.kind == "shell"\n';
const DEFAULT_TEST = 'package arbiter.starter.sample_ask\n\nimport rego.v1\n\ntest_shell if count(ask) == 1 with input as {"tool": {"kind": "shell"}}\n';
const DEFAULT_META = { schema: 1, title: 'Sample', description: 'Asks for each shell call.', version: 1, min_engine: '0.1.0', default_on: true, status: 'active' };

const communityRego = (body = '\tsome c in input.shell.commands\n\tc.name == "rm"\n') =>
	'# description: Asks before rm runs.\npackage arbiter.custom.demo_policy\n\nimport rego.v1\n\nask contains {"id": "demo-policy", "msg": "rm runs"} if {\n' + body + '}\n';
const shellInput = (name) => '{"tool": {"kind": "shell"}, "shell": {"commands": [{"name": "' + name + '", "args": []}], "pipelines": []}}';
const COMMUNITY_TEST =
	'package arbiter.custom.demo_policy_test\n\nimport data.arbiter.custom.demo_policy as policy\nimport rego.v1\n\n' +
	'# example: rm runs  (expect ASK)\ntest_rm_runs if count(policy.ask) > 0 with input as ' + shellInput('rm') + '\n\n' +
	'# example: ls runs  (expect no match)\ntest_ls_runs if count(policy.ask) == 0 with input as ' + shellInput('ls') + '\n';
const COMMUNITY_META = { schema: 1, title: 'Demo', description: 'Asks before rm runs.', version: 1, min_engine: '0.1.0', author: 'Maya R.', status: 'active' };
const communityMeta = (fields) => json({ ...COMMUNITY_META, ...fields });

const scratch = mkdtempSync(join(tmpdir(), 'check-test-'));
process.on('exit', () => rmSync(scratch, { recursive: true, force: true }));
let n = 0;

function tree(files = {}) {
	const dir = join(scratch, String(n++));
	const all = {
		'library.json': json({ schema: 1, opa: pin }),
		'default/sample-ask/policy.rego': DEFAULT_REGO,
		'default/sample-ask/policy_test.rego': DEFAULT_TEST,
		'default/sample-ask/policy.json': json(DEFAULT_META),
		'community/demo-policy/policy.rego': communityRego(),
		'community/demo-policy/policy_test.rego': COMMUNITY_TEST,
		'community/demo-policy/policy.json': json(COMMUNITY_META),
		...files,
	};
	// A policy with no history.json in files gets a valid one-version history of its policy.rego.
	for (const [path, text] of Object.entries(all)) {
		const history = path.replace(/policy\.rego$/, 'history.json');
		if (text === null || history === path || history in all) continue;
		let version = 1;
		try {
			version = JSON.parse(all[path.replace(/policy\.rego$/, 'policy.json')]).version ?? 1;
		} catch {}
		all[history] = json([{ version, sha256: sha(text) }]);
	}
	for (const [path, text] of Object.entries(all)) {
		if (text === null) continue;
		mkdirSync(dirname(join(dir, path)), { recursive: true });
		writeFileSync(join(dir, path), text);
	}
	for (const f of ['capabilities.json', 'schema/policy.schema.json', 'schema/history.schema.json']) cpSync(join(root, f), join(dir, f));
	return dir;
}

const codes = (opts) => [...new Set(check({ opaPath, ...opts }).map((p) => p.code))].sort();
const refused = (code, files, opts = {}) => assert.deepEqual(codes({ tree: tree(files), ...opts }), [code]);
const accepted = (files, opts = {}) => assert.deepEqual(codes({ tree: tree(files), ...opts }), []);

test('library.json pins an OPA version that has the fix for GHSA-3286-9922-cjp3 (1.23.2 or later)', () => {
	assert.ok(pin.localeCompare('1.23.2', 'en', { numeric: true }) >= 0, 'library.json pins OPA ' + pin);
});

test('capabilities.json is the capabilities of the pinned OPA without the three builtins and with no allowed host', () => {
	const removed = ['http.send', 'net.lookup_ip_addr', 'opa.runtime'];
	const current = runOpa(opaPath, ['capabilities', '--current']);
	assert.ok(current.ok, current.out);
	const want = JSON.parse(current.stdout);
	want.builtins = want.builtins.filter((builtin) => !removed.includes(builtin.name));
	want.allow_net = [];
	assert.deepEqual(JSON.parse(readFileSync(join(root, 'capabilities.json'), 'utf8')), want);
});

test('a valid tree passes every rule', () => accepted({}));

test('opa_version: the opa binary must be the pinned version', () => {
	refused('opa_version', { 'library.json': json({ schema: 1, opa: '0.0.1' }) });
});

test('library: library.json names schema 1 and an opa version', () => {
	refused('library', { 'library.json': json({ schema: 2, opa: pin }) });
	refused('library', { 'library.json': 'schema: 1\nopa: "' + pin + '"\n' });
});

test('library: min_engine of library.json, when it is there, is a version', () => {
	accepted({ 'library.json': json({ schema: 1, opa: pin, min_engine: '0.2.0' }) });
	refused('library', { 'library.json': json({ schema: 1, opa: pin, min_engine: 'next' }) });
	refused('library', { 'library.json': json({ schema: 1, opa: pin, min_engine: 2 }) });
});

test('json: policy.json is JSON', () => {
	accepted({ 'community/demo-policy/policy.json': communityMeta({ title: 'Demo: one' }) });
	refused('json', { 'community/demo-policy/policy.json': 'schema: 1\ntitle: Demo\n' });
});

test('schema: policy.json must validate against the schema', () => {
	accepted({ 'community/demo-policy/policy.json': communityMeta({ title: 'A'.repeat(80) }) });
	refused('schema', { 'community/demo-policy/policy.json': communityMeta({ title: 'A'.repeat(81) }) });
	refused('schema', { 'community/demo-policy/policy.json': communityMeta({ tier: 'community' }) });
	refused('schema', { 'community/demo-policy/policy.json': communityMeta({ author: 'maya@example.com' }) });
	refused('schema', { 'community/demo-policy/policy.json': json([COMMUNITY_META]) });
});

test('tier_fields: default needs default_on and no author; community needs author and no default_on', () => {
	refused('tier_fields', { 'community/demo-policy/policy.json': communityMeta({ author: undefined }) });
	refused('tier_fields', { 'community/demo-policy/policy.json': communityMeta({ default_on: true }) });
	refused('tier_fields', { 'default/sample-ask/policy.json': json({ ...DEFAULT_META, author: 'Someone' }) });
});

test('id: the directory name must be a valid id', () => {
	const files = { 'community/demo-policy/policy.rego': null, 'community/demo-policy/policy_test.rego': null, 'community/demo-policy/policy.json': null };
	refused('id', { ...files, 'community/Demo_Policy/policy.rego': communityRego(), 'community/Demo_Policy/policy_test.rego': COMMUNITY_TEST, 'community/Demo_Policy/policy.json': json(COMMUNITY_META) });
});

test('id: the id "submissions" is reserved', () => {
	const reserved = (text) => text.replaceAll('demo_policy', 'submissions');
	refused('id', {
		'community/demo-policy/policy.rego': null,
		'community/demo-policy/policy_test.rego': null,
		'community/demo-policy/policy.json': null,
		'community/submissions/policy.rego': reserved(communityRego()),
		'community/submissions/policy_test.rego': reserved(COMMUNITY_TEST),
		'community/submissions/policy.json': json(COMMUNITY_META),
	});
});

test('id_taken: an id must be unique across tiers', () => {
	refused('id_taken', {
		'default/demo-policy/policy.rego': DEFAULT_REGO.replace('sample_ask', 'demo_policy'),
		'default/demo-policy/policy_test.rego': DEFAULT_TEST.replace('sample_ask', 'demo_policy'),
		'default/demo-policy/policy.json': json(DEFAULT_META),
	});
});

test('package: the package must match the tier and the id', () => {
	refused('package', { 'community/demo-policy/policy.rego': communityRego().replace('arbiter.custom.demo_policy', 'arbiter.custom.other') });
	refused('package', { 'default/sample-ask/policy.rego': DEFAULT_REGO.replace('arbiter.starter.sample_ask', 'arbiter.custom.sample_ask') });
});

test('description: the leading description comment must equal the description', () => {
	refused('description', { 'community/demo-policy/policy.rego': communityRego().replace('Asks before rm runs.', 'Something else.') });
});

test('compile: a community policy must compile alone with the library capabilities', () => {
	refused('compile', { 'community/demo-policy/policy.rego': communityRego('\tsome c in input.shell.commands\n\tc.name == \n') });
	refused('compile', { 'community/demo-policy/policy.rego': communityRego('\thttp.send({"method": "GET", "url": "https://example.com"}).status_code == 200\n') });
});

test('data_ref: community Rego reads no data but data.arbiter.config', () => {
	accepted({ 'community/demo-policy/policy.rego': communityRego('\tsome c in input.shell.commands\n\tc.name == "rm"\n\tnot data.arbiter.config.off\n') });
	refused('data_ref', { 'community/demo-policy/policy.rego': communityRego('\tsome c in input.shell.commands\n\tc.name == "rm"\n\tnot data.arbiter.starter.off\n') });
});

test('size: policy.rego is at most 64 KiB', () => {
	refused('size', { 'community/demo-policy/policy.rego': communityRego() + '# ' + 'x'.repeat(64 * 1024) + '\n' });
});

test('control: policy.rego has no control character but tab, LF and CR', () => {
	accepted({ 'community/demo-policy/policy.rego': communityRego().replaceAll('\n', '\r\n') });
	refused('control', { 'community/demo-policy/policy.rego': communityRego() + '# bell \x07\n' });
});

test('rule_form: a community policy defines deny or ask and no allow', () => {
	refused('rule_form', { 'community/demo-policy/policy.rego': communityRego() + '\nallow if input.tool.kind == "read"\n' });
	refused('rule_form', {
		'community/demo-policy/policy.rego': '# description: Asks before rm runs.\npackage arbiter.custom.demo_policy\n\nimport rego.v1\n\nhit if {\n\tsome c in input.shell.commands\n\tc.name == "rm"\n}\n',
		'community/demo-policy/policy_test.rego': COMMUNITY_TEST.replaceAll('count(policy.ask) > 0', 'policy.hit').replaceAll('count(policy.ask) == 0', 'not policy.hit'),
	});
});

test('examples: a community policy has a passing match example and a passing no-match example', () => {
	refused('examples', { 'community/demo-policy/policy_test.rego': COMMUNITY_TEST.replace('# example: ls runs  (expect no match)\n', '') });
	refused('examples', { 'community/demo-policy/policy_test.rego': COMMUNITY_TEST.replace('# example: rm runs  (expect ASK)\n', '') });
});

test('test_failed: every test passes, and the message names the example', () => {
	const problems = check({ opaPath, tree: tree({ 'community/demo-policy/policy_test.rego': COMMUNITY_TEST.replace(shellInput('ls'), shellInput('rm')) }) });
	assert.deepEqual([...new Set(problems.map((p) => p.code))], ['test_failed']);
	assert.match(problems[0].message, /ls runs/);
	refused('test_failed', { 'default/sample-ask/policy_test.rego': DEFAULT_TEST.replace('== 1', '== 2') });
});

test('version: a changed policy.rego needs the next version; a new policy starts at 1', () => {
	const base = tree();
	const changed = communityRego('\tsome c in input.shell.commands\n\tc.name == "rmdir"\n');
	const changedTest = COMMUNITY_TEST.replaceAll(shellInput('rm'), shellInput('rmdir'));
	const history = json([{ version: 1, sha256: sha(communityRego()) }, { version: 2, sha256: sha(changed) }]);
	accepted({ 'community/demo-policy/policy.rego': changed, 'community/demo-policy/policy_test.rego': changedTest, 'community/demo-policy/policy.json': communityMeta({ version: 2 }), 'community/demo-policy/history.json': history }, { base });
	assert.deepEqual(codes({ tree: tree({ 'community/demo-policy/policy.rego': changed, 'community/demo-policy/policy_test.rego': changedTest }), base }), ['history', 'version']);
	assert.deepEqual(codes({ tree: tree({ 'community/demo-policy/policy.json': communityMeta({ version: 2 }) }), base }), ['history', 'version']);
	const baseWithout = tree({ 'community/demo-policy/policy.rego': null, 'community/demo-policy/policy_test.rego': null, 'community/demo-policy/policy.json': null });
	assert.deepEqual(codes({ tree: tree({ 'community/demo-policy/policy.json': communityMeta({ version: 2 }) }), base: baseWithout }), ['history', 'version']);
});

test('history: history.json lists versions 1 to n, ends with the current version and hash, and keeps the base entries', () => {
	const changed = communityRego('\tsome c in input.shell.commands\n\tc.name == "rmdir"\n');
	const changedTest = COMMUNITY_TEST.replaceAll(shellInput('rm'), shellInput('rmdir'));
	const v2 = { 'community/demo-policy/policy.rego': changed, 'community/demo-policy/policy_test.rego': changedTest, 'community/demo-policy/policy.json': communityMeta({ version: 2 }) };
	const history = (entries) => ({ 'community/demo-policy/history.json': json(entries) });
	accepted({ ...v2, ...history([{ version: 1, sha256: sha(communityRego()) }, { version: 2, sha256: sha(changed) }]) });
	refused('history', { ...v2, ...history([{ version: 1, sha256: sha(communityRego()) }, { version: 2, sha256: sha(communityRego()) }]) });
	refused('history', { ...v2, ...history([{ version: 2, sha256: sha(changed) }]) });
	refused('history', { ...v2, ...history([{ version: 1, sha256: sha(communityRego()) }, { version: 2, sha256: sha(changed), note: 'x' }]) });
	refused('history', { 'community/demo-policy/history.json': 'not json' });
	refused('history', { 'default/sample-ask/history.json': json([]) });
	const base = tree();
	refused('history', { ...v2, ...history([{ version: 1, sha256: sha('other') }, { version: 2, sha256: sha(changed) }]) }, { base });
});

test('path_gate: a community change touches exactly one community policy directory', () => {
	const base = tree({ 'community/demo-policy/policy.rego': null, 'community/demo-policy/policy_test.rego': null, 'community/demo-policy/policy.json': null });
	accepted({}, { base, communityPr: true });
	refused('path_gate', { 'tools/extra.mjs': 'x\n' }, { base, communityPr: true });
	accepted({ 'tools/extra.mjs': 'x\n' }, { base, communityPr: false });
});

test('the command line prints the problems, writes a review body with fixed text, and exits 1', () => {
	const dir = tree({ 'community/demo-policy/policy.rego': communityRego() + '\nallow if input.tool.kind == "read"\n' });
	const review = join(scratch, 'review.md');
	const run = spawnSync(process.execPath, [join(root, 'tools/check.mjs'), '--tree', dir, '--opa', opaPath, '--review-out', review], { encoding: 'utf8' });
	assert.equal(run.status, 1);
	assert.match(run.stdout + run.stderr, /community\/demo-policy/);
	const body = readFileSync(review, 'utf8');
	assert.match(body, /allow/);
	assert.doesNotMatch(body, /github|repository|pull request|branch|commit/i);
	const ok = spawnSync(process.execPath, [join(root, 'tools/check.mjs'), '--tree', tree(), '--opa', opaPath], { encoding: 'utf8' });
	assert.equal(ok.status, 0, ok.stdout + ok.stderr);
});
