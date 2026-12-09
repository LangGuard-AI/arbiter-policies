import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { check } from './check.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const opaPath = process.env.OPA ?? 'opa';
const pin = /opa: "([^"]+)"/.exec(readFileSync(join(root, 'library.yaml'), 'utf8'))[1];

const DEFAULT_REGO = 'package arbiter.starter.sample_ask\n\nimport rego.v1\n\nask contains {"id": "sample-ask", "msg": "a shell call"} if input.tool.kind == "shell"\n';
const DEFAULT_TEST = 'package arbiter.starter.sample_ask\n\nimport rego.v1\n\ntest_shell if count(ask) == 1 with input as {"tool": {"kind": "shell"}}\n';
const DEFAULT_YAML = 'schema: 1\ntitle: Sample\ndescription: Asks for each shell call.\nversion: 1\nmin_engine: 0.1.0\ndefault_on: true\nstatus: active\n';

const communityRego = (body = '\tsome c in input.shell.commands\n\tc.name == "rm"\n') =>
	'# description: Asks before rm runs.\npackage arbiter.custom.demo_policy\n\nimport rego.v1\n\nask contains {"id": "demo-policy", "msg": "rm runs"} if {\n' + body + '}\n';
const shellInput = (name) => '{"tool": {"kind": "shell"}, "shell": {"commands": [{"name": "' + name + '", "args": []}], "pipelines": []}}';
const COMMUNITY_TEST =
	'package arbiter.custom.demo_policy_test\n\nimport data.arbiter.custom.demo_policy as policy\nimport rego.v1\n\n' +
	'# example: rm runs  (expect ASK)\ntest_rm_runs if count(policy.ask) > 0 with input as ' + shellInput('rm') + '\n\n' +
	'# example: ls runs  (expect no match)\ntest_ls_runs if count(policy.ask) == 0 with input as ' + shellInput('ls') + '\n';
const COMMUNITY_YAML = 'schema: 1\ntitle: Demo\ndescription: Asks before rm runs.\nversion: 1\nmin_engine: 0.1.0\nauthor: Maya R.\nstatus: active\n';

const scratch = mkdtempSync(join(tmpdir(), 'check-test-'));
process.on('exit', () => rmSync(scratch, { recursive: true, force: true }));
let n = 0;

function tree(files = {}) {
	const dir = join(scratch, String(n++));
	const all = {
		'library.yaml': 'schema: 1\nopa: "' + pin + '"\n',
		'default/sample-ask/policy.rego': DEFAULT_REGO,
		'default/sample-ask/policy_test.rego': DEFAULT_TEST,
		'default/sample-ask/policy.yaml': DEFAULT_YAML,
		'community/demo-policy/policy.rego': communityRego(),
		'community/demo-policy/policy_test.rego': COMMUNITY_TEST,
		'community/demo-policy/policy.yaml': COMMUNITY_YAML,
		...files,
	};
	for (const [path, text] of Object.entries(all)) {
		if (text === null) continue;
		mkdirSync(dirname(join(dir, path)), { recursive: true });
		writeFileSync(join(dir, path), text);
	}
	for (const f of ['capabilities.json', 'schema/policy.schema.json']) cpSync(join(root, f), join(dir, f));
	return dir;
}

const codes = (opts) => [...new Set(check({ opaPath, ...opts }).map((p) => p.code))].sort();
const refused = (code, files, opts = {}) => assert.deepEqual(codes({ tree: tree(files), ...opts }), [code]);
const accepted = (files, opts = {}) => assert.deepEqual(codes({ tree: tree(files), ...opts }), []);

test('a valid tree passes every rule', () => accepted({}));

test('opa_version: the opa binary must be the pinned version', () => {
	refused('opa_version', { 'library.yaml': 'schema: 1\nopa: "0.0.1"\n' });
});

test('library: library.yaml names schema 1 and an opa version', () => {
	refused('library', { 'library.yaml': 'schema: 2\nopa: "' + pin + '"\n' });
});

test('yaml: policy.yaml is flat "key: value" lines', () => {
	accepted({ 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('title: Demo', "title: 'Demo: one'") });
	refused('yaml', { 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('title: Demo', 'title:\n  nested: Demo') });
});

test('schema: policy.yaml must validate against the schema', () => {
	accepted({ 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('Demo', 'A'.repeat(80)) });
	refused('schema', { 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('Demo', 'A'.repeat(81)) });
	refused('schema', { 'community/demo-policy/policy.yaml': COMMUNITY_YAML + 'tier: community\n' });
	refused('schema', { 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('Maya R.', 'maya@example.com') });
});

test('tier_fields: default needs default_on and no author; community needs author and no default_on', () => {
	refused('tier_fields', { 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('author: Maya R.\n', '') });
	refused('tier_fields', { 'community/demo-policy/policy.yaml': COMMUNITY_YAML + 'default_on: true\n' });
	refused('tier_fields', { 'default/sample-ask/policy.yaml': DEFAULT_YAML + 'author: Someone\n' });
});

test('id: the directory name must be a valid id', () => {
	const files = { 'community/demo-policy/policy.rego': null, 'community/demo-policy/policy_test.rego': null, 'community/demo-policy/policy.yaml': null };
	refused('id', { ...files, 'community/Demo_Policy/policy.rego': communityRego(), 'community/Demo_Policy/policy_test.rego': COMMUNITY_TEST, 'community/Demo_Policy/policy.yaml': COMMUNITY_YAML });
});

test('id_taken: an id must be unique across tiers', () => {
	refused('id_taken', {
		'default/demo-policy/policy.rego': DEFAULT_REGO.replace('sample_ask', 'demo_policy'),
		'default/demo-policy/policy_test.rego': DEFAULT_TEST.replace('sample_ask', 'demo_policy'),
		'default/demo-policy/policy.yaml': DEFAULT_YAML,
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
	accepted({ 'community/demo-policy/policy.rego': changed, 'community/demo-policy/policy_test.rego': changedTest, 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('version: 1', 'version: 2') }, { base });
	refused('version', { 'community/demo-policy/policy.rego': changed, 'community/demo-policy/policy_test.rego': changedTest }, { base });
	refused('version', { 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('version: 1', 'version: 2') }, { base });
	const baseWithout = tree({ 'community/demo-policy/policy.rego': null, 'community/demo-policy/policy_test.rego': null, 'community/demo-policy/policy.yaml': null });
	refused('version', { 'community/demo-policy/policy.yaml': COMMUNITY_YAML.replace('version: 1', 'version: 2') }, { base: baseWithout });
});

test('path_gate: a community change touches exactly one community policy directory', () => {
	const base = tree({ 'community/demo-policy/policy.rego': null, 'community/demo-policy/policy_test.rego': null, 'community/demo-policy/policy.yaml': null });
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
