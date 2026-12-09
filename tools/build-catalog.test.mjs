import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { buildCatalog } from './build-catalog.mjs';
import { validate } from './lib.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const sha = (s) => createHash('sha256').update(s).digest('hex');
const dir = mkdtempSync(join(tmpdir(), 'catalog-test-'));
process.on('exit', () => rmSync(dir, { recursive: true, force: true }));

const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t.invalid', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, encoding: 'utf8' }).trim();
const put = (path, text) => {
	mkdirSync(dirname(join(dir, path)), { recursive: true });
	writeFileSync(join(dir, path), text);
};

const BLOCK_REGO = 'package arbiter.starter.no_env\n\nimport rego.v1\n\ndeny contains "x" if input.a\n';
const ASK_V1 = '# description: Asks for rm.\npackage arbiter.custom.ask_rm\n\nimport rego.v1\n\nask contains "rm" if input.b\n';
const ASK_V2 = ASK_V1.replace('input.b', 'input.c');
const yaml = (extra, version = 1) => 'schema: 1\ntitle: T\ndescription: D.\nversion: ' + version + '\nmin_engine: 0.1.0\n' + extra + 'status: active\n';

git('init', '-q', '-b', 'main');
put('library.yaml', 'schema: 1\nopa: "1.22.4"\n');
put('default/no-env/policy.rego', BLOCK_REGO);
put('default/no-env/policy.yaml', yaml('default_on: false\n'));
put('community/ask-rm/policy.rego', ASK_V1);
put('community/ask-rm/policy.yaml', yaml('author: Maya R.\n'));
git('add', '.');
git('commit', '-q', '-m', 'one');
put('community/ask-rm/policy.rego', ASK_V2);
put('community/ask-rm/policy.yaml', yaml('author: Maya R.\n', 2));
git('commit', '-q', '-am', 'two');
put('community/ask-rm/policy.yaml', yaml('author: Maya Rossi\n', 2));
git('commit', '-q', '-am', 'three');

test('the catalog has the commit, the pin and each policy with its history', () => {
	const catalog = buildCatalog(dir);
	assert.deepEqual(validate(JSON.parse(readFileSync(join(root, 'schema/catalog.schema.json'), 'utf8')), catalog), []);
	assert.equal(catalog.commit, git('rev-parse', 'HEAD'));
	assert.equal(catalog.opa, '1.22.4');
	assert.deepEqual(catalog.policies.map((p) => [p.tier, p.id]), [['default', 'no-env'], ['community', 'ask-rm']]);
	const [def, com] = catalog.policies;
	assert.deepEqual(
		{ verdict: def.verdict, default_on: def.default_on, author: def.author, sha256: def.sha256, rego: def.rego, history: def.history },
		{ verdict: 'BLOCK', default_on: false, author: null, sha256: sha(BLOCK_REGO), rego: BLOCK_REGO, history: [{ version: 1, sha256: sha(BLOCK_REGO) }] },
	);
	assert.equal('default_on' in com, false);
	assert.deepEqual(
		{ verdict: com.verdict, version: com.version, author: com.author, sha256: com.sha256, history: com.history },
		{ verdict: 'ASK', version: 2, author: 'Maya Rossi', sha256: sha(ASK_V2), history: [{ version: 1, sha256: sha(ASK_V1) }, { version: 2, sha256: sha(ASK_V2) }] },
	);
});

test('the command line writes catalog.json', () => {
	const out = join(dir, 'site', 'catalog.json');
	const run = spawnSync(process.execPath, [join(root, 'tools/build-catalog.mjs'), '--tree', dir, '--out', out], { encoding: 'utf8' });
	assert.equal(run.status, 0, run.stderr);
	assert.equal(JSON.parse(readFileSync(out, 'utf8')).policies.length, 2);
});
