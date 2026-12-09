#!/usr/bin/env node
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { execFileSync } from 'node:child_process';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { TIERS, sha256, parseYaml, listPolicies, verdictOf, readText } from './lib.mjs';

const tierOrder = Object.keys(TIERS);

// Each version of policy.rego on the first-parent line of HEAD, oldest first. A later commit of the same version wins.
function historyOf(tree, rel) {
	const git = (...args) => execFileSync('git', args, { cwd: tree, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
	const commits = git('log', '--first-parent', '--reverse', '--format=%H', '--', rel + '/policy.rego').split('\n').filter(Boolean);
	const byVersion = new Map();
	for (const c of commits) {
		const version = parseYaml(git('show', c + ':' + rel + '/policy.yaml')).version;
		byVersion.set(version, sha256(git('show', c + ':' + rel + '/policy.rego')));
	}
	return [...byVersion].sort(([a], [b]) => a - b).map(([version, hash]) => ({ version, sha256: hash }));
}

export function buildCatalog(tree) {
	const library = parseYaml(readText(join(tree, 'library.yaml')));
	const policies = listPolicies(tree)
		.sort((a, b) => tierOrder.indexOf(a.tier) - tierOrder.indexOf(b.tier) || a.id.localeCompare(b.id))
		.map((p) => {
			const meta = parseYaml(readText(join(p.dir, 'policy.yaml')));
			const rego = readText(join(p.dir, 'policy.rego'));
			return {
				id: p.id,
				tier: p.tier,
				title: meta.title,
				description: meta.description,
				verdict: verdictOf(rego),
				version: meta.version,
				min_engine: meta.min_engine,
				author: meta.author ?? null,
				status: meta.status,
				...(p.tier === 'default' && { default_on: meta.default_on }),
				sha256: sha256(rego),
				rego,
				history: historyOf(tree, p.rel),
			};
		});
	const commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: tree, encoding: 'utf8' }).trim();
	return { schema: 1, commit, opa: library.opa, policies };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	const { values } = parseArgs({ options: { tree: { type: 'string', default: '.' }, out: { type: 'string', default: '_site/catalog.json' } } });
	mkdirSync(dirname(values.out), { recursive: true });
	writeFileSync(values.out, JSON.stringify(buildCatalog(values.tree), null, 2) + '\n');
}
