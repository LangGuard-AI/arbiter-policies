import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';

export const TIERS = { default: 'arbiter.starter.', community: 'arbiter.custom.' };
export const ID_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
// The Arbiter Core service uses this word in the address of its own pages, so it cannot serve a policy with this id.
export const RESERVED_ID = 'submissions';
export const isPolicyId = (id) => ID_RE.test(id) && id !== RESERVED_ID;

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
export const snake = (id) => id.replaceAll('-', '_');

// The JSON Schema keywords that schema/*.schema.json use: type, const, enum, pattern, minimum, required, properties, additionalProperties: false, items.
export function validate(schema, value, path = '') {
	const errors = [];
	const typeOf = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : typeof v);
	if (schema.type) {
		const types = [schema.type].flat();
		const t = typeOf(value);
		if (!types.includes(t) && !(t === 'integer' && types.includes('number'))) return [path + ': must be ' + types.join(' or ')];
	}
	if ('const' in schema && value !== schema.const) errors.push(path + ': must be ' + JSON.stringify(schema.const));
	if (schema.enum && !schema.enum.includes(value)) errors.push(path + ': must be one of ' + schema.enum.join(', '));
	if (schema.pattern && typeof value === 'string' && !new RegExp(schema.pattern, 'u').test(value)) errors.push(path + ': has a form that is not permitted');
	if (schema.minimum !== undefined && typeof value === 'number' && value < schema.minimum) errors.push(path + ': must be ' + schema.minimum + ' or more');
	if (typeOf(value) === 'object') {
		for (const key of schema.required ?? []) if (!(key in value)) errors.push(path + '/' + key + ': is required');
		for (const [key, v] of Object.entries(value)) {
			const sub = schema.properties?.[key];
			if (sub) errors.push(...validate(sub, v, path + '/' + key));
			else if (schema.additionalProperties === false) errors.push(path + '/' + key + ': is not permitted');
		}
	}
	if (typeOf(value) === 'array' && schema.items) value.forEach((v, i) => errors.push(...validate(schema.items, v, path + '/' + i)));
	return errors;
}

// Every policy directory of the tree. A directory name that starts with "_" holds engine code, not a policy.
export function listPolicies(tree) {
	const out = [];
	for (const tier of Object.keys(TIERS)) {
		const dir = join(tree, tier);
		if (!existsSync(dir)) continue;
		for (const entry of readdirSync(dir, { withFileTypes: true })) {
			if (!entry.isDirectory() || entry.name.startsWith('_')) continue;
			out.push({ tier, id: entry.name, rel: tier + '/' + entry.name, dir: join(dir, entry.name) });
		}
	}
	return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

export function runOpa(opaPath, args) {
	const r = spawnSync(opaPath, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { PATH: process.env.PATH ?? '' } });
	if (r.error) throw r.error;
	return { ok: r.status === 0, out: (r.stdout ?? '') + (r.stderr ?? ''), stdout: r.stdout ?? '' };
}

export const ruleNames = (ast) => new Set((ast.rules ?? []).map((r) => r.head.ref?.[0]?.value ?? r.head.name));


export const readText = (path) => readFileSync(path, 'utf8');
