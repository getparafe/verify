import { MalformedArtifactError } from '../errors.js';

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
/** `domain`, `id` and the like are what a caller shows or compares: absent, or a string. */
const stringsOrAbsent = (o: Record<string, unknown>, keys: string[]) => keys.every((k) => o[k] === undefined || typeof o[k] === 'string');

/**
 * Broker SPEC-005 runtime guards, run after the signature check: a principal and
 * roles are optional (artifacts from before 2026-10-30 have none), but one that is
 * there must have the shape the types promise, so a caller can read `level` and
 * `domain` without checking. `at` names the claim in the error.
 */
export function assertPrincipal(v: unknown, at: string): void {
  if (v === undefined) return;
  if (!isObject(v) || typeof v.level !== 'string' || !stringsOrAbsent(v, ['id', 'domain', 'ref', 'approved_by', 'authorized_at'])
    || (v.vouched_by !== undefined && (!isObject(v.vouched_by) || !stringsOrAbsent(v.vouched_by, ['id', 'domain'])))) {
    throw new MalformedArtifactError(`"${at}" is not a session principal`, at);
  }
}

export function assertRoles(v: unknown, at: string): void {
  if (v === undefined) return;
  const party = (p: unknown, keys: string[]) => isObject(p) && keys.every((k) => typeof p[k] === 'string') && stringsOrAbsent(p, ['id', 'domain', 'name', 'origin', 'tier']);
  if (!isObject(v) || !party(v.accountable_party, ['level'])
    || !(v.provider === null || party(v.provider, ['level', 'status']))
    || !(v.deployer === null || party(v.deployer, ['id']))) {
    throw new MalformedArtifactError(`"${at}" is not a set of agent roles`, at);
  }
}

/** What a receipt says about the principal behind one consent token (receipts since 2026-12-31). */
export function assertTokenPrincipal(v: unknown, at: string): void {
  if (!isObject(v) || !stringsOrAbsent(v, ['initiator_principal_level', 'authorized_at'])) {
    throw new MalformedArtifactError(`"${at}" is not a receipt's consent token`, at);
  }
}
