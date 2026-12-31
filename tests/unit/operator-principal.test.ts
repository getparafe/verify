/**
 * Broker SPEC-002 (operator and principal), verify 0.6.0. Fixture:
 * tests/fixtures/broker-operator-principal-artifacts.json, from a local broker
 * (tests/scripts/generate-operator-principal-fixtures.ts): a platform org's
 * agent acting for one of its users (acts_for), and a session with its shop.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { SignJWT, decodeJwt } from 'jose';
import { createTestKeyring, mintConsent } from '../helpers/mint.js';
import { verifyCredential, verifyIdentityCredential, verifyConsent, verifyReceipt, staticJwks, type Parties, type ReceiptV2Payload } from '../../src/index.js';

const fx = JSON.parse(readFileSync(new URL('../fixtures/broker-operator-principal-artifacts.json', import.meta.url), 'utf8'));
const opts = { key: staticJwks(fx.jwks), now: new Date((decodeJwt(fx.credential_jwt).iat as number) * 1000 + 1000) };
const userParties: Parties = { operator: { type: 'org', id: fx.platform_org_id }, principal: { type: 'external', ref: 'user-fx1' } };

describe('operator and principal (SPEC-002)', () => {
  it('verifies a credential naming the principal and the operator (no owner claim)', async () => {
    const r = await verifyCredential(fx.credential_jwt, opts);
    expect(r.valid).toBe(true);
    expect(r.claims).toMatchObject({ principal_name: 'Fixture User', principal_type: 'external', principal_ref: 'user-fx1', operator_type: 'org', operator_id: fx.platform_org_id });
    expect(r.claims).not.toHaveProperty('owner');
  });

  it('the SD-JWT VC carries the operator and its verified domain; the principal is disclosable', async () => {
    const r = await verifyIdentityCredential(fx.credential_sd_jwt, opts);
    expect(r.valid).toBe(true);
    expect(r.claims).toMatchObject({ principal_type: 'external', operator_type: 'org', operator_id: fx.platform_org_id, operator_domain: fx.domain, principal_name: 'Fixture User', principal_ref: 'user-fx1' });
    expect(typeof r.claims?.operator_domain_verified_at).toBe('number');
    expect(r.claims).not.toHaveProperty('org_domain');
  });

  it('consent token and receipt name both parties', async () => {
    const c = await verifyConsent(fx.consent_token, opts);
    expect(c.valid).toBe(true);
    expect(c.claims?.initiator_parties).toEqual(userParties);
    expect(c.claims?.target_parties).toEqual({ operator: { type: 'org', id: fx.platform_org_id }, principal: { type: 'org', id: fx.platform_org_id } });
    const rc = await verifyReceipt(fx.receipt_jws, opts);
    expect(rc.valid).toBe(true);
    expect((rc.claims as ReceiptV2Payload).participants.initiator.parties).toEqual(userParties);
  });
});

describe('who is responsible for the other agent (SPEC-005)', () => {
  const org = { id: fx.platform_org_id, tier: 'domain_verified', domain: fx.domain };
  const acting = { type: 'external', ref: 'user-fx1', level: 'vouched', vouched_by: { type: 'org', id: fx.platform_org_id, domain: fx.domain } };

  it('the consent token says who each agent acts for, who is responsible for it, and its web domain', async () => {
    const { valid, claims } = await verifyConsent(fx.consent_token, opts);
    expect(valid).toBe(true);
    expect(claims?.initiator_principal).toMatchObject(acting);
    expect(claims?.initiator_roles).toMatchObject({ provider: { source: 'operator', ...org }, deployer: null, accountable_party: { role: 'provider', level: 'domain_verified', ...org } });
    expect(claims?.target_principal).toMatchObject({ type: 'org', level: 'claimed', id: org.id, domain: org.domain });
    expect(claims?.target_roles).toMatchObject({ provider: null, deployer: org, accountable_party: { role: 'deployer', level: 'domain_verified', ...org } });
  });

  it('so does the receipt', async () => {
    const { valid, claims } = await verifyReceipt(fx.receipt_jws, opts);
    expect(valid).toBe(true);
    const { initiator, target } = (claims as ReceiptV2Payload).participants;
    expect(initiator.principal).toMatchObject(acting);
    expect(initiator.roles?.accountable_party.domain).toBe(fx.domain);
    expect(target.roles?.deployer?.domain).toBe(fx.domain);
  });

  it('refuses a token or receipt whose domain was changed', async () => {
    const swap = (jws: string) => {
      const [h, p, sig] = jws.split('.');
      const body = Buffer.from(p!, 'base64url').toString().replaceAll(fx.domain, 'someone-else.example.com');
      return [h, Buffer.from(body).toString('base64url'), sig].join('.');
    };
    for (const r of [await verifyConsent(swap(fx.consent_token), opts), await verifyReceipt(swap(fx.receipt_jws), opts)]) {
      expect(r.valid).toBe(false);
      expect(r.error?.code).toBe('INVALID_SIGNATURE');
    }
  });

  it('refuses a signed claim of the wrong shape, and accepts artifacts from before these claims', async () => {
    const ring = await createTestKeyring();
    const mint = (claims: Record<string, unknown>) => mintConsent({ privateKey: ring.joseSigningKey, claims });
    const mintReceipt = (initiator: Record<string, unknown>) => new SignJWT({ ver: 2, receipt_id: 'r', session_id: 's', participants: { initiator, target: {} }, consent_tokens: [], session: {} })
      .setProtectedHeader({ alg: 'ES256', kid: ring.esKeyId, typ: 'parafe-session-receipt+jwt' }).setIssuedAt().sign(ring.joseSigningKey);
    const key = ring.keySource;
    expect((await verifyReceipt(await mintReceipt({}), { key })).valid).toBe(true);
    for (const bad of [{ principal: { type: 'org' } }, { roles: { provider: null, deployer: null, accountable_party: null } }]) {
      expect((await verifyReceipt(await mintReceipt(bad), { key })).error?.code).toBe('MALFORMED');
    }
    expect((await verifyConsent(await mint({}), { key })).valid).toBe(true);
    const party = { role: null, level: 'none' };
    expect((await verifyConsent(await mint({ initiator_roles: { provider: null, deployer: null, accountable_party: party } }), { key })).valid).toBe(true);
    for (const bad of [
      { initiator_principal: 'claimed' }, { initiator_principal: {} }, { target_principal: { level: 'claimed', domain: ['a.example'] } },
      { initiator_principal: { level: 'authorized_2fa', authorized_at: 1798754400 } },
      { initiator_principal: { level: 'vouched', vouched_by: 'org' } }, { target_roles: null }, { initiator_roles: { provider: null, deployer: null } },
      { initiator_roles: { deployer: null, accountable_party: party } }, { initiator_roles: { provider: null, deployer: { type: 'org' }, accountable_party: party } },
    ]) {
      const r = await verifyConsent(await mint(bad), { key });
      expect(r.valid, JSON.stringify(bad)).toBe(false);
      expect(r.error?.code).toBe('MALFORMED');
    }
  });

  it('says how and when the person authorized the request (the request authorization flow)', async () => {
    const ring = await createTestKeyring();
    const key = ring.keySource;
    const principal = { type: 'personal', level: 'authorized_passkey', method: 'claim', authorized_at: '2026-12-31T22:00:00.000Z' };
    const token = await mintConsent({ privateKey: ring.joseSigningKey, claims: { initiator_principal: principal } });
    expect((await verifyConsent(token, { key })).claims?.initiator_principal).toEqual(principal);

    const mint = (entry: unknown) => new SignJWT({ ver: 2, receipt_id: 'r', session_id: 's', participants: { initiator: {}, target: {} }, consent_tokens: entry, session: {} })
      .setProtectedHeader({ alg: 'ES256', kid: ring.esKeyId, typ: 'parafe-session-receipt+jwt' }).setIssuedAt().sign(ring.joseSigningKey);
    const entry = { scope: 'order', initiator_principal_level: principal.level, authorized_at: principal.authorized_at };
    const receipt = await mint([{ scope: 'menu' }, entry]);
    expect(((await verifyReceipt(receipt, { key })).claims as ReceiptV2Payload).consent_tokens[1]).toEqual(entry);
    for (const bad of [[{ ...entry, initiator_principal_level: 6 }], [{ ...entry, authorized_at: null }], [null], {}]) {
      expect((await verifyReceipt(await mint(bad), { key })).error?.code, JSON.stringify(bad)).toBe('MALFORMED');
    }

    // A level raised after signing.
    const raise = (jws: string) => {
      const [h, p, sig] = jws.split('.');
      return [h, Buffer.from(Buffer.from(p!, 'base64url').toString().replaceAll('authorized_passkey', 'approved')).toString('base64url'), sig].join('.');
    };
    for (const r of [await verifyConsent(raise(token), { key }), await verifyReceipt(raise(receipt), { key })]) expect(r.error?.code).toBe('INVALID_SIGNATURE');
  });
});
