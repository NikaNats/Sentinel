import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { generateKey, signProof, verifyBinding } from './mint-dpop-pool.mjs';

test('observability CLI signs fresh proofs for the selected pool token', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'sentinel-proof-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const pool = join(dir, 'pool.json');
    const token = 'selected.token.value';
    writeFileSync(pool, JSON.stringify({ keys: [null, { jwk: await generateKey(), token }] }), { mode: 0o600 });
    const sign = (...args) => {
        const proof = execFileSync(process.execPath, [
            join(import.meta.dirname, 'sign-dpop-proof.mjs'), '--pool', pool, '--index', '1',
            '--url', 'https://example.test/v1/profile', ...args,
        ], { encoding: 'utf8' });
        return JSON.parse(Buffer.from(proof.split('.')[1], 'base64url'));
    };
    const first = sign();
    const next = sign('--nonce', 'rotated');
    assert.equal(first.ath, createHash('sha256').update(token).digest('base64url'));
    assert.equal(next.ath, first.ath);
    assert.notEqual(next.jti, first.jti);
    assert.equal(next.nonce, 'rotated');
});

test('resource proofs bind the exact token and token endpoint proofs omit ath', async () => {
    const key = await generateKey();
    for (const accessToken of [undefined, 'first.token.value', 'second.token.value']) {
        const [header, body, signature] = signProof(key, {
            method: 'POST', url: 'https://example.test/api', accessToken,
        }).split('.');
        const { jwk } = JSON.parse(Buffer.from(header, 'base64url'));
        assert.ok(verify('sha256', Buffer.from(`${header}.${body}`), {
            key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
        }, Buffer.from(signature, 'base64url')));
        const claims = JSON.parse(Buffer.from(body, 'base64url'));
        assert.equal(claims.ath, accessToken && createHash('sha256').update(accessToken).digest('base64url'));
    }
});

test('pool provisioning rejects a mismatched key even in unbound development mode', () => {
    const token = (jkt) => 'header.' + Buffer.from(JSON.stringify({ cnf: { jkt } })).toString('base64url') + '.sig';
    assert.equal(verifyBinding(token('expected'), 'expected'), true);
    assert.throws(() => verifyBinding(token('other'), 'expected', true), /cnf.jkt/);
    assert.throws(() => verifyBinding(token(), 'expected'), /cnf.jkt/);
    assert.equal(verifyBinding(token(), 'expected', true), false);
});
