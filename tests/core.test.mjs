import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
process.env.DATA_DIR = '/tmp/insta-auto-dm-test-' + Date.now();
const { matchRule, verifySignature, isDuplicate, encrypt, decrypt } = await import('../src/server.mjs');

test('keyword matching is case-insensitive and respects media scope', () => {
  const rules = [{ id: '1', keyword: 'PROMPT01', enabled: true, mediaId: '' }, { id: '2', keyword: 'CODE01', enabled: true, mediaId: 'm2' }];
  assert.equal(matchRule(rules, 'prompt01 please', 'm1').id, '1');
  assert.equal(matchRule(rules, 'CODE01', 'm1'), null);
  assert.equal(matchRule(rules, 'CODE01', 'm2').id, '2');
});
test('webhook signature validation', () => {
  const raw = Buffer.from('{"entry":[]}');
  const sig = 'sha256=' + crypto.createHmac('sha256', 'secret').update(raw).digest('hex');
  assert.equal(verifySignature(raw, sig, 'secret'), true);
  assert.equal(verifySignature(raw, sig, 'wrong'), false);
});
test('duplicate prevention by comment and by user+rule', () => {
  const deliveries = [{ commentId: 'c1', userId: 'u1', ruleId: 'r1', status: 'sent' }];
  assert.equal(isDuplicate(deliveries, 'c1', 'u2', 'r2'), true);
  assert.equal(isDuplicate(deliveries, 'c2', 'u1', 'r1'), true);
  assert.equal(isDuplicate(deliveries, 'c2', 'u1', 'r2'), false);
});
test('secrets encrypt and decrypt without plaintext storage', () => {
  const enc = encrypt('top-secret');
  assert.notEqual(enc, 'top-secret');
  assert.equal(decrypt(enc), 'top-secret');
});
