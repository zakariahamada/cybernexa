'use strict';
// اختبارات قفل الحساب (منطق نقي + تدفق authService بقاعدة بيانات وهمية لو bcryptjs/jsonwebtoken متثبتين)
const test = require('node:test');
const assert = require('node:assert/strict');
const { MAX_ATTEMPTS, LOCK_MS, isLocked, minutesLeft, decideLock } = require('../lib/lockout');

test('lockout: لا قفل قبل الحد، والقفل عند الوصول للحد', () => {
  assert.equal(decideLock(MAX_ATTEMPTS - 1).locked, false);
  const d = decideLock(MAX_ATTEMPTS, 1000);
  assert.equal(d.locked, true);
  assert.equal(d.lockUntil.getTime(), 1000 + LOCK_MS);
});

test('lockout: isLocked و minutesLeft', () => {
  const now = 1_000_000;
  assert.equal(isLocked(null, now), false);
  assert.equal(isLocked({ lockUntil: null }, now), false);
  assert.equal(isLocked({ lockUntil: new Date(now - 1) }, now), false, 'القفل المنتهي لا يمنع');
  assert.equal(isLocked({ lockUntil: new Date(now + 60_000) }, now), true);
  assert.equal(minutesLeft({ lockUntil: new Date(now + 61_000) }, now), 2);
  assert.equal(minutesLeft({ lockUntil: new Date(now - 5) }, now), 0);
  assert.equal(isLocked({ lockUntil: 'garbage' }, now), false);
});
