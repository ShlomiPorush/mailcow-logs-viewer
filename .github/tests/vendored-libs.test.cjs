const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const LIBS = path.join(__dirname, '..', '..', 'frontend', 'assets', 'libs');
const manifest = JSON.parse(fs.readFileSync(path.join(LIBS, 'vendored.json'), 'utf8'));
const sha256 = file => crypto.createHash('sha256').update(fs.readFileSync(path.join(LIBS, file))).digest('hex');

test('frontend/assets/libs holds only the files vendored.json records', () => {
    const recorded = new Set(['vendored.json']);
    for (const [file, entry] of Object.entries(manifest)) {
        recorded.add(file);
        recorded.add(entry.license_file);
    }
    assert.deepEqual(fs.readdirSync(LIBS).filter(file => !recorded.has(file)), []);
});

for (const [file, entry] of Object.entries(manifest)) {
    test(`${file} is ${entry.name} ${entry.version} as published`, () => {
        for (const key of ['source', 'npm_tarball', 'npm_integrity', 'sha256', 'license_file', 'license_sha256']) {
            assert.ok(entry[key], `${file} has no ${key} in vendored.json`);
        }
        assert.equal(sha256(file), entry.sha256);
        assert.equal(sha256(entry.license_file), entry.license_sha256);
    });
}
