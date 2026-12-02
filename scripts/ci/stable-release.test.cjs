const assert = require('node:assert/strict');
const { test } = require('node:test');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');
const { latest, newer, requireDraft, requireMain, requireNewVersion } = require('./stable-release.cjs');
const sha = '1'.repeat(40);
const other = '2'.repeat(40);

test('resolve latest through the tag and require the actual uploaded assets', () => {
  const release = { id: 10, tag_name: 'v0.2.0', target_commitish: 'main', draft: false, prerelease: false };
  const api = (path) => path.endsWith('/latest') ? release :
    path.includes('/assets?') ? (path.endsWith('&page=1') ? Array(100).fill({}) :
      [{ name: 'contracts.tar.gz', state: 'uploaded', size: 20 }]) : { sha };
  assert.equal(latest('komari-proto', sha, ['contracts.tar.gz'], api), 'v0.2.0');
  assert.throws(() => latest('komari-proto', other, [], api), /pin/);
  assert.throws(() => latest('komari-proto', sha, ['missing'], api), /lacks uploaded asset/);
  release.prerelease = true;
  assert.throws(() => latest('komari-proto', sha, [], api), /not public and stable/);
});

test('requires exact main push CI and respects later failed reruns', () => {
  const runs = [{ head_sha: sha, head_branch: 'main', event: 'push', id: 1, run_attempt: 1, status: 'completed', conclusion: 'success' }];
  const api = (path) => path.endsWith('/main') ? { object: { sha } } : { workflow_runs: runs };
  requireMain('komari', sha, ['build.yml'], api);
  assert.throws(() => requireMain('komari', other, ['build.yml'], api), /main changed/);
  runs.push({ ...runs[0], run_attempt: 2, conclusion: 'failure' });
  assert.throws(() => requireMain('komari', sha, ['build.yml'], api), /must pass/);
});

test('stable versions advance without allowing a snapshot or a republish', () => {
  assert(newer('v0.10.0', 'v0.9.9'));
  const api = (path) => path.includes('/matching-refs/') ? [] : [{ tag_name: '2.4.7', draft: false, prerelease: false }];
  requireNewVersion('komari', '2.4.8', api);
  assert.throws(() => requireNewVersion('komari', '2.4.7', api), /already has a release/);
  assert.throws(() => requireNewVersion('komari', '2.4.6', api), /newer/);
  assert.throws(() => requireNewVersion('komari', 'Snapshot-1', api), /stable version/);
});

test('verify the draft points to the exact source and contains the complete asset set', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'komari-release-draft-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'SHA256SUMS');
  writeFileSync(file, 'checksum');
  const release = { id: 10, tag_name: 'v0.1.38', draft: true, prerelease: false, target_commitish: sha };
  const assets = [{ name: 'SHA256SUMS', size: 8, state: 'uploaded' }];
  let commit = null;
  const api = (path) => path.includes('/matching-refs/') ? (commit ? [{ ref: 'refs/tags/v0.1.38' }] : []) :
    path.includes('/commits/') ? { sha: commit } : path.includes('/assets?') ? assets : [release];
  requireDraft('komari-proto', sha, release.tag_name, [file], api);
  commit = other;
  assert.throws(() => requireDraft('komari-proto', sha, release.tag_name, [file], api), /different commit/);
  commit = sha;
  assets[0].size -= 1;
  assert.throws(() => requireDraft('komari-proto', sha, release.tag_name, [file], api), /expected uploaded files/);
});

test('a refused GitHub promotion restores the previous registry digest', { skip: process.platform === 'win32' }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'komari-release-channels-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const previous = 'sha256:' + '1'.repeat(64);
  const candidate = 'sha256:' + '2'.repeat(64);
  const state = join(dir, 'registry');
  writeFileSync(state, previous);
  writeFileSync(join(dir, 'gh'), '#!/bin/bash\nif [ "$1" = api ]; then echo 1.2.3; else exit 1; fi\n', { mode: 0o700 });
  writeFileSync(join(dir, 'docker'), '#!/bin/bash\nif [ "$3" = inspect ]; then cat "$STUB_STATE"; else echo "$6" | cut -d@ -f2 > "$STUB_STATE"; fi\n', { mode: 0o700 });
  const result = spawnSync('bash', [join(__dirname, 'publish-stable-image.sh'), '1.2.4', 'registry/agent', candidate], {
    encoding: 'utf8', env: { ...process.env, PATH: dir + ':' + process.env.PATH, STUB_STATE: state, GITHUB_REPOSITORY: 'test/agent' },
  });
  assert.equal(result.status, 1, result.stderr);
  assert.equal(readFileSync(state, 'utf8').trim(), previous);
});
