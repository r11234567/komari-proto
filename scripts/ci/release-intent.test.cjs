const test = require('node:test');
const assert = require('node:assert/strict');
const { selectRelease } = require('./release-intent.cjs');

const sha = 'a'.repeat(40);
const older = 'b'.repeat(40);
const panel = 'r11234567/komari';

function fixture(repo = panel, message = 'chore(release): 2.4.9-fix1 (#42)\n\nBody') {
  const run = {
    event: 'push', head_branch: 'main', head_sha: sha,
    head_repository: { full_name: repo }, head_commit: { message },
    id: 1, name: 'CI', run_attempt: 1, status: 'completed', conclusion: 'success',
  };
  const fixture = {
    event: { action: 'completed', repository: { full_name: repo }, workflow_run: { ...run } },
    main: sha, ci: [run], codeql: [{ ...run, id: 2, name: 'Security / CodeQL' }],
    releases: [], resolved: sha, calls: [],
    select() {
      return selectRelease(repo, fixture.event, route => {
        fixture.calls.push(route);
        if (route.endsWith('/git/ref/heads/main')) return { object: { sha: fixture.main } };
        if (route.includes('/codeql.yml/runs?')) return { workflow_runs: fixture.codeql };
        if (route.includes('/runs?')) return { workflow_runs: fixture.ci };
        if (route.endsWith('/releases?per_page=100')) return fixture.releases;
        if (route.includes('/commits/')) return { sha: fixture.resolved };
        throw new Error('Unexpected API route: ' + route);
      });
    },
  };
  return fixture;
}

test('ordinary commits and untrusted events do not open the gate', () => {
  const ordinary = fixture(panel, 'ci: change the release rules\n\nchore(release): 2.4.9');
  assert.match(ordinary.select().reason, /No release commit/);
  assert.deepEqual(ordinary.calls, []);
  for (const change of [
    { head_repository: { full_name: 'fork/komari' } }, { event: 'pull_request' },
    { event: 'workflow_dispatch' }, { event: 'schedule' }, { head_branch: 'feature' },
    { conclusion: 'failure' }, { status: 'in_progress' }, { name: 'Unrelated' },
    { head_sha: 'main' },
  ]) {
    const state = fixture();
    Object.assign(state.event.workflow_run, change);
    assert.match(state.select().reason, /Not a successful trusted main push/);
    assert.deepEqual(state.calls, []);
  }
});

test('whichever main check completes last can start the release; waiting never polls', () => {
  for (const first of ['ci', 'codeql']) {
    const second = first === 'ci' ? 'codeql' : 'ci';
    const state = fixture();
    state.event.workflow_run = state[first][0];
    const pending = state[second][0];
    state[second] = [{ ...pending, status: 'in_progress', conclusion: null }];
    assert.match(state.select().reason, /has not passed/);
    assert.ok(state.calls.length <= 3);
    state[second] = [pending];
    state.event.workflow_run = pending;
    assert.deepEqual(state.select(), { tag: '2.4.9-fix1', sha });
  }
});

test('a superseded main, a wrong-SHA pass and a failed rerun block release', () => {
  const state = fixture();
  state.main = older;
  assert.match(state.select().reason, /newer commit/);
  state.main = sha;
  const passed = state.codeql[0];
  state.codeql = [{ ...passed, head_sha: older }];
  assert.match(state.select().reason, /codeql.yml has not passed/);
  state.codeql = [passed, { ...passed, run_attempt: 2, conclusion: 'failure' }];
  assert.match(state.select().reason, /codeql.yml has not passed/);
});

test('only the tag format of the current repository is accepted', () => {
  for (const [repo, tag, workflow] of [
    ['komari-proto', 'v0.1.39', 'protocol.yml'],
    ['komari-agent', '2.4.9', 'build.yml'],
    ['komari-web', '2.4.9', 'ci.yml'],
  ]) {
    const state = fixture('r11234567/' + repo, 'chore(release): ' + tag);
    assert.deepEqual(state.select(), { tag, sha });
    assert.ok(state.calls.some(path => path.includes('/' + workflow + '/runs?')));
    if (repo === 'komari-proto') assert.ok(!state.calls.some(path => path.includes('codeql.yml')));
    assert.throws(() => fixture('r11234567/' + repo, 'chore(release): 2.4.9-fix1').select(), /stable tag/);
  }
  assert.throws(() => fixture(panel, 'chore(release): 2.4.9-dev.20261202.1').select(), /stable tag/);
});

test('a repeated event skips the completed release and fails closed on conflicts', () => {
  const state = fixture();
  const release = {
    tag_name: '2.4.9-fix1', draft: false, prerelease: false,
    assets: ['komari-linux-amd64', 'komari-update.json', 'komari-update.json.sig', 'SHA256SUMS', 'release-pins.json']
      .map(name => ({ name, state: 'uploaded', size: 1 })),
  };
  state.releases = [release];
  assert.match(state.select().reason, /already been published/);
  for (const invalid of [{ draft: true }, { prerelease: true }, { assets: release.assets.slice(1) }]) {
    state.releases = [{ ...release, ...invalid }];
    assert.throws(() => state.select(), /inspect it before retrying/);
  }
  state.releases = [release];
  state.resolved = older;
  assert.throws(() => state.select(), /different SHA/);
});
