const { execFileSync } = require('node:child_process');
const { statSync } = require('node:fs');
const { basename } = require('node:path');

const repositories = new Set(['komari-proto', 'komari-agent', 'komari-web', 'komari']);
const revisionPattern = /^[a-f0-9]{40}$/;
const stablePattern = /^(?:v)?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const releaseFields = '{id, tag_name, target_commitish, draft, prerelease}';

function versionParts(tag) {
  const match = stablePattern.exec(tag);
  if (!match) throw new Error(`Not a stable version: ${tag}`);
  return match.slice(1).map(BigInt);
}

function newer(tag, previous) {
  const nextParts = versionParts(tag);
  const priorParts = versionParts(previous);
  const index = nextParts.findIndex((part, i) => part !== priorParts[i]);
  return index !== -1 && nextParts[index] > priorParts[index];
}

function api(path, projection) {
  // Filter in gh before transferring stdout to Node. Full response pages
  // include release notes, asset metadata and commit data we never inspect.
  return JSON.parse(execFileSync('gh', ['api', path, '--jq', projection], { encoding: 'utf8' }));
}

function root(repo) {
  if (!repositories.has(repo)) throw new Error(`Unrecognized release repository: ${repo}`);
  return `repos/r11234567/${repo}`;
}

function releaseAssets(repo, release, request) {
  const result = [];
  for (let page = 1; page <= 10; page++) {
    const assets = request(`${root(repo)}/releases/${release.id}/assets?per_page=100&page=${page}`, 'map({name, state, size})');
    result.push(...assets);
    if (assets.length < 100) return result;
  }
  throw new Error(`${repo} ${release.tag_name} has too many release assets to verify`);
}

function latest(repo, expected, assets = [], request = api) {
  if (!revisionPattern.test(expected)) throw new Error(`Invalid pin in ${repo}: ${expected}`);
  const release = request(`${root(repo)}/releases/latest`, releaseFields);
  versionParts(release.tag_name);
  if (release.prerelease !== false || release.draft !== false) throw new Error(`${repo} latest is not public and stable`);
  const actual = request(`${root(repo)}/commits/${encodeURIComponent(release.tag_name)}`, '{sha}').sha;
  if (actual !== expected) throw new Error(`${repo} latest ${release.tag_name} resolves to ${actual}, pin is ${expected}`);
  const uploaded = assets.length ? releaseAssets(repo, release, request) : [];
  for (const name of assets) {
    if (!uploaded.some((asset) => asset.name === name && asset.state === 'uploaded' && asset.size > 0)) {
      throw new Error(`${repo} ${release.tag_name} lacks uploaded asset ${name}`);
    }
  }
  return release.tag_name;
}

function requireMain(repo, sha, workflows, request = api) {
  if (!revisionPattern.test(sha)) throw new Error('Release source must be an exact SHA');
  if (request(`${root(repo)}/git/ref/heads/main`, '{object: {sha: .object.sha}}').object.sha !== sha) throw new Error(`${repo} main changed; review the new release candidate`);
  for (const workflow of workflows) {
    let run;
    for (let page = 1; page <= 10; page++) {
      // GitHub's head_sha filter can omit a valid main push, including CodeQL.
      const { workflow_runs: runs } = request(
        `${root(repo)}/actions/workflows/${workflow}/runs?per_page=100&page=${page}`,
        '{workflow_runs: (.workflow_runs | map({head_sha, head_branch, event, id, run_attempt, status, conclusion}))}'
      );
      run = runs.filter((r) => r.head_sha === sha && r.head_branch === 'main' && r.event === 'push')
        .sort((a, b) => b.id - a.id || b.run_attempt - a.run_attempt)[0];
      if (run || runs.length < 100) break;
    }
    if (run?.status !== 'completed' || run.conclusion !== 'success') throw new Error(`${repo} ${workflow} must pass on main at ${sha}`);
  }
}

function requireNewVersion(repo, tag, request = api) {
  versionParts(tag);
  const releases = request(`${root(repo)}/releases?per_page=100`, `map(${releaseFields})`);
  if (releases.some((r) => r.tag_name === tag)) throw new Error(`${repo} ${tag} already has a release; inspect any failed draft before retrying`);
  if (request(`${root(repo)}/git/matching-refs/tags/${encodeURIComponent(tag)}`, 'map({ref})').some((r) => r.ref === `refs/tags/${tag}`)) {
    throw new Error(`${repo} ${tag} already has a tag; release tags are immutable`);
  }
  const stable = releases.filter((r) => !r.draft && !r.prerelease && stablePattern.test(r.tag_name));
  if (stable.some((r) => !newer(tag, r.tag_name))) throw new Error(`${repo} ${tag} must be newer than its published stable versions`);
}

function requireDraft(repo, sha, tag, files, request = api) {
  if (!revisionPattern.test(sha)) throw new Error('Release source must be an exact SHA');
  versionParts(tag);
  const release = request(`${root(repo)}/releases?per_page=100`, `map(${releaseFields})`).find((r) => r.tag_name === tag);
  if (release?.draft !== true || release.prerelease !== false || release.target_commitish !== sha) {
    throw new Error(`${repo} ${tag} is not a stable draft targeting ${sha}`);
  }
  const refs = request(`${root(repo)}/git/matching-refs/tags/${encodeURIComponent(tag)}`, 'map({ref})');
  if (refs.some((r) => r.ref === `refs/tags/${tag}`) && request(`${root(repo)}/commits/${encodeURIComponent(tag)}`, '{sha}').sha !== sha) {
    throw new Error(`${repo} ${tag} already resolves to a different commit`);
  }
  const expected = new Map(files.map((file) => [basename(file), statSync(file).size]));
  const uploaded = releaseAssets(repo, release, request);
  if (expected.size !== files.length || uploaded.length !== expected.size || uploaded.some((asset) =>
    asset.state !== 'uploaded' || asset.size <= 0 || expected.get(asset.name) !== asset.size)) {
    throw new Error(`${repo} ${tag} does not have exactly the expected uploaded files and sizes`);
  }
}

function main([command, repo, value, ...rest]) {
  if (command === 'latest') return console.log(latest(repo, value, rest));
  if (command === 'main' && rest.length) return requireMain(repo, value, rest);
  if (command === 'new-version') return requireNewVersion(repo, value);
  if (command === 'draft' && rest.length > 1) return requireDraft(repo, value, rest[0], rest.slice(1));
  throw new Error('Usage: stable-release.cjs latest REPO SHA [ASSET...] | main REPO SHA WORKFLOW... | new-version REPO TAG | draft REPO SHA TAG FILE...');
}

if (require.main === module) {
  try { main(process.argv.slice(2)); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}

module.exports = { latest, newer, requireDraft, requireMain, requireNewVersion };
