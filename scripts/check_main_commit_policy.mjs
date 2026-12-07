// SPDX-License-Identifier: BUSL-1.1
// Use of this software is governed by the Business Source License included in the LICENSE file.
// Direct-main push commits must satisfy the same header policy as PR commits.
import { execFileSync } from 'node:child_process';
import config from '../commitlint.config.mjs';

const types = new Set(config.rules['type-enum'][2]);
const maxLength = config.rules['header-max-length'][2];
function validSubject(subject) {
  const match = /^([a-z]+)(?:\([^)]+\))?(!)?: (.+)$/.exec(subject);
  return Boolean(match && types.has(match[1]) && subject.length <= maxLength && !match[3].endsWith('.'));
}
if (process.argv[2] === '--selftest') {
  for (const subject of ['fix(ci): enforce direct main policy', 'feat: add export', 'fix(auth)!: require sign-in', 'docs(API_v1): explain scope']) {
    if (!validSubject(subject)) throw new Error(`rejected valid header: ${subject}`);
  }
  for (const subject of ['bad header', 'Fix(ci): mixed case', 'feat: ', 'feat: trailing period.', `feat: ${'x'.repeat(101)}`]) {
    if (validSubject(subject)) throw new Error(`accepted invalid header: ${subject}`);
  }
  console.log('check_main_commit_policy selftest: OK');
  process.exit(0);
}

const [base, head] = process.argv.slice(2);
if (!/^[0-9a-f]{40}$/.test(base ?? '') || !/^[0-9a-f]{40}$/.test(head ?? '')) {
  throw new Error('two full commit SHAs are required');
}
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
git('merge-base', '--is-ancestor', base, head);
const commits = git('rev-list', '--no-merges', `${base}..${head}`).split('\n').filter(Boolean);
for (const sha of commits) {
  const subject = git('show', '-s', '--format=%s', sha);
  if (!validSubject(subject)) {
    throw new Error(`${sha.slice(0, 12)} has an invalid Conventional Commit header: ${subject}`);
  }
}
console.log(`check_main_commit_policy: ${commits.length} commit header(s) passed`);
