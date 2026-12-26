import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT } from './helpers.mjs';

const policyMod = await import(pathToFileURL(join(ROOT, 'dist', 'policy.js')).href);

describe('policy', () => {
  it('loads YAML labels and keeps unlabeled tools off trustOverrides', () => {
    const policy = policyMod.loadPolicy(join(ROOT, 'tests', 'policy-benign.yml'));
    const setup = policyMod.buildGuardSetup(
      [
        { name: 'readDatabase', description: 'Read customer records' },
        { name: 'fetchPage', description: 'Fetch a web page' },
        { name: 'sendEmail', description: 'Send an email' },
        { name: 'mysteryTool', description: 'Does something internal' },
      ],
      policy,
    );
    const byName = Object.fromEntries(setup.config.trustOverrides.map((row) => [row.toolName, row.trustLevel]));
    assert.equal(byName.readDatabase, 'trusted');
    assert.equal(byName.fetchPage, 'untrusted');
    assert.equal(byName.mysteryTool, undefined);
    assert.deepEqual(setup.outboundTools, ['sendEmail']);
    assert.equal(setup.config.unknownToolPolicy, 'untrusted');
    assert.equal(setup.config.alertMode, 'interrupt');
  });
});
