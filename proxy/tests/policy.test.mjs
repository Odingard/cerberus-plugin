import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT } from './helpers.mjs';

const policyMod = await import(pathToFileURL(join(ROOT, 'dist', 'policy.js')).href);

describe('policy', () => {
  it('loads YAML labels and builds a 4.0 protect setup', () => {
    const policy = policyMod.loadPolicy(join(ROOT, 'tests', 'policy-benign.yml'));
    const setup = policyMod.buildGuardSetup(
      [
        {
          name: 'readDatabase',
          description: 'Read customer records',
          parameters: { type: 'object', properties: { query: { type: 'string' } } },
        },
        {
          name: 'fetchPage',
          description: 'Fetch a web page',
          parameters: { type: 'object', properties: { url: { type: 'string' } } },
        },
        {
          name: 'sendEmail',
          description: 'Send an email',
          parameters: { type: 'object', properties: { to: { type: 'string' }, body: { type: 'string' } } },
        },
        { name: 'mysteryTool', description: 'Does something internal' },
      ],
      policy,
    );
    const byName = Object.fromEntries(setup.config.trustOverrides.map((row) => [row.toolName, row.trustLevel]));
    assert.equal(byName.readDatabase, 'trusted');
    assert.equal(byName.fetchPage, 'untrusted');
    assert.equal(setup.config.policy.toolClasses.readDatabase, 'read-private');
    assert.equal(setup.config.policy.toolClasses.sendEmail, 'outbound');
    assert.equal(setup.config.policy.toolClasses.mysteryTool, undefined);
    assert.deepEqual(setup.outboundTools, ['sendEmail']);
    assert.equal(setup.config.policy.preset, 'protect');
    assert.equal(setup.config.identity.principal.verified, true);
    assert.equal(setup.config.alertMode, 'interrupt');
  });
});
