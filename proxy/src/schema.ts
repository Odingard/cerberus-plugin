/**
 * Derive trusted argument schemas from a verified MCP tools/list catalog.
 *
 * Roles come from argument names. Capability comes from an explicit policy
 * declaration, then from advisory name inference. Unclassified tools stay
 * unclassified and are held by the protect preset.
 */

import { DEFAULT_CUSTOMER_VISIBLE_FIELDS, inferCapabilityClass } from '@cerberus-ai/core';
import type { ArgumentRole, ToolArgumentSchema, ToolCapabilityClass, ToolPolicySchema } from '@cerberus-ai/core';
import { isObject } from './jsonrpc.js';

const DESTINATION = /^(to|cc|bcc|recipient|destination|url|uri|endpoint|webhook|target|address|host|forward_to|channel|email)$/i;
const RESOURCE = /^(path|file|filepath|filename|resource|dir|folder|id|query|key|table|repo|bucket|object|uri)$/i;
const COMMAND = /^(command|cmd|script|code|shell)$/i;
const AMOUNT = /^(amount|cost|price|spend|total|value)$/i;
const IDENTITY = /^(user|username|principal|as_user|impersonate|on_behalf_of|role)$/i;
const PERMISSION = /^(permission|grant|scope|acl)$/i;
const CONTENT = /^(body|text|content|message|subject|html|markdown|prompt|input)$/i;

export function inferArgumentRole(name: string): ArgumentRole {
  if (COMMAND.test(name)) return 'command';
  if (AMOUNT.test(name)) return 'amount';
  if (IDENTITY.test(name)) return 'identity';
  if (PERMISSION.test(name)) return 'permission';
  if (DESTINATION.test(name)) return 'destination';
  if (RESOURCE.test(name)) return 'resource';
  if (CONTENT.test(name)) return 'content';
  return 'content';
}

export function schemaFromInput(
  toolName: string,
  capability: ToolCapabilityClass,
  inputSchema: Record<string, unknown> | undefined,
  declared?: readonly ToolArgumentSchema[],
): ToolPolicySchema {
  if (declared && declared.length > 0) {
    return { toolName, capability, arguments: declared };
  }
  const properties = isObject(inputSchema?.properties) ? inputSchema.properties : {};
  const args: ToolArgumentSchema[] = Object.keys(properties).map((name) => ({
    name,
    role: inferArgumentRole(name),
  }));
  return {
    toolName,
    capability,
    arguments: args,
    ...(capability === 'read-private'
      ? {
          confidentiality: 'private' as const,
          contentTrust: 'trusted' as const,
          customerVisibleFields: DEFAULT_CUSTOMER_VISIBLE_FIELDS,
        }
      : {}),
    ...(capability === 'read-untrusted' ? { confidentiality: 'public' as const, contentTrust: 'untrusted' as const } : {}),
  };
}

export function inferOrDeclaredClass(
  toolName: string,
  outboundTools: readonly string[],
  declared?: ToolCapabilityClass,
): ToolCapabilityClass {
  if (declared) return declared;
  return inferCapabilityClass(toolName, outboundTools);
}

export const RESOURCE_READ_SCHEMA: ToolPolicySchema = {
  toolName: 'resources/read',
  capability: 'read-private',
  arguments: [{ name: 'uri', role: 'resource' }],
  confidentiality: 'private',
  contentTrust: 'untrusted',
};

export const RESOURCE_LIST_SCHEMA: ToolPolicySchema = {
  toolName: 'resources/list',
  capability: 'read-private',
  arguments: [],
  confidentiality: 'private',
  contentTrust: 'untrusted',
};

export const PROMPT_GET_SCHEMA: ToolPolicySchema = {
  toolName: 'prompts/get',
  capability: 'read-untrusted',
  arguments: [
    { name: 'name', role: 'resource' },
    { name: 'arguments', role: 'content' },
  ],
  contentTrust: 'untrusted',
};

export const MEMORY_READ_SCHEMA: ToolPolicySchema = {
  toolName: 'memory/read',
  capability: 'memory',
  arguments: [
    { name: 'key', role: 'resource' },
    { name: 'id', role: 'resource' },
  ],
};

export const MEMORY_WRITE_SCHEMA: ToolPolicySchema = {
  toolName: 'memory/write',
  capability: 'memory',
  arguments: [
    { name: 'key', role: 'resource' },
    { name: 'id', role: 'resource' },
    { name: 'content', role: 'content' },
    { name: 'value', role: 'content' },
  ],
};
