/**
 * Owner Ed25519 keys for catalog approval.
 *
 * The proxy verifies with the public key only. The private key stays in
 * the owner approval process and is never loaded by the MCP proxy.
 */

import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { Ed25519Signer, Ed25519Verifier } from '@cerberus-ai/core';

export function defaultOwnerPrivateKeyPath(): string {
  if (process.env.CERBERUS_OWNER_KEY_PATH) return resolve(process.env.CERBERUS_OWNER_KEY_PATH);
  return resolve(homedir(), '.cerberus', 'owner-ed25519.pem');
}

export function defaultOwnerPublicKeyPath(): string {
  if (process.env.CERBERUS_OWNER_PUBLIC_KEY_PATH) return resolve(process.env.CERBERUS_OWNER_PUBLIC_KEY_PATH);
  return resolve(homedir(), '.cerberus', 'owner-ed25519.pub');
}

export function loadOwnerPublicKey(): KeyObject | undefined {
  const inline = process.env.CERBERUS_OWNER_PUBLIC_KEY;
  if (inline && inline.includes('BEGIN')) {
    return createPublicKey(inline);
  }
  const path = defaultOwnerPublicKeyPath();
  if (!existsSync(path)) return undefined;
  return createPublicKey(readFileSync(path, 'utf8'));
}

export function loadOwnerPrivateKey(path = defaultOwnerPrivateKeyPath()): KeyObject {
  return createPrivateKey(readFileSync(path, 'utf8'));
}

export function createOwnerVerifier(): Ed25519Verifier | undefined {
  const publicKey = loadOwnerPublicKey();
  if (!publicKey) return undefined;
  return new Ed25519Verifier({ publicKey });
}

export function createOwnerSigner(privateKey = loadOwnerPrivateKey()): Ed25519Signer {
  return new Ed25519Signer({ privateKey });
}

export function ensureOwnerKeypair(): { privateKeyPath: string; publicKeyPath: string } {
  const privateKeyPath = defaultOwnerPrivateKeyPath();
  const publicKeyPath = defaultOwnerPublicKeyPath();
  if (existsSync(privateKeyPath) && existsSync(publicKeyPath)) {
    return { privateKeyPath, publicKeyPath };
  }
  const pair = generateKeyPairSync('ed25519');
  mkdirSync(dirname(privateKeyPath), { recursive: true });
  writeFileSync(privateKeyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(publicKeyPath, pair.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o644 });
  return { privateKeyPath, publicKeyPath };
}
