import {
  createPrivateKey,
  generateKeyPairSync,
  type KeyObject,
  randomBytes,
  sign,
  type webcrypto,
} from 'node:crypto';
import { chmodSync, existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { approvalSigningBytes, type MlDsa65Approval } from '@aab/signer/approval';
import { buildStatement } from './statement.ts';
import type { ApprovalRequest } from './types.ts';

export { APPROVAL_TTL_MS } from './statement.ts';

interface AkpJsonWebKey extends webcrypto.JsonWebKey {
  pub?: string;
}

export class ApproverKey {
  readonly keyId: string;
  readonly publicKey: string;
  private readonly privateKey: KeyObject;

  private constructor(keyId: string, privateKey: KeyObject) {
    if (privateKey.asymmetricKeyType !== 'ml-dsa-65') {
      throw new Error('bad approver key');
    }
    this.keyId = keyId;
    this.privateKey = privateKey;
    const jwk = privateKey.export({ format: 'jwk' }) as AkpJsonWebKey;
    if (jwk.kty !== 'AKP' || jwk.alg !== 'ML-DSA-65' || !jwk.pub) {
      throw new Error('bad approver key');
    }
    this.publicKey = jwk.pub;
  }

  static generate(keyId = `approver-${randomBytes(4).toString('hex')}`): ApproverKey {
    return new ApproverKey(keyId, generateKeyPairSync('ml-dsa-65').privateKey);
  }

  private static save(path: string, key: ApproverKey): ApproverKey {
    const pkcs8 = (key.privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer).toString(
      'base64',
    );
    const tmp = join(dirname(path), `.approver-key-${randomBytes(6).toString('hex')}.tmp`);
    writeFileSync(tmp, JSON.stringify({ keyId: key.keyId, pkcs8 }), { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, path);
    return key;
  }

  static loadOrCreate(path: string, keyId = 'terminal'): ApproverKey {
    if (existsSync(path)) {
      const { keyId: id, pkcs8 } = JSON.parse(readFileSync(path, 'utf8')) as {
        keyId?: unknown;
        pkcs8?: unknown;
      };
      if (typeof id !== 'string' || id.length === 0 || typeof pkcs8 !== 'string') {
        throw new Error('bad approver key');
      }
      const privateKey = createPrivateKey({
        key: Buffer.from(pkcs8, 'base64'),
        format: 'der',
        type: 'pkcs8',
      });
      if (privateKey.asymmetricKeyType === 'ed25519') {
        return ApproverKey.save(path, ApproverKey.generate(id));
      }
      return new ApproverKey(id, privateKey);
    }
    return ApproverKey.save(path, ApproverKey.generate(keyId));
  }

  trustEntry(): Record<string, string> {
    return { [this.keyId]: this.publicKey };
  }

  approve(
    req: ApprovalRequest,
    opts: { userVerified: boolean; now?: number; ttlMs?: number; keepSignedIn?: boolean },
  ): MlDsa65Approval {
    const statement = buildStatement(req, opts);
    return {
      statement,
      approverKeyId: this.keyId,
      signature: sign(null, approvalSigningBytes(statement), this.privateKey).toString('base64url'),
    };
  }
}
