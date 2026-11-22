'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DEFAULT_VAULT_DIR = path.join(__dirname, '..', 'vault');
const KEY_FILE_NAME = '.vault-master.key';
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;

/**
 * Strip all non-digits from a CNPJ string.
 */
function normalizeCnpj(cnpj) {
  return String(cnpj || '').replace(/\D/g, '');
}

/**
 * Format 14-digit CNPJ as XX.XXX.XXX/XXXX-XX.
 */
function formatCnpj(cnpj) {
  const digits = normalizeCnpj(cnpj);
  if (digits.length !== 14) return digits;
  return `${digits.slice(0, 2)}.${digits.slice(2, 5)}.${digits.slice(5, 8)}/${digits.slice(8, 12)}-${digits.slice(12, 14)}`;
}

/**
 * Official Receita Federal Mod-11 CNPJ check-digit validator.
 */
function validateCnpj(cnpj) {
  const digits = normalizeCnpj(cnpj);
  if (digits.length !== 14) {
    return { valid: false, cnpj: digits, reason: 'CNPJ must contain exactly 14 digits.' };
  }
  if (/^(\d)\1{13}$/.test(digits)) {
    return { valid: false, cnpj: digits, reason: 'CNPJ cannot consist of repeated identical digits.' };
  }

  const calcDigit = (base, weights) => {
    let sum = 0;
    for (let i = 0; i < weights.length; i++) {
      sum += parseInt(base[i], 10) * weights[i];
    }
    const rem = sum % 11;
    return rem < 2 ? 0 : 11 - rem;
  };

  const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const d1 = calcDigit(digits.slice(0, 12), w1);
  const d2 = calcDigit(digits.slice(0, 12) + String(d1), w2);

  const valid = d1 === parseInt(digits[12], 10) && d2 === parseInt(digits[13], 10);
  return {
    valid,
    cnpj: digits,
    formatted: formatCnpj(digits),
    reason: valid ? 'Valid Receita Federal CNPJ (Mod-11 verified).' : `Invalid CNPJ check digits (expected ${d1}${d2}, got ${digits.slice(12)}).`
  };
}

/**
 * Mask sensitive certificate/password fields before logging or returning metadata.
 */
function maskSensitive(obj) {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(maskSensitive);

  const sensitiveKeys = new Set([
    'password', 'passphrase', 'pfx', 'pfxBase64', 'pfx_base64',
    'secret', 'apiKey', 'api_key', 'ciphertext', 'masterKey', 'stripeSecretKey'
  ]);
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (sensitiveKeys.has(k)) {
      if (typeof v === 'string' && v.length > 0) {
        out[k] = `[REDACTED:${v.length}chars]`;
      } else if (Buffer.isBuffer(v)) {
        out[k] = `[REDACTED:${v.length}bytes]`;
      } else {
        out[k] = '[REDACTED]';
      }
    } else if (typeof v === 'object' && v !== null) {
      out[k] = maskSensitive(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Resolve or initialize the 32-byte AES-256 master key.
 * Priority: explicit masterKey option > process.env.SEFAZ_VAULT_MASTER_KEY > vault/.vault-master.key
 */
function resolveMasterKey(vaultDir, explicitKey) {
  const raw = explicitKey || process.env.SEFAZ_VAULT_MASTER_KEY;
  if (raw) {
    if (Buffer.isBuffer(raw) && raw.length === 32) return raw;
    return crypto.createHash('sha256').update(String(raw), 'utf8').digest();
  }

  fs.mkdirSync(vaultDir, { recursive: true });
  const keyPath = path.join(vaultDir, KEY_FILE_NAME);
  if (fs.existsSync(keyPath)) {
    const hex = fs.readFileSync(keyPath, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }
  const generated = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, generated.toString('hex'), { mode: 0o600 });
  return generated;
}

/**
 * Encrypt arbitrary JSON-serializable payload with AES-256-GCM + random 12-byte IV.
 */
function encryptPayload(payloadObj, masterKey, aadString = '') {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, masterKey, iv);
  if (aadString) {
    cipher.setAAD(Buffer.from(aadString, 'utf8'));
  }
  const plaintext = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    alg: ALGORITHM,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    aad: aadString || undefined
  };
}

/**
 * Decrypt AES-256-GCM envelope back into original object.
 */
function decryptPayload(envelope, masterKey) {
  if (!envelope || envelope.alg !== ALGORITHM) {
    throw new Error('Unsupported or corrupted vault envelope.');
  }
  const iv = Buffer.from(envelope.iv, 'base64');
  const authTag = Buffer.from(envelope.authTag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');

  const decipher = crypto.createDecipheriv(ALGORITHM, masterKey, iv);
  if (envelope.aad) {
    decipher.setAAD(Buffer.from(envelope.aad, 'utf8'));
  }
  decipher.setAuthTag(authTag);

  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString('utf8'));
}

class CertVault {
  constructor(options = {}) {
    this.vaultDir = options.vaultDir || DEFAULT_VAULT_DIR;
    this.masterKey = resolveMasterKey(this.vaultDir, options.masterKey);
    fs.mkdirSync(this.vaultDir, { recursive: true });
  }

  _filePathFor(cnpjDigits) {
    return path.join(this.vaultDir, `${cnpjDigits}.enc.json`);
  }

  /**
   * Register & encrypt an ICP-Brasil A1 (.pfx / .p12) certificate + password for a CNPJ.
   */
  registerCertificate({ cnpj, pfxBase64, pfxBuffer, password, label = '', uf = 'SP', environment = 'production' }) {
    const check = validateCnpj(cnpj);
    if (!check.valid) {
      throw new Error(`Invalid CNPJ: ${check.reason}`);
    }

    const buf = Buffer.isBuffer(pfxBuffer)
      ? pfxBuffer
      : Buffer.from(String(pfxBase64 || '').replace(/\s+/g, ''), 'base64');

    if (!buf || buf.length < 16) {
      throw new Error('Certificate .pfx/.p12 payload is empty or too short (min 16 bytes).');
    }
    if (!password || String(password).length < 1) {
      throw new Error('Certificate password/passphrase is required.');
    }

    const fingerprintSha256 = crypto.createHash('sha256').update(buf).digest('hex');
    const secretPayload = {
      pfxBase64: buf.toString('base64'),
      password: String(password),
      registeredAt: new Date().toISOString()
    };

    const encrypted = encryptPayload(secretPayload, this.masterKey, `cnpj:${check.cnpj}`);
    const record = {
      schemaVersion: '1.0',
      cnpj: check.cnpj,
      cnpjFormatted: check.formatted,
      label: label || `Certificado A1 ${check.formatted}`,
      uf: String(uf || 'SP').toUpperCase(),
      environment: environment === 'homologation' ? 'homologation' : 'production',
      pfxBytes: buf.length,
      fingerprintSha256,
      registeredAt: secretPayload.registeredAt,
      encryption: {
        algorithm: ALGORITHM,
        ivBits: IV_LENGTH * 8,
        authTagBits: 128,
        aadBoundToCnpj: true
      },
      vaultEnvelope: encrypted
    };

    const targetPath = this._filePathFor(check.cnpj);
    fs.writeFileSync(targetPath, JSON.stringify(record, null, 2), { mode: 0o600 });

    return {
      ok: true,
      cnpj: record.cnpj,
      cnpjFormatted: record.cnpjFormatted,
      label: record.label,
      uf: record.uf,
      environment: record.environment,
      pfxBytes: record.pfxBytes,
      fingerprintSha256: record.fingerprintSha256,
      registeredAt: record.registeredAt,
      storagePath: targetPath,
      encryption: record.encryption
    };
  }

  /**
   * Decrypt and return { pfx: Buffer, passphrase: string, metadata } in memory for mTLS requests.
   */
  getCertificate(cnpj) {
    const digits = normalizeCnpj(cnpj);
    const targetPath = this._filePathFor(digits);
    if (!fs.existsSync(targetPath)) {
      return null;
    }
    const record = JSON.parse(fs.readFileSync(targetPath, 'utf8'));
    const secret = decryptPayload(record.vaultEnvelope, this.masterKey);
    return {
      cnpj: record.cnpj,
      cnpjFormatted: record.cnpjFormatted,
      label: record.label,
      uf: record.uf,
      environment: record.environment,
      fingerprintSha256: record.fingerprintSha256,
      registeredAt: record.registeredAt,
      pfx: Buffer.from(secret.pfxBase64, 'base64'),
      passphrase: secret.password
    };
  }

  /**
   * List all registered certificates (safe metadata only — never leaks pfx/password).
   */
  listCertificates() {
    if (!fs.existsSync(this.vaultDir)) return [];
    const files = fs.readdirSync(this.vaultDir).filter((f) => f.endsWith('.enc.json'));
    return files.map((file) => {
      const record = JSON.parse(fs.readFileSync(path.join(this.vaultDir, file), 'utf8'));
      return {
        cnpj: record.cnpj,
        cnpjFormatted: record.cnpjFormatted,
        label: record.label,
        uf: record.uf,
        environment: record.environment,
        pfxBytes: record.pfxBytes,
        fingerprintSha256: record.fingerprintSha256,
        registeredAt: record.registeredAt,
        encryption: record.encryption
      };
    });
  }

  /**
   * Remove an encrypted certificate record from the vault.
   */
  deleteCertificate(cnpj) {
    const digits = normalizeCnpj(cnpj);
    const targetPath = this._filePathFor(digits);
    if (fs.existsSync(targetPath)) {
      fs.unlinkSync(targetPath);
      return true;
    }
    return false;
  }
}

module.exports = {
  CertVault,
  normalizeCnpj,
  formatCnpj,
  validateCnpj,
  maskSensitive,
  encryptPayload,
  decryptPayload,
  resolveMasterKey
};
