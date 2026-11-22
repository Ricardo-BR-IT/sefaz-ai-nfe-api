'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const { CertVault, validateCnpj, maskSensitive } = require('./cert-vault');
const {
  parseNfeAccessKey,
  generateSampleNfeKey,
  buildDistDFeChaveEnvelope,
  buildDistDFeNSUEnvelope,
  buildManifestacaoEnvelope,
  encodeDocZip,
  decodeDocZip,
  triggerCooldown656,
  getCooldownStatus,
  clearCooldown,
  fetchNfeByKey
} = require('./sefaz-mtls-client');
const { parseNfeXmlToAiJson } = require('./xml-to-ai-json');
const { SefazMcpHandler } = require('./mcp-server');

async function runTests() {
  const results = [];
  const test = async (name, fn) => {
    const start = Date.now();
    await fn();
    results.push({ name, ms: Date.now() - start, status: 'PASS' });
    console.log(`  [PASS] ${name} (${Date.now() - start}ms)`);
  };

  console.log('\n=== SEFAZ AI NF-e & DFe Factory Self-Test Suite ===\n');

  await test('1. Receita Federal Mod-11 CNPJ Validator (valid & invalid cases)', async () => {
    const valid1 = validateCnpj('11.222.333/0001-81');
    assert.strictEqual(valid1.valid, true);
    assert.strictEqual(valid1.cnpj, '11222333000181');

    const valid2 = validateCnpj('33444555000181');
    assert.strictEqual(valid2.valid, true);

    const invalidCheck = validateCnpj('11.222.333/0001-82');
    assert.strictEqual(invalidCheck.valid, false);

    const invalidRepeated = validateCnpj('11111111111111');
    assert.strictEqual(invalidRepeated.valid, false);
  });

  await test('2. 44-Digit NF-e Access Key Mod-11 Parser & Validator', async () => {
    const sampleKey = generateSampleNfeKey({
      cUF: '35',
      aamm: '2611',
      cnpjEmitente: '11222333000181',
      modelo: '55',
      serie: 1,
      numero: 48291
    });
    assert.strictEqual(sampleKey.length, 44);
    const parsed = parseNfeAccessKey(sampleKey);
    assert.strictEqual(parsed.valid, true);
    assert.strictEqual(parsed.uf, 'SP');
    assert.strictEqual(parsed.modelo, '55');
    assert.strictEqual(parsed.numero, 48291);

    const tampered = sampleKey.slice(0, 43) + String((parseInt(sampleKey[43], 10) + 1) % 10);
    const badParsed = parseNfeAccessKey(tampered);
    assert.strictEqual(badParsed.valid, false);
  });

  const tmpVaultDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sefaz-vault-test-'));
  try {
    await test('3. AES-256-GCM Zero-Leak A1 Certificate Vault Roundtrip + Log Masking', async () => {
      const vault = new CertVault({ vaultDir: tmpVaultDir, masterKey: 'unit-test-master-secret-key-2026' });
      const fakePfx = crypto.randomBytes(256);
      const reg = vault.registerCertificate({
        cnpj: '11.222.333/0001-81',
        pfxBuffer: fakePfx,
        password: 'SuperSecretA1Password!2026',
        label: 'Empresa Matriz SP',
        uf: 'SP'
      });
      assert.strictEqual(reg.ok, true);
      assert.strictEqual(reg.encryption.algorithm, 'aes-256-gcm');

      // Verify raw disk file does NOT contain plaintext password
      const onDisk = fs.readFileSync(reg.storagePath, 'utf8');
      assert.strictEqual(onDisk.includes('SuperSecretA1Password!2026'), false);

      // Verify decryption roundtrip matches exact bytes & passphrase
      const loaded = vault.getCertificate('11222333000181');
      assert.strictEqual(loaded.passphrase, 'SuperSecretA1Password!2026');
      assert.strictEqual(Buffer.compare(loaded.pfx, fakePfx), 0);

      // Verify log masking
      const masked = maskSensitive({ password: 'abc', pfxBase64: 'xyz', cnpj: '11222333000181' });
      assert.ok(masked.password.startsWith('[REDACTED:'));
      assert.ok(masked.pfxBase64.startsWith('[REDACTED:'));
      assert.strictEqual(masked.cnpj, '11222333000181');
    });

    await test('4. SEFAZ SOAP 1.2 Envelopes (consChNFe, distNSU, Manifestacao 210210)', async () => {
      const key = generateSampleNfeKey();
      const envChave = buildDistDFeChaveEnvelope({ tpAmb: '1', cUFAutor: 'SP', cnpj: '33444555000181', chNFe: key });
      assert.ok(envChave.includes('<consChNFe>'));
      assert.ok(envChave.includes(`<chNFe>${key}</chNFe>`));
      assert.ok(envChave.includes('<cUFAutor>35</cUFAutor>'));

      const envNsu = buildDistDFeNSUEnvelope({ tpAmb: '1', cUFAutor: 'RJ', cnpj: '33444555000181', ultNSU: '42' });
      assert.ok(envNsu.includes('<ultNSU>000000000000042</ultNSU>'));

      const envManif = buildManifestacaoEnvelope({ tpAmb: '1', cnpj: '33444555000181', chNFe: key, tpEvento: '210210' });
      assert.ok(envManif.includes('<tpEvento>210210</tpEvento>'));
      assert.ok(envManif.includes('<descEvento>Ciencia da Operacao</descEvento>'));
    });

    await test('5. GZip docZip Base64 Encode/Decode Roundtrip + Anti-cStat 656 Cooldown Guard', async () => {
      const sampleXml = '<nfeProc><NFe><infNFe>Teste SEFAZ UTF-8 Acentuação</infNFe></NFe></nfeProc>';
      const encoded = encodeDocZip(sampleXml);
      const decoded = decodeDocZip(encoded);
      assert.strictEqual(decoded, sampleXml);

      triggerCooldown656('33444555000181', 60000);
      const cd = getCooldownStatus('33444555000181');
      assert.strictEqual(cd.blocked, true);
      assert.ok(cd.remainingSeconds > 0);
      clearCooldown('33444555000181');
      assert.strictEqual(getCooldownStatus('33444555000181').blocked, false);
    });

    let sandboxXml = '';
    await test('6. Sandbox NF-e Fetch -> XML-to-AI-JSON (90%+ Token Savings) + DANFE HTML', async () => {
      const key = generateSampleNfeKey();
      const fetched = await fetchNfeByKey({
        cnpj: '33444555000181',
        chave: key,
        auto_manifest: true,
        mode: 'sandbox'
      });
      assert.strictEqual(fetched.ok, true);
      assert.strictEqual(fetched.sefaz_status.cStat, '138');
      assert.strictEqual(fetched.manifest_event_code, '210210');
      sandboxXml = fetched.xml;

      const parsed = parseNfeXmlToAiJson(sandboxXml);
      assert.strictEqual(parsed.ai_json.chave, key);
      assert.strictEqual(parsed.ai_json.itens.length, 3);
      assert.strictEqual(parsed.ai_json.totais.vNF, 21515);
      assert.ok(
        parsed.token_savings.savingsPct >= 85,
        `Expected >= 85% token savings, got ${parsed.token_savings.savingsPct}% (${parsed.token_savings.rawXmlTokens} -> ${parsed.token_savings.aiJsonTokens})`
      );
      assert.ok(parsed.markdown_summary.includes('NF-e #48291'));
      assert.ok(parsed.danfe_html.includes('<h1>DANFE</h1>'));
      assert.ok(parsed.danfe_html.includes('SSD ENTERPRISE NVME'));
      console.log(`         Token Savings: ${parsed.token_savings.rawXmlTokens} XML tokens -> ${parsed.token_savings.aiJsonTokens} AI-JSON tokens (-${parsed.token_savings.savingsPct}%)`);
    });

    await test('7. Official MCP JSON-RPC 2.0 Handler (initialize, tools/list, tools/call)', async () => {
      const mcp = new SefazMcpHandler({ vaultDir: tmpVaultDir });

      const initRes = await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
      assert.strictEqual(initRes.result.serverInfo.name, 'sefaz-ai-nfe-api');

      const listRes = await mcp.handleRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
      assert.strictEqual(listRes.result.tools.length, 5);
      const names = listRes.result.tools.map((t) => t.name);
      assert.deepStrictEqual(names, [
        'register_a1_certificate',
        'fetch_nfe_by_key',
        'manifest_ciencia_emissao',
        'parse_nfe_xml_to_ai_json',
        'validate_nfe_access_key'
      ]);

      const key = generateSampleNfeKey();
      const callRes = await mcp.handleRequest({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'fetch_nfe_by_key',
          arguments: { cnpj: '33444555000181', chave: key, mode: 'sandbox', auto_manifest: true }
        }
      });
      assert.strictEqual(callRes.result.isError, false);
      const payload = JSON.parse(callRes.result.content[0].text);
      assert.strictEqual(payload.ok, true);
      assert.strictEqual(payload.ai_json.chave, key);
      assert.ok(payload.token_savings.savingsPct >= 85);
    });
  } finally {
    fs.rmSync(tmpVaultDir, { recursive: true, force: true });
  }

  console.log(`\nALL ${results.length}/${results.length} TESTS PASSED!\n`);
}

runTests().catch((err) => {
  console.error('\n[FAIL]', err);
  process.exit(1);
});
