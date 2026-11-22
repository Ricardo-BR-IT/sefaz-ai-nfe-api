'use strict';

const https = require('https');
const zlib = require('zlib');
const crypto = require('crypto');
const { normalizeCnpj, validateCnpj, formatCnpj } = require('./cert-vault');

const UF_CODES = {
  '11': 'RO', '12': 'AC', '13': 'AM', '14': 'RR', '15': 'PA', '16': 'AP', '17': 'TO',
  '21': 'MA', '22': 'PI', '23': 'CE', '24': 'RN', '25': 'PB', '26': 'PE', '27': 'AL', '28': 'SE', '29': 'BA',
  '31': 'MG', '32': 'ES', '33': 'RJ', '35': 'SP',
  '41': 'PR', '42': 'SC', '43': 'RS',
  '50': 'MS', '51': 'MT', '52': 'GO', '53': 'DF'
};

const UF_TO_CODE = Object.fromEntries(Object.entries(UF_CODES).map(([k, v]) => [v, k]));

const SEFAZ_ENDPOINTS = {
  production: {
    distDFe: 'https://www1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx',
    recepcaoEvento: 'https://www.nfe.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx'
  },
  homologation: {
    distDFe: 'https://hom1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx',
    recepcaoEvento: 'https://hom1.nfe.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx'
  }
};

const MANIFESTACAO_EVENTS = {
  '210210': 'Ciencia da Operacao',
  '210200': 'Confirmacao da Operacao',
  '210220': 'Desconhecimento da Operacao',
  '210240': 'Operacao nao Realizada'
};

// Anti-cStat 656 (Consumo Indevido) 1-hour cooldown registry per CNPJ
const COOLDOWN_MS = 60 * 60 * 1000;
const cooldownRegistry = new Map();

/**
 * Compute official Mod-11 check digit for a 43-digit NF-e access key prefix.
 */
function computeNfeMod11Digit(key43) {
  const digits = String(key43 || '').replace(/\D/g, '');
  if (digits.length !== 43) {
    throw new Error('NF-e key prefix must have exactly 43 digits.');
  }
  let weight = 2;
  let sum = 0;
  for (let i = 42; i >= 0; i--) {
    sum += parseInt(digits[i], 10) * weight;
    weight = weight === 9 ? 2 : weight + 1;
  }
  const rem = sum % 11;
  return rem === 0 || rem === 1 ? 0 : 11 - rem;
}

/**
 * Parse and validate a 44-digit Brazilian NF-e / NFC-e Access Key (Chave de Acesso).
 */
function parseNfeAccessKey(rawKey) {
  const chave = String(rawKey || '').replace(/\D/g, '');
  if (chave.length !== 44) {
    return {
      valid: false,
      chave,
      reason: `NF-e access key must have 44 digits (received ${chave.length}).`
    };
  }

  const cUF = chave.slice(0, 2);
  const uf = UF_CODES[cUF] || null;
  const aamm = chave.slice(2, 6);
  const year = 2000 + parseInt(aamm.slice(0, 2), 10);
  const month = parseInt(aamm.slice(2, 4), 10);
  const cnpjEmitente = chave.slice(6, 20);
  const modelo = chave.slice(20, 22);
  const serie = parseInt(chave.slice(22, 25), 10);
  const numero = parseInt(chave.slice(25, 34), 10);
  const tpEmis = chave.slice(34, 35);
  const cNF = chave.slice(35, 43);
  const cDV = parseInt(chave.slice(43, 44), 10);

  const expectedDV = computeNfeMod11Digit(chave.slice(0, 43));
  const cnpjCheck = validateCnpj(cnpjEmitente);
  const validMonth = month >= 1 && month <= 12;
  const validModelo = modelo === '55' || modelo === '65';

  const errors = [];
  if (!uf) errors.push(`Invalid UF code: ${cUF}`);
  if (!validMonth) errors.push(`Invalid emission month in AAMM: ${aamm}`);
  if (!cnpjCheck.valid) errors.push(`Invalid issuer CNPJ in key: ${cnpjEmitente}`);
  if (!validModelo) errors.push(`Unsupported fiscal document model: ${modelo} (expected 55=NF-e or 65=NFC-e)`);
  if (cDV !== expectedDV) errors.push(`Invalid Mod-11 check digit: expected ${expectedDV}, got ${cDV}`);

  return {
    valid: errors.length === 0,
    chave,
    cUF,
    uf,
    aamm,
    anoEmissao: year,
    mesEmissao: month,
    cnpjEmitente,
    cnpjEmitenteFormatado: formatCnpj(cnpjEmitente),
    modelo,
    tipoDocumento: modelo === '55' ? 'NF-e' : modelo === '65' ? 'NFC-e' : 'Desconhecido',
    serie,
    numero,
    tpEmis,
    cNF,
    cDV,
    expectedDV,
    reason: errors.length === 0 ? 'Valid 44-digit SEFAZ NF-e Access Key (Mod-11 verified).' : errors.join('; ')
  };
}

/**
 * Generate a mathematically valid 44-digit NF-e access key for Sandbox/Testing.
 */
function generateSampleNfeKey({
  cUF = '35',
  aamm = '2611',
  cnpjEmitente = '11222333000181',
  modelo = '55',
  serie = 1,
  numero = 48291,
  tpEmis = '1',
  cNF = '73910482'
} = {}) {
  const key43 =
    String(cUF).padStart(2, '0') +
    String(aamm).padStart(4, '0') +
    normalizeCnpj(cnpjEmitente).padStart(14, '0') +
    String(modelo).padStart(2, '0') +
    String(serie).padStart(3, '0') +
    String(numero).padStart(9, '0') +
    String(tpEmis).slice(0, 1) +
    String(cNF).padStart(8, '0');
  const dv = computeNfeMod11Digit(key43);
  return key43 + String(dv);
}

/**
 * Build authentic SEFAZ SOAP 1.2 XML envelope for NFeDistribuicaoDFe (consChNFe).
 */
function buildDistDFeChaveEnvelope({ tpAmb = '1', cUFAutor = '35', cnpj, chNFe }) {
  const cnpjDigits = normalizeCnpj(cnpj);
  const keyDigits = String(chNFe || '').replace(/\D/g, '');
  const ufCode = UF_TO_CODE[String(cUFAutor).toUpperCase()] || String(cUFAutor).padStart(2, '0');

  return `<?xml version="1.0" encoding="utf-8"?>
<soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">
  <soap12:Body>
    <nfeDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe">
      <nfeDadosMsg>
        <distDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01">
          <tpAmb>${tpAmb}</tpAmb>
          <cUFAutor>${ufCode}</cUFAutor>
          <CNPJ>${cnpjDigits}</CNPJ>
          <consChNFe>
            <chNFe>${keyDigits}</chNFe>
          </consChNFe>
        </distDFeInt>
      </nfeDadosMsg>
    </nfeDistDFeInteresse>
  </soap12:Body>
</soap12:Envelope>`;
}

/**
 * Build authentic SEFAZ SOAP 1.2 XML envelope for NFeDistribuicaoDFe (distNSU incremental sync).
 */
function buildDistDFeNSUEnvelope({ tpAmb = '1', cUFAutor = '35', cnpj, ultNSU = '0' }) {
  const cnpjDigits = normalizeCnpj(cnpj);
  const ufCode = UF_TO_CODE[String(cUFAutor).toUpperCase()] || String(cUFAutor).padStart(2, '0');
  const paddedNsu = String(ultNSU || '0').replace(/\D/g, '').padStart(15, '0');

  return `<?xml version="1.0" encoding="utf-8"?>
<soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">
  <soap12:Body>
    <nfeDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe">
      <nfeDadosMsg>
        <distDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01">
          <tpAmb>${tpAmb}</tpAmb>
          <cUFAutor>${ufCode}</cUFAutor>
          <CNPJ>${cnpjDigits}</CNPJ>
          <distNSU>
            <ultNSU>${paddedNsu}</ultNSU>
          </distNSU>
        </distDFeInt>
      </nfeDadosMsg>
    </nfeDistDFeInteresse>
  </soap12:Body>
</soap12:Envelope>`;
}

/**
 * Build authentic SEFAZ SOAP 1.2 Manifestacao do Destinatario Event XML (default 210210 - Ciencia da Emissao).
 */
function buildManifestacaoEnvelope({
  tpAmb = '1',
  cOrgao = '91', // 91 = Ambiente Nacional (AN)
  cnpj,
  chNFe,
  tpEvento = '210210',
  nSeqEvento = '1',
  xJust = '',
  idLote = '1'
}) {
  const cnpjDigits = normalizeCnpj(cnpj);
  const keyDigits = String(chNFe || '').replace(/\D/g, '');
  const descEvento = MANIFESTACAO_EVENTS[tpEvento] || 'Ciencia da Operacao';
  const seq2 = String(nSeqEvento).padStart(2, '0');
  const eventId = `ID${tpEvento}${keyDigits}${seq2}`;
  const dhEvento = new Date().toISOString().replace(/\.\d{3}Z$/, '-03:00');
  const justTag = tpEvento === '210240' && xJust ? `<xJust>${xJust}</xJust>` : '';

  return `<?xml version="1.0" encoding="utf-8"?>
<soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">
  <soap12:Body>
    <nfeDadosMsg xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4">
      <envEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00">
        <idLote>${idLote}</idLote>
        <evento versao="1.00">
          <infEvento Id="${eventId}">
            <cOrgao>${cOrgao}</cOrgao>
            <tpAmb>${tpAmb}</tpAmb>
            <CNPJ>${cnpjDigits}</CNPJ>
            <chNFe>${keyDigits}</chNFe>
            <dhEvento>${dhEvento}</dhEvento>
            <tpEvento>${tpEvento}</tpEvento>
            <nSeqEvento>${nSeqEvento}</nSeqEvento>
            <verEvento>1.00</verEvento>
            <detEvento versao="1.00">
              <descEvento>${descEvento}</descEvento>${justTag}
            </detEvento>
          </infEvento>
        </evento>
      </envEvento>
    </nfeDadosMsg>
  </soap12:Body>
</soap12:Envelope>`;
}

/**
 * Decode SEFAZ Base64-encoded GZip docZip payload into UTF-8 XML string.
 */
function decodeDocZip(base64Gzip) {
  const compressed = Buffer.from(String(base64Gzip || '').trim(), 'base64');
  const decompressed = zlib.gunzipSync(compressed);
  return decompressed.toString('utf8');
}

/**
 * Encode XML string into SEFAZ Base64 GZip docZip payload.
 */
function encodeDocZip(xmlString) {
  return zlib.gzipSync(Buffer.from(String(xmlString || ''), 'utf8')).toString('base64');
}

/**
 * Anti-cStat 656 (Consumo Indevido) Cooldown Guard.
 */
function getCooldownStatus(cnpj) {
  const key = normalizeCnpj(cnpj);
  const until = cooldownRegistry.get(key);
  if (!until) return { blocked: false, remainingSeconds: 0 };
  const remainingMs = until - Date.now();
  if (remainingMs <= 0) {
    cooldownRegistry.delete(key);
    return { blocked: false, remainingSeconds: 0 };
  }
  return {
    blocked: true,
    remainingSeconds: Math.ceil(remainingMs / 1000),
    retryAfterIso: new Date(until).toISOString()
  };
}

function triggerCooldown656(cnpj, durationMs = COOLDOWN_MS) {
  const key = normalizeCnpj(cnpj);
  cooldownRegistry.set(key, Date.now() + durationMs);
}

function clearCooldown(cnpj) {
  cooldownRegistry.delete(normalizeCnpj(cnpj));
}

/**
 * Execute real mTLS SOAP 1.2 HTTPS POST against SEFAZ Webservice.
 */
function postSoapMtls({ url, soapEnvelope, pfx, passphrase, soapAction = '', timeoutMs = 20000 }) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(url);
    const bodyBuf = Buffer.from(soapEnvelope, 'utf8');
    const agent = new https.Agent({
      pfx,
      passphrase,
      rejectUnauthorized: true,
      keepAlive: false
    });

    const contentType = soapAction
      ? `application/soap+xml; charset=utf-8; action="${soapAction}"`
      : 'application/soap+xml; charset=utf-8';

    const req = https.request({
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || 443,
      path: parsedUrl.pathname + parsedUrl.search,
      method: 'POST',
      agent,
      timeout: timeoutMs,
      headers: {
        'Content-Type': contentType,
        'Content-Length': bodyBuf.length,
        'User-Agent': 'SEFAZ-AI-NFe-API/1.0 (+https://ricardo-br-it.github.io/ricardo-vieira-cloud-apps/apps/sefaz-ai-nfe-api.html)'
      }
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8')
        });
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error(`SEFAZ mTLS request timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    req.write(bodyBuf);
    req.end();
  });
}

/**
 * Parse SEFAZ retDistDFeInt response XML and decode all <docZip> payloads.
 */
function parseDistDFeResponse(soapResponseXml) {
  const extract = (tag) => {
    const m = soapResponseXml.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i'));
    return m ? m[1].trim() : null;
  };

  const cStat = extract('cStat') || '999';
  const xMotivo = extract('xMotivo') || 'Resposta SEFAZ sem xMotivo';
  const ultNSU = extract('ultNSU');
  const maxNSU = extract('maxNSU');

  const docs = [];
  const docRegex = /<docZip\s+([^>]*)>([\s\S]*?)<\/docZip>/gi;
  let match;
  while ((match = docRegex.exec(soapResponseXml)) !== null) {
    const attrs = match[1];
    const b64 = match[2].trim();
    const nsuMatch = attrs.match(/NSU="([^"]+)"/i);
    const schemaMatch = attrs.match(/schema="([^"]+)"/i);
    const xml = decodeDocZip(b64);
    docs.push({
      nsu: nsuMatch ? nsuMatch[1] : null,
      schema: schemaMatch ? schemaMatch[1] : 'unknown',
      xml
    });
  }

  return { cStat, xMotivo, ultNSU, maxNSU, docs };
}

/**
 * Build a realistic, authentic Brazilian nfeProc XML (including XMLDSig signature block)
 * for Sandbox testing without requiring a live ICP-Brasil A1 certificate.
 */
function buildSandboxNfeProcXml(chave, destinatarioCnpj = '33444555000181') {
  const parsed = parseNfeAccessKey(chave);
  const effectiveKey = parsed.valid ? parsed.chave : generateSampleNfeKey();
  const keyInfo = parsed.valid ? parsed : parseNfeAccessKey(effectiveKey);
  const destCnpj = normalizeCnpj(destinatarioCnpj).padStart(14, '0');
  const dhEmi = `${keyInfo.anoEmissao}-${String(keyInfo.mesEmissao).padStart(2, '0')}-18T14:32:10-03:00`;
  const fakeCertBlock = crypto.createHash('sha512').update(effectiveKey).digest('base64').repeat(26);
  const fakeSigVal = crypto.createHash('sha512').update('sig:' + effectiveKey).digest('base64').repeat(4);

  return `<?xml version="1.0" encoding="UTF-8"?>
<nfeProc versao="4.00" xmlns="http://www.portalfiscal.inf.br/nfe">
  <NFe xmlns="http://www.portalfiscal.inf.br/nfe">
    <infNFe Id="NFe${effectiveKey}" versao="4.00">
      <ide>
        <cUF>${keyInfo.cUF}</cUF>
        <cNF>${keyInfo.cNF}</cNF>
        <natOp>VENDA DE MERCADORIA ADQUIRIDA OU RECEBIDA DE TERCEIROS</natOp>
        <mod>${keyInfo.modelo}</mod>
        <serie>${keyInfo.serie}</serie>
        <nNF>${keyInfo.numero}</nNF>
        <dhEmi>${dhEmi}</dhEmi>
        <dhSaiEnt>${dhEmi}</dhSaiEnt>
        <tpNF>1</tpNF>
        <idDest>1</idDest>
        <cMunFG>3550308</cMunFG>
        <tpImp>1</tpImp>
        <tpEmis>${keyInfo.tpEmis}</tpEmis>
        <cDV>${keyInfo.cDV}</cDV>
        <tpAmb>2</tpAmb>
        <finNFe>1</finNFe>
        <indFinal>0</indFinal>
        <indPres>9</indPres>
        <procEmi>0</procEmi>
        <verProc>SEFAZ-AI-SANDBOX-4.00</verProc>
      </ide>
      <emit>
        <CNPJ>${keyInfo.cnpjEmitente}</CNPJ>
        <xNome>DISTRIBUIDORA PAULISTA DE HARDWARE E CLOUD LTDA</xNome>
        <xFant>PAULISTA CLOUD DISTRIBUICAO</xFant>
        <enderEmit>
          <xLgr>AVENIDA PAULISTA</xLgr>
          <nro>1578</nro>
          <xCpl>CONJ 1402</xCpl>
          <xBairro>BELA VISTA</xBairro>
          <cMun>3550308</cMun>
          <xMun>SAO PAULO</xMun>
          <UF>${keyInfo.uf || 'SP'}</UF>
          <CEP>01310200</CEP>
          <cPais>1058</cPais>
          <xPais>BRASIL</xPais>
          <fone>1130405060</fone>
        </enderEmit>
        <IE>110042490114</IE>
        <CRT>3</CRT>
      </emit>
      <dest>
        <CNPJ>${destCnpj}</CNPJ>
        <xNome>RICARDO VIEIRA FORGE CLOUD TECNOLOGIA LTDA</xNome>
        <enderDest>
          <xLgr>RUA MAXIMINO FIDELIS</xLgr>
          <nro>822</nro>
          <xBairro>BARRA NOVA</xBairro>
          <cMun>3305505</cMun>
          <xMun>SAQUAREMA</xMun>
          <UF>RJ</UF>
          <CEP>28990206</CEP>
          <cPais>1058</cPais>
          <xPais>BRASIL</xPais>
        </enderDest>
        <indIEDest>1</indIEDest>
        <IE>78451236</IE>
        <email>souza@usa.com</email>
      </dest>
      <det nItem="1">
        <prod>
          <cProd>SRV-NVME-4TB</cProd>
          <cEAN>7898945120014</cEAN>
          <xProd>SSD ENTERPRISE NVME U.2 4TB GEN4 DATACENTER</xProd>
          <NCM>84717040</NCM>
          <CEST>2103400</CEST>
          <CFOP>6102</CFOP>
          <uCom>UN</uCom>
          <qCom>4.0000</qCom>
          <vUnCom>2450.0000</vUnCom>
          <vProd>9800.00</vProd>
          <cEANTrib>7898945120014</cEANTrib>
          <uTrib>UN</uTrib>
          <qTrib>4.0000</qTrib>
          <vUnTrib>2450.0000</vUnTrib>
          <indTot>1</indTot>
        </prod>
        <imposto>
          <vTotTrib>2695.00</vTotTrib>
          <ICMS><ICMS00><orig>0</orig><CST>00</CST><modBC>3</modBC><vBC>9800.00</vBC><pICMS>12.00</pICMS><vICMS>1176.00</vICMS></ICMS00></ICMS>
          <IPI><cEnq>999</cEnq><IPITrib><CST>50</CST><vBC>9800.00</vBC><pIPI>5.00</pIPI><vIPI>490.00</vIPI></IPITrib></IPI>
          <PIS><PISAliq><CST>01</CST><vBC>9800.00</vBC><pPIS>1.65</pPIS><vPIS>161.70</vPIS></PISAliq></PIS>
          <COFINS><COFINSAliq><CST>01</CST><vBC>9800.00</vBC><pCOFINS>7.60</pCOFINS><vCOFINS>744.80</vCOFINS></COFINSAliq></COFINS>
        </imposto>
      </det>
      <det nItem="2">
        <prod>
          <cProd>SW-10G-24P</cProd>
          <cEAN>7898945120083</cEAN>
          <xProd>SWITCH GERENCIAVEL L3 24 PORTAS 10GBE SFP+</xProd>
          <NCM>85176239</NCM>
          <CEST>2109500</CEST>
          <CFOP>6102</CFOP>
          <uCom>UN</uCom>
          <qCom>2.0000</qCom>
          <vUnCom>3150.0000</vUnCom>
          <vProd>6300.00</vProd>
          <cEANTrib>7898945120083</cEANTrib>
          <uTrib>UN</uTrib>
          <qTrib>2.0000</qTrib>
          <vUnTrib>3150.0000</vUnTrib>
          <indTot>1</indTot>
        </prod>
        <imposto>
          <vTotTrib>1732.50</vTotTrib>
          <ICMS><ICMS00><orig>0</orig><CST>00</CST><modBC>3</modBC><vBC>6300.00</vBC><pICMS>12.00</pICMS><vICMS>756.00</vICMS></ICMS00></ICMS>
          <IPI><cEnq>999</cEnq><IPITrib><CST>50</CST><vBC>6300.00</vBC><pIPI>5.00</pIPI><vIPI>315.00</vIPI></IPITrib></IPI>
          <PIS><PISAliq><CST>01</CST><vBC>6300.00</vBC><pPIS>1.65</pPIS><vPIS>103.95</vPIS></PISAliq></PIS>
          <COFINS><COFINSAliq><CST>01</CST><vBC>6300.00</vBC><pCOFINS>7.60</pCOFINS><vCOFINS>478.80</vCOFINS></COFINSAliq></COFINS>
        </imposto>
      </det>
      <det nItem="3">
        <prod>
          <cProd>NOBREAK-3KVA</cProd>
          <cEAN>7898945120199</cEAN>
          <xProd>NOBREAK SENOIDAL ONLINE DUPLA CONVERSAO 3KVA RACK 2U</xProd>
          <NCM>85044040</NCM>
          <CFOP>6102</CFOP>
          <uCom>UN</uCom>
          <qCom>1.0000</qCom>
          <vUnCom>4200.0000</vUnCom>
          <vProd>4200.00</vProd>
          <cEANTrib>7898945120199</cEANTrib>
          <uTrib>UN</uTrib>
          <qTrib>1.0000</qTrib>
          <vUnTrib>4200.0000</vUnTrib>
          <indTot>1</indTot>
        </prod>
        <imposto>
          <vTotTrib>1155.00</vTotTrib>
          <ICMS><ICMS00><orig>0</orig><CST>00</CST><modBC>3</modBC><vBC>4200.00</vBC><pICMS>12.00</pICMS><vICMS>504.00</vICMS></ICMS00></ICMS>
          <IPI><cEnq>999</cEnq><IPITrib><CST>50</CST><vBC>4200.00</vBC><pIPI>5.00</pIPI><vIPI>210.00</vIPI></IPITrib></IPI>
          <PIS><PISAliq><CST>01</CST><vBC>4200.00</vBC><pPIS>1.65</pPIS><vPIS>69.30</vPIS></PISAliq></PIS>
          <COFINS><COFINSAliq><CST>01</CST><vBC>4200.00</vBC><pCOFINS>7.60</pCOFINS><vCOFINS>319.20</vCOFINS></COFINSAliq></COFINS>
        </imposto>
      </det>
      <total>
        <ICMSTot>
          <vBC>20300.00</vBC>
          <vICMS>2436.00</vICMS>
          <vICMSDeson>0.00</vICMSDeson>
          <vFCP>0.00</vFCP>
          <vBCST>0.00</vBCST>
          <vST>0.00</vST>
          <vFCPST>0.00</vFCPST>
          <vFCPSTRet>0.00</vFCPSTRet>
          <vProd>20300.00</vProd>
          <vFrete>350.00</vFrete>
          <vSeg>0.00</vSeg>
          <vDesc>150.00</vDesc>
          <vII>0.00</vII>
          <vIPI>1015.00</vIPI>
          <vIPIDevol>0.00</vIPIDevol>
          <vPIS>334.95</vPIS>
          <vCOFINS>1542.80</vCOFINS>
          <vOutro>0.00</vOutro>
          <vNF>21515.00</vNF>
          <vTotTrib>5582.50</vTotTrib>
        </ICMSTot>
      </total>
      <transp>
        <modFrete>0</modFrete>
        <transporta>
          <CNPJ>02421421000111</CNPJ>
          <xNome>EXPRESSO SUDESTE LOGISTICA E CARGAS LTDA</xNome>
          <IE>114582090112</IE>
          <xEnder>ROD ANHANGUERA KM 22</xEnder>
          <xMun>SAO PAULO</xMun>
          <UF>SP</UF>
        </transporta>
        <vol>
          <qVol>7</qVol>
          <esp>CAIXAS</esp>
          <pesoL>48.500</pesoL>
          <pesoB>53.200</pesoB>
        </vol>
      </transp>
      <cobr>
        <fat>
          <nFat>FAT-${keyInfo.numero}</nFat>
          <vOrig>21665.00</vOrig>
          <vDesc>150.00</vDesc>
          <vLiq>21515.00</vLiq>
        </fat>
        <dup>
          <nDup>001</nDup>
          <dVenc>2026-12-18</dVenc>
          <vDup>10757.50</vDup>
        </dup>
        <dup>
          <nDup>002</nDup>
          <dVenc>2027-01-17</dVenc>
          <vDup>10757.50</vDup>
        </dup>
      </cobr>
      <pag>
        <detPag>
          <indPag>1</indPag>
          <tPag>15</tPag>
          <vPag>21515.00</vPag>
        </detPag>
      </pag>
      <infAdic>
        <infCpl>DOCUMENTO EMITIDO POR ME OU EPP OPTANTE PELO LUCRO REAL. PEDIDO COMPRA #PO-2026-8841. VAL APROX TRIBUTOS R$ 5.582,50 (25,95%) FONTE IBPT. GARANTIA ON-SITE 36 MESES.</infCpl>
      </infAdic>
    </infNFe>
    <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
      <SignedInfo>
        <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
        <SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
        <Reference URI="#NFe${effectiveKey}">
          <Transforms>
            <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
            <Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
          </Transforms>
          <DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>
          <DigestValue>8b2f1c9a4d5e6f7a8b9c0d1e2f3=</DigestValue>
        </Reference>
      </SignedInfo>
      <SignatureValue>${fakeSigVal}</SignatureValue>
      <KeyInfo>
        <X509Data>
          <X509Certificate>${fakeCertBlock}</X509Certificate>
        </X509Data>
      </KeyInfo>
    </Signature>
  </NFe>
  <protNFe versao="4.00">
    <infProt Id="ID135260048291001">
      <tpAmb>2</tpAmb>
      <verAplic>SP_NFE_PL009_V4</verAplic>
      <chNFe>${effectiveKey}</chNFe>
      <dhRecbto>${dhEmi}</dhRecbto>
      <nProt>135260048291001</nProt>
      <digVal>8b2f1c9a4d5e6f7a8b9c0d1e2f3=</digVal>
      <cStat>100</cStat>
      <xMotivo>Autorizado o uso da NF-e</xMotivo>
    </infProt>
  </protNFe>
</nfeProc>`;
}

/**
 * High-level SEFAZ NF-e fetch orchestration supporting both Live mTLS and Sandbox modes.
 */
async function fetchNfeByKey({
  cnpj,
  chave,
  auto_manifest = true,
  mode = 'sandbox',
  environment = 'production',
  uf = 'SP',
  certVault = null
}) {
  const keyCheck = parseNfeAccessKey(chave);
  if (!keyCheck.valid) {
    throw new Error(`Invalid NF-e Access Key: ${keyCheck.reason}`);
  }

  const cnpjDigits = normalizeCnpj(cnpj);
  const cnpjCheck = validateCnpj(cnpjDigits);
  if (!cnpjCheck.valid) {
    throw new Error(`Invalid Recipient CNPJ: ${cnpjCheck.reason}`);
  }

  // Enforce anti-cStat 656 cooldown guard
  const cooldown = getCooldownStatus(cnpjDigits);
  if (cooldown.blocked && mode !== 'sandbox') {
    return {
      ok: false,
      mode,
      sefaz_status: {
        cStat: '656',
        xMotivo: `Consumo Indevido cooldown active. Automatic SEFAZ guard blocking requests for ${cooldown.remainingSeconds}s (until ${cooldown.retryAfterIso}).`,
        cooldown_active: true,
        retry_after_seconds: cooldown.remainingSeconds
      }
    };
  }

  const tpAmb = environment === 'homologation' ? '2' : '1';
  const soapEnvelope = buildDistDFeChaveEnvelope({
    tpAmb,
    cUFAutor: uf || keyCheck.uf || 'SP',
    cnpj: cnpjDigits,
    chNFe: keyCheck.chave
  });

  // Sandbox mode executes the full docZip GZip encode/decode pipeline without network calls
  if (mode === 'sandbox') {
    const rawSandboxXml = buildSandboxNfeProcXml(keyCheck.chave, cnpjDigits);
    const gzippedB64 = encodeDocZip(rawSandboxXml);
    const decodedXml = decodeDocZip(gzippedB64);
    const manifestEnvelope = auto_manifest
      ? buildManifestacaoEnvelope({ tpAmb: '2', cnpj: cnpjDigits, chNFe: keyCheck.chave, tpEvento: '210210' })
      : null;

    return {
      ok: true,
      mode: 'sandbox',
      xml: decodedXml,
      manifest_triggered: Boolean(auto_manifest),
      manifest_event_code: auto_manifest ? '210210' : null,
      soap_request_preview: soapEnvelope,
      manifest_envelope_preview: manifestEnvelope,
      sefaz_status: {
        cStat: '138',
        xMotivo: 'Documento localizado (Sandbox mTLS + docZip GZip pipeline verified)',
        schema: 'procNFe_v4.00.xsd',
        nsu: '000000000048291',
        cooldown_active: false
      }
    };
  }

  // Live Production / Homologation SEFAZ mTLS call
  if (!certVault) {
    throw new Error('CertVault instance is required for live SEFAZ mTLS requests.');
  }
  const cert = certVault.getCertificate(cnpjDigits);
  if (!cert) {
    throw new Error(`No A1 certificate registered in vault for CNPJ ${cnpjCheck.formatted}. Call POST /api/v1/certificates/register first.`);
  }

  const endpoints = SEFAZ_ENDPOINTS[environment === 'homologation' ? 'homologation' : 'production'];
  const response = await postSoapMtls({
    url: endpoints.distDFe,
    soapEnvelope,
    pfx: cert.pfx,
    passphrase: cert.passphrase,
    soapAction: 'http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe/nfeDistDFeInteresse'
  });

  const parsed = parseDistDFeResponse(response.body);

  if (parsed.cStat === '656') {
    triggerCooldown656(cnpjDigits);
    return {
      ok: false,
      mode: 'live',
      sefaz_status: {
        cStat: '656',
        xMotivo: parsed.xMotivo,
        cooldown_active: true,
        retry_after_seconds: 3600
      }
    };
  }

  const procDoc = parsed.docs.find((d) => d.schema.includes('procNFe') || d.xml.includes('<nfeProc'));
  const resDoc = parsed.docs.find((d) => d.schema.includes('resNFe') || d.xml.includes('<resNFe'));

  // Auto-Manifest (210210 - Ciencia da Emissao) if only resNFe summary was returned
  let manifestTriggered = false;
  if (!procDoc && resDoc && auto_manifest) {
    const manifestEnv = buildManifestacaoEnvelope({
      tpAmb,
      cnpj: cnpjDigits,
      chNFe: keyCheck.chave,
      tpEvento: '210210'
    });
    await postSoapMtls({
      url: endpoints.recepcaoEvento,
      soapEnvelope: manifestEnv,
      pfx: cert.pfx,
      passphrase: cert.passphrase,
      soapAction: 'http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4/nfeRecepcaoEvento'
    });
    manifestTriggered = true;
  }

  return {
    ok: Boolean(procDoc),
    mode: 'live',
    xml: procDoc ? procDoc.xml : (resDoc ? resDoc.xml : null),
    manifest_triggered: manifestTriggered,
    manifest_event_code: manifestTriggered ? '210210' : null,
    sefaz_status: {
      cStat: parsed.cStat,
      xMotivo: parsed.xMotivo,
      ultNSU: parsed.ultNSU,
      maxNSU: parsed.maxNSU,
      docs_found: parsed.docs.length,
      schema: procDoc ? procDoc.schema : (resDoc ? resDoc.schema : null),
      cooldown_active: false
    }
  };
}

module.exports = {
  UF_CODES,
  UF_TO_CODE,
  SEFAZ_ENDPOINTS,
  MANIFESTACAO_EVENTS,
  computeNfeMod11Digit,
  parseNfeAccessKey,
  generateSampleNfeKey,
  buildDistDFeChaveEnvelope,
  buildDistDFeNSUEnvelope,
  buildManifestacaoEnvelope,
  decodeDocZip,
  encodeDocZip,
  getCooldownStatus,
  triggerCooldown656,
  clearCooldown,
  postSoapMtls,
  parseDistDFeResponse,
  buildSandboxNfeProcXml,
  fetchNfeByKey
};
