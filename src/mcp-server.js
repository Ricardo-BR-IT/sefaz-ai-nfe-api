#!/usr/bin/env node
'use strict';

const { CertVault, maskSensitive } = require('./cert-vault');
const {
  fetchNfeByKey,
  parseNfeAccessKey,
  buildManifestacaoEnvelope,
  generateSampleNfeKey
} = require('./sefaz-mtls-client');
const { parseNfeXmlToAiJson } = require('./xml-to-ai-json');

const SERVER_INFO = {
  name: 'sefaz-ai-nfe-api',
  version: '1.0.0'
};

const PROTOCOL_VERSION = '2024-11-05';

const TOOLS = [
  {
    name: 'register_a1_certificate',
    description: 'Registers and encrypts an ICP-Brasil A1 (.pfx/.p12) digital certificate and passphrase for a Brazilian CNPJ using AES-256-GCM Zero-Leak vault storage.',
    inputSchema: {
      type: 'object',
      properties: {
        cnpj: { type: 'string', description: '14-digit Brazilian CNPJ (formatted or digits only).' },
        pfx_base64: { type: 'string', description: 'Base64-encoded .pfx or .p12 certificate buffer.' },
        password: { type: 'string', description: 'Certificate passphrase.' },
        label: { type: 'string', description: 'Optional friendly label for this company.' },
        uf: { type: 'string', description: '2-letter Brazilian state code (e.g., SP, RJ, MG).', default: 'SP' },
        environment: { type: 'string', enum: ['production', 'homologation'], default: 'production' }
      },
      required: ['cnpj', 'pfx_base64', 'password']
    }
  },
  {
    name: 'fetch_nfe_by_key',
    description: 'Downloads a Brazilian NF-e XML from SEFAZ NFeDistribuicaoDFe (or instant Sandbox mode), triggers automatic Manifestacao do Destinatario (210210) if needed, and returns 95%+ token-compressed AI-JSON, Markdown summary, and DANFE HTML.',
    inputSchema: {
      type: 'object',
      properties: {
        cnpj: { type: 'string', description: '14-digit recipient CNPJ.' },
        chave: { type: 'string', description: '44-digit NF-e access key (Chave de Acesso).' },
        auto_manifest: { type: 'boolean', description: 'Automatically send 210210 Ciencia da Emissao when SEFAZ returns resNFe.', default: true },
        mode: { type: 'string', enum: ['sandbox', 'live'], description: 'Use sandbox for instant testing without live A1 cert, or live for real SEFAZ mTLS.', default: 'sandbox' },
        environment: { type: 'string', enum: ['production', 'homologation'], default: 'production' },
        include_danfe_html: { type: 'boolean', description: 'Include full printable DANFE HTML in response.', default: false }
      },
      required: ['cnpj', 'chave']
    }
  },
  {
    name: 'manifest_ciencia_emissao',
    description: 'Generates a SEFAZ SOAP 1.2 Manifestacao do Destinatario event envelope (default 210210 - Ciencia da Operacao) to unlock full NF-e XML downloads.',
    inputSchema: {
      type: 'object',
      properties: {
        cnpj: { type: 'string', description: '14-digit recipient CNPJ.' },
        chave: { type: 'string', description: '44-digit NF-e access key.' },
        tpEvento: { type: 'string', enum: ['210210', '210200', '210220', '210240'], default: '210210' },
        environment: { type: 'string', enum: ['production', 'homologation'], default: 'production' },
        xJust: { type: 'string', description: 'Justification (required only for 210240).' }
      },
      required: ['cnpj', 'chave']
    }
  },
  {
    name: 'parse_nfe_xml_to_ai_json',
    description: 'Compresses any raw Brazilian SEFAZ NF-e / nfeProc XML into flat AI-ready JSON (cutting 90-98% LLM tokens), 3-line Markdown executive summary, and optional printable DANFE HTML.',
    inputSchema: {
      type: 'object',
      properties: {
        xml: { type: 'string', description: 'Raw NF-e or nfeProc XML content.' },
        include_danfe_html: { type: 'boolean', default: false }
      },
      required: ['xml']
    }
  },
  {
    name: 'validate_nfe_access_key',
    description: 'Validates a 44-digit Brazilian NF-e / NFC-e Access Key using official Receita Federal Mod-11 check digits and extracts UF, AAMM, issuer CNPJ, model, series, and invoice number.',
    inputSchema: {
      type: 'object',
      properties: {
        chave: { type: 'string', description: '44-digit NF-e access key.' }
      },
      required: ['chave']
    }
  }
];

class SefazMcpHandler {
  constructor(options = {}) {
    this.certVault = options.certVault || new CertVault({ vaultDir: options.vaultDir });
  }

  async handleRequest(msg) {
    if (!msg || typeof msg !== 'object') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC request' } };
    }

    const { id, method, params = {} } = msg;

    // Notifications without id do not receive a response
    if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
      return null;
    }

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: SERVER_INFO
          }
        };
      }

      if (method === 'ping') {
        return { jsonrpc: '2.0', id, result: {} };
      }

      if (method === 'tools/list') {
        return {
          jsonrpc: '2.0',
          id,
          result: { tools: TOOLS }
        };
      }

      if (method === 'tools/call') {
        const toolName = params.name;
        const args = params.arguments || {};
        const data = await this.executeTool(toolName, args);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              {
                type: 'text',
                text: JSON.stringify(data, null, 2)
              }
            ],
            isError: false
          }
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` }
      };
    } catch (err) {
      if (method === 'tools/call') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ ok: false, error: err.message }) }],
            isError: true
          }
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32603, message: err.message || 'Internal error' }
      };
    }
  }

  async executeTool(name, args) {
    switch (name) {
      case 'register_a1_certificate': {
        const res = this.certVault.registerCertificate({
          cnpj: args.cnpj,
          pfxBase64: args.pfx_base64,
          password: args.password,
          label: args.label,
          uf: args.uf || 'SP',
          environment: args.environment || 'production'
        });
        return maskSensitive(res);
      }

      case 'fetch_nfe_by_key': {
        const res = await fetchNfeByKey({
          cnpj: args.cnpj,
          chave: args.chave || generateSampleNfeKey(),
          auto_manifest: args.auto_manifest !== undefined ? Boolean(args.auto_manifest) : true,
          mode: args.mode || 'sandbox',
          environment: args.environment || 'production',
          certVault: this.certVault
        });
        let parsed = null;
        if (res.ok && res.xml && res.xml.includes('<infNFe')) {
          parsed = parseNfeXmlToAiJson(res.xml);
        }
        return {
          ok: res.ok,
          mode: res.mode,
          manifest_triggered: res.manifest_triggered,
          manifest_event_code: res.manifest_event_code,
          sefaz_status: res.sefaz_status,
          ai_json: parsed ? parsed.ai_json : null,
          markdown_summary: parsed ? parsed.markdown_summary : null,
          token_savings: parsed ? parsed.token_savings : null,
          danfe_html: args.include_danfe_html && parsed ? parsed.danfe_html : undefined
        };
      }

      case 'manifest_ciencia_emissao': {
        const keyInfo = parseNfeAccessKey(args.chave);
        if (!keyInfo.valid) throw new Error(keyInfo.reason);
        const envelope = buildManifestacaoEnvelope({
          tpAmb: args.environment === 'homologation' ? '2' : '1',
          cnpj: args.cnpj,
          chNFe: keyInfo.chave,
          tpEvento: args.tpEvento || '210210',
          xJust: args.xJust || ''
        });
        return {
          ok: true,
          tpEvento: args.tpEvento || '210210',
          chave: keyInfo.chave,
          soap_envelope: envelope
        };
      }

      case 'parse_nfe_xml_to_ai_json': {
        const parsed = parseNfeXmlToAiJson(args.xml);
        return {
          ok: true,
          ai_json: parsed.ai_json,
          token_savings: parsed.token_savings,
          markdown_summary: parsed.markdown_summary,
          danfe_html: args.include_danfe_html ? parsed.danfe_html : undefined
        };
      }

      case 'validate_nfe_access_key': {
        return parseNfeAccessKey(args.chave);
      }

      default:
        throw new Error(`Unknown MCP tool: ${name}`);
    }
  }
}

/**
 * Start stdio MCP JSON-RPC 2.0 transport (supports both newline-delimited JSON and Content-Length framing).
 */
function startStdioServer() {
  const handler = new SefazMcpHandler();
  let buffer = Buffer.alloc(0);

  const writeResponse = (obj, framed) => {
    if (!obj) return;
    const json = JSON.stringify(obj);
    if (framed) {
      const len = Buffer.byteLength(json, 'utf8');
      process.stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
    } else {
      process.stdout.write(json + '\n');
    }
  };

  process.stdin.on('data', async (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);

    while (buffer.length > 0) {
      const str = buffer.toString('utf8');
      if (str.startsWith('Content-Length:')) {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) break;
        const header = buffer.slice(0, headerEnd).toString('utf8');
        const m = header.match(/Content-Length:\s*(\d+)/i);
        if (!m) {
          buffer = Buffer.alloc(0);
          break;
        }
        const contentLen = parseInt(m[1], 10);
        const totalLen = headerEnd + 4 + contentLen;
        if (buffer.length < totalLen) break;
        const bodyStr = buffer.slice(headerEnd + 4, totalLen).toString('utf8');
        buffer = buffer.slice(totalLen);
        try {
          const msg = JSON.parse(bodyStr);
          const resp = await handler.handleRequest(msg);
          writeResponse(resp, true);
        } catch (err) {
          writeResponse({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, true);
        }
      } else {
        const nlIdx = buffer.indexOf('\n');
        if (nlIdx === -1) break;
        const line = buffer.slice(0, nlIdx).toString('utf8').trim();
        buffer = buffer.slice(nlIdx + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          const resp = await handler.handleRequest(msg);
          writeResponse(resp, false);
        } catch (err) {
          writeResponse({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, false);
        }
      }
    }
  });
}

if (require.main === module) {
  startStdioServer();
}

module.exports = {
  SefazMcpHandler,
  TOOLS,
  SERVER_INFO
};
