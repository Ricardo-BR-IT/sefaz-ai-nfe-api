# SEFAZ AI NF-e & DFe XML Download API + Official MCP Server

**Built by Ricardo Vieira Forge Cloud (`souza@usa.com` · Vendor ID `750891075`)**

Zero-dependency Node.js 20+ REST API, OpenAPI 3.1 service, and Official Anthropic Model Context Protocol (MCP) Server for downloading Brazilian NF-e XMLs directly from **SEFAZ `NFeDistribuicaoDFe`**, encrypting ICP-Brasil **Certificado Digital A1 (`.pfx`/`.p12`)** in an **AES-256-GCM Zero-Leak Vault**, automatically triggering **Manifestação do Destinatário (`210210` — Ciência da Emissão)**, compressing bloated NF-e XML into **AI-Ready JSON (90%+ fewer LLM tokens)**, and rendering printable **DANFE HTML**.

## Why Switch from Focus NFe, Qive (Arquivei), or PlugNotas?

| Plan | Price (BRL / USD) | Monthly Quota | CNPJs | Key Features |
| :--- | :--- | :--- | :--- | :--- |
| **Free Dev / Sandbox** | **R$ 0/mês** | 15 prod NF-es + Unlimited Sandbox | 1 CNPJ | Official MCP Server + AI-JSON + DANFE |
| **Starter (Micro-SaaS & Devs)** | **R$ 39/mês** (US$ 7.90) | 300 NF-es/mês | 2 CNPJs | Auto-Manifest `210210` + AI-JSON (-90%+ tokens) + XML + DANFE |
| **Pro (AI Agencies, n8n & Contabilidades)** | **R$ 129/mês** (US$ 24.90) | 2.500 NF-es/mês | 15 CNPJs | Multi-A1 Vault + Webhooks + Dedicated MCP + n8n/Make |
| **Scale (Software Houses / ERPs)** | **R$ 299/mês** (US$ 59.00) | 10.000 NF-es/mês | Unlimited | R$ 0,03 overage + Anti-cStat 656 Cooldown Guard |

## Zero External Dependencies — Quick Start

Requires **Node.js 20+** only (uses native `crypto`, `https`, `http`, `zlib`, `fs`, `path`).

```bash
# 1. Run syntax checks & self-test suite (7/7 tests)
npm run check
npm test

# 2. Start REST API + Interactive Command Center (http://127.0.0.1:8787/dashboard.html)
npm start

# 3. Start Official MCP JSON-RPC 2.0 Server (stdio for Claude Desktop / Cursor / Windsurf)
npm run mcp
```

## MCP Tools Exposed (`src/mcp-server.js`)

1. `register_a1_certificate` — Encrypts & stores `.pfx`/`.p12` + passphrase per CNPJ using AES-256-GCM + 12-byte random IV + Auth Tag + CNPJ AAD binding.
2. `fetch_nfe_by_key` — Fetches NF-e from SEFAZ `NFeDistribuicaoDFe` (or instant `sandbox` mode), auto-manifests `210210` when `resNFe` is returned, decodes GZip `docZip`, and outputs AI-JSON + Markdown + DANFE.
3. `manifest_ciencia_emissao` — Generates authentic SOAP 1.2 Manifestação do Destinatário (`210210`, `210200`, `210220`, `210240`) XML envelopes.
4. `parse_nfe_xml_to_ai_json` — Converts any raw `nfeProc` / `NFe` XML into flat AI-JSON with exact token savings calculation and DANFE HTML.
5. `validate_nfe_access_key` — Validates 44-digit NF-e/NFC-e access keys via Receita Federal Mod-11 and parses UF, AAMM, issuer CNPJ, model, series, and number.

## Security & Billing Configuration

- Set `SEFAZ_VAULT_MASTER_KEY` in production to bind your AES-256-GCM vault to a managed KMS/secret.
- Set `STRIPE_SECRET_KEY` on your server to enable live Stripe Checkout session creation (never hardcode secret keys in code).
- Instant Pix fallback for Brazilian accounts: `souza@usa.com`.
