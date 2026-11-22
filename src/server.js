'use strict';

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { CertVault, maskSensitive } = require('./cert-vault');
const { fetchNfeByKey, parseNfeAccessKey, buildManifestacaoEnvelope, generateSampleNfeKey } = require('./sefaz-mtls-client');
const { parseNfeXmlToAiJson } = require('./xml-to-ai-json');

// Client-side Stripe Publishable Key (Test Mode) — safe to expose to frontend
const STRIPE_PUBLISHABLE_KEY =
  process.env.STRIPE_PUBLISHABLE_KEY ||
  'pk_test_51SeHOVRMLNaCZSfxt8QczedcklmbOHZh5NO8H3iNpD7V4qjKvxX6V54kSR4cLIqrjCrgXoHYVPkEAKc1KTC7c7jh00fW1SoncL';

const PRICING_TIERS = {
  free: {
    id: 'free',
    name: 'Free Dev / Sandbox',
    priceBrl: 0,
    priceUsd: 0,
    monthlyNfeQuota: 15,
    maxCnpjs: 1,
    features: ['15 NF-es produção/mês', 'Sandbox ilimitado', '1 CNPJ', 'MCP Server incluso']
  },
  starter: {
    id: 'starter',
    name: 'Starter (Micro-SaaS & Devs)',
    priceBrl: 39,
    priceUsd: 7.9,
    monthlyNfeQuota: 300,
    maxCnpjs: 2,
    stripeProductId: 'prod_VfyWSJ2EFonwF7',
    stripePriceId: 'price_1UecZ3RMLNaCZSfxchVjJsK3',
    stripePaymentLink: 'https://buy.stripe.com/test_8x214pgMF3lU3tWcEr9MY00',
    features: ['300 NF-es/mês', '2 CNPJs', 'Manifestação Automática (210210)', 'JSON AI-Ready (95%+ menos tokens) + XML + DANFE']
  },
  pro: {
    id: 'pro',
    name: 'Pro (Agências de IA, n8n & Contabilidades)',
    priceBrl: 129,
    priceUsd: 24.9,
    monthlyNfeQuota: 2500,
    maxCnpjs: 15,
    stripeProductId: 'prod_VfyWpDxyGkeDLf',
    stripePriceId: 'price_1UecZZRMLNaCZSfxm3apse5s',
    stripePaymentLink: 'https://buy.stripe.com/test_00w6oJdAt1dM9Skawj9MY01',
    features: ['2.500 NF-es/mês', '15 CNPJs (multi-certificado A1)', 'Webhooks + MCP dedicado + n8n/Make Node']
  },
  scale: {
    id: 'scale',
    name: 'Scale (Software Houses / ERPs)',
    priceBrl: 299,
    priceUsd: 59.0,
    monthlyNfeQuota: 10000,
    maxCnpjs: -1,
    stripeProductId: 'prod_VfyWhfqdQLpMKU',
    stripePriceId: 'price_1UecZhRMLNaCZSfxLn0wOKlv',
    stripePaymentLink: 'https://buy.stripe.com/test_fZuaEZ7c55u28Og33R9MY02',
    features: ['10.000 NF-es/mês', 'CNPJs ilimitados', 'Excedente R$ 0,03/nota', 'Proteção anti-cStat 656']
  }
};

function readJsonBody(req, maxBytes = 5 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error(`Payload exceeds max limit of ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(new Error('Invalid JSON request body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key'
  });
  res.end(body);
}

/**
 * Call Stripe Checkout Sessions API when process.env.STRIPE_SECRET_KEY is configured.
 */
function createStripeCheckoutViaApi({ secretKey, tier, currency = 'brl', customerEmail, successUrl, cancelUrl }) {
  return new Promise((resolve, reject) => {
    const unitAmount = currency === 'usd'
      ? Math.round(tier.priceUsd * 100)
      : Math.round(tier.priceBrl * 100);

    const params = new URLSearchParams({
      mode: 'subscription',
      'line_items[0][price_data][currency]': currency,
      'line_items[0][price_data][product_data][name]': `SEFAZ AI NF-e API — ${tier.name}`,
      'line_items[0][price_data][unit_amount]': String(unitAmount),
      'line_items[0][price_data][recurring][interval]': 'month',
      'line_items[0][quantity]': '1',
      success_url: successUrl,
      cancel_url: cancelUrl
    });
    if (customerEmail) params.set('customer_email', customerEmail);

    const body = params.toString();
    const req = https.request({
      hostname: 'api.stripe.com',
      port: 443,
      path: '/v1/checkout/sessions',
      method: 'POST',
      headers: {
        Authorization: `Bearer ${secretKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body)
      }
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(parsed);
          } else {
            reject(new Error(parsed.error ? parsed.error.message : `Stripe HTTP ${res.statusCode}`));
          }
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

function createServer(options = {}) {
  const rootDir = path.join(__dirname, '..');
  const certVault = options.certVault || new CertVault({ vaultDir: options.vaultDir });

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;

      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key'
        });
        return res.end();
      }

      // Health Check
      if (req.method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'sefaz-ai-nfe-api',
          version: '1.0.0',
          vendor: 'Ricardo Vieira Forge Cloud',
          vendorId: '750891075',
          nodeVersion: process.version,
          stripePublishableKeyConfigured: Boolean(STRIPE_PUBLISHABLE_KEY),
          stripeSecretKeyConfigured: Boolean(process.env.STRIPE_SECRET_KEY),
          certificatesStored: certVault.listCertificates().length,
          timestamp: new Date().toISOString()
        });
      }

      // OpenAPI 3.1 Spec
      if (req.method === 'GET' && pathname === '/openapi.json') {
        const specPath = path.join(rootDir, 'openapi.json');
        const spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
        return sendJson(res, 200, spec);
      }

      // Pricing Metadata
      if (req.method === 'GET' && pathname === '/api/v1/billing/plans') {
        return sendJson(res, 200, {
          ok: true,
          stripePublishableKey: STRIPE_PUBLISHABLE_KEY,
          pixKey: 'souza@usa.com',
          vendor: 'Ricardo Vieira Forge Cloud',
          plans: Object.values(PRICING_TIERS)
        });
      }

      // Dashboard HTML
      if (req.method === 'GET' && (pathname === '/' || pathname === '/dashboard.html')) {
        const dashPath = path.join(rootDir, 'dashboard.html');
        if (fs.existsSync(dashPath)) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          return res.end(fs.readFileSync(dashPath, 'utf8'));
        }
        return sendJson(res, 404, { ok: false, error: 'dashboard.html not found' });
      }

      // Download Release ZIP
      if (req.method === 'GET' && pathname === '/dist/sefaz-ai-nfe-api.zip') {
        const zipPath = path.join(rootDir, 'dist', 'sefaz-ai-nfe-api.zip');
        if (fs.existsSync(zipPath)) {
          res.writeHead(200, {
            'Content-Type': 'application/zip',
            'Content-Disposition': 'attachment; filename="sefaz-ai-nfe-api.zip"'
          });
          return fs.createReadStream(zipPath).pipe(res);
        }
        return sendJson(res, 404, { ok: false, error: 'Release zip not built yet.' });
      }

      // List Certificates (masked metadata only)
      if (req.method === 'GET' && pathname === '/api/v1/certificates') {
        return sendJson(res, 200, {
          ok: true,
          certificates: certVault.listCertificates()
        });
      }

      // Register A1 Certificate
      if (req.method === 'POST' && pathname === '/api/v1/certificates/register') {
        const body = await readJsonBody(req);
        const result = certVault.registerCertificate({
          cnpj: body.cnpj,
          pfxBase64: body.pfx_base64 || body.pfxBase64,
          password: body.password || body.passphrase,
          label: body.label,
          uf: body.uf || 'SP',
          environment: body.environment || 'production'
        });
        return sendJson(res, 201, maskSensitive(result));
      }

      // Validate 44-digit NF-e Access Key
      if (req.method === 'POST' && pathname === '/api/v1/nfe/validate-key') {
        const body = await readJsonBody(req);
        const parsed = parseNfeAccessKey(body.chave || body.key);
        return sendJson(res, parsed.valid ? 200 : 400, { ok: parsed.valid, ...parsed });
      }

      // Fetch NF-e by 44-digit Key (Sandbox or Live mTLS)
      if (req.method === 'POST' && pathname === '/api/v1/nfe/fetch') {
        const body = await readJsonBody(req);
        const mode = body.mode || 'sandbox';
        const chave = body.chave || generateSampleNfeKey();
        const cnpj = body.cnpj || '33444555000181';
        const autoManifest = body.auto_manifest !== undefined ? Boolean(body.auto_manifest) : true;

        const sefazResult = await fetchNfeByKey({
          cnpj,
          chave,
          auto_manifest: autoManifest,
          mode,
          environment: body.environment || 'production',
          uf: body.uf || 'SP',
          certVault
        });

        let parsed = null;
        if (sefazResult.ok && sefazResult.xml && sefazResult.xml.includes('<infNFe')) {
          parsed = parseNfeXmlToAiJson(sefazResult.xml);
        }

        return sendJson(res, sefazResult.ok ? 200 : 422, {
          ok: sefazResult.ok,
          mode: sefazResult.mode,
          manifest_triggered: sefazResult.manifest_triggered,
          manifest_event_code: sefazResult.manifest_event_code,
          sefaz_status: sefazResult.sefaz_status,
          xml: sefazResult.xml,
          ai_json: parsed ? parsed.ai_json : null,
          markdown_summary: parsed ? parsed.markdown_summary : null,
          danfe_html: parsed ? parsed.danfe_html : null,
          token_savings: parsed ? parsed.token_savings : null
        });
      }

      // Parse Raw NF-e XML to AI-JSON + DANFE
      if (req.method === 'POST' && pathname === '/api/v1/nfe/parse-xml') {
        const body = await readJsonBody(req);
        if (!body.xml) {
          return sendJson(res, 400, { ok: false, error: 'Field "xml" (raw NF-e XML string) is required.' });
        }
        const parsed = parseNfeXmlToAiJson(body.xml);
        return sendJson(res, 200, { ok: true, ...parsed });
      }

      // Build Manifestacao 210210 Event Envelope
      if (req.method === 'POST' && pathname === '/api/v1/nfe/manifest') {
        const body = await readJsonBody(req);
        const keyCheck = parseNfeAccessKey(body.chave);
        if (!keyCheck.valid) {
          return sendJson(res, 400, { ok: false, error: keyCheck.reason });
        }
        const envelope = buildManifestacaoEnvelope({
          tpAmb: body.environment === 'homologation' ? '2' : '1',
          cnpj: body.cnpj || '33444555000181',
          chNFe: keyCheck.chave,
          tpEvento: body.tpEvento || '210210',
          xJust: body.xJust || ''
        });
        return sendJson(res, 200, {
          ok: true,
          tpEvento: body.tpEvento || '210210',
          chave: keyCheck.chave,
          soap_envelope: envelope
        });
      }

      // Stripe Checkout Session + Pix Fallback
      if (req.method === 'POST' && pathname === '/api/v1/billing/create-checkout-session') {
        const body = await readJsonBody(req);
        const tierId = String(body.plan || body.tier || 'starter').toLowerCase();
        const tier = PRICING_TIERS[tierId];
        if (!tier) {
          return sendJson(res, 400, { ok: false, error: `Unknown plan "${tierId}". Valid plans: free, starter, pro, scale.` });
        }
        if (tier.id === 'free') {
          return sendJson(res, 200, {
            ok: true,
            mode: 'instant_free_tier',
            plan: tier,
            apiKeyPrefix: 'sefaz_free_',
            message: 'Free Dev / Sandbox tier activated immediately (15 prod NF-es/mo + unlimited Sandbox).'
          });
        }

        const currency = String(body.currency || 'brl').toLowerCase() === 'usd' ? 'usd' : 'brl';
        const stripeSecretKey = process.env.STRIPE_SECRET_KEY;
        const successUrl = body.success_url || 'https://ricardo-br-it.github.io/ricardo-vieira-cloud-apps/apps/sefaz-ai-nfe-api.html?checkout=success';
        const cancelUrl = body.cancel_url || 'https://ricardo-br-it.github.io/ricardo-vieira-cloud-apps/apps/sefaz-ai-nfe-api.html?checkout=cancel';

        if (stripeSecretKey) {
          const session = await createStripeCheckoutViaApi({
            secretKey: stripeSecretKey,
            tier,
            currency,
            customerEmail: body.email,
            successUrl,
            cancelUrl
          });
          return sendJson(res, 200, {
            ok: true,
            mode: 'stripe_live_api',
            stripePublishableKey: STRIPE_PUBLISHABLE_KEY,
            sessionId: session.id,
            checkoutUrl: session.url,
            plan: tier
          });
        }

        // Direct Stripe Payment Link + Pix instant fallback (zero secret key required on client)
        return sendJson(res, 200, {
          ok: true,
          mode: 'stripe_payment_link',
          stripePublishableKey: STRIPE_PUBLISHABLE_KEY,
          checkoutUrl: tier.stripePaymentLink,
          plan: tier,
          currency,
          amount: currency === 'usd' ? tier.priceUsd : tier.priceBrl,
          pixFallback: {
            pixKey: 'souza@usa.com',
            recipient: 'Ricardo de Souza Vieira (Ricardo Vieira Forge Cloud)',
            amountBrl: tier.priceBrl,
            reference: `SEFAZ-AI-${tier.id.toUpperCase()}`
          }
        });
      }

      return sendJson(res, 404, { ok: false, error: `Route not found: ${req.method} ${pathname}` });
    } catch (err) {
      return sendJson(res, 400, {
        ok: false,
        error: err && err.message ? err.message : 'Unexpected server error'
      });
    }
  });

  return server;
}

if (require.main === module) {
  const PORT = parseInt(process.env.PORT || '8787', 10);
  const HOST = process.env.HOST || '0.0.0.0';
  const server = createServer();
  server.listen(PORT, HOST, () => {
    console.log(`[SEFAZ AI NF-e API] Listening on http://${HOST}:${PORT}`);
    console.log(`[SEFAZ AI NF-e API] Command Center: http://${HOST}:${PORT}/dashboard.html`);
    console.log(`[SEFAZ AI NF-e API] OpenAPI 3.1:    http://${HOST}:${PORT}/openapi.json`);
  });
}

module.exports = {
  createServer,
  PRICING_TIERS,
  STRIPE_PUBLISHABLE_KEY
};
