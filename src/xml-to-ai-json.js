'use strict';

const { formatCnpj } = require('./cert-vault');

/**
 * Extract first matching XML tag inner text from a block.
 */
function getTag(xml, tag) {
  if (!xml) return null;
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'i');
  const m = xml.match(re);
  return m ? decodeXmlEntities(m[1].trim()) : null;
}

/**
 * Extract all matching XML blocks for a repeated tag (e.g., <det>, <dup>).
 */
function getAllBlocks(xml, tag) {
  if (!xml) return [];
  const re = new RegExp(`<${tag}(\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'gi');
  const results = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    results.push({ attrs: m[1] || '', inner: m[2] });
  }
  return results;
}

function decodeXmlEntities(str) {
  return String(str)
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function escapeHtml(str) {
  return String(str == null ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function toNum(val) {
  if (val === null || val === undefined || val === '') return 0;
  const n = Number(val);
  return Number.isFinite(n) ? n : 0;
}

function fmtBRL(val) {
  return 'R$ ' + toNum(val).toLocaleString('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function formatChaveSpaces(chave) {
  const clean = String(chave || '').replace(/\D/g, '');
  return clean.replace(/(.{4})/g, '$1 ').trim();
}

/**
 * Deterministic LLM token count estimator (approximates cl100k_base / o200k_base).
 * XML tags, attributes, namespaces, and base64 signatures split heavily into punctuation/subword tokens.
 */
function estimateTokens(text, isXml = false) {
  const s = String(text || '');
  if (!s) return 0;
  if (isXml) {
    // Count XML punctuation/delimiters + words + base64 chunks (~2 chars/token in base64)
    const sigMatch = s.match(/<Signature[\s\S]*?<\/Signature>/i);
    const sigLen = sigMatch ? sigMatch[0].length : 0;
    const bodyWithoutSig = sigMatch ? s.replace(sigMatch[0], '') : s;
    const bodyTokens = (bodyWithoutSig.match(/[A-Za-z0-9_]+|[^\sA-Za-z0-9_]/g) || []).length;
    const sigTokens = Math.ceil(sigLen / 1.6);
    return bodyTokens + sigTokens;
  }
  // Compact JSON tokenizes ~4.2 chars per token in modern LLM tokenizers
  return Math.max(1, Math.ceil(s.length / 4.2));
}

/**
 * Parse raw SEFAZ nfeProc / NFe XML into compact AI-ready JSON, token savings metrics,
 * 3-line Markdown executive summary, and printable DANFE HTML.
 */
function parseNfeXmlToAiJson(rawXml) {
  const xml = String(rawXml || '').trim();
  if (!xml || (!xml.includes('<infNFe') && !xml.includes('<NFe'))) {
    throw new Error('Input XML does not appear to be a valid SEFAZ NF-e / nfeProc document (missing <infNFe>).');
  }

  const infNFeAttr = (xml.match(/<infNFe[^>]*Id="NFe(\d{44})"/i) || [])[1] || null;
  const ide = getTag(xml, 'ide') || '';
  const emit = getTag(xml, 'emit') || '';
  const enderEmit = getTag(emit, 'enderEmit') || '';
  const dest = getTag(xml, 'dest') || '';
  const enderDest = getTag(dest, 'enderDest') || '';
  const icmsTot = getTag(xml, 'ICMSTot') || '';
  const transp = getTag(xml, 'transp') || '';
  const transporta = getTag(transp, 'transporta') || '';
  const vol = getTag(transp, 'vol') || '';
  const cobr = getTag(xml, 'cobr') || '';
  const fat = getTag(cobr, 'fat') || '';
  const prot = getTag(xml, 'infProt') || '';

  const chave = getTag(prot, 'chNFe') || infNFeAttr || '';
  const emitCnpj = getTag(emit, 'CNPJ') || getTag(emit, 'CPF') || '';
  const destCnpj = getTag(dest, 'CNPJ') || getTag(dest, 'CPF') || '';

  const detBlocks = getAllBlocks(xml, 'det');
  const itens = detBlocks.map((block, idx) => {
    const nItemMatch = block.attrs.match(/nItem="(\d+)"/i);
    const prod = getTag(block.inner, 'prod') || '';
    const imp = getTag(block.inner, 'imposto') || '';
    const icms = getTag(imp, 'ICMS') || '';
    const ipi = getTag(imp, 'IPI') || '';
    const pis = getTag(imp, 'PIS') || '';
    const cofins = getTag(imp, 'COFINS') || '';

    return {
      nItem: nItemMatch ? parseInt(nItemMatch[1], 10) : idx + 1,
      codigo: getTag(prod, 'cProd') || '',
      descricao: getTag(prod, 'xProd') || '',
      ncm: getTag(prod, 'NCM') || '',
      cfop: getTag(prod, 'CFOP') || '',
      un: getTag(prod, 'uCom') || 'UN',
      qtd: toNum(getTag(prod, 'qCom')),
      vUn: toNum(getTag(prod, 'vUnCom')),
      vProd: toNum(getTag(prod, 'vProd')),
      impostos: {
        icms: toNum(getTag(icms, 'vICMS')),
        ipi: toNum(getTag(ipi, 'vIPI')),
        pis: toNum(getTag(pis, 'vPIS')),
        cofins: toNum(getTag(cofins, 'vCOFINS'))
      }
    };
  });

  const dupBlocks = getAllBlocks(cobr, 'dup');
  const duplicatas = dupBlocks.map((b) => ({
    n: getTag(b.inner, 'nDup') || '',
    venc: getTag(b.inner, 'dVenc') || '',
    valor: toNum(getTag(b.inner, 'vDup'))
  }));

  const ai_json = {
    chave,
    numero: parseInt(getTag(ide, 'nNF') || '0', 10),
    serie: parseInt(getTag(ide, 'serie') || '0', 10),
    modelo: getTag(ide, 'mod') || '55',
    dataEmissao: getTag(ide, 'dhEmi') || getTag(ide, 'dEmi') || '',
    natOp: getTag(ide, 'natOp') || '',
    protocolo: getTag(prot, 'nProt') || null,
    statusSefaz: getTag(prot, 'cStat') ? `${getTag(prot, 'cStat')} - ${getTag(prot, 'xMotivo') || ''}` : null,
    emitente: {
      cnpj: emitCnpj,
      nome: getTag(emit, 'xNome') || '',
      uf: getTag(enderEmit, 'UF') || '',
      municipio: getTag(enderEmit, 'xMun') || '',
      ie: getTag(emit, 'IE') || ''
    },
    destinatario: {
      cnpj: destCnpj,
      nome: getTag(dest, 'xNome') || '',
      uf: getTag(enderDest, 'UF') || '',
      municipio: getTag(enderDest, 'xMun') || ''
    },
    itens,
    totais: {
      vProd: toNum(getTag(icmsTot, 'vProd')),
      vFrete: toNum(getTag(icmsTot, 'vFrete')),
      vDesc: toNum(getTag(icmsTot, 'vDesc')),
      vICMS: toNum(getTag(icmsTot, 'vICMS')),
      vIPI: toNum(getTag(icmsTot, 'vIPI')),
      vPIS: toNum(getTag(icmsTot, 'vPIS')),
      vCOFINS: toNum(getTag(icmsTot, 'vCOFINS')),
      vTotTrib: toNum(getTag(icmsTot, 'vTotTrib')),
      vNF: toNum(getTag(icmsTot, 'vNF'))
    },
    cobranca: {
      fatura: getTag(fat, 'nFat') || null,
      vLiq: toNum(getTag(fat, 'vLiq') || getTag(icmsTot, 'vNF')),
      duplicatas
    },
    transporte: {
      transportadora: getTag(transporta, 'xNome') || null,
      volumes: parseInt(getTag(vol, 'qVol') || '0', 10),
      pesoBruto: toNum(getTag(vol, 'pesoB'))
    },
    infCpl: getTag(xml, 'infCpl') || null
  };

  const compactJsonStr = JSON.stringify(ai_json);
  const rawXmlBytes = Buffer.byteLength(xml, 'utf8');
  const aiJsonBytes = Buffer.byteLength(compactJsonStr, 'utf8');
  const rawXmlTokens = estimateTokens(xml, true);
  const aiJsonTokens = estimateTokens(compactJsonStr, false);
  const savingsPct = rawXmlTokens > 0
    ? Number((((rawXmlTokens - aiJsonTokens) / rawXmlTokens) * 100).toFixed(1))
    : 0;

  const token_savings = {
    rawXmlBytes,
    aiJsonBytes,
    rawXmlTokens,
    aiJsonTokens,
    tokensSaved: Math.max(0, rawXmlTokens - aiJsonTokens),
    savingsPct
  };

  const markdown_summary = buildMarkdownSummary(ai_json, token_savings);
  const danfe_html = renderDanfeHtml(ai_json);

  return {
    ai_json,
    token_savings,
    markdown_summary,
    danfe_html
  };
}

/**
 * Generate 3-line Executive Markdown Summary for LLM agent prompts.
 */
function buildMarkdownSummary(data, savings) {
  const firstItems = data.itens.slice(0, 3).map((i) => `${i.qtd}x ${i.descricao} (NCM ${i.ncm})`).join('; ');
  const dupSummary = data.cobranca.duplicatas.length > 0
    ? data.cobranca.duplicatas.map((d) => `${d.venc}: ${fmtBRL(d.valor)}`).join(' | ')
    : `À vista (${fmtBRL(data.totais.vNF)})`;

  return [
    `**NF-e #${data.numero} (Série ${data.serie})** — Emitente: **${data.emitente.nome}** (${formatCnpj(data.emitente.cnpj)}/${data.emitente.uf}) → Destinatário: **${data.destinatario.nome}** (${formatCnpj(data.destinatario.cnpj)}/${data.destinatario.uf})`,
    `**Valor Total: ${fmtBRL(data.totais.vNF)}** (Produtos: ${fmtBRL(data.totais.vProd)} | ICMS: ${fmtBRL(data.totais.vICMS)} | IPI: ${fmtBRL(data.totais.vIPI)} | Tributos Aprox.: ${fmtBRL(data.totais.vTotTrib)}) · **Cobrança:** ${dupSummary}`,
    `**${data.itens.length} Itens:** ${firstItems} · *Chave:* \`${data.chave}\` *(Compressão AI-JSON: -${savings.savingsPct}% tokens)*`
  ].join('\n');
}

/**
 * Generate clean, printable DANFE HTML document.
 */
function renderDanfeHtml(data) {
  const rowsHtml = data.itens.map((it) => `
    <tr>
      <td>${escapeHtml(it.codigo)}</td>
      <td>${escapeHtml(it.descricao)}</td>
      <td class="num">${escapeHtml(it.ncm)}</td>
      <td class="num">${escapeHtml(it.cfop)}</td>
      <td class="num">${escapeHtml(it.un)}</td>
      <td class="num">${it.qtd.toFixed(2)}</td>
      <td class="num">${fmtBRL(it.vUn)}</td>
      <td class="num"><strong>${fmtBRL(it.vProd)}</strong></td>
      <td class="num">${fmtBRL(it.impostos.icms)}</td>
    </tr>`).join('');

  const dupsHtml = data.cobranca.duplicatas.length
    ? data.cobranca.duplicatas.map((d) => `<span class="dup-pill">Parc. ${escapeHtml(d.n)} · Venc. ${escapeHtml(d.venc)} · <strong>${fmtBRL(d.valor)}</strong></span>`).join('')
    : '<span class="dup-pill">Pagamento à Vista / Sem Duplicatas</span>';

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8" />
<title>DANFE NF-e #${escapeHtml(data.numero)}</title>
<style>
  body { font-family: Arial, Helvetica, sans-serif; color: #111; background: #fff; margin: 0; padding: 18px; font-size: 11px; }
  .danfe { max-width: 820px; margin: 0 auto; border: 2px solid #111; padding: 12px; }
  .header { display: grid; grid-template-columns: 2fr 1fr 2fr; gap: 8px; border-bottom: 1.5px solid #111; padding-bottom: 10px; margin-bottom: 10px; }
  .box { border: 1px solid #333; padding: 6px 8px; border-radius: 2px; }
  .lbl { font-size: 9px; text-transform: uppercase; color: #555; font-weight: bold; display: block; margin-bottom: 2px; }
  .val { font-size: 12px; font-weight: bold; color: #000; }
  .title-center { text-align: center; }
  .title-center h1 { margin: 0; font-size: 18px; letter-spacing: 1px; }
  .barcode { background: repeating-linear-gradient(90deg, #000 0px, #000 2px, #fff 2px, #fff 4px, #000 4px, #000 5px, #fff 5px, #fff 8px); height: 34px; margin: 4px 0 6px; }
  .chave { font-family: monospace; font-size: 10px; font-weight: bold; letter-spacing: 0.4px; word-break: break-all; }
  .grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; margin-bottom: 8px; }
  .grid-2 { display: grid; grid-template-columns: 2fr 1fr; gap: 6px; margin-bottom: 8px; }
  table { width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 10px; }
  th, td { border: 1px solid #444; padding: 4px 6px; text-align: left; }
  th { background: #eee; font-size: 9px; text-transform: uppercase; }
  td.num, th.num { text-align: right; }
  .dup-pill { display: inline-block; border: 1px solid #555; padding: 3px 7px; margin: 2px 4px 2px 0; font-size: 10px; background: #fafafa; }
  .foot { margin-top: 10px; font-size: 9px; color: #444; display: flex; justify-content: space-between; border-top: 1px dashed #666; padding-top: 6px; }
  @media print { .no-print { display: none; } body { padding: 0; } }
</style>
</head>
<body>
  <div class="danfe">
    <div class="header">
      <div class="box">
        <span class="lbl">Emitente</span>
        <div class="val">${escapeHtml(data.emitente.nome)}</div>
        <div>CNPJ: ${escapeHtml(formatCnpj(data.emitente.cnpj))} · IE: ${escapeHtml(data.emitente.ie)}</div>
        <div>${escapeHtml(data.emitente.municipio)} - ${escapeHtml(data.emitente.uf)}</div>
      </div>
      <div class="box title-center">
        <h1>DANFE</h1>
        <div style="font-size:9px">Documento Auxiliar da Nota Fiscal Eletrônica</div>
        <div style="margin-top:6px;font-weight:bold">Nº ${escapeHtml(data.numero)}</div>
        <div>Série ${escapeHtml(data.serie)} · Mod. ${escapeHtml(data.modelo)}</div>
      </div>
      <div class="box">
        <span class="lbl">Chave de Acesso</span>
        <div class="barcode"></div>
        <div class="chave">${escapeHtml(formatChaveSpaces(data.chave))}</div>
        <div style="margin-top:4px;font-size:9px">Protocolo: <strong>${escapeHtml(data.protocolo || 'N/A')}</strong></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="box"><span class="lbl">Natureza da Operação</span><div class="val">${escapeHtml(data.natOp)}</div></div>
      <div class="box"><span class="lbl">Data / Hora Emissão</span><div class="val">${escapeHtml(data.dataEmissao)}</div></div>
    </div>

    <div class="grid-2">
      <div class="box"><span class="lbl">Destinatário / Remetente</span><div class="val">${escapeHtml(data.destinatario.nome)}</div><div>${escapeHtml(data.destinatario.municipio)} - ${escapeHtml(data.destinatario.uf)}</div></div>
      <div class="box"><span class="lbl">CNPJ / CPF Destinatário</span><div class="val">${escapeHtml(formatCnpj(data.destinatario.cnpj))}</div></div>
    </div>

    <div class="grid-4">
      <div class="box"><span class="lbl">Valor dos Produtos</span><div class="val">${fmtBRL(data.totais.vProd)}</div></div>
      <div class="box"><span class="lbl">Valor do ICMS</span><div class="val">${fmtBRL(data.totais.vICMS)}</div></div>
      <div class="box"><span class="lbl">Valor do IPI + Frete</span><div class="val">${fmtBRL(data.totais.vIPI + data.totais.vFrete)}</div></div>
      <div class="box" style="background:#f3f4f6"><span class="lbl">Valor Total da Nota</span><div class="val">${fmtBRL(data.totais.vNF)}</div></div>
    </div>

    <div class="box" style="margin-bottom:8px">
      <span class="lbl">Fatura / Duplicatas</span>
      <div>${dupsHtml}</div>
    </div>

    <table>
      <thead>
        <tr>
          <th>Código</th>
          <th>Descrição do Produto / Serviço</th>
          <th class="num">NCM</th>
          <th class="num">CFOP</th>
          <th class="num">UN</th>
          <th class="num">Qtd</th>
          <th class="num">V. Unit.</th>
          <th class="num">V. Total</th>
          <th class="num">V. ICMS</th>
        </tr>
      </thead>
      <tbody>${rowsHtml}</tbody>
    </table>

    <div class="box" style="margin-top:8px">
      <span class="lbl">Informações Complementares</span>
      <div>${escapeHtml(data.infCpl || 'Sem observações adicionais.')}</div>
    </div>

    <div class="foot">
      <span>Gerado por SEFAZ AI NF-e &amp; DFe API · Ricardo Vieira Forge Cloud</span>
      <span>${escapeHtml(data.statusSefaz || 'Autorizado o uso da NF-e')}</span>
    </div>
  </div>
</body>
</html>`;
}

module.exports = {
  parseNfeXmlToAiJson,
  buildMarkdownSummary,
  renderDanfeHtml,
  estimateTokens,
  fmtBRL
};
