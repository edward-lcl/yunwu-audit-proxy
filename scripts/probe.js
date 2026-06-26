#!/usr/bin/env node
'use strict';

const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');
const {
  assessEvidence,
  collectModelFields,
  parseSseFrame,
  parseSseFrames,
  pickModelsFromJson,
  safeJsonParse,
  sha256
} = require('../src/audit');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith('--')) {
      args[key] = true;
    } else {
      args[key] = next;
      i++;
    }
  }
  return args;
}

function loadConfig() {
  const args = parseArgs(process.argv.slice(2));
  return {
    baseUrl: args.baseUrl || args.base || process.env.PROBE_BASE_URL || 'http://127.0.0.1:18808',
    model: args.model || process.env.PROBE_MODEL || 'claude-opus-4-8',
    apiKey: args.apiKey || process.env.PROBE_API_KEY || '',
    authHeader: (args.authHeader || process.env.PROBE_AUTH_HEADER || 'authorization').toLowerCase(),
    outDir: path.resolve(args.outDir || process.env.PROBE_OUT_DIR || path.join(process.cwd(), 'reports')),
    timeoutMs: Number(args.timeoutMs || process.env.PROBE_TIMEOUT_MS || 120000),
    includeInvalidModel: args.invalidModel !== '0' && process.env.PROBE_INVALID_MODEL !== '0'
  };
}

function buildUrl(baseUrl, route) {
  const base = new URL(baseUrl);
  const basePath = base.pathname.replace(/\/+$/, '');
  const routePath = route.replace(/^\/+/, '');
  base.pathname = [basePath, routePath].filter(Boolean).join('/');
  return base;
}

function makeAuthHeaders(config) {
  if (!config.apiKey) return {};
  if (config.authHeader === 'x-api-key') return { 'x-api-key': config.apiKey };
  if (config.authHeader === 'api-key') return { 'api-key': config.apiKey };
  return {
    authorization: config.apiKey.toLowerCase().startsWith('bearer ')
      ? config.apiKey
      : `Bearer ${config.apiKey}`
  };
}

function requestJson(config, probe) {
  return new Promise(resolve => {
    const target = buildUrl(config.baseUrl, probe.route);
    const body = Buffer.from(JSON.stringify(probe.body), 'utf8');
    const client = target.protocol === 'https:' ? https : http;
    const headers = {
      'content-type': 'application/json',
      'content-length': body.length,
      ...makeAuthHeaders(config)
    };
    if (probe.routeKind.startsWith('anthropic')) {
      headers['anthropic-version'] = '2023-06-01';
    }

    const startedAt = Date.now();
    const req = client.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || undefined,
      path: `${target.pathname}${target.search}`,
      method: 'POST',
      headers,
      timeout: config.timeoutMs
    }, res => {
      const chunks = [];
      const sseState = { buffer: '' };
      const sseModels = new Set();
      res.on('data', chunk => {
        chunks.push(chunk);
        if (isSse(res.headers)) {
          parseSseFrames(sseState, chunk.toString('utf8'), parsed => collectModelFields(parsed, sseModels, 0));
        }
      });
      res.on('end', () => {
        if (sseState.buffer.trim()) {
          parseSseFrame(sseState.buffer, parsed => collectModelFields(parsed, sseModels, 0));
        }
        const rawBody = Buffer.concat(chunks);
        const responseModels = isSse(res.headers)
          ? Array.from(sseModels)
          : pickModelsFromJson(rawBody);
        const assessment = assessEvidence({
          requestedModel: probe.body.model,
          responseModels,
          responseHeaders: res.headers,
          statusCode: res.statusCode,
          routeKind: probe.routeKind
        });

        resolve({
          name: probe.name,
          title: probe.title,
          route: probe.route,
          routeKind: probe.routeKind,
          requestedModel: probe.body.model,
          statusCode: res.statusCode,
          latencyMs: Date.now() - startedAt,
          responseHeaders: redactForReport(res.headers),
          responseModels,
          bodySha256: sha256(rawBody),
          bodyBytes: rawBody.length,
          parsedJson: isSse(res.headers) ? null : safeJsonParse(rawBody.toString('utf8')),
          bodyPreview: rawBody.toString('utf8').slice(0, 1000),
          assessment
        });
      });
    });

    req.on('timeout', () => req.destroy(new Error('request timeout')));
    req.on('error', err => {
      resolve({
        name: probe.name,
        title: probe.title,
        route: probe.route,
        routeKind: probe.routeKind,
        requestedModel: probe.body.model,
        statusCode: null,
        latencyMs: Date.now() - startedAt,
        error: err.message,
        responseHeaders: {},
        responseModels: [],
        bodySha256: null,
        bodyBytes: 0,
        bodyPreview: '',
        assessment: assessEvidence({
          requestedModel: probe.body.model,
          responseModels: [],
          responseHeaders: {},
          statusCode: null,
          routeKind: probe.routeKind
        })
      });
    });

    req.write(body);
    req.end();
  });
}

function isSse(headers) {
  return String(headers['content-type'] || '').toLowerCase().includes('text/event-stream');
}

function redactForReport(headers) {
  const out = {};
  for (const [key, value] of Object.entries(headers || {})) {
    if (['authorization', 'x-api-key', 'api-key', 'cookie', 'set-cookie'].includes(key.toLowerCase())) {
      out[key] = '[redacted]';
    } else {
      out[key] = value;
    }
  }
  return out;
}

function makeProbes(config) {
  const model = config.model;
  const probes = [
    {
      name: 'anthropic_json',
      title: 'Anthropic Messages JSON',
      route: '/v1/messages',
      routeKind: 'anthropic_json',
      body: {
        model,
        max_tokens: 24,
        messages: [{ role: 'user', content: 'Reply exactly: OK' }]
      }
    },
    {
      name: 'anthropic_stream',
      title: 'Anthropic Messages Streaming',
      route: '/v1/messages',
      routeKind: 'anthropic_stream',
      body: {
        model,
        max_tokens: 24,
        stream: true,
        messages: [{ role: 'user', content: 'Reply exactly: OK' }]
      }
    },
    {
      name: 'openai_chat',
      title: 'OpenAI-Compatible Chat JSON',
      route: '/v1/chat/completions',
      routeKind: 'openai_chat',
      body: {
        model,
        max_tokens: 24,
        messages: [{ role: 'user', content: 'Reply exactly: OK' }]
      }
    },
    {
      name: 'openai_chat_stream',
      title: 'OpenAI-Compatible Chat Streaming',
      route: '/v1/chat/completions',
      routeKind: 'openai_stream',
      body: {
        model,
        max_tokens: 24,
        stream: true,
        messages: [{ role: 'user', content: 'Reply exactly: OK' }]
      }
    }
  ];

  if (config.includeInvalidModel) {
    probes.push({
      name: 'invalid_model',
      title: 'Invalid Model Error Shape',
      route: '/v1/messages',
      routeKind: 'invalid_model',
      body: {
        model: `not-a-real-model-yunwu-audit-${Date.now()}`,
        max_tokens: 8,
        messages: [{ role: 'user', content: 'This should fail if the upstream validates model ids.' }]
      }
    });
  }

  return probes;
}

function summarize(config, results) {
  const opusResults = results.filter(r => /opus/i.test(r.requestedModel || '') && r.name !== 'invalid_model');
  const averageScore = opusResults.length
    ? Math.round(opusResults.reduce((sum, r) => sum + r.assessment.score, 0) / opusResults.length)
    : 0;
  const claimedOpus = opusResults.filter(r => r.responseModels.some(m => /opus/i.test(m))).length;
  const anthropicLikeIds = opusResults.filter(r => /^req_[A-Za-z0-9]+/.test(String(
    r.responseHeaders['request-id'] || r.responseHeaders['x-request-id'] || ''
  ))).length;
  const hardMismatch = opusResults.some(r => r.assessment.label === 'requested_opus_but_response_claims_other_model');

  let verdict;
  if (hardMismatch) verdict = 'mismatch';
  else if (averageScore >= 75 && claimedOpus >= 2) verdict = 'strong_metadata_claim';
  else if (averageScore >= 50 && claimedOpus >= 1) verdict = 'moderate_metadata_claim';
  else verdict = 'weak_or_missing_metadata';

  return {
    at: new Date().toISOString(),
    baseUrl: config.baseUrl,
    model: config.model,
    verdict,
    averageScore,
    probesRun: results.length,
    claimedOpusResponses: claimedOpus,
    anthropicLikeRequestIds: anthropicLikeIds,
    caveat: 'A reseller can spoof all visible metadata. This report audits claims; it does not prove the upstream model cryptographically.'
  };
}

function writeReport(config, report) {
  fs.mkdirSync(config.outDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const jsonPath = path.join(config.outDir, `probe-${stamp}.json`);
  const htmlPath = path.join(config.outDir, `probe-${stamp}.html`);
  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2));
  fs.writeFileSync(htmlPath, renderHtml(report));
  return { jsonPath, htmlPath };
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderHtml(report) {
  const rows = report.results.map(r => {
    const models = r.responseModels.length ? r.responseModels.join(', ') : '-';
    const warnings = r.assessment.warnings.length ? r.assessment.warnings.join('; ') : '-';
    const signals = r.assessment.signals.length ? r.assessment.signals.join('; ') : '-';
    return `<tr>
      <td>${escapeHtml(r.title)}</td>
      <td>${escapeHtml(r.statusCode ?? 'ERR')}</td>
      <td>${escapeHtml(r.requestedModel)}</td>
      <td>${escapeHtml(models)}</td>
      <td>${escapeHtml(r.assessment.score)}</td>
      <td>${escapeHtml(r.assessment.label)}</td>
      <td>${escapeHtml(signals)}</td>
      <td>${escapeHtml(warnings)}</td>
    </tr>`;
  }).join('\n');

  const details = report.results.map(r => `<section>
    <h2>${escapeHtml(r.title)}</h2>
    <pre>${escapeHtml(JSON.stringify({
      route: r.route,
      statusCode: r.statusCode,
      latencyMs: r.latencyMs,
      responseHeaders: r.responseHeaders,
      responseModels: r.responseModels,
      bodySha256: r.bodySha256,
      bodyPreview: r.bodyPreview
    }, null, 2))}</pre>
  </section>`).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Yunwu Audit Proxy Probe Report</title>
  <style>
    :root { color-scheme: light dark; }
    body { font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 32px; line-height: 1.45; }
    table { border-collapse: collapse; width: 100%; margin: 24px 0; }
    th, td { border: 1px solid #9995; padding: 8px; text-align: left; vertical-align: top; }
    th { background: #7772; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    pre { overflow: auto; padding: 12px; border: 1px solid #9995; border-radius: 6px; }
    .verdict { font-size: 20px; font-weight: 700; }
    .caveat { max-width: 900px; }
  </style>
</head>
<body>
  <h1>Yunwu Audit Proxy Probe Report</h1>
  <p class="verdict">Verdict: ${escapeHtml(report.summary.verdict)} (${escapeHtml(report.summary.averageScore)}/100)</p>
  <p>Base URL: <code>${escapeHtml(report.summary.baseUrl)}</code></p>
  <p>Requested model: <code>${escapeHtml(report.summary.model)}</code></p>
  <p>Generated: ${escapeHtml(report.summary.at)}</p>
  <p class="caveat"><strong>Caveat:</strong> ${escapeHtml(report.summary.caveat)}</p>
  <table>
    <thead>
      <tr>
        <th>Probe</th><th>Status</th><th>Requested</th><th>Returned Models</th>
        <th>Score</th><th>Evidence</th><th>Signals</th><th>Warnings</th>
      </tr>
    </thead>
    <tbody>${rows}</tbody>
  </table>
  ${details}
</body>
</html>
`;
}

(async () => {
  const config = loadConfig();
  const probes = makeProbes(config);
  const results = [];

  console.log(`Probe target: ${config.baseUrl}`);
  console.log(`Requested model: ${config.model}`);

  for (const probe of probes) {
    process.stdout.write(`- ${probe.title} ... `);
    const result = await requestJson(config, probe);
    results.push(result);
    console.log(`${result.statusCode ?? 'ERR'} score=${result.assessment.score} evidence=${result.assessment.label}`);
  }

  const report = {
    summary: summarize(config, results),
    results
  };
  const paths = writeReport(config, report);
  console.log('');
  console.log(`Verdict: ${report.summary.verdict} (${report.summary.averageScore}/100)`);
  console.log(`JSON: ${paths.jsonPath}`);
  console.log(`HTML: ${paths.htmlPath}`);
})().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
