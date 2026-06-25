#!/usr/bin/env node
'use strict';

const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
]);

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'x-api-key',
  'api-key',
  'cookie',
  'set-cookie',
  'x-proxy-auth'
]);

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
  const upstreamBaseUrl = args.upstream || process.env.UPSTREAM_BASE_URL || process.env.YUNWU_BASE_URL;
  if (!upstreamBaseUrl) {
    console.error('[fatal] Set UPSTREAM_BASE_URL or pass --upstream https://host[/prefix]');
    process.exit(1);
  }

  let upstream;
  try {
    upstream = new URL(upstreamBaseUrl);
  } catch (err) {
    console.error(`[fatal] Invalid upstream URL: ${err.message}`);
    process.exit(1);
  }
  if (!['http:', 'https:'].includes(upstream.protocol)) {
    console.error('[fatal] UPSTREAM_BASE_URL must start with http:// or https://');
    process.exit(1);
  }

  return {
    port: Number(args.port || process.env.PORT || 18808),
    upstream,
    upstreamApiKey: args.key || process.env.UPSTREAM_API_KEY || '',
    upstreamAuthHeader: (args.authHeader || process.env.UPSTREAM_AUTH_HEADER || 'authorization').toLowerCase(),
    logDir: path.resolve(args.logDir || process.env.LOG_DIR || path.join(process.cwd(), 'logs')),
    captureBody: String(args.captureBody || process.env.AUDIT_CAPTURE_BODY || '0') === '1',
    captureLimitBytes: Number(args.captureLimitBytes || process.env.AUDIT_CAPTURE_LIMIT_BYTES || 8192)
  };
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function nowIso() {
  return new Date().toISOString();
}

function safeJsonParse(text) {
  try { return JSON.parse(text); } catch { return null; }
}

function pickModelFromRequest(reqUrl, body) {
  const parsed = safeJsonParse(body.toString('utf8'));
  if (!parsed || typeof parsed !== 'object') return null;
  if (typeof parsed.model === 'string') return parsed.model;
  if (parsed.body && typeof parsed.body.model === 'string') return parsed.body.model;
  if (reqUrl.includes('/responses') && typeof parsed.model === 'string') return parsed.model;
  return null;
}

function pickModelsFromJson(body) {
  const text = body.toString('utf8');
  const parsed = safeJsonParse(text);
  const models = new Set();
  if (!parsed || typeof parsed !== 'object') return [];
  collectModelFields(parsed, models, 0);
  return Array.from(models);
}

function collectModelFields(value, models, depth) {
  if (depth > 8 || !value || typeof value !== 'object') return;
  if (typeof value.model === 'string') models.add(value.model);
  if (value.message && typeof value.message.model === 'string') models.add(value.message.model);
  if (Array.isArray(value)) {
    for (const item of value) collectModelFields(item, models, depth + 1);
  } else {
    for (const item of Object.values(value)) collectModelFields(item, models, depth + 1);
  }
}

function buildTargetUrl(base, incomingUrl) {
  const target = new URL(base.toString());
  const incoming = new URL(incomingUrl, 'http://local');
  const basePath = target.pathname.replace(/\/+$/, '');
  const incomingPath = incoming.pathname.replace(/^\/+/, '');
  target.pathname = [basePath, incomingPath].filter(Boolean).join('/');
  target.search = incoming.search;
  return target;
}

function redactHeaders(headers) {
  const redacted = {};
  for (const [key, value] of Object.entries(headers || {})) {
    const lk = key.toLowerCase();
    redacted[key] = SENSITIVE_HEADERS.has(lk) ? '[redacted]' : value;
  }
  return redacted;
}

function makeForwardHeaders(incomingHeaders, target, config, bodyLength) {
  const headers = {};
  for (const [key, value] of Object.entries(incomingHeaders)) {
    const lk = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lk)) continue;
    if (lk === 'host') continue;
    if (lk === 'content-length') continue;
    if (config.upstreamApiKey && (lk === 'authorization' || lk === 'x-api-key')) continue;
    headers[key] = value;
  }

  headers.host = target.host;
  headers['content-length'] = bodyLength;
  headers['accept-encoding'] = 'identity';

  if (config.upstreamApiKey) {
    if (config.upstreamAuthHeader === 'x-api-key') {
      headers['x-api-key'] = config.upstreamApiKey;
    } else if (config.upstreamAuthHeader === 'api-key') {
      headers['api-key'] = config.upstreamApiKey;
    } else {
      headers.authorization = config.upstreamApiKey.toLowerCase().startsWith('bearer ')
        ? config.upstreamApiKey
        : `Bearer ${config.upstreamApiKey}`;
    }
  }

  return headers;
}

function makeResponseHeaders(upstreamHeaders) {
  const headers = { ...upstreamHeaders };
  for (const key of Object.keys(headers)) {
    if (HOP_BY_HOP_HEADERS.has(key.toLowerCase())) delete headers[key];
  }
  delete headers['content-length'];
  delete headers['content-encoding'];
  return headers;
}

function isSse(headers) {
  return String(headers['content-type'] || '').toLowerCase().includes('text/event-stream');
}

function extractAnthropicRequestId(headers) {
  return headers['request-id'] || headers['x-request-id'] || headers['anthropic-request-id'] || null;
}

function classifyEvidence(requestedModel, responseModels, responseHeaders) {
  const models = responseModels.filter(Boolean);
  const anyOpus = models.some(m => /opus/i.test(m));
  const requestedOpus = requestedModel ? /opus/i.test(requestedModel) : false;
  const requestId = extractAnthropicRequestId(responseHeaders);
  const hasAnthropicLikeRequestId = typeof requestId === 'string' && /^req_[A-Za-z0-9]+/.test(requestId);

  if (anyOpus && hasAnthropicLikeRequestId) return 'claimed_opus_with_anthropic_like_request_id';
  if (anyOpus) return 'claimed_opus_no_anthropic_like_request_id';
  if (requestedOpus && models.length === 0) return 'requested_opus_no_model_returned';
  if (requestedOpus) return 'requested_opus_but_response_claims_other_model';
  return 'not_opus_claim';
}

function appendAudit(config, record) {
  fs.mkdirSync(config.logDir, { recursive: true });
  const day = new Date().toISOString().slice(0, 10);
  const file = path.join(config.logDir, `audit-${day}.jsonl`);
  fs.appendFileSync(file, `${JSON.stringify(record)}\n`);
}

function makeCapture(config, buf) {
  if (!config.captureBody) return undefined;
  const text = buf.toString('utf8');
  if (Buffer.byteLength(text) <= config.captureLimitBytes) return text;
  return text.slice(0, config.captureLimitBytes) + `\n...[truncated at ${config.captureLimitBytes} bytes]`;
}

function parseSseFrames(state, chunk, onJson) {
  state.buffer += chunk;
  let idx;
  while ((idx = state.buffer.indexOf('\n\n')) >= 0) {
    const frame = state.buffer.slice(0, idx);
    state.buffer = state.buffer.slice(idx + 2);
    parseSseFrame(frame, onJson);
  }
}

function parseSseFrame(frame, onJson) {
  const dataLines = [];
  for (const rawLine of frame.split(/\r?\n/)) {
    if (!rawLine.startsWith('data:')) continue;
    const data = rawLine.slice(5).trimStart();
    if (data === '[DONE]') continue;
    dataLines.push(data);
  }
  if (!dataLines.length) return;
  const parsed = safeJsonParse(dataLines.join('\n'));
  if (parsed) onJson(parsed);
}

function startServer(config) {
  let requestSeq = 0;
  const server = http.createServer((req, res) => {
    if (req.url === '/health' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        proxy: 'yunwu-audit-proxy',
        upstream: config.upstream.toString(),
        logDir: config.logDir,
        captureBody: config.captureBody
      }));
      return;
    }

    const requestId = `${Date.now().toString(36)}-${(++requestSeq).toString(36)}`;
    const startedAt = Date.now();
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => forwardRequest(config, req, res, requestId, Buffer.concat(chunks), startedAt));
    req.on('error', err => {
      console.error(`[${requestId}] incoming error: ${err.message}`);
      if (!res.headersSent) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { message: err.message } }));
      }
    });
  });

  server.listen(config.port, '127.0.0.1', () => {
    console.log('');
    console.log('yunwu-audit-proxy');
    console.log('------------------');
    console.log(`listen:   http://127.0.0.1:${config.port}`);
    console.log(`upstream: ${config.upstream.toString()}`);
    console.log(`logs:     ${config.logDir}`);
    console.log('');
  });
}

function forwardRequest(config, req, res, requestId, requestBody, startedAt) {
  const target = buildTargetUrl(config.upstream, req.url);
  const requestedModel = pickModelFromRequest(req.url, requestBody);
  const forwardHeaders = makeForwardHeaders(req.headers, target, config, requestBody.length);
  const client = target.protocol === 'https:' ? https : http;

  const audit = {
    at: nowIso(),
    id: requestId,
    method: req.method,
    path: req.url,
    upstream: `${target.origin}${target.pathname}`,
    requestedModel,
    requestBytes: requestBody.length,
    requestSha256: sha256(requestBody),
    requestHeaders: redactHeaders(req.headers)
  };
  const requestCapture = makeCapture(config, requestBody);
  if (requestCapture !== undefined) audit.requestBodyPreview = requestCapture;

  const upstreamReq = client.request({
    protocol: target.protocol,
    hostname: target.hostname,
    port: target.port || undefined,
    path: `${target.pathname}${target.search}`,
    method: req.method,
    headers: forwardHeaders,
    timeout: 10 * 60 * 1000
  }, upstreamRes => {
    audit.statusCode = upstreamRes.statusCode;
    audit.responseHeaders = redactHeaders(upstreamRes.headers);
    audit.upstreamRequestId = extractAnthropicRequestId(upstreamRes.headers);

    const responseHeaders = makeResponseHeaders(upstreamRes.headers);

    if (isSse(upstreamRes.headers)) {
      handleSse(config, res, upstreamRes, responseHeaders, audit, startedAt);
    } else {
      handleBuffered(config, res, upstreamRes, responseHeaders, audit, startedAt);
    }
  });

  upstreamReq.on('timeout', () => upstreamReq.destroy(new Error('upstream timeout')));
  upstreamReq.on('error', err => {
    audit.error = err.message;
    audit.latencyMs = Date.now() - startedAt;
    appendAudit(config, audit);
    console.error(`[${requestId}] ${req.method} ${req.url} -> ERROR ${err.message}`);
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ type: 'error', error: { message: err.message } }));
    }
  });

  upstreamReq.write(requestBody);
  upstreamReq.end();
}

function finishAudit(config, audit, startedAt) {
  audit.latencyMs = Date.now() - startedAt;
  audit.evidence = classifyEvidence(audit.requestedModel, audit.responseModels || [], audit.responseHeaders || {});
  appendAudit(config, audit);

  const returned = audit.responseModels && audit.responseModels.length
    ? audit.responseModels.join(',')
    : '-';
  console.log(`[${audit.id}] ${audit.method} ${audit.path} ${audit.statusCode} ` +
    `requested=${audit.requestedModel || '-'} returned=${returned} evidence=${audit.evidence} ${audit.latencyMs}ms`);
}

function handleBuffered(config, res, upstreamRes, responseHeaders, audit, startedAt) {
  const chunks = [];
  upstreamRes.on('data', c => chunks.push(c));
  upstreamRes.on('end', () => {
    const body = Buffer.concat(chunks);
    audit.responseBytes = body.length;
    audit.responseSha256 = sha256(body);
    audit.responseModels = pickModelsFromJson(body);
    const responseCapture = makeCapture(config, body);
    if (responseCapture !== undefined) audit.responseBodyPreview = responseCapture;

    responseHeaders['content-length'] = body.length;
    res.writeHead(upstreamRes.statusCode, responseHeaders);
    res.end(body);
    finishAudit(config, audit, startedAt);
  });
}

function handleSse(config, res, upstreamRes, responseHeaders, audit, startedAt) {
  const hash = crypto.createHash('sha256');
  const sseState = { buffer: '' };
  const models = new Set();
  let bytes = 0;
  let preview = '';

  res.writeHead(upstreamRes.statusCode, responseHeaders);

  upstreamRes.on('data', chunk => {
    bytes += chunk.length;
    hash.update(chunk);
    if (config.captureBody && preview.length < config.captureLimitBytes) {
      preview += chunk.toString('utf8').slice(0, config.captureLimitBytes - preview.length);
    }
    parseSseFrames(sseState, chunk.toString('utf8'), parsed => collectModelFields(parsed, models, 0));
    res.write(chunk);
  });

  upstreamRes.on('end', () => {
    if (sseState.buffer.trim()) {
      parseSseFrame(sseState.buffer, parsed => collectModelFields(parsed, models, 0));
    }
    audit.responseBytes = bytes;
    audit.responseSha256 = hash.digest('hex');
    audit.responseModels = Array.from(models);
    if (config.captureBody) audit.responseBodyPreview = preview;
    res.end();
    finishAudit(config, audit, startedAt);
  });
}

if (require.main === module) {
  startServer(loadConfig());
}

module.exports = {
  buildTargetUrl,
  classifyEvidence,
  collectModelFields,
  pickModelFromRequest,
  pickModelsFromJson,
  parseSseFrame
};
