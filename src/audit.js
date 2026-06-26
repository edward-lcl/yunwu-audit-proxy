'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'x-api-key',
  'api-key',
  'cookie',
  'set-cookie',
  'x-proxy-auth'
]);

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function nowIso() {
  return new Date().toISOString();
}

function safeJsonParse(text) {
  try { return JSON.parse(text); } catch { return null; }
}

function pickModelFromRequest(reqUrl, body) {
  const parsed = safeJsonParse(Buffer.isBuffer(body) ? body.toString('utf8') : String(body));
  if (!parsed || typeof parsed !== 'object') return null;
  if (typeof parsed.model === 'string') return parsed.model;
  if (parsed.body && typeof parsed.body.model === 'string') return parsed.body.model;
  if (reqUrl.includes('/responses') && typeof parsed.model === 'string') return parsed.model;
  return null;
}

function pickModelsFromJson(body) {
  const text = Buffer.isBuffer(body) ? body.toString('utf8') : String(body);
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

function redactHeaders(headers) {
  const redacted = {};
  for (const [key, value] of Object.entries(headers || {})) {
    const lk = key.toLowerCase();
    redacted[key] = SENSITIVE_HEADERS.has(lk) ? '[redacted]' : value;
  }
  return redacted;
}

function extractProviderRequestId(headers) {
  if (!headers) return null;
  return headers['request-id'] || headers['x-request-id'] || headers['anthropic-request-id'] || null;
}

function hasAnthropicLikeRequestId(headers) {
  const requestId = extractProviderRequestId(headers);
  return typeof requestId === 'string' && /^req_[A-Za-z0-9]+/.test(requestId);
}

function classifyEvidence(requestedModel, responseModels, responseHeaders) {
  return assessEvidence({ requestedModel, responseModels, responseHeaders }).label;
}

function assessEvidence({ requestedModel, responseModels = [], responseHeaders = {}, statusCode = null, routeKind = 'unknown' }) {
  const models = responseModels.filter(Boolean);
  const requestedOpus = requestedModel ? /opus/i.test(requestedModel) : false;
  const anyOpus = models.some(m => /opus/i.test(m));
  const anyNonOpus = models.some(m => !/opus/i.test(m));
  const requestId = extractProviderRequestId(responseHeaders);
  const anthropicLikeRequestId = hasAnthropicLikeRequestId(responseHeaders);
  const contentType = String(responseHeaders['content-type'] || '').toLowerCase();
  const signals = [];
  const warnings = [];
  let score = 0;

  if (requestedOpus) {
    score += 10;
    signals.push('requested model name contains opus');
  }
  if (anyOpus) {
    score += 35;
    signals.push('response metadata claims an opus model');
  }
  if (anthropicLikeRequestId) {
    score += 20;
    signals.push('response includes Anthropic-like request-id');
  } else if (requestId) {
    score += 8;
    signals.push('response includes a request identifier');
  }
  if (routeKind === 'anthropic_stream' && contentType.includes('text/event-stream')) {
    score += 20;
    signals.push('Anthropic streaming route returned SSE');
  }
  if (routeKind === 'anthropic_json' && contentType.includes('application/json')) {
    score += 10;
    signals.push('Anthropic JSON route returned JSON');
  }
  if (typeof statusCode === 'number' && statusCode >= 200 && statusCode < 300) {
    score += 5;
    signals.push('request succeeded');
  }

  if (requestedOpus && models.length === 0) {
    score -= 20;
    warnings.push('requested Opus but response exposed no model metadata');
  }
  if (requestedOpus && anyNonOpus && !anyOpus) {
    score -= 50;
    warnings.push('requested Opus but response metadata claims a non-Opus model');
  }
  if (routeKind.startsWith('anthropic') && contentType.includes('application/json') && routeKind === 'anthropic_stream') {
    score -= 20;
    warnings.push('streaming probe did not return SSE');
  }
  if (typeof statusCode === 'number' && statusCode >= 500) {
    score -= 10;
    warnings.push('upstream returned a server error');
  }

  score = Math.max(0, Math.min(100, score));

  let label;
  if (anyOpus && anthropicLikeRequestId) label = 'claimed_opus_with_anthropic_like_request_id';
  else if (anyOpus) label = 'claimed_opus_no_anthropic_like_request_id';
  else if (requestedOpus && models.length === 0) label = 'requested_opus_no_model_returned';
  else if (requestedOpus) label = 'requested_opus_but_response_claims_other_model';
  else label = 'not_opus_claim';

  return {
    label,
    score,
    requestedOpus,
    responseModels: models,
    requestId,
    signals,
    warnings
  };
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

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
}

function hashRecord(record) {
  return sha256(canonicalStringify(record));
}

function appendAudit(config, record) {
  fs.mkdirSync(config.logDir, { recursive: true });
  const statePath = path.join(config.logDir, '.audit-chain-state.json');
  let state = null;
  try { state = JSON.parse(fs.readFileSync(statePath, 'utf8')); } catch {}

  const chained = {
    ...record,
    chainVersion: 1,
    prevRecordHash: state && state.lastRecordHash ? state.lastRecordHash : null
  };
  chained.recordHash = hashRecord(chained);

  const day = new Date().toISOString().slice(0, 10);
  const file = path.join(config.logDir, `audit-${day}.jsonl`);
  fs.appendFileSync(file, `${JSON.stringify(chained)}\n`);
  fs.writeFileSync(statePath, JSON.stringify({
    lastRecordHash: chained.recordHash,
    lastRecordAt: chained.at || nowIso(),
    lastRecordId: chained.id || null
  }, null, 2));
  return chained;
}

module.exports = {
  assessEvidence,
  appendAudit,
  canonicalStringify,
  classifyEvidence,
  collectModelFields,
  extractProviderRequestId,
  hasAnthropicLikeRequestId,
  hashRecord,
  nowIso,
  parseSseFrame,
  parseSseFrames,
  pickModelFromRequest,
  pickModelsFromJson,
  redactHeaders,
  safeJsonParse,
  sha256
};
