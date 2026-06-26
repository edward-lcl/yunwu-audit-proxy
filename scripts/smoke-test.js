#!/usr/bin/env node
'use strict';

const http = require('node:http');
const { spawn } = require('node:child_process');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const upstreamPort = 18991;
const proxyPort = 18992;
const logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yunwu-audit-proxy-'));
const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yunwu-audit-report-'));

function readJson(req) {
  return new Promise(resolve => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
  });
}

const upstream = http.createServer(async (req, res) => {
  if (req.url === '/v1/messages') {
    const body = await readJson(req);
    if (String(body.model).startsWith('not-a-real-model-yunwu-audit-')) {
      res.writeHead(400, {
        'content-type': 'application/json',
        'request-id': 'req_invalidsmoke123'
      });
      res.end(JSON.stringify({
        type: 'error',
        error: {
          type: 'invalid_request_error',
          message: `Unknown model: ${body.model}`
        },
        request_id: 'req_invalidsmoke123'
      }));
      return;
    }
    if (body.stream) {
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'request-id': 'req_streamsmoke123'
      });
      res.write('event: message_start\n');
      res.write(`data: {"type":"message_start","message":{"id":"msg_stream","type":"message","role":"assistant","content":[],"model":${JSON.stringify(body.model)},"usage":{"input_tokens":1,"output_tokens":1}}}\n\n`);
      res.write('event: content_block_delta\n');
      res.write('data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"OK"}}\n\n');
      res.write('event: message_stop\n');
      res.write('data: {"type":"message_stop"}\n\n');
      res.end();
      return;
    }
    res.writeHead(200, {
      'content-type': 'application/json',
      'request-id': 'req_smoketest123'
    });
    res.end(JSON.stringify({
      id: 'msg_smoke',
      type: 'message',
      role: 'assistant',
      model: body.model,
      content: [{ type: 'text', text: 'OK' }],
      usage: { input_tokens: 1, output_tokens: 1 }
    }));
    return;
  }

  if (req.url === '/v1/chat/completions') {
    const body = await readJson(req);
    if (body.stream) {
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'x-request-id': 'req_openaistrsmoke123'
      });
      res.write(`data: {"id":"chatcmpl_stream","object":"chat.completion.chunk","model":${JSON.stringify(body.model)},"choices":[]}\n\n`);
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }
    res.writeHead(200, {
      'content-type': 'application/json',
      'x-request-id': 'req_openaismoke123'
    });
    res.end(JSON.stringify({
      id: 'chatcmpl_smoke',
      object: 'chat.completion',
      model: body.model,
      choices: [{ index: 0, message: { role: 'assistant', content: 'OK' }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 }
    }));
    return;
  }

  res.writeHead(404);
  res.end('not found');
});

function post(port, route, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: route,
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(data)
      }
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({
        statusCode: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8')
      }));
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

function runNode(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, {
      cwd: path.join(__dirname, '..'),
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk.toString('utf8'); });
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
    child.on('exit', code => {
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(`node ${args.join(' ')} exited ${code}\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`));
    });
  });
}

function waitForProxy(child) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('proxy did not start')), 5000);
    child.stdout.on('data', chunk => {
      const text = chunk.toString('utf8');
      if (text.includes('yunwu-audit-proxy')) {
        clearTimeout(timer);
        setTimeout(resolve, 100);
      }
    });
    child.stderr.on('data', chunk => process.stderr.write(chunk));
  });
}

(async () => {
  await new Promise(resolve => upstream.listen(upstreamPort, '127.0.0.1', resolve));

  const proxy = spawn(process.execPath, ['src/server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env,
      PORT: String(proxyPort),
      UPSTREAM_BASE_URL: `http://127.0.0.1:${upstreamPort}`,
      LOG_DIR: logDir
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  try {
    await waitForProxy(proxy);

    const jsonResp = await post(proxyPort, '/v1/messages', {
      model: 'claude-opus-4-8',
      max_tokens: 16,
      messages: [{ role: 'user', content: 'Reply OK' }]
    });
    assert.equal(jsonResp.statusCode, 200);
    assert.match(jsonResp.body, /claude-opus-4-8/);

    const streamResp = await post(proxyPort, '/v1/messages', {
      model: 'claude-opus-4-8',
      max_tokens: 16,
      stream: true,
      messages: [{ role: 'user', content: 'Reply OK' }]
    });
    assert.equal(streamResp.statusCode, 200);
    assert.match(streamResp.body, /message_start/);

    await runNode(['scripts/probe.js'], {
      PROBE_BASE_URL: `http://127.0.0.1:${proxyPort}`,
      PROBE_OUT_DIR: reportDir,
      PROBE_MODEL: 'claude-opus-4-8'
    });

    const files = fs.readdirSync(logDir).filter(f => f.endsWith('.jsonl'));
    assert.equal(files.length, 1);
    const records = fs.readFileSync(path.join(logDir, files[0]), 'utf8').trim().split('\n').map(JSON.parse);
    assert.equal(records.length, 7);
    assert.equal(records[0].requestedModel, 'claude-opus-4-8');
    assert.deepEqual(records[0].responseModels, ['claude-opus-4-8']);
    assert.equal(records[0].evidence, 'claimed_opus_with_anthropic_like_request_id');
    assert.equal(records[0].prevRecordHash, null);
    assert.ok(records[0].recordHash);
    assert.equal(records[1].prevRecordHash, records[0].recordHash);
    assert.ok(records[0].evidenceScore > 0);
    assert.deepEqual(records[1].responseModels, ['claude-opus-4-8']);

    const reportFiles = fs.readdirSync(reportDir).sort();
    assert.ok(reportFiles.some(f => f.endsWith('.json')));
    assert.ok(reportFiles.some(f => f.endsWith('.html')));
    const reportJson = JSON.parse(fs.readFileSync(path.join(reportDir, reportFiles.find(f => f.endsWith('.json'))), 'utf8'));
    assert.equal(reportJson.summary.verdict, 'strong_metadata_claim');
    assert.equal(reportJson.results.length, 5);

    console.log(`smoke ok; logs at ${logDir}; reports at ${reportDir}`);
  } finally {
    proxy.kill();
    upstream.close();
  }
})().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
