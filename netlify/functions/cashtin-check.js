'use strict';

const { createHash, timingSafeEqual } = require('node:crypto');
const { BlockList, isIP } = require('node:net');
const dns = require('node:dns');
const https = require('node:https');

const SECRET_HASH = process.env.CASHTIN_UPSTREAM_K_HASH ??
  'f22b24cdf30c5d236cbd1e7efa12fdbfd9780d2155d227bdad8dc62001f9c062';
const sha256hex = value => createHash('sha256').update(value).digest('hex');
const LIMIT = 512 * 1024;
const headers = {
  'User-Agent': 'vertinlabs/1.0 (Bounty Payout Terms Scan)',
  Accept: 'text/html, text/plain, application/json'
};

function authorized(input, path) {
  const present = new Set(Object.entries(input || {})
    .filter(([, v]) => typeof v === 'string' && v.trim())
    .map(([name]) => name.toLowerCase()));
  if (!present.has('x-cashtin-payer') || !present.has('x-cashtin-receipt') ||
      !/^[a-f0-9]{64}$/i.test(SECRET_HASH)) return false;

  const pathKey = typeof path === 'string' && path.match(/\/cashtin-check\/([^/]+)$/)?.[1];
  if (!pathKey) return false;
  return timingSafeEqual(Buffer.from(sha256hex(pathKey), 'hex'), Buffer.from(SECRET_HASH, 'hex'));
}

const reserved = new BlockList();
for (const cidr of [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
  '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
  '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
  '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20'
]) {
  const [ip, bits] = cidr.split('/');
  reserved.addSubnet(ip, Number(bits), isIP(ip) === 4 ? 'ipv4' : 'ipv6');
}

function publicIP(ip) {
  if (isIP(ip) === 4) return !reserved.check(ip);
  // Only IPv6 global unicast (2000::/3), excluding special-purpose subnets.
  return isIP(ip) === 6 && /^[23][a-f\d]{3}:/i.test(ip) && !reserved.check(ip, 'ipv6');
}

function isPublicHttpsUrl(value) {
  try {
    if (typeof value !== 'string' || !/^https:\/\/[^/\\?#\s]/i.test(value)) return false;
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || url.port ||
        /^https:\/\/[^/\\?#]*@/i.test(value)) return false;
    const host = url.hostname.replace(/\.+$/, '').replace(/^\[|\]$/g, '');
    if (isIP(host)) return publicIP(host);
    return !!host && !/(^|\.)(localhost|local|internal)$/i.test(host);
  } catch {
    return false;
  }
}

class BlockedDestination extends Error {}

// Validate the actual connection addresses, without a second DNS lookup.
function publicLookup(host, options, callback) {
  dns.lookup(host, { ...options, all: true }, (err, records) => {
    if (err) return callback(err);
    if (!records.length) return callback(new Error('No DNS answers'));
    if (!records.every(r => publicIP(r.address))) {
      return callback(new BlockedDestination('Blocked address'));
    }
    if (options.all) return callback(null, records);
    callback(null, records[0].address, records[0].family);
  });
}

// GET-only fetch dispatcher. Check every redirect before connecting. Keep the
// original hostname for TLS and send only our own headers, even across origins.
const dispatcher = {
  dispatch({ origin, path }, handler) {
    if (!isPublicHttpsUrl(String(origin))) throw new BlockedDestination('Blocked redirect');
    // Node versions bundle different generations of Undici's dispatch callbacks.
    const modern = !!handler.onRequestStart;
    const controller = { abort: reason => req.destroy(reason) };
    let finished = false;
    function finish(error) {
      if (finished) return;
      finished = true;
      if (error) return modern ? handler.onResponseError(controller, error) : handler.onError(error);
      if (modern) handler.onResponseEnd(controller, {});
      else handler.onComplete([]);
    }
    const req = https.get(origin, { path, headers, lookup: publicLookup, agent: false }, res => {
      res.on('error', finish);
      controller.rawHeaders = res.rawHeaders.map(h => Buffer.from(h, 'latin1'));
      controller.resume = () => res.resume();
      controller.pause = () => res.pause();
      if (modern) handler.onResponseStart(controller, res.statusCode, res.headers, res.statusMessage);
      else handler.onHeaders(res.statusCode, controller.rawHeaders, controller.resume, res.statusMessage);
      if (res.statusCode >= 300) {
        finish();
        return res.destroy();
      }
      res.on('data', chunk => {
        if (modern) handler.onResponseData(controller, chunk);
        else if (handler.onData(chunk) === false) res.pause();
      });
      res.on('end', finish);
    });
    req.on('error', finish);
    if (modern) handler.onRequestStart(controller);
    else handler.onConnect(controller.abort);
    return true;
  }
};

async function fetchPage(target) {
  if (!target) return { status: 'missing_url' };
  if (!isPublicHttpsUrl(target)) return { status: 'invalid_url' };
  const signal = AbortSignal.timeout(8000);
  let response, reader;
  try {
    response = await fetch(target, { headers, credentials: 'omit', redirect: 'follow', signal, dispatcher });
    if (!isPublicHttpsUrl(response.url || target)) return { status: 'blocked_redirect' };
    const http_status = response.status;
    if (!response.ok) return { status: 'http_error', http_status };
    if (!response.body) return { status: 'empty', http_status };
    const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
    if (!['text/html', 'text/plain', 'application/json'].includes(type)) {
      return { status: 'unsupported_type', http_status };
    }
    reader = response.body.getReader();
    const bytes = Buffer.alloc(LIMIT);
    let size = 0;
    while (size < LIMIT) {
      const { value, done } = await reader.read();
      if (done) break;
      const part = value.subarray(0, LIMIT - size);
      bytes.set(part, size);
      size += part.length;
    }
    const text = bytes.toString('utf8', 0, size);
    return { status: text.trim() ? 'ok' : 'empty', http_status, limit_reached: size === LIMIT, text };
  } catch (error) {
    // Node fetch wraps dispatcher and connection errors in a TypeError.
    if (error instanceof BlockedDestination || error?.cause instanceof BlockedDestination) {
      return { status: 'blocked_url' };
    }
    const timeout = signal.aborted || error?.name === 'TimeoutError' || error?.name === 'AbortError';
    return { status: timeout ? 'timeout' : 'fetch_error' };
  } finally {
    // Don't let a slow sender delay the paid response during cleanup.
    (reader || response?.body)?.cancel?.()?.catch(() => {});
  }
}

const rules = {
  funding: [/\b(?:escrow\w*|(?:un|pre[- ]?)?funded|(?:funds?|deposit(?:ed)?) (?:(?:is|are|has been) )?(?:held|locked|secured))\b/i,
    'Funding language may include denials or conditions. Verify the escrow balance independently.'],
  prize: [/(?:[$€£¥₹]\s?\d|\b(?:USD[CT]?|EUR|CNY|RMB|GBP)\s?\d|\b\d[\d,.]{0,22}\s?(?:USD[CT]?|EUR|CNY|RMB|GBP|dollars?|元)|\b(?:prize|bounty|reward)(?:[ _]amount)?["': =]{1,8}\d)/i,
    'An amount may be a fee or total pool. Confirm the net award per winner.'],
  deadline: [/\b(?:deadlines?|due(?: date| by)?|ends?|expires?|closing date|cutoff|submit by|closes?)\b/i,
    'Confirm the cutoff, time zone and whether submissions are still open.'],
  kyc: [/\b(?:kyc|know your customer|identity (?:check|verification)|verify your identity)\b/i,
    'Check identity requirements and region eligibility before submitting.'],
  real_name: [/\breal[- ]?name\b|\blegal name\b/i,
    'Check whether a verified legal name must match the payout account.'],
  card: [/\b(?:cards?|creditcard|debitcard)\b/i,
    'Check whether a payment card is required or charged.'],
  deposit: [/\bdeposit\b(?! (?:(?:is|has been) )?(?:held|locked|secured)\b)/i,
    'Check who pays any deposit. Avoid sending money to unlock a payout.'],
  payout_rail: [/(?<![a-z])(?:USDC|USDT|PayPal|AliPay|WeChat(?: Pay)?)\b/i,
    'Confirm supported payout method, network, fees and withdrawal limits.'],
  acceptance: [/\b(?:accept(?:ance|ed|s)?|judg(?:e[ds]?|ing|e?ment)|review(?:ers?|ed)?|approval|criteria|winner selection)\b/i,
    'Confirm who decides, the scoring criteria, review period and dispute process.']
};

function plainText(source) {
  const entities = { nbsp: ' ', amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', dollar: '$' };
  return source.replace(/<!--[\s\S]*?(?:-->|$)|<(script|style|template)\b[\s\S]*?(?:<\/\1\s*>|$)/gi, ' ')
    .replace(/&(#x[\da-f]{1,6}|#\d{1,7}|[a-z]{2,8});/gi, (all, code) => {
      code = code.toLowerCase();
      if (!code.startsWith('#')) return Object.hasOwn(entities, code) ? entities[code] : all;
      const n = Number(code.slice(1).replace(/^x/, '0x'));
      return n <= 0x10ffff ? String.fromCodePoint(n) : ' ';
    })
    .replace(/<[^<>]*>/g, ' ').replace(/\s+/g, ' ').trim();
}

function extractSignals(source) {
  const text = plainText(source);
  const searchable = text.replace(/_/g, ' '); // Match JSON field names without changing quotes.
  const signals = {};
  for (const [name, [pattern, meaning]] of Object.entries(rules)) {
    const snippets = [];
    let end = 0;
    for (const match of searchable.matchAll(new RegExp(pattern, 'gi'))) {
      if (match.index < end) continue;
      const start = Math.max(0, Math.min(match.index - 60, text.length - 160));
      end = start + 160;
      const snippet = text.slice(start, end).trim();
      if (!snippets.includes(snippet)) snippets.push(snippet);
      if (snippets.length === 2) break;
    }
    const found = snippets.length > 0;
    const finding = found ? 'mention found in scanned portion' : 'not found in scanned portion';
    signals[name] = { found, finding, snippets, meaning };
  }
  return signals;
}

const checklist = [
  'Independent escrow record showing locked funds for this task and release conditions',
  'Net prize per winner, currency, fees and number of winners',
  'Open submission deadline with time zone',
  'Eligibility, KYC, real-name, card and deposit requirements or exemptions',
  'Available payout rail, withdrawal limits and payment date',
  'Named judge, acceptance criteria, review window and dispute process'
];

function json(statusCode, data) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    body: JSON.stringify(data)
  };
}

exports.handler = async (event = {}) => {
  if (!authorized(event.headers, event.path)) return json(403, { error: 'Forbidden' });
  const { board, task_url } = event.queryStringParameters || {};

  const { text, ...status } = await fetchPage(task_url);
  // Cashtin settles on any 2xx response. Only a completed scan may reach the 200 below.
  if (status.status !== 'ok') {
    const rejected = ['missing_url', 'invalid_url', 'blocked_url', 'blocked_redirect'].includes(status.status);
    return json(rejected ? 422 : 502, {
      error: status.status, fetch: status, flags: ['page_unavailable'], checklist
    });
  }
  const signals = extractSignals(text);
  const flags = ['funding_unverified'];
  if (status.limit_reached) flags.push('partial_page');
  for (const name of ['funding', 'prize', 'deadline', 'payout_rail', 'acceptance']) {
    if (!signals[name].found) flags.push('no_' + name + '_mention');
  }
  for (const name of ['kyc', 'real_name', 'card', 'deposit']) {
    if (signals[name].found) flags.push(name + '_mentioned');
  }
  return json(200, {
    board: typeof board === 'string' ? board.trim().slice(0, 100) : null,
    fetch: status, evidence: 'page_claims_only', funding_verified: false, snippets_untrusted: true,
    signals, flags, checklist,
    verdict_rule: 'Treat payout as unverified until independent proof of locked funds, eligibility, acceptance and payment terms is obtained. Mentions and omissions prove neither funding nor nonpayment.'
  });
};

module.exports._test = { isPublicHttpsUrl, extractSignals, sha256hex };
