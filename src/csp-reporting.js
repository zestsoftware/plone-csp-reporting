/**
 * Receive the reports of violations of the Content-Security-Policy.
 *
 * Browsers POST a report for each violation, so there can be very many: one
 * wrong directive gives a report on every page view.  Instead of a line per
 * report, count them per directive and blocked origin, and log one JSON line
 * per kind each interval, for Loki or another log collector.
 */
import http from 'node:http';

export const PATH = '/csp-report';
export const HEALTH = '/healthz';
export const PORT = 8080;
// The defaults of the limits, which environment variables can change.
// A report is 1-2 KB, and Chrome sends all reports of about a minute in one
// batch of report-to, each with the whole policy.
export const MAX_BODY = 256 * 1024;
export const MAX_KEYS = 200;
export const FLUSH_INTERVAL = 60 * 1000;
// Node runs a longer interval after 1 ms instead (about 24.8 days); much
// shorter ones would log about a line per report.
export const MIN_INTERVAL = 1000;
export const MAX_INTERVAL = 2 ** 31 - 1;
export const OTHER = 'other';
// A body that could not be read: too large, not JSON, or another Content-Type.
export const UNREADABLE = 'unreadable';

// The directives a violation can be about (CSP Level 3).  The directive
// becomes a label in Loki, so anything else a client sends is counted as other.
export const DIRECTIVES = new Set([
  'base-uri',
  'child-src',
  'connect-src',
  'default-src',
  'fenced-frame-src',
  'font-src',
  'form-action',
  'frame-ancestors',
  'frame-src',
  'img-src',
  'manifest-src',
  'media-src',
  'object-src',
  'prefetch-src',
  'require-trusted-types-for',
  'sandbox',
  'script-src',
  'script-src-attr',
  'script-src-elem',
  'style-src',
  'style-src-attr',
  'style-src-elem',
  'trusted-types',
  'webrtc',
  'worker-src',
]);

// What browsers give instead of a URL, and the schemes that have no origin.
const KEYWORDS = new Set([
  'eval',
  'inline',
  'self',
  'trusted-types-policy',
  'trusted-types-sink',
  'wasm-eval',
]);
const SCHEMES = new Set([
  'about',
  'blob',
  'chrome-extension',
  'data',
  'filesystem',
  'moz-extension',
  'safari-web-extension',
]);

export const TYPES = new Set([
  'application/csp-report',
  'application/reports+json',
  'application/json',
]);

const short = (value) => String(value || '').slice(0, 100);

/**
 * The origin of a blocked URL, or the keyword the browser gives instead of a
 * URL ("inline", "eval", "data", ...).  Not the full URL: it may hold query
 * strings with personal data, and has too many values to count.
 * @param {string} blocked The blocked URL or keyword.
 * @returns {string} The origin or keyword.
 */
export const blockedOrigin = (blocked) => {
  const value = short(blocked).trim();
  if (!value) return 'unknown';
  try {
    const url = new URL(value);
    if (/^(https?|wss?):$/.test(url.protocol)) {
      return url.origin;
    }
    const scheme = url.protocol.slice(0, -1);
    return SCHEMES.has(scheme) ? scheme : OTHER;
  } catch {
    const keyword = value.toLowerCase();
    return KEYWORDS.has(keyword) ? keyword : OTHER;
  }
};

/**
 * The name of the directive, if it is a known one.
 * @param {string} directive The directive of the report.
 * @returns {string} The name, unknown or other.
 */
export const directiveName = (directive) => {
  // "script-src-elem 'self'" in old browsers: only the name of the directive.
  const name = short(directive).trim().split(/\s/)[0].toLowerCase();
  if (!name) return 'unknown';
  return DIRECTIVES.has(name) ? name : OTHER;
};

const pagePath = (document) => {
  try {
    return short(new URL(document).pathname);
  } catch {
    return '';
  }
};

const violation = (directive, blocked, document) => ({
  directive: directiveName(directive),
  blocked: blockedOrigin(blocked),
  page: pagePath(document),
});

/**
 * The violations in a report, in the format of report-uri or of report-to.
 * @param {Object|Array} body The parsed JSON of the request.
 * @returns {Array} The violations, as { directive, blocked, page }.
 */
export const parseReports = (body) => {
  // report-uri: { "csp-report": { "effective-directive": ..., ... } }
  const report = body?.['csp-report'];
  if (report) {
    return [
      violation(
        report['effective-directive'] || report['violated-directive'],
        report['blocked-uri'],
        report['document-uri'],
      ),
    ];
  }
  // report-to (Reporting API): [{ type: "csp-violation", body: {...} }, ...]
  if (Array.isArray(body)) {
    return body
      .filter((item) => item?.type === 'csp-violation' && item.body)
      .map((item) =>
        violation(
          item.body.effectiveDirective,
          item.body.blockedURL,
          item.body.documentURL,
        ),
      );
  }
  return [];
};

/**
 * Counts violations per directive and blocked origin, with at most maxKeys
 * kinds: the origins of the rest are counted as "other", per directive.  There
 * are few directives, so a real violation keeps its directive even when made
 * up reports have taken all kinds.  Those "other" kinds come on top of
 * maxKeys: at most one per directive value (the DIRECTIVES, unknown, other and
 * unreadable), so 228 lines with the default of 200.
 */
export class ReportCounter {
  constructor(maxKeys = MAX_KEYS) {
    this.maxKeys = maxKeys;
    this.counts = new Map();
  }

  add({ directive, blocked, page }) {
    let key = `${directive} ${blocked}`;
    if (!this.counts.has(key) && this.counts.size >= this.maxKeys) {
      blocked = OTHER;
      key = `${directive} ${blocked}`;
    }
    const entry = this.counts.get(key) || {
      directive,
      blocked,
      count: 0,
      example_page: page,
    };
    entry.count += 1;
    this.counts.set(key, entry);
  }

  /**
   * The log lines of the counts so far, and start counting again.
   * @returns {Array} One JSON line per kind.
   */
  flush() {
    const lines = Array.from(this.counts.values(), (entry) =>
      JSON.stringify({ event: 'csp_violation', ...entry }),
    );
    this.counts = new Map();
    return lines;
  }
}

/**
 * A positive number from an environment variable, or the default.
 * @param {string} value The value of the variable.
 * @param {number} fallback The default.
 * @returns {number} The number.
 */
const positive = (value, fallback) => {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? number : fallback;
};

/**
 * The settings, from the environment variables: PORT, CSP_REPORTS_MAX_BODY in
 * KB, CSP_REPORTS_MAX_KEYS, and CSP_REPORTS_INTERVAL in seconds.  A missing or
 * wrong value gives the default.  At least one kind, and an interval between
 * MIN_INTERVAL and MAX_INTERVAL.
 * @param {Object} env The environment.
 * @returns {Object} { port, maxBody, maxKeys, interval }, sizes in bytes and
 *   times in milliseconds.
 */
export const settings = (env = process.env) => {
  const port = Number(env.PORT);
  return {
    port: Number.isInteger(port) && port > 0 && port < 65536 ? port : PORT,
    maxBody: Math.floor(
      positive(env.CSP_REPORTS_MAX_BODY, MAX_BODY / 1024) * 1024,
    ),
    maxKeys: Math.max(
      1,
      Math.floor(positive(env.CSP_REPORTS_MAX_KEYS, MAX_KEYS)),
    ),
    interval: Math.min(
      Math.max(
        positive(env.CSP_REPORTS_INTERVAL, FLUSH_INTERVAL / 1000) * 1000,
        MIN_INTERVAL,
      ),
      MAX_INTERVAL,
    ),
  };
};

/**
 * The body of a request, or null when it is larger than maxBody or breaks
 * off.  The rest of a body that is too large is read and thrown away.
 */
const readBody = (req, maxBody) =>
  new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBody) {
        tooLarge = true;
        chunks.length = 0;
      } else if (!tooLarge) {
        chunks.push(chunk);
      }
    });
    req.on('end', () =>
      resolve(tooLarge ? null : Buffer.concat(chunks).toString('utf8')),
    );
    req.on('error', () => resolve(null));
  });

const end = (res, status, headers = {}) => {
  res.writeHead(status, headers);
  res.end();
};

/**
 * The request handler: counts the reports POSTed to PATH, and answers 204 to
 * every one of them.  The browser cannot do anything with an error.
 * @param {ReportCounter} counter Where the reports are counted.
 * @param {number} maxBody The largest body that is read, in bytes.
 * @returns {Function} The handler for http.createServer.
 */
export const handler = (counter, maxBody) => async (req, res) => {
  const path = (req.url || '').split('?')[0];
  if (path === HEALTH && (req.method === 'GET' || req.method === 'HEAD')) {
    return end(res, 204);
  }
  if (path !== PATH) {
    return end(res, 404);
  }
  if (req.method !== 'POST') {
    return end(res, 405, { Allow: 'POST' });
  }
  const type = (req.headers['content-type'] || '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  if (Number(req.headers['content-length']) > maxBody) {
    // Not worth reading: answer, and close the connection.
    counter.add({ directive: UNREADABLE, blocked: OTHER, page: '' });
    res.on('finish', () => req.destroy());
    return end(res, 204, { Connection: 'close' });
  }
  const body = await readBody(req, maxBody);
  let reports;
  try {
    if (body === null || !TYPES.has(type)) throw new Error('unreadable');
    reports = parseReports(JSON.parse(body));
  } catch {
    // Counted, so that lost reports show up in the logs.
    reports = [{ directive: UNREADABLE, blocked: OTHER, page: '' }];
  }
  reports.forEach((report) => counter.add(report));
  return end(res, 204);
};

/**
 * Start the server, and log the counts once per interval and on shutdown.
 * @param {Object} options
 * @param {Object} options.env The environment, for settings().
 * @param {number} options.port The port, instead of the one of settings().
 * @param {Function} options.log Writes one line.
 * @param {Object} options.proc The process, for the signals.
 * @param {Array} options.signals The signals that stop the server.
 * @returns {Object} { server, counter, stop }.
 */
export const start = ({
  env = process.env,
  port = settings(env).port,
  log = (line) => process.stdout.write(`${line}\n`),
  proc = process,
  signals = ['SIGTERM', 'SIGINT'],
} = {}) => {
  const { maxBody, maxKeys, interval } = settings(env);
  const counter = new ReportCounter(maxKeys);
  const flush = () => counter.flush().forEach(log);
  const server = http.createServer(handler(counter, maxBody));
  // A report is sent in one go: no slow clients.
  server.headersTimeout = 10 * 1000;
  server.requestTimeout = 30 * 1000;
  const timer = setInterval(flush, interval);
  timer.unref?.();

  let stopped = false;
  const stop = () => {
    if (stopped) return;
    stopped = true;
    clearInterval(timer);
    server.close();
    server.closeIdleConnections?.();
    // The counts since the last interval, on a deploy or restart too.
    flush();
  };
  signals.forEach((signal) =>
    proc.once(signal, () => {
      stop();
      proc.exit(0);
    }),
  );

  server.listen(port, () =>
    log(
      JSON.stringify({
        event: 'csp_reporting_started',
        port: server.address().port,
        path: PATH,
        max_body: maxBody,
        max_keys: maxKeys,
        interval: interval / 1000,
      }),
    ),
  );
  return { server, counter, stop };
};
