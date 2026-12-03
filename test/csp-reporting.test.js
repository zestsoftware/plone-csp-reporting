import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import { after, before, describe, it, mock } from 'node:test';
import {
  DIRECTIVES,
  ReportCounter,
  blockedOrigin,
  directiveName,
  handler,
  parseReports,
  settings,
  start,
} from '../src/csp-reporting.js';

const reportUri = {
  'csp-report': {
    'document-uri': 'https://www.example.com/water/groundwater?x=1',
    'effective-directive': 'script-src-elem',
    'violated-directive': 'script-src-elem',
    'blocked-uri': 'https://evil.example.org/a.js?user=jan',
  },
};

const reportTo = [
  {
    type: 'csp-violation',
    body: {
      documentURL: 'https://www.example.com/air',
      effectiveDirective: 'img-src',
      blockedURL: 'inline',
    },
  },
  { type: 'deprecation', body: { id: 'x' } },
];

const parse = (lines) => lines.map((line) => JSON.parse(line));

describe('blockedOrigin', () => {
  it('keeps only the origin of a URL', () => {
    assert.equal(
      blockedOrigin('https://evil.example.org/a.js?user=jan'),
      'https://evil.example.org',
    );
  });

  it('keeps the scheme of data and blob URLs', () => {
    assert.equal(blockedOrigin('data:image/png;base64,AAAA'), 'data');
    assert.equal(blockedOrigin('blob:https://www.example.com/1234'), 'blob');
  });

  it('keeps the keywords of the browser', () => {
    assert.equal(blockedOrigin('inline'), 'inline');
    assert.equal(blockedOrigin('EVAL'), 'eval');
    assert.equal(blockedOrigin(''), 'unknown');
  });

  it('counts made up keywords and schemes as other', () => {
    assert.equal(blockedOrigin('made-up-keyword'), 'other');
    assert.equal(blockedOrigin('xyz:something'), 'other');
    assert.equal(
      blockedOrigin('chrome-extension://abc/x.js'),
      'chrome-extension',
    );
  });
});

describe('directiveName', () => {
  it('keeps only the name of a known directive', () => {
    assert.equal(directiveName('script-src-elem'), 'script-src-elem');
    assert.equal(directiveName("Script-Src 'self' https:"), 'script-src');
  });

  it('counts made up directives as other', () => {
    assert.equal(directiveName('made-up-src'), 'other');
    assert.equal(directiveName('{"label":"x"}'), 'other');
    assert.equal(directiveName(''), 'unknown');
  });
});

describe('settings', () => {
  it('has defaults', () => {
    assert.deepEqual(settings({}), {
      port: 8080,
      maxBody: 256 * 1024,
      maxKeys: 200,
      interval: 60000,
    });
  });

  it('reads the environment variables', () => {
    assert.deepEqual(
      settings({
        PORT: '9000',
        CSP_REPORTS_MAX_BODY: '1024',
        CSP_REPORTS_MAX_KEYS: '500',
        CSP_REPORTS_INTERVAL: '300',
      }),
      { port: 9000, maxBody: 1024 * 1024, maxKeys: 500, interval: 300000 },
    );
  });

  it('keeps the default for a wrong value', () => {
    assert.deepEqual(
      settings({
        PORT: '',
        CSP_REPORTS_MAX_BODY: '1mb',
        CSP_REPORTS_MAX_KEYS: '0',
        CSP_REPORTS_INTERVAL: '-5',
      }),
      { port: 8080, maxBody: 256 * 1024, maxKeys: 200, interval: 60000 },
    );
    assert.equal(settings({ PORT: '70000' }).port, 8080);
  });

  it('keeps at least one kind, and an interval setInterval can wait', () => {
    const { maxKeys, interval } = settings({
      CSP_REPORTS_MAX_KEYS: '0.5',
      CSP_REPORTS_INTERVAL: '3000000',
    });
    assert.deepEqual([maxKeys, interval], [1, 2147483647]);
    assert.equal(settings({ CSP_REPORTS_INTERVAL: '0.0001' }).interval, 1000);
  });
});

describe('parseReports', () => {
  it('reads a report of report-uri', () => {
    assert.deepEqual(parseReports(reportUri), [
      {
        directive: 'script-src-elem',
        blocked: 'https://evil.example.org',
        page: '/water/groundwater',
      },
    ]);
  });

  it('reads the CSP reports of report-to, and skips other reports', () => {
    assert.deepEqual(parseReports(reportTo), [
      { directive: 'img-src', blocked: 'inline', page: '/air' },
    ]);
  });

  it('gives nothing for other JSON', () => {
    assert.deepEqual(parseReports({ hello: 'world' }), []);
    assert.deepEqual(parseReports(null), []);
  });
});

describe('ReportCounter', () => {
  it('logs one line per kind with its count, and starts again', () => {
    const counter = new ReportCounter();
    counter.add({ directive: 'img-src', blocked: 'inline', page: '/a' });
    counter.add({ directive: 'img-src', blocked: 'inline', page: '/b' });
    counter.add({ directive: 'script-src', blocked: 'eval', page: '/c' });
    assert.deepEqual(parse(counter.flush()), [
      {
        event: 'csp_violation',
        directive: 'img-src',
        blocked: 'inline',
        count: 2,
        example_page: '/a',
      },
      {
        event: 'csp_violation',
        directive: 'script-src',
        blocked: 'eval',
        count: 1,
        example_page: '/c',
      },
    ]);
    assert.deepEqual(counter.flush(), []);
  });

  it('counts the origins above the maximum as other, per directive', () => {
    const counter = new ReportCounter(2);
    ['a', 'b', 'c', 'd', 'c'].forEach((blocked) =>
      counter.add({ directive: 'img-src', blocked, page: '/' }),
    );
    counter.add({ directive: 'script-src-elem', blocked: 'e', page: '/' });
    assert.deepEqual(
      parse(counter.flush()).map(({ directive, blocked, count }) => [
        directive,
        blocked,
        count,
      ]),
      [
        ['img-src', 'a', 1],
        ['img-src', 'b', 1],
        ['img-src', 'other', 3],
        ['script-src-elem', 'other', 1],
      ],
    );
  });

  it('adds at most one other per directive value to the maximum', () => {
    const counter = new ReportCounter(2);
    const directives = [...DIRECTIVES, 'unknown', 'other', 'unreadable'];
    directives.forEach((directive) =>
      ['a', 'b', 'c'].forEach((blocked) =>
        counter.add({ directive, blocked, page: '/' }),
      ),
    );
    assert.equal(counter.flush().length, 2 + directives.length);
    assert.equal(directives.length, 28);
  });
});

describe('start', () => {
  const fakeProcess = () => {
    const proc = new EventEmitter();
    proc.exit = mock.fn();
    return proc;
  };

  it('logs the counts once per interval', (t) => {
    t.mock.timers.enable({ apis: ['setInterval'] });
    const lines = [];
    const { counter, stop } = start({
      port: 0,
      log: (line) => lines.push(line),
      signals: [],
    });
    counter.add({ directive: 'img-src', blocked: 'inline', page: '/' });
    t.mock.timers.tick(59 * 1000);
    assert.deepEqual(lines, []);
    t.mock.timers.tick(1000);
    assert.deepEqual(
      parse(lines).map(({ count }) => count),
      [1],
    );
    t.mock.timers.tick(60 * 1000);
    assert.equal(lines.length, 1);
    stop();
  });

  it('logs the counts on shutdown, and exits', async () => {
    const proc = fakeProcess();
    const lines = [];
    const { server, counter } = start({
      port: 0,
      log: (line) => lines.push(line),
      proc,
    });
    await new Promise((resolve) => server.once('listening', resolve));
    assert.equal(JSON.parse(lines.shift()).event, 'csp_reporting_started');
    counter.add({ directive: 'img-src', blocked: 'inline', page: '/' });
    proc.emit('SIGTERM');
    assert.deepEqual(
      parse(lines).map(({ count }) => count),
      [1],
    );
    assert.deepEqual(proc.exit.mock.calls[0].arguments, [0]);
    assert.equal(server.listening, false);
    assert.equal(proc.listenerCount('SIGTERM'), 0);
  });
});

describe('handler', () => {
  let server;
  let base;
  const counter = new ReportCounter();
  const maxBody = 256 * 1024;

  before(async () => {
    server = http.createServer(handler(counter, maxBody));
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => server.close());

  const request = (path, method, body, type) =>
    fetch(`${base}${path}`, {
      method,
      body,
      headers: type ? { 'Content-Type': type } : {},
    }).then((res) => res.status);

  const post = (body, type) =>
    request(
      '/csp-report',
      'POST',
      typeof body === 'string' ? body : JSON.stringify(body),
      type,
    );

  const counts = () =>
    parse(counter.flush()).map(({ directive, count }) => [directive, count]);

  it('counts the reports of both formats and answers 204', async () => {
    assert.equal(await post(reportUri, 'application/csp-report'), 204);
    assert.equal(await post(reportTo, 'application/reports+json'), 204);
    assert.deepEqual(counts(), [
      ['script-src-elem', 1],
      ['img-src', 1],
    ]);
  });

  it('accepts a charset and a query string', async () => {
    const res = await fetch(`${base}/csp-report?site=a`, {
      method: 'POST',
      body: JSON.stringify(reportUri),
      headers: { 'Content-Type': 'Application/CSP-Report; charset=utf-8' },
    });
    assert.equal(res.status, 204);
    assert.deepEqual(counts(), [['script-src-elem', 1]]);
  });

  it('counts a batch of report-to of a minute', async () => {
    // Chrome repeats the whole policy in each report.
    const batch = Array.from({ length: 50 }, () => ({
      type: 'csp-violation',
      body: {
        documentURL: 'https://www.example.com/air',
        effectiveDirective: 'script-src-elem',
        blockedURL: 'inline',
        originalPolicy: 'x'.repeat(650),
        sample: 'y'.repeat(40),
      },
    }));
    assert.ok(JSON.stringify(batch).length > 40000);
    assert.equal(await post(batch, 'application/reports+json'), 204);
    assert.deepEqual(counts(), [['script-src-elem', 50]]);
  });

  it('answers 204 to a body that is not JSON or of another type, and counts it', async () => {
    assert.equal(await post('nonsense', 'application/csp-report'), 204);
    assert.equal(await post(reportUri, 'text/plain'), 204);
    assert.equal(await post(reportUri), 204);
    assert.deepEqual(counts(), [['unreadable', 3]]);
  });

  it('does not count JSON without CSP reports', async () => {
    assert.equal(await post({ hello: 'world' }, 'application/json'), 204);
    assert.deepEqual(counter.flush(), []);
  });

  it('answers 204 to a body that is too large, and counts it', async () => {
    const large = JSON.stringify({ 'csp-report': { x: 'y'.repeat(300000) } });
    assert.equal(await post(large, 'application/csp-report'), 204);
    assert.deepEqual(counts(), [['unreadable', 1]]);
  });

  it('answers 204 to a chunked body that is too large, and counts it', async () => {
    const status = await new Promise((resolve, reject) => {
      const req = http.request(
        `${base}/csp-report`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/csp-report' },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        },
      );
      req.on('error', reject);
      // No Content-Length: Transfer-Encoding chunked.
      for (let i = 0; i < 30; i += 1) req.write('y'.repeat(10000));
      req.end();
    });
    assert.equal(status, 204);
    assert.deepEqual(counts(), [['unreadable', 1]]);
  });

  it('answers other methods with 405, other paths with 404', async () => {
    assert.equal(await request('/csp-report', 'GET'), 405);
    assert.equal(await request('/csp-reports', 'POST', '{}'), 404);
    assert.equal(await request('/', 'GET'), 404);
    assert.equal(await request('/healthz', 'GET'), 204);
    assert.deepEqual(counter.flush(), []);
  });
});
