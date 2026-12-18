import test from 'node:test';
import assert from 'node:assert/strict';
import { newsExportRange, loadedNewsExport, requestNewsExport } from './newsExport';

test('local export days include late-night records and reject invalid or reversed dates', () => {
  const before = process.env.TZ;
  process.env.TZ = 'America/Fortaleza';
  try {
    assert.deepEqual(newsExportRange('2026-10-13', '2026-10-13'), { from: '2026-10-13T03:00:00.000Z', to: '2026-10-14T02:59:59.999Z' });
    for (const [from, to] of [['2026-02-30', '2026-10-13'], ['', ''], ['2026-10-14', '2026-10-13']]) assert.throws(() => newsExportRange(from, to));
  } finally { if (before === undefined) delete process.env.TZ; else process.env.TZ = before; }
});

test('loaded exports share evidence rules, include both boundaries and identify partial coverage', () => {
  const range = { from: '2026-12-11T03:00:00.000Z', to: '2026-12-19T02:59:59.999Z' };
  const first = { link: 'first', pubDate: range.from, title: 'A', iocs: { ips: ['1.1.1.1','1.1.1.1'], domains: ['example.org'] } };
  const items = [first, first, { link: 'last', pubDate: '', firstCollectedAt: range.to },
    { link: 'outside', pubDate: '2026-12-19T03:00:00.000Z' }];
  const news = loadedNewsExport(items, 'news', range);
  assert.equal(news.loadedOnly, true);
  assert.deepEqual(news.rows.map(row => row.url), ['last', 'first']);
  assert.equal(news.rows[0].dateBasis, 'collected');
  assert.deepEqual(loadedNewsExport(items, 'iocs', range).rows.map(row => row.indicator), ['1.1.1.1','example.org']);
});

test('polling ignores preparation JSON and supports cancellation between requests', async t => {
  const controller = new AbortController();
  const queue = [new Response(null, { status: 524 }), new Response('{"pending":true}', { status: 202, headers: { 'Retry-After': '2' } }), Response.json({ rows: [1] })];
  const fetchMock = t.mock.method(globalThis, 'fetch', async () => queue.shift());
  const delays: number[] = [];
  const result = await requestNewsExport('/api/news/export?poll=1', controller.signal, async ms => { delays.push(ms); });
  assert.deepEqual(await result.json(), { rows: [1] });
  assert.deepEqual(delays, [3000, 2000]);
  queue.push(new Response(null, { status: 202 }));
  await assert.rejects(requestNewsExport('/api/news/export?poll=1', controller.signal, async () => controller.abort()), { name: 'AbortError' });
  assert.equal(fetchMock.mock.callCount(), 4);
});
