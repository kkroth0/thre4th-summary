import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import compression from 'compression';
import { createNewsFeedResponse, newsBatches, streamNews } from '../newsFeedResponse.js';
const row = (link, score, categories) => ({ link, title: 'Security vulnerability report', layer: 1, score, categories, pubDate: '2026-10-15', iocs: { hashes: ['a'.repeat(64)] }, text: 'retained body' });
const input = () => ({ current: [], archive: [row('one', 80, ['Malware']), row('two', 30, ['AI'])], stories: [], owner: 'a', preferences: { mode: 'all', vendorIds: [] } });

test('cached HTTP projection preserves all evidence and invalidates on archive, live feed and story revisions', () => {
  const read = createNewsFeedResponse(), data = input();
  const first = read(data); assert.equal(read(data), first);
  assert.equal(JSON.parse(first.body)[0].iocs.hashes[0], 'a'.repeat(64));
  assert.equal(JSON.parse(first.body)[0].text, undefined);
  data.archive = [...data.archive, row('three', 95, ['Malware'])];
  assert.equal(JSON.parse(read(data).body).length, 3); assert.notEqual(read(data).etag, first.etag);
  const second = read(data); data.current = [row('four', 10, ['Other'])]; assert.notEqual(read(data), second);
  const third = read(data); data.stories = [...data.stories]; assert.notEqual(read(data), third);
});

test('owner, preferences and query changes cannot reuse an incompatible response', () => {
  const read = createNewsFeedResponse(), data = input();
  const all = read(data);
  assert.notEqual(read({ ...data, owner: 'b' }), all);
  assert.equal(JSON.parse(read({ ...data, preferences: { mode: 'selected', vendorIds: [] } }).body).length, 0);
  assert.deepEqual(JSON.parse(read({ ...data, query: { minScore: '70', category: 'malware', sort: 'relevance' } }).body).map(row => row.link), ['one']);
  assert.equal(read(data), all);
});

test('response cache has bounded entries/bytes and never truncates oversized feeds', () => {
  const data = input(), read = createNewsFeedResponse({ maxEntries: 1 });
  const first = read(data); read({ ...data, owner: 'b' }); assert.notEqual(read(data), first);
  const small = createNewsFeedResponse({ maxBytes: 1 });
  assert.equal(JSON.parse(small(data).body).length, 2); assert.notEqual(small(data), small(data));
});

test('stream returns the newest preview and all original rows even after a legacy cache hit', async () => {
  const read = createNewsFeedResponse(), data = input();
  data.archive = Array.from({ length: 431 }, (_, i) => ({
    ...row(String(i), 70, ['Malware']), pubDate: new Date(1700000000000 + i * 1000).toISOString(),
  }));
  const expected = JSON.parse(read(data).body);
  const request = { ...data, query: { stream: '1' } };
  const result = read(request);
  assert.equal(result.etag, read(request).etag);
  assert.notEqual(result.etag, read(data).etag);
  assert.notEqual(result.etag, read({ ...request, owner: 'b' }).etag);
  assert.notEqual(result.etag, read({ ...request, archive: [...data.archive] }).etag);
  const batches = [];
  for await (const line of newsBatches(result.data)) batches.push(JSON.parse(line));
  const header = batches.shift();
  assert.equal(header.total, 431);
  assert.deepEqual(header.preview, expected.slice(-100).reverse());
  assert.deepEqual(batches.map(batch => batch.length), [200, 200, 31]);
  assert.deepEqual(batches.flat(), expected);
});

test('stream scopes both preview and history to monitored vendors', async () => {
  const read = createNewsFeedResponse(), data = input();
  data.archive = Array.from({ length: 240 }, (_, i) => ({
    ...row(String(i), 80, []), vendors: [{ id: i % 2 ? 'one' : 'two' }],
  }));
  const request = { ...data, query: { stream: '1' }, preferences: { mode: 'selected', vendorIds: ['one'] } };
  const result = read(request);
  const lines = [];
  for await (const line of newsBatches(result.data)) lines.push(JSON.parse(line));
  assert.equal(lines[0].total, 120);
  assert.ok([...lines[0].preview, ...lines[1]].every(item => item.vendors[0].id === 'one'));
  const empty = read({ ...request, preferences: { mode: 'selected', vendorIds: [] } });
  assert.notEqual(empty.etag, result.etag);
  assert.deepEqual(empty.data, []);
});

test('HTTP stream finishes under gzip across multiple batches and preserves the original rows', async t => {
  const rows = Array.from({ length: 805 }, (_, i) => row(String(i), i, ['Malware']));
  const app = express();
  app.use(compression({ filter: () => true }));
  app.get('/', (req, res) => streamNews(res, rows));
  const server = app.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise((resolve, reject) => server.once('listening', resolve).once('error', reject));
  const response = await fetch('http://127.0.0.1:' + server.address().port, {
    headers: { 'accept-encoding': 'gzip' }, signal: AbortSignal.timeout(10000),
  });
  assert.equal(response.headers.get('content-encoding'), 'gzip');
  assert.match(response.headers.get('content-type'), /^application\/x-ndjson/);
  const lines = (await response.text()).trim().split('\n').map(line => JSON.parse(line));
  assert.equal(lines.shift().total, rows.length);
  assert.deepEqual(lines.flat(), rows);
});
