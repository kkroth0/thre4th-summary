import test from 'node:test';
import assert from 'node:assert/strict';
import { readNewsSnapshot } from './newsSnapshot';

const headers = { 'Content-Type': 'application/x-ndjson; charset=utf-8' };
const encode = (data: unknown) => new TextEncoder().encode(JSON.stringify(data) + '\n');

test('a preview arrives before the history, even with split UTF-8 and line boundaries', async () => {
  let source: ReadableStreamDefaultController<Uint8Array>;
  const body = new ReadableStream<Uint8Array>({ start(controller) { source = controller; } });
  const response = new Response(body, { headers });
  const line = encode({ total: 2, preview: ['prévia'] });
  for (const byte of line) source.enqueue(Uint8Array.of(byte));
  let preview: string[] = [];
  const result = readNewsSnapshot<string>(response, rows => {
    preview = rows;
    source.enqueue(new TextEncoder().encode('["histórico"]\n["notícias"]\n'));
    source.close();
  });
  assert.deepEqual(await result, ['histórico', 'notícias']);
  assert.deepEqual(preview, ['prévia']);
});

test('truncated and malformed transfers never become complete snapshots', async () => {
  for (const suffix of ['', '[1]\n', '[1,2]', '[1,2,3]\n', 'null\n', 'invalid']) {
    const response = new Response('{"total":2,"preview":[1]}\n' + suffix, { headers });
    let shown = false;
    await assert.rejects(readNewsSnapshot(response, () => { shown = true; }));
    assert.ok(shown);
  }
});

test('empty selections and older JSON origins do not require a preview', async () => {
  const unexpected = () => assert.fail('unexpected preview');
  assert.deepEqual(await readNewsSnapshot(new Response(encode({ total: 0, preview: [] }), { headers }), unexpected), []);
  assert.deepEqual(await readNewsSnapshot(Response.json([1, 2]), unexpected), [1, 2]);
  await assert.rejects(readNewsSnapshot(Response.json({}), unexpected));
});
