import test from 'node:test';
import assert from 'node:assert/strict';
import { fetchPatchTuesdayMonths, fetchPatchTuesdaySummary } from './msrcApi';

test('a failed API request can recover through the worker and releases it afterwards', async t => {
    const original = globalThis.Worker;
    t.after(() => { globalThis.Worker = original; });
    let terminated = false;
    globalThis.Worker = class {
        onmessage: (event: { data: { data: { id: string } } }) => void;
        postMessage(id: string) { this.onmessage({ data: { data: { id } } }); }
        terminate() { terminated = true; }
    } as unknown as typeof Worker;
    t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 502 }));
    assert.equal((await fetchPatchTuesdaySummary('2026-Dec')).id, '2026-Dec');
    assert.equal(terminated, true);
});

test('a successful API response needs no worker and a rate limit is respected', async t => {
    let count = 0;
    t.mock.method(globalThis, 'fetch', async () => ++count === 1
        ? Response.json([{ id: '2026-Dec' }])
        : new Response(null, { status: 429 }));
    assert.deepEqual(await fetchPatchTuesdayMonths(), [{ id: '2026-Dec' }]);
    await assert.rejects(fetchPatchTuesdayMonths(), /429/);
});
