import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import express from 'express';
import { registerPatchTuesday, MONTHS_TTL } from '../patchTuesdayRoutes.js';
import { onRequestGet } from '../../functions/api/patch-tuesday/source/[key].js';

const id = '2026-Dec';
const title = 'December 2026 Security Updates';
const date = '2026-12-08T07:00:00';
const months = (revision = date) => ({ value: [
    { ID: '2027-Jan', DocumentTitle: 'January 2027 Early Security Updates' },
    { ID: id, DocumentTitle: title, InitialReleaseDate: date, CurrentReleaseDate: revision + 'Z' }
] });
const doc = (revision = date) => ({
    DocumentTitle: { Value: title },
    DocumentTracking: { Identification: { ID: { Value: id } }, CurrentReleaseDate: revision },
    Vulnerability: [{ CVE: 'CVE-2026-12345', Title: { Value: 'Example' } }]
});

async function setup(t, get) {
    const app = express();
    let time = 0;
    const refresh = registerPatchTuesday(app, {
        http: { get: async url => ({ data: await get(url) }) },
        now: () => time, warn: () => {}
    });
    const server = app.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => server.close());
    return {
        request: path => fetch('http://127.0.0.1:' + server.address().port + '/api/patch-tuesday/' + path),
        advance: () => { time += MONTHS_TTL; },
        refresh
    };
}

for (const path of ['months', id]) {
    test(path + ' retries a timeout once and does not cache failures', async t => {
        const calls = [];
        const { request } = await setup(t, url => {
            calls.push(url);
            if (calls.length <= 3) throw Object.assign(Error('private details'), { code: 'ECONNABORTED' });
            return path === 'months' ? months() : doc();
        });
        const failed = await request(path);
        assert.equal(failed.status, 504);
        assert.equal(failed.headers.get('cache-control'), 'no-store');
        assert.doesNotMatch(await failed.text(), /private details|internal server error/i);
        assert.deepEqual(calls, [
            'https://api.msrc.microsoft.com/cvrf/v3.0/' + (path === 'months' ? 'updates' : 'cvrf/' + id),
            'https://threatsumm4ry.app/api/patch-tuesday/source/' + path
        ]);
        const recovered = await request(path);
        assert.equal(recovered.status, 200);
        assert.match(recovered.headers.get('cache-control'), /max-age=3600/);
        const data = await recovered.json();
        if (path === 'months') assert.deepEqual(data.map(m => m.id), [id]);
        else assert.equal(data.totals.total, 1);
        assert.equal((await request(path)).status, 200);
        assert.equal(calls.length, 4);
    });
}

test('the background refresh and page share a download, then revalidate the month by revision', async t => {
    const next = '2026-12-09T02:00:00';
    let current = date, downloads = 0, release;
    const blocked = new Promise(resolve => { release = resolve; });
    const { request, refresh, advance } = await setup(t, async url => {
        if (url.endsWith('/updates')) return months(current);
        downloads++;
        await blocked;
        return doc(current);
    });
    const warming = refresh();
    const page = request(id);
    await request('months');
    release();
    await warming;
    assert.equal((await (await page).json()).currentReleaseDate, date);
    assert.equal((await request(id)).status, 200);
    assert.equal(downloads, 1);
    advance();
    current = next;
    await request('months');
    assert.equal((await (await request(id)).json()).currentReleaseDate, next);
    assert.equal(downloads, 2);
});

test('bad payloads and early drafts cannot become cached or empty reports', async t => {
    const responses = ['<html>Unavailable</html>', { value: [] }, months(),
        { ...doc(), DocumentTitle: { Value: 'December 2026 Early Security Updates' } },
        { ...doc(), Vulnerability: [] }, '<html>Unavailable</html>', doc()];
    const { request } = await setup(t, () => responses.shift());
    assert.equal((await request('2026-Xyz')).status, 400);
    for (const status of [502, 502, 200]) assert.equal((await request('months')).status, status);
    for (const status of [404, 502, 502, 200]) assert.equal((await request(id)).status, status);
});

test('does not retry rate limits or missing releases', async t => {
    const statuses = [429, 404];
    const { request } = await setup(t, () => { throw { response: { status: statuses.shift() } }; });
    assert.equal((await request('months')).status, 429);
    assert.equal((await request(id)).status, 404);
});

test('edge fallback only streams official JSON and never forwards client credentials', async t => {
    const calls = [];
    t.mock.method(globalThis, 'fetch', async (url, options) => {
        calls.push(url);
        assert.deepEqual(options.headers, { Accept: 'application/json' });
        assert.equal(options.redirect, 'manual');
        if (calls.length === 4) return Response.redirect('https://example.com');
        if (calls.length === 5) throw new Error('network failure');
        if (calls.length > 2) return new Response('<html>Unavailable</html>');
        return Response.json(url.endsWith('/updates') ? months() : doc());
    });
    const read = key => onRequestGet({ params: { key } });
    for (const key of ['../updates', '2026-Xyz', '2026-Dec?x=1', 'https://example.com']) {
        assert.equal((await read(key)).status, 400);
    }
    assert.deepEqual(await (await read('months')).json(), months());
    assert.deepEqual(await (await read(id)).json(), doc());
    assert.deepEqual(calls, ['https://api.msrc.microsoft.com/cvrf/v3.0/updates',
        'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec']);
    for (let i = 0; i < 3; i++) assert.equal((await read(id)).status, 502);
});
