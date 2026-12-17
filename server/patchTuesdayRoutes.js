import { isEarlyDoc, normalizeCvrf } from './patchTuesday.js';

const MSRC_BASE = 'https://api.msrc.microsoft.com/cvrf/v3.0';
const MSRC_RELAY = 'https://threatsumm4ry.app/api/patch-tuesday/source';
export const MONTHS_TTL = 60 * 60 * 1000;
const SUMMARY_TTL = 24 * MONTHS_TTL;
const MONTH_ID = /^\d{4}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/i;

export function parseMonths(data) {
    const updates = Array.isArray(data?.value) ? data.value : [];
    const months = updates
        .filter(m => MONTH_ID.test(m?.ID) && /Security Updates/i.test(m.DocumentTitle) && !isEarlyDoc(m.DocumentTitle))
        .map(m => ({
            id: m.ID,
            title: m.DocumentTitle,
            initialReleaseDate: m.InitialReleaseDate,
            currentReleaseDate: m.CurrentReleaseDate
        }))
        .sort((a, b) => new Date(b.initialReleaseDate) - new Date(a.initialReleaseDate));
    if (!months.length) throw new Error('Invalid MSRC month list');
    return months;
}

export function parseSummary(doc, id) {
    if (isEarlyDoc(doc?.DocumentTitle?.Value)) return null;
    if (doc?.DocumentTracking?.Identification?.ID?.Value?.toLowerCase() !== id.toLowerCase()
        || !doc.DocumentTitle?.Value || !Array.isArray(doc.Vulnerability)) {
        throw new Error('Invalid MSRC document');
    }
    const summary = normalizeCvrf(doc);
    if (!summary.vulnerabilities.length) throw new Error('Empty MSRC document');
    return summary;
}

// The catalog uses UTC timestamps with a suffix, CVRF often omits it.
function revision(date) {
    if (!date) return NaN;
    return Date.parse(/T\d\d:\d\d:\d\d(\.\d+)?$/.test(date) ? date + 'Z' : date);
}

function failure(error) {
    const status = error.response?.status;
    if (status === 404) return { status, error: 'Security updates for this month have not been released yet.' };
    if (status === 429) return { status, error: 'MSRC rate limit exceeded. Please try again later.' };
    if (status === 504 || ['ECONNABORTED', 'ETIMEDOUT'].includes(error.code)) {
        return { status: 504, error: 'MSRC timed out. Please try again.' };
    }
    return { status: 502, error: 'Could not load Microsoft security updates. Please try again.' };
}

export function registerPatchTuesday(app, { http, now = Date.now, warn = console.warn }) {
    let catalog;
    const summaries = new Map();
    const pending = new Map();

    async function load(key) {
        const list = key === 'months';
        const path = list ? 'updates' : 'cvrf/' + key;
        for (let attempt = 1; attempt <= 2; attempt++) {
            try {
                const direct = attempt === 1;
                const url = direct ? MSRC_BASE + '/' + path : MSRC_RELAY + '/' + key;
                const { data } = await http.get(url, {
                    headers: { Accept: 'application/json' },
                    timeout: direct ? (list ? 4000 : 8000) : (list ? 12000 : 30000),
                    family: 4,
                    maxRedirects: 0,
                    maxContentLength: list ? 2_000_000 : 64_000_000
                });
                const result = list ? parseMonths(data) : parseSummary(data, key);
                if (list) catalog = { data: result, expiresAt: now() + MONTHS_TTL };
                else if (result) {
                    summaries.set(key, { data: result, expiresAt: now() + SUMMARY_TTL });
                    if (summaries.size > 36) summaries.delete(summaries.keys().next().value);
                } else summaries.delete(key);
                return result;
            } catch (error) {
                const status = error.response?.status;
                warn('[PatchTuesday]', key, attempt, status || error.code || error.name);
                const transient = status >= 500 || ['ETIMEDOUT', 'ECONNABORTED', 'ECONNRESET',
                    'EAI_AGAIN', 'ENOTFOUND', 'ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH'].includes(error.code);
                if (attempt === 2 || !transient) throw error;
            }
        }
    }

    // Share large downloads between the hourly refresh and concurrent page loads.
    function fetchOnce(key) {
        if (!pending.has(key)) pending.set(key, load(key).finally(() => pending.delete(key)));
        return pending.get(key);
    }

    function summary(id) {
        const cached = summaries.get(id);
        const known = catalog?.data.find(m => m.id.toLowerCase() === id.toLowerCase());
        if (cached && cached.expiresAt > now() && (!known ||
            revision(cached.data.currentReleaseDate) === revision(known.currentReleaseDate))) {
            return cached.data;
        }
        return fetchOnce(id);
    }

    async function respond(res, request) {
        res.set('Cache-Control', 'no-store');
        try {
            const data = await request();
            if (!data) return res.status(404).json({ error: 'Security updates for this month have not been released yet.' });
            res.set('Cache-Control', 'public, max-age=3600');
            return res.json(data);
        } catch (err) {
            const { status, error } = failure(err);
            return res.status(status).json({ error });
        }
    }

    app.get('/api/patch-tuesday/months', (req, res) =>
        respond(res, () => catalog?.expiresAt > now() ? catalog.data : fetchOnce('months')));

    app.get('/api/patch-tuesday/:id', (req, res) => {
        const { id } = req.params;
        if (!MONTH_ID.test(id)) {
            res.set('Cache-Control', 'no-store');
            return res.status(400).json({ error: 'Invalid month identifier. Expected format YYYY-Mon (e.g. 2026-Jun).' });
        }
        const canonical = id.slice(0, 5) + id[5].toUpperCase() + id.slice(6).toLowerCase();
        return respond(res, () => summary(canonical));
    });

    return async function refreshPatchTuesday() {
        try {
            const months = await fetchOnce('months');
            await fetchOnce(months[0].id);
        } catch {
            // load logs failures. Never replace the last good data with an error.
        }
    };
}
