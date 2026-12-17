// Keep the large CVRF JSON off the UI thread. Reuse the API's validation,
// revision metadata and counting rules for the public MSRC fallback.
import { parseMonths, parseSummary } from '../../server/patchTuesdayRoutes.js';

self.onmessage = async ({ data: key }: MessageEvent<string>) => {
    try {
        const response = await fetch('/api/patch-tuesday/source/' + encodeURIComponent(key));
        if (!response.ok) throw new Error('MSRC unavailable');
        const raw = await response.json();
        const data = key === 'months' ? parseMonths(raw) : parseSummary(raw, key);
        self.postMessage({ data });
    } catch {
        self.postMessage({ data: null });
    }
};
