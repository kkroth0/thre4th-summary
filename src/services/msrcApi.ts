// Microsoft Patch Tuesday (MSRC CVRF v3.0) client service.
// Prefer compact summaries from the API. If the VPS is slow, use the same
// public Microsoft data through Pages and normalize it in a worker.

export interface PatchTuesdayMonth {
    id: string; // e.g. "2026-Jun"
    title: string; // e.g. "June 2026 Security Updates"
    initialReleaseDate: string;
    currentReleaseDate: string;
}

export interface PatchTuesdayTotals {
    // Microsoft's own patch set. Upstream republications (Chromium, Azure Linux
    // packages) are excluded from every field here and counted in `upstream`
    // instead, so these are the numbers that describe what Microsoft shipped.
    total: number;
    critical: number;
    important: number;
    moderate: number;
    low: number;
    unknown: number;
    exploited: number;
    disclosed: number;
    exploitMoreLikely: number;
    upstream: number;
}

export interface NamedCount {
    name: string;
    count: number;
}

export interface PatchVulnerability {
    cve: string;
    title: string;
    description: string;
    cwe: string;
    severity: string; // Critical | Important | Moderate | Low | Unknown
    impact: string; // Remote Code Execution, Elevation of Privilege, ...
    cvss: number | null;
    vector: string;
    exploited: boolean;
    publiclyDisclosed: boolean;
    exploitability: string; // Exploitation More Likely / Less Likely / Unlikely / N/A
    upstream: boolean; // Chrome CVE or Azure Linux package, republished by Microsoft — not a Microsoft bug
    family: string;
    productCount: number;
    kbs: { kb: string; url: string }[];
    releaseDate: string | null;
}

export interface PatchTuesdaySummary {
    id: string;
    title: string;
    initialReleaseDate: string | null;
    currentReleaseDate: string | null;
    totals: PatchTuesdayTotals;
    byImpact: NamedCount[];
    byFamily: NamedCount[];
    topCves: PatchVulnerability[];
    vulnerabilities: PatchVulnerability[];
}

function load<T>(key: string): Promise<T> {
    const controller = new AbortController();
    let worker: Worker | undefined;
    let fallbackStarted = false;
    let primaryFailed = false;
    let fallbackFailed = false;
    let slow: ReturnType<typeof setTimeout>, deadline: ReturnType<typeof setTimeout>;

    return new Promise<T>((resolve, reject) => {
        const failed = () => {
            fallbackFailed = true;
            if (primaryFailed) reject(new Error('MSRC unavailable'));
        };
        const fallback = () => {
            if (fallbackStarted || controller.signal.aborted) return;
            fallbackStarted = true;
            try {
                worker = new Worker(new URL('../workers/patchTuesday.worker.ts', import.meta.url), { type: 'module' });
                worker.onmessage = ({ data }) => data?.data ? resolve(data.data) : failed();
                worker.onerror = failed;
                worker.postMessage(key);
            } catch {
                failed();
            }
        };
        slow = setTimeout(fallback, 4000);
        deadline = setTimeout(() => reject(new Error('MSRC timeout')), 45000);
        fetch('/api/patch-tuesday/' + encodeURIComponent(key), { signal: controller.signal })
            .then(async res => {
                if (res.status >= 400 && res.status < 500) {
                    reject(new Error(`Request failed (${res.status})`));
                    return;
                }
                if (!res.ok) throw new Error('API unavailable');
                resolve(await res.json());
            })
            .catch(error => {
                primaryFailed = true;
                if (fallbackFailed) reject(error);
                else fallback();
            });
    }).finally(() => {
        clearTimeout(slow);
        clearTimeout(deadline);
        controller.abort();
        worker?.terminate();
    });
}

export const fetchPatchTuesdayMonths = () => load<PatchTuesdayMonth[]>('months');

export const fetchPatchTuesdaySummary = (id: string) => load<PatchTuesdaySummary>(id);
