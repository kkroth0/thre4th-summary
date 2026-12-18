import { newsExportRows } from '../../server/newsExport.js';
/** Date inputs represent whole days in the browser's local timezone. */
export function newsExportRange(from: string, to: string) {
  const date = (value: string, end: boolean) => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) throw new Error('Invalid date');
    const [year, month, day] = value.split('-').map(Number);
    const result = new Date(year, month - 1, day);
    if (result.getFullYear() !== year || result.getMonth() !== month - 1 || result.getDate() !== day) throw new Error('Invalid date');
    if (end) result.setHours(23, 59, 59, 999);
    return result.toISOString();
  };
  if (from > to) throw new Error('Invalid range');
  return { from: date(from, false), to: date(to, true) };
}

export interface LoadedPublication {
  link: string;
  pubDate: string;
  firstCollectedAt?: string;
  archivedAt?: string;
}

export function loadedNewsExport(items: LoadedPublication[], dataset: 'news' | 'iocs', range: { from: string; to: string }) {
  const start = Date.parse(range.from), end = Date.parse(range.to);
  const selected = items.flatMap(item => {
    const published = Date.parse(item.pubDate);
    const time = [published, Date.parse(item.firstCollectedAt || ''), Date.parse(item.archivedAt || '')].find(Number.isFinite);
    if (time === undefined || time < start || time > end) return [];
    return [Number.isFinite(published) ? item : { ...item, pubDate: new Date(time).toISOString(), dateInferred: true }];
  }).sort((a, b) => Date.parse(b.pubDate) - Date.parse(a.pubDate) || a.link.localeCompare(b.link));
  return { dataset, range, rows: newsExportRows(selected, dataset), loadedOnly: true };
}

function pause(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    signal.throwIfAborted();
    const abort = () => { clearTimeout(timer); reject(signal.reason); };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', abort);
      resolve();
    }, ms);
    signal.addEventListener('abort', abort, { once: true });
  });
}

// The API returns 202 only for clients that opt in. Never save that JSON as a
// file. A lost gateway response can be retried against the shared source read.
export async function requestNewsExport(url: string, signal: AbortSignal, wait = pause) {
  let retries = 0;
  while (true) {
    signal.throwIfAborted();
    const response = await fetch(url, { signal, cache: 'no-store' });
    const transient = [502, 504, 524].includes(response.status);
    if (response.status !== 202 && !(transient && retries++ < 1)) return response;
    await response.body?.cancel();
    const delay = Math.min(10, Math.max(1, Number(response.headers.get('Retry-After')) || 3));
    await wait(delay * 1000, signal);
  }
}
