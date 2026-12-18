import { createHash, randomUUID } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { pipeline } from 'node:stream/promises';
import { completeNewsFeed } from './newsQuality.js';
import { filterMonitoredNews } from './newsMonitoring.js';

// Immutable store arrays identify each published revision. Cache only the HTTP
// projection; SQLite and retained evidence remain the source of truth. Private
// selections are partitioned by owner and normalized preferences/query values.
export function createNewsFeedResponse({ maxBytes = 32 * 1024 * 1024, maxEntries = 8 } = {}) {
  let previous, completed, revision, bytes = 0;
  const responses = new Map();
  return ({ current, archive, stories, owner, preferences, query = {} }) => {
    if (!previous || previous.current !== current || previous.archive !== archive || previous.stories !== stories) {
      completed = completeNewsFeed(current, archive);
      revision = randomUUID();
      previous = { current, archive, stories }; responses.clear(); bytes = 0;
    }
    const filters = {
      minScore: parseInt(query.minScore, 10), severity: String(query.severity || ''),
      category: String(query.category || '').toLowerCase(), layer: parseInt(query.layer, 10), sort: String(query.sort || 'date'),
    };
    const key = JSON.stringify([owner, preferences, filters]);
    const streaming = query.stream === '1';
    // A validator for this immutable selection, without serializing the entire
    // history just to answer a conditional request. Restarts invalidate it.
    const etag = streaming && '"' + createHash('sha256').update(revision).update(key).digest('hex') + '"';
    if (!streaming && responses.has(key)) {
      const hit = responses.get(key); responses.delete(key); responses.set(key, hit); return hit;
    }
    let data = filterMonitoredNews(completed, preferences, stories);
    if (!Number.isNaN(filters.minScore)) data = data.filter(row => (row.score || 0) >= filters.minScore);
    if (filters.severity) data = data.filter(row => row.severity === filters.severity);
    if (filters.layer) data = data.filter(row => row.layer === filters.layer);
    if (filters.category) data = data.filter(row => (row.categories || []).some(category => category.toLowerCase().includes(filters.category)));
    if (filters.sort === 'relevance') data = [...data].sort((a, b) => (b.score || 0) - (a.score || 0) || new Date(b.pubDate) - new Date(a.pubDate));
    if (streaming) return { data, etag };
    const body = JSON.stringify(data), size = Buffer.byteLength(body);
    const value = { body, etag: '"' + createHash('sha256').update(body).digest('hex') + '"', size };
    if (size <= maxBytes) {
      while (responses.size && (bytes + size > maxBytes || responses.size >= maxEntries)) {
        const oldest = responses.keys().next().value; bytes -= responses.get(oldest).size; responses.delete(oldest);
      }
      responses.set(key, value); bytes += size;
    }
    return value;
  };
}

// The preview is for display only. Send the authoritative snapshot in its
// original order so grouping and ties match the legacy JSON endpoint.
export async function* newsBatches(data, flushPreview) {
  const preview = data.length > 100
    ? data.map(row => ({ row, time: Date.parse(row.pubDate) || 0 }))
      .sort((a, b) => b.time - a.time).slice(0, 100).map(entry => entry.row)
    : [];
  yield JSON.stringify({ total: data.length, preview }) + '\n';
  if (preview.length) flushPreview?.();
  for (let offset = 0; offset < data.length; offset += 200) {
    await setImmediate();
    yield JSON.stringify(data.slice(offset, offset + 200)) + '\n';
  }
}

export function streamNews(res, data) {
  res.set('Content-Type', 'application/x-ndjson; charset=utf-8');
  return pipeline(newsBatches(data, () => res.flush?.()), res);
}
