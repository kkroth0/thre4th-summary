import type { StoryCard, StorySource } from '@/pages/newsletterView';
import { isPublicIpv4, isPublicIpv6 } from './iocExtract';

export interface NewsIndicator {
  value: string; kind: 'ip' | 'domain'; lastSeen: string;
  evidence: { storyId: string; source: StorySource; actors: { id: string; name: string }[]; malware: { id: string; name: string }[] }[];
}
export function collectNewsIndicators<T extends StorySource>(stories: StoryCard<T>[], only?: NewsIndicator["kind"]): NewsIndicator[] {
  const result = new Map<string, NewsIndicator>();
  const kinds = only ? [only] : ['ip', 'domain'] as const;
  const links = new Map<string, Set<string>>();
  for (const story of stories) for (const source of story.sources) {
    const published = Date.parse(source.pubDate);
    for (const kind of kinds) {
      const values = kind === 'ip' ? source.iocs?.ips : source.iocs?.domains;
      for (const raw of values || []) {
        if (typeof raw !== 'string') continue;
        const value = raw.trim().toLowerCase();
        if (kind === 'ip' ? !isPublicIpv4(value) && !isPublicIpv6(value) : !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(value)) continue;
        const key = `${kind}:${value}`; const row = result.get(key) || { value, kind, lastSeen: source.pubDate, evidence: [] };
        let duplicate = false;
        if (row.evidence.length) {
          // Index links only for repeated indicators. Some span thousands of reports.
          let seen = links.get(key);
          if (!seen) {
            seen = new Set([row.evidence[0].source.link]);
            links.set(key, seen);
          }
          duplicate = seen.has(source.link);
          seen.add(source.link);
        }
        if (!duplicate) {
          row.evidence.push({ storyId: story.storyId, source, actors: source.actors || [], malware: source.malware || [] });
        }
        if (row.lastSeen !== source.pubDate && Number.isFinite(published) && (!Number.isFinite(Date.parse(row.lastSeen)) || published > Date.parse(row.lastSeen))) row.lastSeen = source.pubDate;
        result.set(key, row);
      }
    }
  }
  return [...result.values()].sort((a, b) => String(b.lastSeen).localeCompare(String(a.lastSeen)) || a.value.localeCompare(b.value));
}
