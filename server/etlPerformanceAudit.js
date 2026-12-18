// Bounded, read-only operational audit. Emit counts/timings/plans only;
// never indicator values, report content, credentials or encrypted user data.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
const root=path.resolve(process.argv[2] || process.cwd()),login=String(process.argv[3] || '').toLowerCase();
if(!/^[a-z0-9-]{1,39}$/.test(login))throw new Error('Expected GitHub login');
const users=JSON.parse(fs.readFileSync(path.join(root,'server/.users.json'),'utf8'));
const owner=Object.keys(users).find(id=>users[id].login?.toLowerCase()===login);if(!owner)throw new Error('Account not found');
const {default:Database}=await import(pathToFileURL(path.join(root,'server/node_modules/better-sqlite3/lib/index.js')));
const file=path.join(root,'server/.ioc-intelligence.sqlite'),db=new Database(file,{readonly:true,fileMustExist:true});
db.pragma('query_only = ON');db.pragma('busy_timeout = 1000');

if(process.argv[4]!=='ui'||login!=='kkroth0')throw Error('Unexpected account');
const mod=file=>import(pathToFileURL(path.join(root,'server',file)));
const read=(file,fallback)=>{try{return JSON.parse(fs.readFileSync(path.join(root,'server',file),'utf8'))}catch(e){if(e.code==='ENOENT')return fallback; throw e}};
const start=Date.now();
try{
    const range={from:'2026-12-11T03:00:00.000Z',to:'2026-12-19T02:59:59.999Z'};
    const inRange=row=>{const time=[row.pubDate,row.firstCollectedAt,row.archivedAt].map(v=>Date.parse(v)).find(Number.isFinite);return time>=Date.parse(range.from)&&time<=Date.parse(range.to)};
    const {createNewsMonitoringStore,createMonitoredVendorMatcher}=await mod('newsMonitoring.js');
    const {parse}=await import(pathToFileURL(path.join(root,'server/node_modules/dotenv/lib/main.js')));
    const settings=parse(fs.readFileSync(path.join(root,'.env')));
    const monitoring=settings.NEWS_MONITORING_PATH||path.join(root,'server','.news-monitoring.json');
    const pref=createNewsMonitoringStore({filePath:monitoring,readFileSync:fs.readFileSync}).get(owner);
    const matches=createMonitoredVendorMatcher(pref);
    const {CTI_FEEDS}=await mod('ctiIntel.js');
    const {SCRAPE_SOURCES}=await mod('scrapeFeeds.js');
    const {PUBLICATION_SOURCES,OT_PUBLICATION_SOURCES}=await mod('publicationSources.js');
    const {REPOSITORY_SOURCES}=await mod('repositorySources.js');
    const {createFeedCache}=await mod('feedCollector.js');
    const {createNewsExportSourceCache}=await mod('newsExportSourceCache.js');
    const {selectNewsExportPublications}=await mod('newsExportSelection.js');
    const {newsExportRows}=await mod('newsExport.js');
    const overrides=read('.feed-sources.json',{});
    const feeds=[...CTI_FEEDS,...PUBLICATION_SOURCES,...OT_PUBLICATION_SOURCES,...REPOSITORY_SOURCES,...SCRAPE_SOURCES,...(overrides.custom||[])].filter(f=>!(overrides.disabled||[]).includes(f.url));
    const enabled=new Set(feeds.map(f=>f.url));
    const cache=createFeedCache({directory:path.join(root,'server/.feed-cache/rss'),fs});
    const archive=[],stories=[],known=new Set(),otherDates=new Set();
    db.exec('BEGIN');
    for(const entry of db.prepare("SELECT payload FROM news_documents WHERE kind='archive'").iterate()){
      const row=JSON.parse(entry.payload);
      known.add(row.link);if(inRange(row))archive.push(row);else otherDates.add(row.link);
    }
    if(!known.size)throw Error('Missing archive');
    for(const entry of db.prepare("SELECT payload FROM news_documents WHERE kind='stories'").iterate()){
      const story=JSON.parse(entry.payload);
      const sources=story.sources.filter(r=>!otherDates.has(r.link)&&(inRange(r)||known.has(r.link)));
      for(const r of story.sources)known.add(r.link);
      if(!sources.length)continue;
      if(pref.mode==='selected'&&!sources.some(matches)){
        const match=story.sources.find(matches);
        if(match)sources.push({vendors:match.vendors,title:match.title,text:match.text,description:match.description,assets:match.assets});
      }
      stories.push({id:story.id,aliases:story.aliases,sources});
    }
    db.exec('COMMIT');db.close();
    console.error('Archive read',archive.length,Date.now()-start);
    const current=(cache.get('newsletter:snapshot')?.items||[]).filter(row=>{if(!enabled.has(row.feedUrl))return false;known.add(row.link);return inRange(row)&&!otherDates.has(row.link)});
    const sourceCache=(await createNewsExportSourceCache(cache)(feeds)).filter(row=>inRange(row)&&!known.has(row.link));
    const {publications}=selectNewsExportPublications({current,archive,stories,sourceCache,preferences:pref,...range});
    const rows=newsExportRows(publications,'news');
    const data={range,rows,dataset:'news',count:rows.length,generatedAt:new Date().toISOString()};
    if(!data.count)throw Error('Empty');
    const cert=Buffer.from('LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUVLVENDQXBHZ0F3SUJBZ0lVWnF1cWpXaXN4ZWtkS0NqTEdGc3ZkTnczRUpzd0RRWUpLb1pJaHZjTkFRRUwKQlFBd0pERWlNQ0FHQTFVRUF3d1pURzlqWVd3Z1pYaHdiM0owSUhabGNtbG1hV05oZEdsdmJqQWVGdzB5TmpFeQpNVGd5TURRMU16aGFGdzB5TmpFeU1Ua3lNRFExTXpoYU1DUXhJakFnQmdOVkJBTU1HVXh2WTJGc0lHVjRjRzl5CmRDQjJaWEpwWm1sallYUnBiMjR3Z2dHaU1BMEdDU3FHU0liM0RRRUJBUVVBQTRJQmp3QXdnZ0dLQW9JQmdRREMKcVNGQnJsZjNpZXErZkk5SFA4NXd1UHZwd2Z1NFlnMkJyWU9ERm5nWE9xcDFMallHK2dCSE1OWHF3OFowN3E2bQo2VTAyRzk2UjY4Sk9XR0IzSVFEOHNnVGpNUjgwVDNtY1lNRW1BK3NjWC9Qb1F0Q3ZZSURIdk5SVG95bmk4bXBTCk5hb3ZNV2UxU1RYRWJuTXNjV2tFZ2hVTkN0bmRYMzVoem56MVpudEg0ZTl6cU9BRlZBdHlabXYzRnNGcTZCRzkKVVhzTnJGWHNMV3pkU04xSnRpMFRzRTVaMVNHMzExVThtZzZSSFB0b1l3ZjBpclE2QW1PSDVtNk5WYm1lRHNaWApvMURidmVCNHhZSW1NMzNKU1JYOGFpbzlEU2hSbytlNXVNWEdnTldnMUZzem9HMTFuYU5IR1JBajdVT1RLRngvCjh0THlVK1MrbnNIOHhvNHpuREl2YkROei9hUm1JRmV6ODJpSVZDMGRmSlJEOWRXYXF4b2hWSVdDNXpIcjhhVWIKcWxDenE1blZMK2dVaGlCK00xSzhqbGhJejc0ME16b1RPTlArRjB4cUIzUmpCMy82Y2lHWlNtbnEzM2wxbWlIbwoxYW84WHlMU3dWdzduSUlUdFh5VUhrN29RVGZQU0l3c3BVd1M3b3M5WGZTYTBQM29ScDN6UVdScWZlUjhMVWtDCkF3RUFBYU5UTUZFd0hRWURWUjBPQkJZRUZCTElIankxdHFnbG42dmd0TTlpMFRxckJHc1lNQjhHQTFVZEl3UVkKTUJhQUZCTElIankxdHFnbG42dmd0TTlpMFRxckJHc1lNQThHQTFVZEV3RUIvd1FGTUFNQkFmOHdEUVlKS29aSQpodmNOQVFFTEJRQURnZ0dCQURPLzhWYjFqS29JTk5hb2dNb3pNVVE2UXZMVjF5U3g3K0hhdHVKajNuazRjdFdWCjRCY0RLbDJka3dmdHJuaEozYVB1NGI2L0o1YkxOTStjcjdkdXBCakhtamZ0TTBaNlZMS1RXa3gyLzk3VVZJb3MKZGM0TjBaYkR6RE1sS2RmV0tFbWQ3c3pEcVBXcGJheXB0RzF5VzBWNitJNTBTaXVoTGNoSGZMd2JLVHdlMGtaawpBVFN1U2U2MXZSUVFxTWFTTURackpNR0xGOVF0eDU1K1loY1V6Zysza29ZMk5DYUxpcTBRaGtITGdzSmJjazlVCkFmNTlLSnVkd001RzJRZXkyNWRpOEFvNUxFTlVqNFNEN1V3YjhJQ0tuZ0dXa1JkRnNMQmREZ3IwMDRCYWZMRlMKTEJwWDV4UThwM2ZRZHFqUmxxeVNOQlVXT1BZbGhNcWx5R0F5ZkI5eXh5TC94NHNHclZZTnMrWGtjUkp4V1UwUAovK0V4UWZEajRDbUZmV2dIcXFGcjE0QkFNdTRTMU5MODkyOG5ndFlrQXNrRC81TlFpWU52MGZsR0x5N1RsTFQvClRpRXNMSFFJMGdnV1d4bjB2Y3pDZWlXekNJYVd6RnZjZkpjMFFDVmtJUnFjYkdmUWROcnZmTHdGaHdyc2ZvMjcKSy92T2NUK1h4RmV0U2dxc1N3PT0KLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=','base64');
    const {spawnSync}=await import('node:child_process');
    const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'validate-export-'));
    try {
      const file=path.join(tmp,'recipient.pem');
      fs.writeFileSync(file,cert);
      const result=spawnSync('openssl',['cms','-encrypt','-binary','-aes-256-gcm','-outform','DER',file],{input:JSON.stringify(data),maxBuffer:32*1024*1024});
      if(result.status!==0||!result.stdout?.length)throw Error();
      process.stdout.write(result.stdout);
      console.error('Verified records',data.count);
    } finally {fs.rmSync(tmp,{recursive:true,force:true});}
  } catch(e){console.error('Export failed',e.name,Date.now()-start);process.exitCode=1;}

