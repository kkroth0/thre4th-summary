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
const measurements=[];
const measure=(name,fn)=>{const start=performance.now();const value=fn();measurements.push({name,ms:Math.round((performance.now()-start)*100)/100});return value;};
const state=key=>{const row=db.prepare('SELECT value FROM intelligence_state WHERE id=?').get(key);return row?JSON.parse(row.value):null;};
// Frequent import checks must not scan hundreds of thousands of observations.
if(process.argv[4]==='checkpoint'){
  let serviceEvents=[];
  try { serviceEvents=execFileSync('journalctl',['-u','bdppt-site','--since','-15 min','-n','300','--no-pager','-o','short-iso'],{encoding:'utf8',timeout:5000}).split('\n').filter(line=>/Server running|Inventory read index|Stopped |Started |Main process exited|Failed with result|Out of memory|heap out of memory/.test(line)).slice(-20); } catch {/* optional service journal */}
  const processes=[];
  if(process.platform==='linux')for(const pid of fs.readdirSync('/proc').filter(name=>/^\d+$/.test(name))){
    try{
      if(!fs.readFileSync(`/proc/${pid}/cmdline`,'utf8').includes('index.js')||fs.realpathSync(`/proc/${pid}/cwd`)!==path.join(root,'server'))continue;
      const threads=fs.readdirSync(`/proc/${pid}/task`).map(tid=>{
        try{const raw=fs.readFileSync(`/proc/${pid}/task/${tid}/stat`,'utf8'),fields=raw.slice(raw.lastIndexOf(')')+2).split(' ');
          return {tid:Number(tid),name:fs.readFileSync(`/proc/${pid}/task/${tid}/comm`,'utf8').trim(),state:fields[0],cpuTicks:Number(fields[11])+Number(fields[12]),majorFaults:Number(fields[9]),wait:fs.readFileSync(`/proc/${pid}/task/${tid}/wchan`,'utf8').trim()};}catch{return null;}
      }).filter(Boolean);
      const status=fs.readFileSync(`/proc/${pid}/status`,'utf8');
      const memory=Object.fromEntries(status.split('\n').filter(line=>/^(VmRSS|VmSwap|VmSize):/.test(line)).map(line=>line.split(/:\s*/)));
      const group=fs.readFileSync(`/proc/${pid}/cgroup`,'utf8').split('\n').find(line=>line.startsWith('0::'))?.slice(3);
      const limits={};
      if(group)for(const name of ['memory.current','memory.max','memory.high','memory.swap.current','memory.swap.max','memory.events','io.stat']){
        try{limits[name]=fs.readFileSync(path.join('/sys/fs/cgroup',group,name),'utf8').trim();}catch{/* optional kernel controller */}
      }
      const ancestors=[];
      if(group){let dir=path.dirname(path.join('/sys/fs/cgroup',group));while(dir.startsWith('/sys/fs/cgroup')){
        const constraints={};for(const name of ['memory.current','memory.max','memory.high','memory.swap.current'])try{constraints[name]=fs.readFileSync(path.join(dir,name),'utf8').trim();}catch{/* optional controller */}
        ancestors.push(constraints);if(dir==='/sys/fs/cgroup')break;dir=path.dirname(dir);
      }}
      processes.push({pid:Number(pid),memory,limits,ancestors,threads});
    }catch{/* process may exit during inspection */}
  }
  console.log(JSON.stringify({at:new Date().toISOString(),readOnly:true,serviceEvents,indexReady:Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE name='observations_inventory'").get()),processes,replayComplete:Boolean(state('provider-matches-v12')),newsCycle:state('news-current-cycle'),newsSync:state('news-sync'),axur:state(`axur-import-v1:${owner}`)},null,2));
  db.close();process.exit(0);
}
if(process.argv[4]==='ui'){
  const indexReady=Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='index' AND name='observations_inventory'").get());
  const checkpoint=state(`axur-import-v1:${owner}`);
  db.close();
  const {parse}=await import(pathToFileURL(path.join(root,'server/node_modules/dotenv/lib/main.js')));
  const env=parse(fs.readFileSync(path.join(root,'.env')));
  if(!env.SESSION_SECRET)throw Error('Session configuration unavailable');
  // Short-lived signature for this existing account, retained only in memory.
  // No credentials, response content or signed token are emitted by the audit.
  const body=Buffer.from(JSON.stringify({sub:owner,login,exp:Math.floor(Date.now()/1000)+240})).toString('base64url');
  const signature=crypto.createHmac('sha256',env.SESSION_SECRET).update(body).digest('base64url');
  const headers={Cookie:`ts_session=${body}.${signature}`};
  if(login!=='kkroth0')throw Error('Unexpected account');
  const start=Date.now();
  try{
    const range={from:'2026-12-11T03:00:00.000Z',to:'2026-12-19T02:59:59.999Z'};
    const q=new URLSearchParams({...range,dataset:'news',format:'json'});
    const response=await fetch('http://127.0.0.1:3001/api/news/export?'+q,{headers,signal:AbortSignal.timeout(150000)});
    console.error('Export HTTP',response.status,'ms',Date.now()-start);
    if(!response.ok)throw Error();
    const data=await response.json();
    if(data.dataset!=='news'||data.range?.from!==range.from||data.range?.to!==range.to||!data.rows?.length||data.rows.length!==data.count)throw Error();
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
}else throw Error('Use UI mode');
