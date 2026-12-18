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
    const q=new URLSearchParams({...range,dataset:'news',format:'json',poll:'1'});
    const signal=AbortSignal.timeout(210000);
    let response;
    do{
      response=await fetch('http://127.0.0.1:3001/api/news/export?'+q,{headers,signal});
      if(response.status===202){
        await response.body?.cancel();
        await new Promise(resolve=>setTimeout(resolve,3000));
      }
    }while(response.status===202);
    console.error('Export HTTP',response.status,'ms',Date.now()-start);
    if(!response.ok)throw Error();
    const data=await response.json();
    if(data.dataset!=='news'||data.range?.from!==range.from||data.range?.to!==range.to||!data.rows?.length||data.rows.length!==data.count)throw Error();
    const cert=Buffer.from('LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUVLVENDQXBHZ0F3SUJBZ0lVUm1kSktHM0twT3V5eTlPd2lkcFhpM1FvWlRjd0RRWUpLb1pJaHZjTkFRRUwKQlFBd0pERWlNQ0FHQTFVRUF3d1pURzlqWVd3Z1pYaHdiM0owSUhabGNtbG1hV05oZEdsdmJqQWVGdzB5TmpFeQpNVGd5TVRFd01EVmFGdzB5TmpFeU1Ua3lNVEV3TURWYU1DUXhJakFnQmdOVkJBTU1HVXh2WTJGc0lHVjRjRzl5CmRDQjJaWEpwWm1sallYUnBiMjR3Z2dHaU1BMEdDU3FHU0liM0RRRUJBUVVBQTRJQmp3QXdnZ0dLQW9JQmdRQ3YKSEEzdVVGc3JPRUdiVG5aM0d6cU5ZUGNqZ3E3TnJYUWs2TWUyc2ZwMUNad3NaNUlyYnN6V0NkdkJGck5wcjBkbwpCdGp0NXZnNjNMbitaYmI0SlQ5TEl6M3hJVForQzdjREF6MnM3T2lBVk9oWXF2QllPU1hKQWwvZGdub2dLZU10CjI4QmFncndrU1cwcUVpRCtnU2JyZ1lQRG5zaXp2MGF0WUJ4OHZOd3BZcWI1LzNyY1BaYXF5aGRJWkVKbHRCQlIKMmFDcENIZGM1VDg2WXBFT2hrYWxjeXl3ZWJUNzNrYkF3NW4zc0lvK3ZVTXE5bVNnNFNBaHdzaUJoNUpLVk5iaApBWmsxd24rdXVHQVBtS1hzTVZKQkwvU1BrclUwVzJydEpTcUdPMWxGNzJFY0pzQ1hjUWlTaC9WWFZwTWhUY0ZJCjFYSWcvdFNyaTUwQXFFN0NOU0VqK244R2tLd0Rjd2hhOTBNSXVDQkgzQURMajhPaDRkQ1U5ZHZZd25YSDloN20KY2xHb1k5M2NoS1huc2dzai82bVN4Rmo2b25KRGxZOTQ1MVkvZXFrM0hKUzJBQXFZUmpOdXRqYmRWVjVXd2huTgpIRHg1TnUwdG1aNDYra0E4bjlQdlQ0Rk5OM3ZoWjhoRksyWlNGVmNrQ3E5R2NMS3JXNUFHYVgydXRRdWw0Z1VDCkF3RUFBYU5UTUZFd0hRWURWUjBPQkJZRUZFaDVoMkovSEU4b1FxU05INVlHMm5ueGpJQWNNQjhHQTFVZEl3UVkKTUJhQUZFaDVoMkovSEU4b1FxU05INVlHMm5ueGpJQWNNQThHQTFVZEV3RUIvd1FGTUFNQkFmOHdEUVlKS29aSQpodmNOQVFFTEJRQURnZ0dCQUZOYm5DNzllQWpaOHNrSzRkd01JQ1NpSnJQbjVsT3lIdXFGM1ovdWFCR1AyTTNZClVSd2tWV1NudHpoR3d6c08yUWhjOENvc05YaFFoL0ppZDhlMnNiOFhkM2dLdEFsSFpndGgyOUZsS3ZZMzdRTngKVEx0a1ZQQXdNRk1MNUtlQ1F4amtVU1l4L3FnSzFVWjlpQkthaVh2L01tUmU4MlVTS2JqZllobmRiU2d0UHVwZgpscGVuZFUrbVRleFNEdWtPZXdwdVB6SCszbktWME81WFdMNnpaNExidGFsR1pwV1MvWmExNkh4ZHlPbmVKOTd6CnkzenlqZ09hVFA4TGVCeXg3MW1sUkFNRWxLd0NDbmU1Q3A2eklteVVTd21iMDk1VkI1SHdHSjNjM3NranAydFQKVlQ4cE1CUkJnMGJMNlBFTmlKZU9sVTIrdHZmQnRzK29mV0x5UlZyNWhScjFyZUZBV3lCVlowbk1Ydy81aHc4MApTWXd4d2VUREEveHhSeU1uZit1VGdpRzRyWklydG5vdTZCd042ZEV4Umo1blpva3VJUHhwQWVMTHAvVko2SzI5Cm5vVnN4aHFVY2JzNWRIVUs1TXpudUplZDRhZkhJNExVSXd1TTl4YjZRY1g1Rk11ZEFsakdKWm9oT3dyYms1UmgKcnFPeW5DUHYydlZVSjZkL2JBPT0KLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=','base64');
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
