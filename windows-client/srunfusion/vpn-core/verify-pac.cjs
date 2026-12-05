// Executes generated synthetic PACs in an isolated JavaScript context.
const fs=require('node:fs');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const scripts=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
let assertions=0;
for(const [mode,script]of Object.entries(scripts)){
 const context=vm.createContext({dnsDomainIs:(host,suffix)=>host.endsWith(suffix),isInNet:(host,pattern,mask)=>{const ip=s=>s.split('.').reduce((a,b)=>((a<<8)|Number(b))>>>0,0);return (ip(host)&ip(mask))===(ip(pattern)&ip(mask));}});
 vm.runInContext(script,context,{timeout:100});
 const run=host=>vm.runInContext(`FindProxyForURL(${JSON.stringify('https://'+host+'/')},${JSON.stringify(host)})`,context,{timeout:100});
 for(const hostof of ['portal.example.edu','other.example.edu','10.2.3.4']){assert.equal(run(hostof),'PROXY 127.0.0.1:18082');assertions++;}
 const expected=mode==='direct'?'DIRECT':'PROXY 127.0.0.1:7890';assert.equal(run('internet.test'),expected);assertions++;
 if(mode==='originalPac'){assert.equal(run('direct.test'),'DIRECT');assertions++;}
}
console.log(JSON.stringify({result:'passed',assertions,boundary:'Synthetic generated PAC only; no system settings or external requests.'}));
