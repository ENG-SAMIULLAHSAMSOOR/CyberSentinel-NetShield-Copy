const fs=require("fs"),vm=require("vm"),assert=require("assert"),path=require("path");
const source=fs.readFileSync(path.join(__dirname,"../modules/netshield/app.js"),"utf8");
// Isolate the observatory from later workspaces and their browser timers.
const start=source.indexOf("// Firewall Enforcement Observatory");
const end=source.indexOf("// NETSHIELD POLICY COMMAND CENTER",start);
assert(start>=0 && end>start,"Observatory source boundaries must exist");
const section=source.slice(start,end);
const nodes=new Map(),listeners={};
function node(id){
 if(!nodes.has(id)){
  const n={id,dataset:{},value:"",disabled:false,textContent:"",_html:"",classList:{toggle(){}},querySelector(){return null;}};
  Object.defineProperty(n,"innerHTML",{get(){return this._html;},set(v){this._html=v;for(const m of v.matchAll(/\bid="([^"]+)"/g))node(m[1]);}});
  nodes.set(id,n);
 }
 return nodes.get(id);
}
const esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
const tag=(v,k)=>'<span class="'+esc(k)+'">'+esc(v)+'</span>';
const now=new Date().toISOString();
const drop={id:"drop1",source:"172.16.137.72",source_port:"5353",destination:"224.0.0.251",destination_port:"5353",action:"DROP",protocol:"UDP",direction:"RECEIVE",time:"2026-12-05 22:53:05",observed_at:now};
const allow={...drop,id:"allow1",source:"192.168.1.10",destination:"10.0.0.7",destination_port:"443",action:"ALLOW",protocol:"TCP"};
let src={available:true,stamp:now,rows:[drop,allow],stat:{allowed:68,denied:332}};
const scheduledTimers = new Map();
let timerId = 0;
function registerTimer(fn, delay) {
 assert.strictEqual(typeof fn, "function");
 const id = ++timerId;
 scheduledTimers.set(id, {fn, delay});
 return id;
}
function removeTimer(id) {
 scheduledTimers.delete(id);
}
const ctx=vm.createContext({
 setInterval:registerTimer,
 clearInterval:removeTimer,
 setTimeout:registerTimer,
 clearTimeout:removeTimer,
 console,Date,Map,Set,JSON,Math,Number,String,Array,globalAssert:assert,drop,allow,
 $:node,escape:esc,num:v=>String(v??"—"),scalar:v=>esc(v??"—"),tag,unavailable:v=>'<p>'+esc(v)+'</p>',labStamp:v=>v||"—",
 ipClass:v=>String(v).startsWith("224.")?"Multicast":"Private IPv4",
 advancedCache:new Map(),arrivalRecords:[drop],lastLiveStatus:"available",liveBaseline:true,observedAllow:10,observedDrop:20,trafficHistory:[{t:Date.now()-4000,allow:5,drop:15},{t:Date.now(),allow:10,drop:10}],
 evidenceSource:()=>src,labStatus:()=>["LIVE LOG SAMPLE","good"],searchMatch:(r,q)=>Object.values(r).some(v=>String(v).toLowerCase().includes(q.toLowerCase())),
 table:(heads,rows)=>"<table>"+rows.map(r=>"<tr>"+r.map(v=>"<td>"+v+"</td>").join("")+"</tr>").join("")+"</table>",
 defenseRanks:()=>"ranks",defenseSocPanel:()=>"findings",queueMicrotask:()=>{},pollDefense:()=>{},pollLive:()=>{},detail:()=>{},page:"traffic",
 document:{
 body:{
  classList:{
   values:new Set(),
   add(...names){names.forEach(n=>this.values.add(n));},
   remove(...names){names.forEach(n=>this.values.delete(n));},
   contains(name){return this.values.has(name);},
   toggle(name,force){
    const enabled=force===undefined?!this.contains(name):Boolean(force);
    if(enabled)this.add(name);else this.remove(name);
    return enabled;
   }
  }
 },
 hidden:false,
 addEventListener:(type,fn)=>{(listeners[type]??=[]).push(fn);}}});
node("refreshMode").value="live";
vm.runInContext(section,ctx);
vm.runInContext(`
globalAssert(obsScene(drop,true).includes("DROP · LOG VERDICT"));
globalAssert(obsScene(drop,true).includes("M616 187H685"));
globalAssert(obsScene(allow,true).includes("ALLOW · LOG VERDICT"));
globalAssert(!obsScene(null,false).includes("obs-packet-animation"));
globalAssert(obsScene({...drop,source:"<script>"},false).includes("&lt;script&gt;"));
observatoryWorkspace();
globalAssert.equal($("obsRowCount").textContent,"2 / 2 matching");
globalAssert($("obsMetrics").innerHTML.includes("83.0%"));
globalAssert($("obsScene").innerHTML.includes("172.16.137.72:5353"));
globalAssert($("obsInspector").innerHTML.includes("Not established by this verdict"));
globalAssert($("obsTimeline").innerHTML.includes("50%"));
globalAssert($("obsDetection").innerHTML.includes("Not integrated"));
globalAssert.equal($("obsNext").disabled,true);
`,ctx);
listeners.click.forEach(fn=>fn({target:{closest:()=>({dataset:{obsI:"1"}})}}));
assert(node("obsInspector").innerHTML.includes("10.0.0.7:443"));
assert(node("obsFollow").textContent.includes("Resume"));
listeners.click.forEach(fn=>fn({target:{closest:()=>({dataset:{},id:"obsFollow"})}}));
assert(node("obsInspector").innerHTML.includes("172.16.137.72:5353"));
listeners.change.forEach(fn=>fn({target:{id:"obsVerdict",value:"ALLOW"}}));
assert.equal(node("obsRowCount").textContent,"1 / 2 matching");
assert(node("obsInspector").innerHTML.includes("10.0.0.7:443"));
listeners.input.forEach(fn=>fn({target:{id:"obsSearch",value:"not-present"}}));
assert.equal(node("obsRowCount").textContent,"0 / 2 matching");
assert(node("obsInspector").innerHTML.includes("No matching native log record"));
listeners.click.forEach(fn=>fn({target:{closest:()=>({dataset:{},id:"obsClear"})}}));
src={available:false,rows:[],stat:null,stamp:null};
vm.runInContext('arrivalRecords=[];lastLiveStatus="unavailable";observatoryWorkspace();',ctx);
assert(node("obsScene").innerHTML.includes("AWAITING EVIDENCE"));
assert(node("obsEvents").innerHTML.includes("Source unavailable"));
assert(!node("obsMetrics").innerHTML.includes("83.0%"));
console.log("Observatory UI fixture checks passed.");
