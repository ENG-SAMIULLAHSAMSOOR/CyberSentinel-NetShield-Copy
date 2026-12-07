// Copyright 2026 The CyberSentinel contributors
// SPDX-License-Identifier: Apache-2.0
"use strict";
const $=id=>document.getElementById(id);
let token="",data=null,page="overview",busy=false,selectedRule=null,ruleFilter="",actionFilter="";
const escape=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
const num=v=>v===undefined||v===null?"—":Number(v).toLocaleString();
const tag=(v,kind="")=>'<span class="tag '+kind+'">'+escape(v)+'</span>';
const ruleAction=v=>tag(v,v==="Allow"?"good":v==="Block"?"bad":"");
const yes=v=>tag(v,v==="True"?"good":v==="False"?"warn":"");
const unavailable=msg=>'<div class="empty">'+escape(msg)+'</div>';
const line=(label,value)=>'<div class="line"><span>'+escape(label)+'</span><b>'+value+'</b></div>';
const table=(heads,rows,message="No records available.")=>rows.length?'<div class="table-scroll"><table><thead><tr>'+heads.map(h=>'<th>'+escape(h)+'</th>').join("")+'</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map(v=>'<td>'+v+'</td>').join("")+'</tr>').join("")+'</tbody></table></div>':unavailable(message);
function section(k){return data?.[k]?.status==="available"?data[k].data:null;}
function single(k){return section(k)?.[0]??null;}
function message(text=""){$("error").hidden=!text;$("error").textContent=text;}
async function request(){
 const response=await fetch("/api/snapshot",{headers:{Authorization:"Bearer "+token},cache:"no-store",signal:AbortSignal.timeout(75000)});
 const r=await response.json();if(!response.ok)throw Error(r.error||"Request failed");return r;
}
const titles={threats:"Threat Logs",overview:"Firewall Control Center",traffic:"Live Firewall Traffic",rules:"Security Policy Rules",profiles:"Firewall Profiles",nat:"NAT Rules",objects:"Address Objects",zones:"Security Zones",ips:"Intrusion Detection & Prevention",apps:"Application Control",dns:"DNS & Web Filtering",intel:"IP Reputation",interfaces:"Network Interfaces",sessions:"TCP Session Monitor",vpn:"VPN Management",reports:"Firewall Reports",audit:"Audit History"};
const planned={
 threats:"Threat-event ingestion into this firewall dashboard is not connected. Native firewall allow/drop records remain available under Live Traffic when logging is readable.",
 nat:"Network address translation requires an actual gateway or routing/NAT backend. No NAT configuration is connected in this host-monitoring version.",
 objects:"Named network address objects and reusable rule groups are planned. This version displays native Windows Firewall policies without creating objects.",
 zones:"The topology illustrates WAN, LAN and DMZ. Actual zone definitions must be configured and validated on a routed lab gateway; interface names alone cannot establish a security zone.",
 ips:"CyberSentinel has a heuristic detection engine, but inline packet inspection and prevention are not integrated. These counters remain unavailable.",
 apps:"Native Windows Firewall supports program-scoped rules, but application-aware inspection and custom application-control administration are not connected yet.",
 dns:"DNS category and website-filtering enforcement require a dedicated filtering service or gateway. This version does not claim to inspect or block domains.",
 intel:"CyberSentinel supports locally imported threat indicators. A firewall reputation-enforcement integration is not connected in this module.",
 vpn:"Tunnel configuration and state need a VPN backend. No VPN management actions are enabled.",
 audit:"Policy-change audit collection is not connected. NetShield itself makes no policy or system changes."
};
function ruleTable(rules,limit=500){
 return table(["Rule name","Direction","Profile","Action","Enabled"],rules.slice(0,limit).map(r=>['<button data-rule="'+escape(r.id)+'">'+escape(r.name)+'</button>',escape(r.direction),escape(r.profile),ruleAction(r.action),yes(r.enabled)]),"No firewall rules match this filter.");
}
function renderRule(id){
 const r=single("rules")?.items?.find(x=>x.id===id);
 if(!r){$("policy").innerHTML=unavailable("Select a rule in the matrix.");return;}
 selectedRule=id;
 const html='<div class="rule-inspection"><div class="inspection-heading"><b>Rule Inspection</b>'+tag("Native rule")+'</div><h3>'+escape(r.name)+'</h3>'+line("Source zone","Not mapped")+line("Destination zone","Not mapped")+line("Service",escape(r.service||"Not collected"))+line("Action",ruleAction(r.action))+line("Log","Not attributed")+line("Direction",escape(r.direction))+line("Profile",escape(r.profile))+line("Status",yes(r.enabled))+'</div><div class="hint">Live rule configuration, not a verified packet decision. Source: '+escape(r.source)+'.</div>';
 $("policy").innerHTML=html;const target=$("selectedRuleDetail");if(target)target.innerHTML=html;
}
function overview(){
 const profiles=section("profiles"),rules=single("rules"),logs=single("logs"),sessions=single("sessions"),interfaces=section("interfaces");
 const m=[["<svg class=\"uiicon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"7\" r=\"4\"/><path d=\"M4 21v-3a8 8 0 0 1 16 0v3M3 5a3 3 0 0 0 0 6m18-6a3 3 0 0 1 0 6\"/></svg>","Active Sessions",sessions?.established,"Established TCP connections"],["<svg class=\"uiicon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M3 7h18l-5-4M21 17H3l5 4M21 7l-5 4M3 17l5-4\"/></svg>","Allowed Traffic",logs?.allowed,logs?"Sampled allow log records":"Logging unavailable"],["<svg class=\"uiicon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M5 19 19 5\"/></svg>","Denied Traffic",logs?.denied,logs?"Sampled drop log records":"Logging unavailable"],["<svg class=\"uiicon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><rect x=\"5\" y=\"3\" width=\"14\" height=\"18\" rx=\"1\"/><path d=\"M8 8h8M8 12h8M8 16h5\"/></svg>","Policy Rules",rules?.total,rules?num(rules.enabled)+" enabled":"Configuration unavailable"],["<svg class=\"uiicon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M12 2L21 6v6c0 5-3 8-9 10-6-2-9-5-9-10V6zM12 7v6m0 4v1\"/></svg>","IPS Events",null,"No inline IPS backend"]];
 $("metrics").innerHTML=m.map(([icon,label,value,note])=>'<div class="metric"><span class="symbol">'+icon+'</span><div><label>'+escape(label)+'</label><strong>'+num(value)+'</strong><small>'+escape(note)+'</small></div></div>').join("");
 const enabled=profiles?.filter(x=>x.enabled==="True").length;
 let health=line("Firewall engine",profiles?tag("Readable","good"):tag("Unavailable","warn"))+line("Policy verification",profiles&&rules?tag("Config read","good"):tag("Pending","warn"))+line("Response mode",tag("Read only"))+line("Enabled profiles",profiles?escape(enabled+" / "+profiles.length):"—")+line("Packet log access",logs?tag("Readable","good"):tag("Unavailable","warn"));
 $("health").innerHTML=health+'<button class="health-link" data-go="profiles">Inspect firewall profiles →</button><div class="hint">Windows Firewall configuration is connected. No policy changes or inline gateway enforcement.</div>';
 const items=rules?.items||[];
 const readable=items.filter(r=>r.enabled==="True"&&!String(r.name).startsWith("@"));
 const preview=[...readable,...items.filter(r=>!readable.includes(r))];
 $("matrix").innerHTML=rules?table(["Priority","Rule name","Source zone","Destination zone","Service","Action","Hits","Status"],preview.slice(0,5).map(r=>["—",'<button data-rule="'+escape(r.id)+'" title="'+escape(r.name)+'">'+escape(r.name)+'</button>',"—","—",escape(r.service||"—"),ruleAction(r.action),"—",tag(r.enabled==="True"?"Enabled":"Disabled",r.enabled==="True"?"good":"warn")]))+'<p class="matrix-note">Live representative rules; priority, zones, service and hits are not exposed by this snapshot.</p>':unavailable("Firewall rules unavailable. Run as Administrator if required.");
 if(rules&&items.length){if(!selectedRule||!items.some(r=>r.id===selectedRule))selectedRule=preview[0].id;renderRule(selectedRule);}
 else $("policy").innerHTML=unavailable("No readable firewall rule to inspect.");
 if(logs){let total=logs.allowed+logs.denied;const draw=(label,n,c)=>'<div class="chart-row"><small>'+escape(label)+' · '+num(n)+'</small><div class="bar"><svg viewBox="0 0 100 9" preserveAspectRatio="none"><rect width="'+(total?100*n/total:0)+'" height="9" fill="'+c+'"/></svg></div></div>';
 $("verdict").innerHTML=draw("Allowed",logs.allowed,"#38dfc2")+draw("Denied",logs.denied,"#ff757b")+'<div class="hint">Latest up to 400 lines per readable log file, '+num(logs.sampled_files)+'/'+num(logs.configured_files)+' files. Counts are not session totals or time-window totals.</div>';
 }else $("verdict").innerHTML='<div class="verdict-empty"><svg class="verdict-icon" viewBox="0 0 80 58" aria-hidden="true"><rect x="8" y="36" width="13" height="20" rx="1" fill="#7088ab"/><rect x="33" y="20" width="13" height="36" rx="1" fill="#8aa2c2"/><rect x="58" y="4" width="13" height="52" rx="1" fill="#a8c2e7"/></svg><h3>Awaiting enforcement telemetry</h3><p>Firewall log records are unavailable. Traffic statistics appear when readable native logs are collected.</p><button data-go="traffic">Inspect log status →</button></div>';
 $("interfacePreview").innerHTML=interfaces?table(["Interface","Zone","IP Address","Status"],interfaces.slice(0,4).map(i=>[escape(i.name),"—",escape(i.addresses?.find(a=>!a.includes(":"))||i.addresses?.[0]||"—"),tag(i.status,i.status==="Up"?"good":"warn")]))+'<p class="matrix-note">Live host interfaces; zones are not mapped.</p>':unavailable("Network adapters unavailable.");
}
function detail(){
 const name=titles[page],node=$("detailContents");$("detailTitle").textContent=name;
 const plannedPage=Object.hasOwn(planned,page);$("detailStatus").textContent=plannedPage?"NOT INTEGRATED":"LIVE HOST DATA";
 if(plannedPage){node.innerHTML='<h3>Module status</h3><p class="detailnote">'+escape(planned[page])+'</p>'+unavailable("Implementation required before this module can show live enforcement data.");return;}
 if(page==="rules"){const r=single("rules");node.innerHTML=r?'<p>Showing at most 500 rules from '+num(r.total)+' native rules. '+num(r.enabled)+' enabled, '+num(r.blocked)+' enabled block rules. Search applies to the loaded rules.</p><div class="toolbar"><input id="ruleSearch" placeholder="Search rule name or profile" value="'+escape(ruleFilter)+'"><select id="actionFilter"><option value="">All actions</option><option value="Allow">Allow</option><option value="Block">Block</option></select></div><div id="ruleTable"></div><div id="selectedRuleDetail"></div>':unavailable("Firewall rule configuration unavailable.");
 if(r){$("actionFilter").value=actionFilter;filterRules();if(selectedRule)renderRule(selectedRule);}return;}
 if(page==="profiles"){const p=section("profiles");node.innerHTML=p?table(["Profile","Firewall enabled","Inbound default","Outbound default","Log allowed","Log blocked"],p.map(x=>[escape(x.name),yes(x.enabled),escape(x.inbound),escape(x.outbound),yes(x.log_allowed),yes(x.log_blocked)])):unavailable("Firewall profiles unavailable.");}
 if(page==="traffic"){const l=single("logs");node.innerHTML=l?'<p>Recent permitted and dropped log lines, up to 200 displayed. Snapshot counts cover the sampled log tails, not all network traffic.</p>'+table(["Time","Verdict","Protocol","Source","Destination","Source port","Destination port"],l.items.map(x=>[escape(x.time),tag(x.action,x.action==="ALLOW"?"good":"bad"),escape(x.protocol),escape(x.source),escape(x.destination),escape(x.source_port),escape(x.destination_port)])):unavailable("Firewall logs are unavailable. Logging may be disabled or permissions may be insufficient.");}
 if(page==="interfaces"){const i=section("interfaces");node.innerHTML=i?table(["Adapter","Status","Link speed","IP addresses"],i.map(x=>[escape(x.name),tag(x.status,x.status==="Up"?"good":"warn"),escape(x.speed),escape(x.addresses?.join(", ")||"—")])):unavailable("Network interfaces unavailable.");}
 if(page==="sessions"){const s=single("sessions");node.innerHTML=s?'<p>'+num(s.established)+' established TCP connections; '+num(s.total)+' TCP state entries. Showing up to 200 established connections. These are host connections, not independently verified firewall rule matches.</p>'+table(["Local address","Port","Remote address","Port","PID","State"],s.items.map(x=>[escape(x.local_address),escape(x.local_port),escape(x.remote_address),escape(x.remote_port),escape(x.owning_process),escape(x.state)])):unavailable("TCP sessions unavailable.");}
 if(page==="reports"){node.innerHTML='<h3>Export current snapshot</h3><p class="detailnote">Download the actual local firewall configuration, network state and available sampled logs as JSON for your academic evidence. The report may contain private network addresses and application rule names; review before sharing.</p><button class="primary" id="export">Export firewall snapshot</button>';}
}
function filterRules(){
 const t=$("ruleTable");if(!t)return;
 const query=ruleFilter.toLowerCase(),rules=single("rules")?.items||[];
 t.innerHTML=ruleTable(rules.filter(r=>(!actionFilter||r.action===actionFilter)&&(!query||[r.name,r.profile,r.direction].some(x=>String(x).toLowerCase().includes(query)))));
}
function render(){
 if(!data)return;
 $("lastUpdate").textContent="Snapshot: "+new Date(data.captured_at).toLocaleTimeString();
 overview();if(page!=="overview")detail();
}
async function refresh(){
 if(!token||busy)return;busy=true;$("refresh").disabled=true;
 try{data=await request();message();render();}
 catch(e){message(e.message+" Last displayed snapshot may be stale.");}
 finally{busy=false;$("refresh").disabled=false;}
}
function go(next){
 if(!titles[next])return;page=next;$("title").textContent=titles[page];$("overview").hidden=page!=="overview";$("detail").hidden=page==="overview";
 document.querySelectorAll("[data-page]").forEach(b=>b.classList.toggle("active",b.dataset.page===next));
 if(page!=="overview")detail();else overview();
}
$("loginForm").addEventListener("submit",async e=>{
 e.preventDefault();const b=e.target.querySelector("button");b.disabled=true;
 token=$("token").value.trim();$("loginError").classList.add("loading");$("loginError").textContent="Reading Windows firewall configuration…";
 try{data=await request();$("token").value="";$("login").hidden=true;$("app").hidden=false;render();window.scrollTo(0,0);}
 catch(err){$("loginError").classList.remove("loading");$("loginError").textContent=err.message;token="";}
 finally{b.disabled=false;}
});
$("logout").addEventListener("click",()=>{token="";location.reload();});
$("refresh").addEventListener("click",()=>{if(page==="reports")ocCollectReport();else if(["threats","audit"].includes(page))ocRead(page,true);else if(["sessions","vpn"].includes(page))svPoll(page,true);else refresh();});
document.addEventListener("click",e=>{
 const b=e.target.closest("button");if(!b)return;
 if(b.dataset.page)go(b.dataset.page);if(b.dataset.go)go(b.dataset.go);
 if(b.dataset.rule)renderRule(b.dataset.rule);
 if(b.id==="export"&&data){const blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="NetShield-firewall-snapshot.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
});
document.addEventListener("input",e=>{if(e.target.id==="ruleSearch"){ruleFilter=e.target.value;filterRules();}});
document.addEventListener("change",e=>{if(e.target.id==="actionFilter"){actionFilter=e.target.value;filterRules();}});
setInterval(()=>{if(token&&!document.hidden&&$("refreshMode").value==="live"&&!["sessions","vpn","threats","audit","reports"].includes(page))refresh();},30000);

// Fast read-only polling of native firewall logs. No synthetic packet events.
let liveLogSection=null,liveBusy=false,liveBaseline=false,livePrevious=new Set(),liveSeen=new Set(),liveSeenOrder=[],flowQueue=[],flowActive=false,observedAllow=0,observedDrop=0,flowOmitted=0,lastLiveStatus=null;
const oldSingle=single;
single=function(k){if(k==="logs"&&liveLogSection)return liveLogSection.status==="available"?liveLogSection.data[0]:null;return oldSingle(k);};
function flowStatus(text,kind=""){
 $("flowStatus").textContent=text;
 $("flowDot").classList.toggle("live",kind==="live");
 $("flowDot").classList.toggle("offline",kind==="offline");
}
function showFlowEvent(event,verb="Latest recorded"){
 if(!event)return;
 const action=event.action==="DROP"?"DROP":"ALLOW";
 $("liveFlowEvent").innerHTML='<b class="flow-'+(action==="DROP"?"drop":"allow")+'">'+action+'</b> · '+escape(verb)+' · '+escape(event.time)+' · '+escape(event.protocol)+' · '+escape(event.source)+':'+escape(event.source_port)+' → '+escape(event.destination)+':'+escape(event.destination_port);
}
function playFlow(){
 if(flowActive||!flowQueue.length)return;
 if(!token||document.hidden||$("refreshMode").value!=="live"||page!=="overview"){flowQueue=[];return;}
 const r=flowQueue.shift();flowActive=true;showFlowEvent(r,"Newly observed");
 const drop=r.action==="DROP",color=drop?"#ff757b":"#38eac1",particle=$("liveParticle"),halo=$("liveParticleHalo"),core=$("liveParticleCore");
 if(window.matchMedia("(prefers-reduced-motion: reduce)").matches){flowActive=false;setTimeout(playFlow,200);return;}
 halo.setAttribute("stroke",color);core.setAttribute("fill",color);particle.setAttribute("visibility","visible");
 // Schematic line represents the verdict only, never direction or a LAN/DMZ claim.
 const start=performance.now(),duration=850;
 function step(now){
   if(!token||document.hidden||liveLogSection?.status!=="available"||$("refreshMode").value!=="live"||page!=="overview"){particle.setAttribute("visibility","hidden");flowQueue=[];flowActive=false;return;}
   const t=Math.min(1,(now-start)/duration),x=211+(drop?59:270)*t,y=drop?166:127;
   particle.setAttribute("transform","translate("+x.toFixed(2)+" "+y+")");
   if(t<1)requestAnimationFrame(step);
   else{particle.setAttribute("visibility","hidden");flowActive=false;setTimeout(playFlow,100);}
 }
 requestAnimationFrame(step);
}
function updateLive(payload){
 liveLogSection=payload.logs;
 $("liveObservedAt").textContent="Polled "+new Date(payload.captured_at).toLocaleTimeString();
 if(liveLogSection.status!=="available"){
   lastLiveStatus="unavailable";clearArrivalEvidence();liveBaseline=false;livePrevious.clear();flowQueue=[];
   flowStatus("Native logs unavailable","offline");
   $("liveFlowEvent").textContent=liveLogSection.reason||"Awaiting readable Windows firewall log records.";
   $("newAllow").textContent="—";$("newDrop").textContent="—";
   $("flowBacklog").textContent="No animation without real records";
 }else{
   const logs=liveLogSection.data[0],rows=logs.items||[],ids=new Set(rows.map(r=>r.id));
   if(!liveBaseline){
      liveBaseline=true;clearArrivalEvidence();arrivalPoll={stamp:payload.captured_at,allow:0,drop:0,baseline:true};observedAllow=0;observedDrop=0;flowOmitted=0;liveSeen.clear();liveSeenOrder=[];
      $("liveFlowEvent").textContent=rows.length?"Baseline established":"Readable log · no matching verdict records in sample";
      if(rows[0])showFlowEvent(rows[0],"Latest recorded");
      flowStatus("Live log baseline ready","live");
   }else{
      const incoming=rows.filter(r=>r.id&&!liveSeen.has(r.id)&&!livePrevious.has(r.id));
      captureArrivalEvidence(incoming,payload.captured_at);observedAllow+=incoming.filter(r=>r.action==="ALLOW").length;
      observedDrop+=incoming.filter(r=>r.action==="DROP").length;
      if(incoming.length){
        flowStatus(incoming.length+" newly observed log record"+(incoming.length===1?"":"s"),"live");
        showFlowEvent(incoming[0],"Newly observed");
        if(page==="overview"){
          const queued=incoming.slice(0,8).reverse(),limit=Math.max(0,12-flowQueue.length);
          flowQueue.push(...queued.slice(0,limit));
          flowOmitted+=incoming.length-Math.min(queued.length,limit);
          playFlow();
        }
      }else flowStatus("Live · waiting for new records","live");
   }
   for(const id of ids){if(!liveSeen.has(id)){liveSeen.add(id);liveSeenOrder.push(id);}}
   while(liveSeenOrder.length>3000)liveSeen.delete(liveSeenOrder.shift());
   livePrevious=ids;lastLiveStatus="available";
   $("newAllow").textContent=num(observedAllow);$("newDrop").textContent=num(observedDrop);
   $("flowBacklog").textContent=flowOmitted?num(flowOmitted)+" new records not animated (bounded sample)":"4-second log polling";
 }
 if(data){recordTrafficPoll(payload);overview();if(page==="traffic"||page==="intel"||page==="reports")detail();}
}
async function pollLive(){
 if(!token||!data||liveBusy||document.hidden||$("refreshMode").value!=="live")return;
 liveBusy=true;
 try{
   const response=await fetch("/api/live",{headers:{Authorization:"Bearer "+token},cache:"no-store",signal:AbortSignal.timeout(7000)});
   if(!response.ok)throw Error("Live endpoint: "+response.status);
   const payload=await response.json();
   if(!payload.logs||!payload.captured_at)throw Error("Malformed live response");
   if(token&&$("refreshMode").value==="live")updateLive(payload);
 }catch(err){lastLiveStatus="interrupted";flowStatus("Live feed interrupted","offline");$("liveFlowEvent").textContent=err.message+" · displayed sample may be stale.";if(page==="traffic")detail();}
 finally{liveBusy=false;}
}
$("refreshMode").addEventListener("change",()=>{
 if($("refreshMode").value==="paused"){flowStatus("Live polling paused");flowQueue=[];}
 else{liveBaseline=false;pollLive();}
});
setInterval(pollLive,4000);

// Investigator workspace: extend detail pages without changing the approved overview.
const inventorySpecs={
 nat:["Windows NAT inventory","Read-only Get-NetNat inventory; does not include every third-party or WSL NAT implementation.",["Name","Internal prefix","External prefix","Active"],["name","internal","external","active"]],
 objects:["Native address filters","The first 500 active-store address filters; these are rule scopes, not independently managed named objects.",["Filter ID","Local addresses","Remote addresses"],["id","local","remote"]],
 zones:["Connected network profiles","Actual Windows network categories; WAN/LAN/DMZ routing remains illustrative and is not inferred.",["Network","Interface","Index","Category","IPv4","IPv6"],["name","interface","index","category","ipv4","ipv6"]],
 apps:["Application rule filters","First 500 native program/package firewall filters. This is not layer-7 inspection or application allowlisting.",["Filter ID","Program","Package"],["id","program","package"]],
 dns:["DNS resolver cache","Up to 250 actual cached records. Cached DNS entries are not website visits or filtering decisions.",["Entry","Name","Record type","Status","TTL (s)","Data"],["entry","name","type","status","ttl","data"]],
 vpn:["Native Windows VPN profiles","Current-user and all-user Windows VPN profiles; third-party VPN clients may not appear.",["Profile","Server","Tunnel","State","Scope","Split tunnel"],["name","server","tunnel","status","scope","split_tunnel"]],
 audit:["Firewall policy audit","Most recent 80 matching Security events in the past 7 days; absence may reflect audit settings or retention.",["Time","Event ID","Record ID","Recorded evidence"],["time","id","record","message"]],
 threats:["SOC threat findings","Latest 100 retained CyberSentinel heuristic findings. A finding is not a confirmed intrusion.",["Created","Rule ID","Severity","Risk score","Review status","Fingerprint"],["created_at","rule_id","severity","risk_score","status","fingerprint"]],
 ips:["Detection evidence","Latest 100 SOC findings. Inline IPS is not connected: these are host detections, not blocked attacks.",["Created","Rule ID","Severity","Risk score","Review status","Fingerprint"],["created_at","rule_id","severity","risk_score","status","fingerprint"]],
 intel:["Imported threat indicators","Up to 500 active locally imported indicators; matches in the displayed firewall sample are exact IP matches, not proof of malicious activity.",["IP address","Source","Confidence","Expires (local)","Sample matches"],["address","source","confidence","expires_at","matches"]]
};
const advancedCache=new Map(), advancedPending=new Set(), searches=new Map();
function inventoryKey(s,id=""){return s==="rule"?s+":"+id:s;}
async function loadInventory(s,id="",force=false){
 const k=inventoryKey(s,id);
 if(advancedPending.has(k)||(!force&&advancedCache.has(k)))return;
 advancedPending.add(k);
 try{
  const r=await fetch("/api/inventory/"+s+(s==="rule"?"?id="+encodeURIComponent(id):""),{headers:{Authorization:"Bearer "+token},cache:"no-store",signal:AbortSignal.timeout(45000)});
  if(!r.ok)throw Error("Inventory request failed ("+r.status+")");
  const value=await r.json();if(!Array.isArray(value.data))throw Error("Malformed inventory");
  if(advancedCache.size>=64&&!advancedCache.has(k))advancedCache.delete(advancedCache.keys().next().value);
  advancedCache.set(k,value);
 }catch(e){advancedCache.set(k,{status:"unavailable",reason:e.message,data:[]});}
 finally{advancedPending.delete(k);if(s===page)detail();if(s==="rule"&&selectedRule===id)renderRule(id);}
}
const detailBase=detail, ruleBase=renderRule;
const scalar=(v)=>escape(v===undefined||v===null||v===""?"—":v);
const severityTag=v=>tag(v,["critical","high"].includes(v)?"bad":v==="medium"?"warn":v==="low"?"good":"");
function miniStat(name,value,note){
 return '<div class="invest-stat"><small>'+escape(name)+'</small><strong>'+scalar(value)+'</strong><span>'+escape(note)+'</span></div>';
}
function searchMatch(r,q){return !q||Object.values(r).some(v=>String(v??"").toLowerCase().includes(q.toLowerCase()));}
function makeDetailShell(title,description,searchId,extra=""){
 const node=$("detailContents");
 if(node.dataset.workspace===page&&$(searchId))return;
 node.dataset.workspace=page;
 node.innerHTML='<div class="invest-head"><div><h3>'+escape(title)+'</h3><p>'+escape(description)+'</p></div><button data-inventory-reload="'+escape(page)+'">Refresh evidence</button></div><div class="invest-stats" id="investStats"></div><div class="toolbar invest-toolbar"><input id="'+searchId+'" aria-label="Filter displayed records" placeholder="Filter displayed records" value="'+escape(searches.get(page)||"")+'">'+extra+'</div><div id="investBody"></div><div class="detailnote" id="investFoot"></div>';
}
function renderInventoryPage(){
 const s=page,[title,note,heads,keys]=inventorySpecs[s];
 $("detailTitle").textContent=titles[s];$("detailStatus").textContent="READ-ONLY EVIDENCE";
 makeDetailShell(title,note,"inventorySearch");
 const result=advancedCache.get(s);
 if(!result){$("investStats").innerHTML=miniStat("Source","Loading","Native Windows or SOC data");$("investBody").innerHTML=unavailable("Reading local evidence…");$("investFoot").textContent="No fabricated records.";loadInventory(s);return;}
 let rows=result.data||[];
 if(s==="intel"){
  const logs=single("logs");
  rows=rows.map(r=>({...r,expires_at:new Date(r.expires_at*1000).toLocaleString(),matches:logs?(logs.items||[]).filter(x=>x.source===r.address||x.destination===r.address).length:null}));
 }
 const filtered=rows.filter(r=>searchMatch(r,searches.get(s)||""));
 $("investStats").innerHTML=miniStat("Source",result.status==="available"?"Connected":"Unavailable",advancedPending.has(s)?"Refreshing…":"Read-only inventory")+miniStat("Loaded",result.status==="available"?num(rows.length):"—","Records in bounded response")+miniStat("Showing",result.status==="available"?num(filtered.length):"—","Filtered records")+(result.total!==undefined?miniStat("Total retained / active",num(result.total),"Database count"):"")+(result.severity?Object.entries(result.severity).map(([k,v])=>miniStat(k.toUpperCase(),num(v),"Retained findings")).join(""):"");
 $("investBody").innerHTML=result.status!=="available"?unavailable(result.reason||"Source unavailable"):table(heads,filtered.map(r=>keys.map(k=>k==="severity"?severityTag(r[k]):scalar(r[k]))),"No matching records are available from this source.");
 $("investFoot").textContent=(result.captured_at?"Captured: "+new Date(result.captured_at).toLocaleString()+". ":"")+note;
}
let trafficVerdict="";
function liveTrafficDetail(){
 $("detailTitle").textContent=titles[page];$("detailStatus").textContent=lastLiveStatus==="available"?"LIVE LOG SAMPLE":"LOG EVIDENCE";
 makeDetailShell("Observed traffic investigation","Search actual firewall log records or filter by verdict. Polling is bounded; counts are not total packet counts.","trafficSearch",'<select id="trafficVerdict" aria-label="Filter verdict"><option value="">All verdicts</option><option>ALLOW</option><option>DROP</option></select>');
 $("trafficVerdict").value=trafficVerdict;
 const l=single("logs"), rows=l?.items||[];
 const matching=rows.filter(r=>(!trafficVerdict||r.action===trafficVerdict)&&searchMatch(r,searches.get(page)||""));
 $("investStats").innerHTML=miniStat("ALLOW",num(l?.allowed),"Sampled log records")+miniStat("DROP",num(l?.denied),"Sampled log records")+miniStat("New since baseline",liveBaseline?num(observedAllow+observedDrop):"—","Newly observed bounded records")+miniStat("Displayed",l?num(matching.length):"—","Filtered recent rows");
 const rank=(key)=>{const c={};for(const r of matching){const v=String(r[key]||"Unknown");c[v]=(c[v]||0)+1;}return Object.entries(c).sort((a,b)=>b[1]-a[1]).slice(0,6);};
 const bars=(key,title)=>'<div class="invest-sub"><h3>'+title+'</h3>'+rank(key).map(([k,v])=>line(k,tag(v))).join("")+'</div>';
 $("investBody").innerHTML=l?'<div class="invest-split">'+bars("protocol","Top protocols")+bars("destination_port","Top destination ports")+'</div>'+table(["Time","Verdict","Protocol","Source IP","Source port","Destination IP","Destination port","Direction"],matching.map(x=>[scalar(x.time),tag(x.action,x.action==="ALLOW"?"good":"bad"),scalar(x.protocol),scalar(x.source),scalar(x.source_port),scalar(x.destination),scalar(x.destination_port),scalar(x.direction)]),"No matching log records.") :unavailable("Native firewall logs unavailable.");
 $("investFoot").textContent="Firewall log metadata, not full packet capture. A DROP may represent normal background traffic. "+$("liveObservedAt").textContent;
}
function sessionDetail(){
 $("detailTitle").textContent=titles[page];$("detailStatus").textContent="LIVE HOST DATA";
 makeDetailShell("Connection investigation","Actual established TCP connections with local and remote sockets and process IDs. These do not prove firewall verdict attribution.","sessionSearch");
 const s=single("sessions"),rows=s?.items||[],matched=rows.filter(r=>searchMatch(r,searches.get(page)||""));
 $("investStats").innerHTML=miniStat("Established",num(s?.established),"Host TCP count")+miniStat("TCP state entries",num(s?.total),"All TCP states")+miniStat("Sampled endpoints",s?num(new Set(rows.map(r=>r.remote_address)).size):"—","Distinct remote addresses")+miniStat("Showing",s?num(matched.length):"—","Filtered sample");
 $("investBody").innerHTML=s?table(["Local IP","Local port","Remote IP","Remote port","PID","State"],matched.map(x=>[scalar(x.local_address),scalar(x.local_port),scalar(x.remote_address),scalar(x.remote_port),scalar(x.owning_process),scalar(x.state)])):unavailable("TCP session snapshot unavailable.");
 $("investFoot").textContent="Maximum 200 established sessions shown; snapshot "+(data?.captured_at||"unavailable")+".";
}
renderRule=function(id){
 ruleBase(id);
 const r=single("rules")?.items?.find(x=>x.id===id);if(!r)return;
 const k=inventoryKey("rule",id),res=advancedCache.get(k),v=res?.data?.[0];
 // Only extend single-rule inspection, and keep the original overview panel arrangement.
 const button='<button class="native-rule-load" data-native-rule="'+escape(id)+'">'+(advancedPending.has(k)?"Reading native filters…":v?"Refresh native filters":"Inspect native filters →")+'</button>';
 const info=v?'<div class="native-rule-fields">'+line("Protocol",scalar(v.protocol))+line("Local ports",scalar(v.local_port))+line("Remote ports",scalar(v.remote_port))+line("Local addresses",scalar(v.local_address))+line("Remote addresses",scalar(v.remote_address))+line("Program",scalar(v.program))+line("Service",scalar(v.service))+'</div>':res?'<div class="hint">'+escape(res.reason||"Native rule filters unavailable.")+'</div>':"";
 for(const target of [$("policy"),$("selectedRuleDetail")])if(target)target.insertAdjacentHTML("beforeend",'<div class="native-rule-box">'+button+info+'</div>');
};
detail=function(){
 if(Object.hasOwn(inventorySpecs,page))return renderInventoryPage();
 if(page==="traffic")return liveTrafficDetail();
 if(page==="sessions")return sessionDetail();
 $("detailContents").dataset.workspace="";
 if(page==="reports"){
  $("detailTitle").textContent=titles[page];$("detailStatus").textContent="EVIDENCE EXPORT";
  $("detailContents").innerHTML='<div class="invest-head"><div><h3>Final-year investigation evidence</h3><p>Export actual local records, collection timestamps and available inventory sections. Review IP addresses, programs and DNS entries before sharing.</p></div></div><div class="invest-stats">'+miniStat("Native overview",data?"Available":"Unavailable","Current snapshot")+miniStat("Live logs",lastLiveStatus||"Not polled","Latest bounded sample")+miniStat("Inventory",num(advancedCache.size),"Previously opened sections")+'</div><button class="primary" id="exportAdvanced">Download JSON evidence report</button><p class="detailnote">Includes no access token. No simulated records, packet payloads or unverified claims.</p>';
  return;
 }
 detailBase();
};
document.addEventListener("input",e=>{
 if(["inventorySearch","trafficSearch","sessionSearch"].includes(e.target.id)){searches.set(page,e.target.value);detail();}
});
document.addEventListener("change",e=>{if(e.target.id==="trafficVerdict"){trafficVerdict=e.target.value;detail();}});
document.addEventListener("click",e=>{
 const b=e.target.closest("button");if(!b)return;
 if(b.dataset.nativeRule){const id=b.dataset.nativeRule;loadInventory("rule",id,true);renderRule(id);}
 if(b.dataset.inventoryReload){const s=b.dataset.inventoryReload;if(s==="traffic"){pollLive();detail();}else if(s==="sessions"){refresh();}else if(Object.hasOwn(inventorySpecs,s)){loadInventory(s,"",true);detail();}}
 if(b.id==="exportAdvanced"&&data){
  const report={exported_at:new Date().toISOString(),scope:"Read-only host firewall evidence; samples are bounded",snapshot:data,latest_firewall_logs:liveLogSection,live_sample_status:lastLiveStatus,inventory:Object.fromEntries(advancedCache),observed_sample_history:trafficHistory.slice(),live_arrivals:arrivalRecords.slice()};
  const blob=new Blob([JSON.stringify(report,null,2)],{type:"application/json"}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="NetShield-investigation-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }
});

// Live analytical workspaces. All plots derive from actual bounded native evidence.
const trafficHistory=[], sectionViews=new Map(), inventoryRefreshed=new Map();
let labRows=[];
function recordTrafficPoll(payload){
 const logs=payload.logs?.status==="available"?payload.logs.data?.[0]:null;
 if(!logs)return;
 const t=Date.parse(payload.captured_at);
 if(!Number.isFinite(t)||trafficHistory.at(-1)?.t===t)return;
 trafficHistory.push({t,allow:Number(logs.allowed)||0,drop:Number(logs.denied)||0});
 if(trafficHistory.length>90)trafficHistory.shift();
}
function viewState(s){if(!sectionViews.has(s))sectionViews.set(s,{q:"",category:"",offset:0,selected:null});return sectionViews.get(s);}
function rankRecords(rows,key,limit=8){
 const m=new Map();
 for(const r of rows){const v=String(r[key]??"Unknown")||"Unknown";m.set(v,(m.get(v)||0)+1);}
 return [...m].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])).slice(0,limit);
}
function tint(i){return ["#35ddbe","#78a8f7","#b8a1f9","#f2be72","#f27e8a","#87c8d8"][i%6];}
function barRanks(title,rows,key,note="Showing matching sample"){
 const ranked=rankRecords(rows,key,7),max=Math.max(1,...ranked.map(r=>r[1]));
 return '<article class="lab-chart"><div class="lab-chart-title"><h3>'+escape(title)+'</h3><small>'+escape(note)+'</small></div>'+(!ranked.length?unavailable("No matching records"):ranked.map(([v,n],i)=>'<div class="lab-rank"><div><span title="'+escape(v)+'">'+escape(v)+'</span><b>'+num(n)+'</b></div><svg viewBox="0 0 100 5" preserveAspectRatio="none" aria-hidden="true"><rect width="100" height="5" rx="1" fill="#24354b"/><rect width="'+(100*n/max)+'" height="5" rx="1" fill="'+tint(i)+'"/></svg></div>').join(""))+'</article>';
}
function mixPanel(title,entries,note){
 const valid=entries.filter(([_,n])=>Number.isFinite(n)&&n>=0),sum=valid.reduce((a,x)=>a+x[1],0);
 let start=0;const rad=2*Math.PI*48;
 const rings=valid.map(([label,n,color],i)=>{const frac=sum?n/sum:0;const arc='<circle cx="65" cy="65" r="48" fill="none" stroke="'+(color||tint(i))+'" stroke-width="13" stroke-dasharray="'+(frac*rad)+' '+rad+'" stroke-dashoffset="'+(-start*rad)+'" transform="rotate(-90 65 65)"/>';start+=frac;return arc;}).join("");
 return '<article class="lab-chart"><div class="lab-chart-title"><h3>'+escape(title)+'</h3><small>'+escape(note)+'</small></div><div class="lab-mix"><svg viewBox="0 0 130 130" role="img" aria-label="'+escape(title)+'"><circle cx="65" cy="65" r="48" fill="none" stroke="#263a50" stroke-width="13"/>'+rings+'<text x="65" y="62" fill="#eef6fe" text-anchor="middle" font-size="21" font-weight="700">'+(valid.length?num(sum):"—")+'</text><text x="65" y="78" fill="#8fa8c0" text-anchor="middle" font-size="9">RECORDS</text></svg><div class="lab-legend">'+valid.map(([k,n,c],i)=>'<div><svg viewBox="0 0 10 10" aria-hidden="true"><circle cx="5" cy="5" r="4" fill="'+(c||tint(i))+'"/></svg><span>'+escape(k)+'</span><b>'+num(n)+'</b></div>').join("")+(!valid.length?'<small>Source unavailable</small>':"")+'</div></div></article>';
}
function trendPanel(){
 const pts=trafficHistory.slice(-45),max=Math.max(1,...pts.flatMap(p=>[p.allow,p.drop]));
 const span=(pts.at(-1)?.t||0)-(pts[0]?.t||0);const x=i=>52+(span>0?(pts[i].t-pts[0].t)/span*570:0),y=v=>140-v/max*105;
 const path=k=>pts.map((p,i)=>(i?"L":"M")+x(i).toFixed(1)+" "+y(p[k]).toFixed(1)).join(" ");
 const linePath=(k,c)=>'<path d="'+path(k)+'" fill="none" stroke="'+c+'" stroke-width="2.5" stroke-linejoin="round"/><circle cx="'+x(pts.length-1)+'" cy="'+y(pts.at(-1)[k])+'" r="3.5" fill="'+c+'"/>';
 let chart=pts.length?'<svg class="lab-trend" viewBox="0 0 650 168" role="img" aria-label="Sampled allow and drop log counts over recent polls">'+[0,.25,.5,.75,1].map(v=>'<path d="M52 '+y(max*v)+' H622" stroke="#2a3b50" stroke-dasharray="4 5"/><text x="43" y="'+(y(max*v)+3)+'" fill="#91a8bf" font-size="10" text-anchor="end">'+Math.round(max*v)+'</text>').join("")+linePath("allow","#35ddbe")+linePath("drop","#f27e8a")+'<text x="52" y="159" fill="#91a8bf" font-size="10">'+escape(new Date(pts[0].t).toLocaleTimeString())+'</text><text x="622" text-anchor="end" y="159" fill="#91a8bf" font-size="10">'+escape(new Date(pts.at(-1).t).toLocaleTimeString())+'</text></svg>':unavailable("Waiting for first readable live poll");
 return '<article class="lab-chart lab-wide"><div class="lab-chart-title"><h3>Traffic verdict trend</h3><small>Last '+pts.length+' readable polls · sample counts, not throughput</small></div><div class="lab-keys"><span class="lab-allow">● ALLOW</span><span class="lab-drop">● DROP</span></div>'+chart+'</article>';
}
const liveSpecs={
 traffic:{title:"Traffic intelligence",desc:"Observed firewall log verdicts · live packet metadata, not packet capture",head:["Time","Verdict","Protocol","Source IP","Source port","Destination IP","Destination port","Direction"],keys:["time","action","protocol","source","source_port","destination","destination_port","direction"],category:"action",charts:[["Protocol distribution","protocol"],["Destination port activity","destination_port"],["Most observed source IPs","source"],["Direction","direction"]]},
 rules:{title:"Policy intelligence",desc:"Active-store Windows Firewall rules · inspect native rule scopes",head:["Rule name","Direction","Profile","Action","Enabled","Policy source"],keys:["name","direction","profile","action","enabled","source"],category:"action",charts:[["Rule action","action"],["Direction","direction"],["Profile coverage","profile"]]},
 profiles:{title:"Enforcement posture",desc:"Native Windows Firewall profile configuration · no policy changes",head:["Profile","Firewall enabled","Default inbound","Default outbound","Allowed logging","Blocked logging"],keys:["name","enabled","inbound","outbound","log_allowed","log_blocked"],category:"enabled",charts:[["Enabled profiles","enabled"],["Inbound default","inbound"],["Outbound default","outbound"]]},
 sessions:{title:"Connection intelligence",desc:"Established TCP connection sample · not firewall rule matches",head:["Local IP","Local port","Remote IP","Remote port","PID","State"],keys:["local_address","local_port","remote_address","remote_port","owning_process","state"],category:"state",charts:[["Top remote endpoints","remote_address"],["Remote destination ports","remote_port"],["Owning process IDs","owning_process"]]},
 interfaces:{title:"Interface intelligence",desc:"Live adapter inventory · actual Windows network interfaces",head:["Adapter","Status","Link speed","IP addresses"],keys:["name","status","speed","addresses"],category:"status",charts:[["Interface status","status"],["Reported link speed","speed"]]}
};
const invCharts={nat:[["NAT status","active"],["Internal address prefixes","internal"]],objects:[["Local address scopes","local"],["Remote address scopes","remote"]],zones:[["Network categories","category"],["IPv4 connectivity","ipv4"],["IPv6 connectivity","ipv6"]],apps:[["Program rule scopes","program"],["Package scopes","package"]],dns:[["Record types","type"],["Resolver status","status"]],vpn:[["Connection status","status"],["Tunnel types","tunnel"],["Profile scope","scope"]],audit:[["Recorded event IDs","id"]],threats:[["Finding severity","severity"],["Detection rules","rule_id"],["Review status","status"]],ips:[["Finding severity","severity"],["Detection rules","rule_id"],["Review status","status"]],intel:[["Indicator sources","source"],["Confidence values","confidence"],["Observed IP matches","matches"]]};
function evidenceSource(s){
 if(Object.hasOwn(inventorySpecs,s)){
  const r=advancedCache.get(s);const [title,desc,head,keys]=inventorySpecs[s];let rows=r?.data||[];
  if(s==="intel"){const logs=single("logs");rows=rows.map(v=>({...v,expires_at:new Date(v.expires_at*1000).toLocaleString(),matches:logs?(logs.items||[]).filter(x=>x.source===v.address||x.destination===v.address).length:null}));}
  return {title,desc,head,keys,category:invCharts[s][0][1],charts:invCharts[s],rows,available:r?.status==="available",loading:!r||advancedPending.has(s),error:r?.reason,stamp:r?.captured_at,total:r?.total,severity:r?.severity};
 }
 const spec=liveSpecs[s];let source=section(s),records=source||[],stat=null;
 if(s==="traffic"){stat=single("logs");records=stat?.items||[];source=stat;}
 if(s==="rules"||s==="sessions"){stat=single(s);records=stat?.items||[];source=stat;}
 return {...spec,rows:records,available:!!source,stamp:s==="traffic"?(trafficHistory.length?new Date(trafficHistory.at(-1).t).toISOString():data?.captured_at):data?.captured_at,stat};
}
function labCell(v,k){if(k==="action")return tag(v,["ALLOW","Allow"].includes(v)?"good":["DROP","Block"].includes(v)?"bad":"");if(k==="severity")return severityTag(v);if(k==="enabled"||k==="log_allowed"||k==="log_blocked")return yes(v);return scalar(Array.isArray(v)?v.join(", "):v);}
function labStamp(t){return t&&Number.isFinite(Date.parse(t))?new Date(t).toLocaleTimeString():"Not collected";}
function labStatus(src){
 if($("refreshMode").value!=="live")return ["PAUSED","warn"];
 if(src.loading)return ["REFRESHING","warn"];
 if(page==="traffic"&&lastLiveStatus==="interrupted")return ["STALE · FEED INTERRUPTED","bad"];
 if(!src.available)return ["SOURCE UNAVAILABLE","bad"];
 if(src.stamp&&Date.now()-Date.parse(src.stamp)>90000)return ["LAST KNOWN · STALE","warn"];
 return [page==="traffic"?"LIVE LOG SAMPLE":"LIVE READ-ONLY EVIDENCE","good"];
}
function labStats(s,src,matched){
 if(!src.available)return miniStat("Evidence","—",src.loading?"Reading data":"Source unavailable");
 const r=src.stat;
 if(s==="traffic")return miniStat("Allowed",num(r.allowed),"Bounded log sample")+miniStat("Dropped",num(r.denied),"Bounded log sample")+miniStat("Drop share",r.allowed+r.denied?((r.denied/(r.allowed+r.denied))*100).toFixed(1)+"%":"—","Sample only, not attack rate")+miniStat("New observed",liveBaseline?num(observedAllow+observedDrop):"—","Since browser baseline");
 if(s==="rules")return miniStat("Native rules",num(r.total),"Active store")+miniStat("Enabled",num(r.enabled),"Full native count")+miniStat("Enabled block",num(r.blocked),"Full native count")+miniStat("Displayed sample",num(matched.length),"Up to 500 rules");
 if(s==="sessions")return miniStat("Established",num(r.established),"Host TCP count")+miniStat("TCP state entries",num(r.total),"All TCP states")+miniStat("Remote endpoints",num(new Set(src.rows.map(x=>x.remote_address)).size),"Sampled connections")+miniStat("Matching",num(matched.length),"Filtered sample");
 if(s==="profiles")return miniStat("Profiles",num(src.rows.length),"Native configuration")+miniStat("Enabled",num(src.rows.filter(x=>x.enabled==="True").length),"Firewall enabled")+miniStat("Allowed logging",num(src.rows.filter(x=>x.log_allowed==="True").length),"Profiles")+miniStat("Drop logging",num(src.rows.filter(x=>x.log_blocked==="True").length),"Profiles");
 if(s==="interfaces")return miniStat("Adapters",num(src.rows.length),"Native inventory")+miniStat("Connected",num(src.rows.filter(x=>x.status==="Up").length),"Reported Up")+miniStat("IP addresses",num(src.rows.flatMap(x=>x.addresses||[]).length),"Reported addresses")+miniStat("Matching",num(matched.length),"Filtered");
 return miniStat("Loaded evidence",num(src.rows.length),"Bounded source response")+miniStat("Matching records",num(matched.length),"Current filter")+(src.total!==undefined?miniStat("Database total",num(src.total),"Retained / active records"):"")+miniStat("Last read",labStamp(src.stamp),"Native collection time");
}
function labShell(s,src){
 const node=$("detailContents");
 if(node.dataset.workspace==="lab:"+s&&$("labQuery"))return;
 node.dataset.workspace="lab:"+s;
 const st=viewState(s);
 node.innerHTML='<div class="lab-head"><div><div class="lab-eyebrow">NETSHIELD / INVESTIGATION WORKSPACE</div><h3>'+escape(src.title)+'</h3><p>'+escape(src.desc)+'</p></div><div class="lab-actions"><span id="labFresh"></span><button data-inventory-reload="'+escape(s)+'">↻ Refresh</button><button id="labExport">↓ JSON</button></div></div><div id="labMetrics" class="invest-stats lab-metrics"></div><div class="lab-toolbar"><label>Search<input id="labQuery" placeholder="Search records, IP, name, port..." value="'+escape(st.q)+'"></label><label>'+escape(src.category.replaceAll("_"," "))+'<select id="labCategory"></select></label><button id="labClear">Clear filters</button><span id="labCount"></span></div><div id="labExamples"></div><div id="labCharts" class="lab-charts"></div><div class="lab-evidence"><article class="lab-records"><div class="lab-chart-title"><h3>Evidence stream</h3><small id="labRange"></small></div><div id="labTable"></div><div class="lab-pages"><button id="labPrev">â† Previous</button><span id="labPage"></span><button id="labNext">Next →</button></div></article><article class="lab-inspector"><div class="lab-chart-title"><h3>Record inspector</h3><small>Native evidence</small></div><div id="labInspector"></div>'+(s==="rules"?'<div id="selectedRuleDetail"></div>':"")+'</article></div><p id="labNote" class="lab-note"></p>';
}
function selectedRecord(st,rows,s){
 if(st.selected){return st.selected;}if(s==="rules")return rows.find(r=>r.id===selectedRule)||rows[0]||null;return rows[0]||null;
}
function displayInspector(src,st,s,matched){
 const rec=selectedRecord(st,matched,s),node=$("labInspector");
 if(!rec){node.innerHTML=unavailable("Select an available record to inspect its fields.");if(s==="rules"&&$("selectedRuleDetail"))$("selectedRuleDetail").innerHTML="";return;}
 const present=src.rows.some(r=>JSON.stringify(r)===JSON.stringify(rec));
 node.innerHTML='<div class="lab-record-label">'+tag(present?"Current evidence":"Previously selected",present?"good":"warn")+'</div>'+src.keys.map((k,i)=>line(src.head[i],labCell(rec[k],k))).join("")+(s==="traffic"?'<div class="hint">Log verdict only. No packet payload, geographic attribution, or verified threat classification.</div>':"");
 if(s==="rules"&&rec.id&&present){renderRule(rec.id);}else if(s==="rules"&&$("selectedRuleDetail"))$("selectedRuleDetail").innerHTML="";
}
function liveWorkspace(){
 const s=page,src=evidenceSource(s),st=viewState(s);
 if(Object.hasOwn(inventorySpecs,s)&&!advancedCache.has(s)){loadInventory(s);inventoryRefreshed.set(s,Date.now());}
 labShell(s,src);
 const [status,kind]=labStatus(src);$("detailTitle").textContent=titles[s];$("detailStatus").textContent=status;
 $("labFresh").innerHTML=tag(status,kind)+'<small>Last read: '+escape(labStamp(src.stamp))+'</small>';
 const options=[...new Set(src.rows.map(r=>String(r[src.category]??"Unknown")||"Unknown"))].sort();
 if(st.category&&!options.includes(st.category))options.push(st.category);
 const sel=$("labCategory");const optionHtml='<option value="">All</option>'+options.map(v=>'<option value="'+escape(v)+'">'+escape(v)+'</option>').join("");
 if(sel.innerHTML!==optionHtml)sel.innerHTML=optionHtml;sel.value=st.category;
 const matched=src.rows.filter(r=>(!st.category||String(r[src.category]??"Unknown")===st.category)&&searchMatch(r,st.q));
 labRows=matched;st.offset=Math.min(st.offset,Math.max(0,Math.ceil(matched.length/40)-1)*40);
 $("labMetrics").innerHTML=labStats(s,src,matched);
 $("labCount").textContent=num(matched.length)+" / "+num(src.rows.length)+" matching";
 const charts=s==="traffic"?trendPanel()+mixPanel("Verdict composition",src.available?[["Allowed",Number(src.stat.allowed),"#35ddbe"],["Dropped",Number(src.stat.denied),"#f27e8a"]]:[],"Overall sampled log counts"):"";
 $("labCharts").innerHTML=charts+src.charts.map(([label,key])=>barRanks(label,matched,key)).join("");
 if(src.severity&&s!=="traffic")$("labCharts").insertAdjacentHTML("afterbegin",mixPanel("Retained finding distribution",Object.entries(src.severity).map(([k,v],i)=>[k,Number(v),tint(i)]),"Database totals"));
 const visible=matched.slice(st.offset,st.offset+40);
 $("labRange").textContent=visible.length?num(st.offset+1)+"–"+num(st.offset+visible.length)+" of "+num(matched.length):"No matching rows";
 const prevScroll=$("labTable").querySelector(".table-scroll")?.scrollTop||0;
 $("labTable").innerHTML=src.available?table(["Inspect",...src.head],visible.map((r,i)=>['<button class="lab-inspect" data-lab-index="'+(st.offset+i)+'" aria-label="Inspect record '+(st.offset+i+1)+'">â†—</button>',...src.keys.map(k=>labCell(r[k],k))]),"No matching records."):unavailable(src.loading?"Reading local source…":src.error||"Source unavailable; no fabricated records.");
 const scroll=$("labTable").querySelector(".table-scroll");if(scroll)scroll.scrollTop=prevScroll;
 $("labPrev").disabled=st.offset===0;$("labNext").disabled=st.offset+40>=matched.length;$("labPage").textContent=(matched.length?Math.floor(st.offset/40)+1:0)+" / "+Math.ceil(matched.length/40);
 displayInspector(src,st,s,matched);renderEvidenceExample(s,src,st,matched);
 $("labNote").textContent=src.desc+". Charts show matching bounded rows unless expressly marked database/full sample. Refresh: firewall log polls every 4 seconds, host snapshots about 30 seconds, active inventory about 35 seconds.";
}
const previousDetail=detail;
detail=function(){
 if(page==="reports"){previousDetail();const n=$("detailContents");if(!n.querySelector(".lab-report"))n.insertAdjacentHTML("beforeend",'<article class="lab-chart lab-report"><div class="lab-chart-title"><h3>Observed firewall sample history</h3><small>In-memory, bounded to 90 polls</small></div>'+trendPanel()+'</article>');return;}
 if(Object.hasOwn(liveSpecs,page)||Object.hasOwn(inventorySpecs,page))return liveWorkspace();
 previousDetail();
};
document.addEventListener("input",e=>{if(e.target.id==="labQuery"){const st=viewState(page);st.q=e.target.value;st.offset=0;detail();}});
document.addEventListener("change",e=>{if(e.target.id==="labCategory"){const st=viewState(page);st.category=e.target.value;st.offset=0;detail();}});
document.addEventListener("click",e=>{
 const b=e.target.closest("button");if(!b)return;
 if(b.dataset.labIndex!==undefined){const rec=labRows[Number(b.dataset.labIndex)];if(rec){viewState(page).selected={...rec};if(page==="rules")selectedRule=rec.id;detail();}return;}
 if(b.dataset.inventoryReload&&["profiles","interfaces","rules"].includes(page)){refresh();return;}
 if(b.id==="labClear"||b.id==="labPrev"||b.id==="labNext"){const st=viewState(page);if(b.id==="labClear"){st.q="";st.category="";st.offset=0;$("labQuery").value="";}else st.offset+=b.id==="labNext"?40:-40;detail();return;}
 if(b.id==="labExport"){
  const src=evidenceSource(page);
  const blob=new Blob([JSON.stringify({exported_at:new Date().toISOString(),source:page,captured_at:src.stamp,scope:"Filtered bounded read-only records",records:labRows},null,2)],{type:"application/json"});
  const a=document.createElement("a"),url=URL.createObjectURL(blob);a.href=url;a.download="NetShield-"+page+"-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }
});
setInterval(()=>{
 if(!token||!data||document.hidden||$("refreshMode").value!=="live")return;
 if(!["vpn","threats","audit"].includes(page)&&Object.hasOwn(inventorySpecs,page)&&!advancedPending.has(page)&&Date.now()-(inventoryRefreshed.get(page)||0)>=35000){
  inventoryRefreshed.set(page,Date.now());loadInventory(page,"",true);
 }
},5000);

$("refreshMode").addEventListener("change",()=>{if(data&&page!=="overview")detail();});

// Directly observed examples, never generated network events.
let arrivalRecords=[],arrivalPoll=null,arrivalFocus=null;
function clearArrivalEvidence(){arrivalRecords=[];arrivalPoll=null;arrivalFocus=null;defensePulseId=null;defensePulseUntil=0;}
function captureArrivalEvidence(incoming,stamp){
 const records=incoming.filter(r=>r.id&&["ALLOW","DROP"].includes(r.action)).map(r=>({...r,observed_at:stamp}));
 arrivalPoll={stamp,allow:records.filter(r=>r.action==="ALLOW").length,drop:records.filter(r=>r.action==="DROP").length,baseline:false};
 arrivalRecords=[...records,...arrivalRecords].slice(0,80);
}
function endpointText(ip,port){return String(ip??"Unknown")+(port!=null&&port!=="-"?":"+port:"");}
function livePath(rec){
 const denied=rec.action==="DROP",color=denied?"#ff838a":"#35ddbe";
 return '<div class="ex-path"><div class="ex-endpoint"><small>SOURCE · LOG FIELD</small><strong>'+escape(rec.source)+'</strong><span>Port '+scalar(rec.source_port)+'</span></div><div class="ex-link"><svg viewBox="0 0 90 28" aria-hidden="true"><path d="M3 14H80L72 7M80 14L72 21" fill="none" stroke="'+color+'" stroke-width="2.5"/><circle cx="43" cy="14" r="4" fill="'+color+'"/></svg><small>'+scalar(rec.protocol)+'</small></div><div class="ex-verdict"><small>WINDOWS FIREWALL LOG</small><b class="'+(denied?"ex-red":"ex-green")+'">'+escape(rec.action)+'</b><span>'+scalar(rec.direction)+'</span></div><div class="ex-link"><svg viewBox="0 0 90 28" aria-hidden="true">'+(denied?'<path d="M4 14H44" stroke="'+color+'" stroke-width="2.5" stroke-dasharray="5 4"/><path d="M45 7L59 21M59 7L45 21" stroke="'+color+'" stroke-width="3"/>':'<path d="M3 14H80L72 7M80 14L72 21" fill="none" stroke="'+color+'" stroke-width="2.5"/>')+'</svg><small>'+ (denied?"Dropped":"Allowed")+'</small></div><div class="ex-endpoint"><small>DESTINATION · LOG FIELD</small><strong>'+escape(rec.destination)+'</strong><span>Port '+scalar(rec.destination_port)+'</span></div></div>';
}
function arrivalPanel(src){
 const status=$("refreshMode").value!=="live"?"PAUSED":lastLiveStatus==="interrupted"?"FEED INTERRUPTED":!src.available?"SOURCE UNAVAILABLE":arrivalPoll?.baseline?"BASELINE READY":"LIVE EVIDENCE";
 const fresh=src.available&&lastLiveStatus==="available"&&$("refreshMode").value==="live";
 const selected=arrivalRecords.find(r=>r.id===arrivalFocus)||arrivalRecords[0]||src.rows[0]||null;
 const isArrival=!!selected&&arrivalRecords.some(r=>r.id===selected.id);
 const latest=arrivalRecords.slice(0,6);
 const newLabel=arrivalPoll&&!arrivalPoll.baseline?num(arrivalPoll.allow+arrivalPoll.drop):"—";
 const rows=latest.map((r,i)=>'<button class="ex-event'+(selected?.id===r.id?" active":"")+'" data-arrival-index="'+i+'"><span>'+escape(labStamp(r.observed_at))+'</span>'+tag(r.action,r.action==="ALLOW"?"good":"bad")+'<span class="ex-route">'+escape(endpointText(r.source,r.source_port))+' → '+escape(endpointText(r.destination,r.destination_port))+'</span><small>'+escape(r.protocol||"—")+'</small></button>').join("");
 return '<article class="ex-panel"><div class="ex-header"><div><div class="ex-kicker">01 / REAL-TIME OBSERVATION</div><h3>Live firewall event walkthrough</h3><p>Actual newly observed native log records, collected from your Windows host.</p></div>'+tag(status,fresh?"good":"warn")+'</div><div class="ex-mini"><div><small>Latest poll</small><strong>'+escape(labStamp(arrivalPoll?.stamp))+'</strong></div><div><small>Newly observed records</small><strong>'+newLabel+'</strong></div><div><small>New ALLOW</small><strong class="ex-green">'+(arrivalPoll&&!arrivalPoll.baseline?num(arrivalPoll.allow):"—")+'</strong></div><div><small>New DROP</small><strong class="ex-red">'+(arrivalPoll&&!arrivalPoll.baseline?num(arrivalPoll.drop):"—")+'</strong></div></div><div class="ex-content"><div class="ex-main">'+(selected?'<div class="ex-evidencelabel">'+tag(isArrival?"New since baseline":"Latest readable sample",isArrival?"good":"")+' <span>Recorded: '+scalar(selected.time)+'</span></div>'+livePath(selected)+'<p class="ex-explain">'+(selected.action==="DROP"?"Windows Firewall recorded a DROP verdict for this traffic. The destination shown is the intended address in the log, not evidence of delivery.":"Windows Firewall recorded an ALLOW verdict for this traffic. That does not establish successful delivery or application-level security.")+'</p><p class="ex-disclaimer">The source, destination and verdict are recorded facts. The connection path is schematic; no attack or exact rule match is inferred.</p>':unavailable("No real event available yet. Waiting for a readable native log sample."))+'</div><div class="ex-stream"><div class="ex-chart-title"><h4>Recent observed events</h4><small>Latest 6 of '+num(arrivalRecords.length)+' retained</small></div>'+(!latest.length?unavailable(arrivalPoll?.baseline?"Baseline established; waiting for a newly observed record.":"No newly observed records available."):rows)+'<p>Browser session only; bounded to 80 recent events.</p></div></div></article>';
}
const exampleNotes={
 rules:"This is a native rule configuration, not proof that this rule matched a packet.",
 profiles:"This is the current Windows Firewall profile configuration; enabled logging does not prove every packet is logged.",
 sessions:"This TCP connection was reported by Windows. The firewall log does not establish this connection's rule match.",
 interfaces:"Windows reported this interface and its connection status at the snapshot time.",
 nat:"This native NAT configuration describes address translation settings, not an observed translated packet.",
 objects:"This native address filter describes a rule scope, not an observed connection.",
 zones:"This is the Windows network category and connectivity state, not a verified WAN/LAN/DMZ assignment.",
 apps:"This application rule filter names a program or package scope; it does not prove execution or blocking.",
 dns:"This resolver cache record is native DNS evidence, not proof of a website visit or web filter verdict.",
 vpn:"This is a native VPN profile status, not independently verified encrypted traffic.",
 audit:"This is a retained Windows Security event. The original event description is the evidence.",
 threats:"This is a retained CyberSentinel heuristic finding, not a confirmed attack.",
 ips:"This is a CyberSentinel detection finding; inline IPS prevention is not connected.",
 intel:"This is an active imported indicator; exact matches in the sampled firewall logs do not establish malicious activity."
};
function renderEvidenceExample(s,src,st,matched){
 const node=$("labExamples");if(!node)return;
 if(s==="traffic"){node.innerHTML=arrivalPanel(src);return;}
 const rec=matched[0]||null,[status,kind]=labStatus(src);
 node.innerHTML='<article class="ex-panel ex-snapshot"><div class="ex-header"><div><div class="ex-kicker">01 / NATIVE EVIDENCE EXAMPLE</div><h3>Current observed example</h3><p>Actual matching source record · refreshed with this section.</p></div>'+tag(status,kind)+'</div>'+(rec?'<div class="ex-fields">'+src.keys.slice(0,5).map((k,i)=>'<div><small>'+escape(src.head[i])+'</small><strong>'+labCell(rec[k],k)+'</strong></div>').join("")+'</div><p class="ex-explain">'+escape(exampleNotes[s]||"Read-only source evidence.")+'</p>':unavailable(src.loading?"Waiting for native evidence…":"No matching native record; no example is generated."))+'<p class="ex-disclaimer">Source captured: '+scalar(src.stamp?new Date(src.stamp).toLocaleString():"Not collected")+'</p></article>';
}
document.addEventListener("click",e=>{
 const b=e.target.closest("button[data-arrival-index]");if(!b||page!=="traffic")return;
 const r=arrivalRecords[Number(b.dataset.arrivalIndex)];
 if(r){arrivalFocus=r.id;detail();}
});

// Policy enforcement lab: only reads evidence written by the separate local admin test.
let policyLab=null,policyLabBusy=false;
function policyLabPanel(){
 const ev=policyLab?.evidence;
 const phases=[["baseline","01","Baseline connection","Before temporary rule"],["rule_enabled","02","Scoped block rule","While temporary rule is active"],["rule_removed","03","Connection restored","After temporary rule removal"]];
 const mark=ev?.status==="validated"?"VALIDATED":ev?.status==="cleanup_required"?"CLEANUP REQUIRED":ev?.status==="inconclusive"?"INCONCLUSIVE":ev?"TEST IN PROGRESS":"AWAITING LOCAL LAB";
 const kind=ev?.status==="validated"?"good":ev?.status==="cleanup_required"?"bad":"warn";
 const cards=phases.map(([id,n,title,subtitle])=>{
  const p=ev?.phases?.find(x=>x.phase===id);
  const result=p?.result==="connected"?"TCP CONNECTED":p?.result==="not_connected"?"CONNECTION FAILED":p?"UNEXPECTED RESPONSE":"NOT OBSERVED";
  const good=p&&(id==="rule_enabled"?p.result==="not_connected":p.result==="connected");
  return '<div class="policy-stage"><div class="policy-stage-num">'+n+'</div><small>'+escape(subtitle)+'</small><h4>'+escape(title)+'</h4>'+tag(result,p?(good?"good":"bad"):"warn")+'<div class="policy-latency">'+(p?num(p.elapsed_ms)+' ms':"—")+'</div><p>'+scalar(p?.time?new Date(p.time).toLocaleTimeString():"Awaiting evidence")+'</p>'+(p?.reason?'<p class="policy-reason">'+escape(p.reason)+'</p>':"")+'</div>';
 }).join("");
 return '<article class="ex-panel policy-lab"><div class="ex-header"><div><div class="ex-kicker">01 / CONTROLLED ENFORCEMENT DEMONSTRATION</div><h3>Firewall rule validation lab</h3><p>Real local TCP connectivity test against a dedicated service in your own WSL VM.</p></div>'+tag(mark,kind)+'</div><div class="policy-topline"><div><small>LAB ENDPOINT</small><b>'+scalar(ev?.target?ev.target+":"+ev.port:"Not started")+'</b></div><div><small>RULE ACTION</small><b>Outbound TCP block</b></div><div><small>ACTIVE STORE VERIFIED</small><b>'+scalar(ev?.active_rule_verified?"Yes":"Not verified")+'</b></div><div><small>TEMPORARY RULE CLEANUP</small><b>'+scalar(ev?.cleanup||"Not started")+'</b></div></div><div class="policy-stages">'+cards+'</div><div class="policy-result"><b>'+escape(mark)+'</b><p>'+escape(ev?.note||"Run the supplied local policy lab script in an Administrator PowerShell window. Results appear here as each stage is recorded.")+'</p></div><p class="ex-disclaimer">Evidence source: local test report, polled every 2 seconds while this section is visible. No synthetic events; temporary rule changes are performed only by the explicitly launched lab script. A failed test is inconclusive, not proof of enforcement.</p></article>';
}
const oldExampleRenderer=renderEvidenceExample;
renderEvidenceExample=function(s,src,st,matched){if(s==="rules"){$("labExamples").innerHTML=policyLabPanel();return;}oldExampleRenderer(s,src,st,matched);};
async function pollPolicyLab(){
 if(!token||!data||page!=="rules"||document.hidden||$("refreshMode").value!=="live"||policyLabBusy)return;
 policyLabBusy=true;
 try{
  const r=await fetch("/api/policy-lab",{headers:{Authorization:"Bearer "+token},cache:"no-store",signal:AbortSignal.timeout(4000)});
  if(!r.ok)throw Error("Policy evidence unavailable");
  const next=await r.json();
  if(JSON.stringify(next)!==JSON.stringify(policyLab)){policyLab=next;if(page==="rules"&&$("labExamples"))detail();}
 }catch(e){if(policyLab!==null){policyLab=null;if(page==="rules"&&$("labExamples"))detail();}}
 finally{policyLabBusy=false;}
}
setInterval(pollPolicyLab,2000);

// Live defense telemetry: log verdicts and independent SOC evidence.
const defenseSnapshots=new Map();
let defensePulseId=null,defensePulseUntil=0, defenseArmed=false;
function ipClass(ip){
 const v=String(ip||"").toLowerCase(),p=v.split(".");
 if(p.length===4&&p.every(x=>/^\d{1,3}$/.test(x)&&Number(x)<=255)){
  const [a,b]=p.map(Number);
  if(a===127)return "Loopback";
  if(a>=224&&a<=239)return "Multicast";
  if(a===255)return "Broadcast / reserved";
  if(a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168))return "Private IPv4";
  if(a===169&&b===254)return "Link-local";
  if(a===0||a>=240)return "Special / reserved";
  return "Other IPv4";
 }
 if(v==="::1")return "Loopback";
 if(v.startsWith("ff"))return "IPv6 multicast";
 if(/^fe[89ab]/.test(v))return "IPv6 link-local";
 if(/^f[cd]/.test(v))return "IPv6 unique local";
 return v.includes(":")?"Other IPv6":"Unknown address";
}
function endpointRanks(rows,key){
 const m=new Map();
 for(const r of rows){
  const k=String(r[key]??"Unknown");if(!m.has(k))m.set(k,{ip:k,allow:0,drop:0,total:0});
  const t=m.get(k);t.total++;if(r.action==="ALLOW")t.allow++;if(r.action==="DROP")t.drop++;
 }
 return [...m.values()].sort((a,b)=>b.total-a.total||a.ip.localeCompare(b.ip));
}
function defenseGraph(rec,animate){
 const denied=rec.action==="DROP",c=denied?"#fb7787":"#33e4c2";
 const ip=(v)=>escape(String(v??"Unknown"));
 const ipSize=v=>String(v??"").length>24?10:15;
 return '<div class="def-map"><svg viewBox="0 0 940 245" role="img" aria-label="Observed firewall log path; '+escape(rec.action)+'"><defs><linearGradient id="defMetal" x2="0" y2="1"><stop stop-color="#344e65"/><stop offset="1" stop-color="#142b3d"/></linearGradient><pattern id="defGrid" width="30" height="30" patternUnits="userSpaceOnUse"><path d="M30 0H0V30" fill="none" stroke="#203447" stroke-width=".65"/></pattern></defs><rect width="940" height="245" fill="url(#defGrid)"/><rect x="15" y="54" width="250" height="131" rx="12" fill="#152a3c" stroke="#426079"/><text x="34" y="77" class="def-svg-small">SOURCE IP · LOG FIELD</text><text x="34" y="113" class="def-svg-ip def-ip-'+ipSize(rec.source)+'">'+ip(rec.source)+'</text><text x="34" y="142" class="def-svg-small">'+ip(ipClass(rec.source))+' · Port '+ip(rec.source_port)+'</text><path d="M265 120H370" stroke="'+c+'" stroke-width="3" fill="none" class="'+(animate?'def-moving':'')+'"/><text x="315" y="101" text-anchor="middle" fill="'+c+'" class="def-svg-small">'+ip(rec.protocol)+'</text><path d="M370 67L407 42H573L600 67V160L563 185H370Z" fill="#122536" stroke="#56778b"/><path d="M370 67L407 42H573L600 67H370Z" fill="#46647b"/><path d="M563 67H600V160L563 185Z" fill="#213a4e"/><rect x="370" y="67" width="193" height="118" rx="5" fill="url(#defMetal)" stroke="#7790a5"/><path d="M389 85L405 80L421 85V102Q421 114 405 121Q389 114 389 102Z" fill="#163c40" stroke="#34dac6" stroke-width="2"/><text x="435" y="100" class="def-svg-small">NETSHIELD</text><text x="466" y="139" text-anchor="middle" fill="'+c+'" font-size="27" font-weight="800">'+ip(rec.action)+'</text><text x="466" y="169" text-anchor="middle" class="def-svg-small">WINDOWS FIREWALL</text><path d="M565 120H'+(denied?'625':'675')+'" stroke="'+c+'" stroke-width="3" fill="none" class="'+(animate&&!denied?'def-moving':'')+'"/>'+(denied?'<path d="M628 111L646 129M646 111L628 129" stroke="'+c+'" stroke-width="4"/><path d="M650 120H675" stroke="#526275" stroke-dasharray="3 5"/>' : '<path d="M665 111L675 120L665 129" fill="none" stroke="'+c+'" stroke-width="3"/>')+'<rect x="675" y="54" width="250" height="131" rx="12" fill="#152a3c" stroke="#426079"/><text x="693" y="77" class="def-svg-small">DESTINATION · LOG FIELD</text><text x="693" y="113" class="def-svg-ip def-ip-'+ipSize(rec.destination)+'">'+ip(rec.destination)+'</text><text x="693" y="142" class="def-svg-small">'+ip(ipClass(rec.destination))+' · Port '+ip(rec.destination_port)+'</text><text x="470" y="220" text-anchor="middle" class="def-svg-small">'+(denied?"DROP recorded · destination delivery not established":"ALLOW recorded · delivery not established")+'</text></svg></div>';
}
function defenseRanks(rows,key,title){
 const list=endpointRanks(rows,key).slice(0,5),max=list[0]?.total||1;
 return '<div class="def-peer"><h4>'+escape(title)+'</h4><small>Latest retained newly observed records</small>'+list.map(r=>'<div class="def-peer-row"><div><b>'+escape(r.ip)+'</b><small>'+escape(ipClass(r.ip))+'</small></div><span>'+num(r.total)+'</span><svg viewBox="0 0 100 5" preserveAspectRatio="none" aria-label="'+r.allow+' allowed, '+r.drop+' dropped"><rect width="100" height="5" rx="1" fill="#263b4d"/><rect width="'+(100*r.allow/max)+'" height="5" fill="#32dbbc"/><rect x="'+(100*r.allow/max)+'" width="'+(100*r.drop/max)+'" height="5" fill="#fb7787"/></svg><small>'+r.allow+' allow · '+r.drop+' drop</small></div>').join("")+(!list.length?unavailable("Waiting for new observations."):"")+'</div>';
}
const defenseRuleNames={"CS-LIVE-001":"Repeated authentication failures","CS-LIVE-002":"Suspicious PowerShell indicators","CS-LIVE-003":"Local administrators membership change","CS-LIVE-004":"Potential network service discovery","CS-LIVE-005":"Security audit log cleared","CS-LIVE-006":"Audit policy changed","CS-LIVE-007":"User account created","CS-LIVE-008":"User account enabled","CS-LIVE-009":"Account password reset attempted","CS-LIVE-010":"User account deleted","CS-LIVE-011":"Security group member removed","CS-LIVE-012":"Raw disk access observed","CS-LIVE-013":"Repeated connection to previously unobserved public IPv4 destination","CS-LIVE-014":"Destination matches a local threat indicator"};
function defenseSocPanel(src){
 const findings=advancedCache.get("threats"),intel=advancedCache.get("intel");
 const live=$("refreshMode").value==="live";
 const available=r=>r?.status==="available";
 const fresh=r=>available(r)&&Date.now()-Date.parse(r.captured_at)<90000;
 const status=r=>!live?"PAUSED":fresh(r)?"READABLE":available(r)?"STALE":r?"UNAVAILABLE":"READING";
 const rows=available(findings)?findings.data.slice(0,5):[];
 const sample=src.available?src.rows:[];
 const indicatorIPs=new Set(available(intel)?intel.data.filter(v=>Number(v.expires_at)>Date.now()/1000).map(v=>String(v.address).toLowerCase()):[]);
 const matches=[...new Set(sample.flatMap(r=>[r.source,r.destination]).map(v=>String(v).toLowerCase()).filter(v=>indicatorIPs.has(v)))];
 return '<div class="def-soc"><div class="def-peer"><div class="def-line"><h4>Detection intelligence</h4>'+tag(status(findings),fresh(findings)&&live?"good":"warn")+'</div><small>Local CyberSentinel findings · not inline IPS verdicts</small><div class="def-total">'+(available(findings)?num(findings.total):"—")+' <small>retained findings</small></div>'+rows.map(r=>'<div class="def-finding"><div><b>'+scalar(r.rule_id)+'</b> '+severityTag(r.severity)+'<small>'+scalar(defenseRuleNames[r.rule_id]||"Detection rule")+'</small><small>'+scalar(r.created_at)+'</small></div><span>'+scalar(r.risk_score)+'/100<small>'+scalar(r.status)+'</small></span></div>').join("")+(!rows.length?unavailable(available(findings)?"No retained findings in this response.":findings?.reason||"Waiting for detection database."):"")+'<small>Last read: '+labStamp(findings?.captured_at)+' · up to 100 findings sampled by API</small></div><div class="def-peer"><div class="def-line"><h4>Threat indicator correlation</h4>'+tag(status(intel),fresh(intel)&&live?"good":"warn")+'</div><small>Exact IP overlaps only · no external lookup</small><div class="def-total">'+(available(intel)&&src.available?num(matches.length):"—")+' <small>unique matching IPs</small></div>'+ (matches.length?matches.slice(0,12).map(x=>'<div class="def-finding"><b>'+escape(x)+'</b>'+tag("Indicator overlap","warn")+'</div>').join(""):unavailable(available(intel)&&src.available?"No exact overlap in available samples. This does not establish safety.":intel?.reason||"Waiting for both native log and local indicator evidence."))+'<small>Active indicators sampled: '+(available(intel)?num(indicatorIPs.size):"—")+' · Last read: '+labStamp(intel?.captured_at)+'</small><p>Findings and drops are separate evidence sources; no causal link is inferred.</p></div></div>';
}
function liveDefensePanel(src){
 const fresh=src.available&&lastLiveStatus==="available"&&$("refreshMode").value==="live";
 const selected=arrivalRecords.find(r=>r.id===arrivalFocus)||arrivalRecords[0]||src.rows[0];
 const justObserved=selected&&fresh&&!arrivalFocus&&arrivalRecords[0]?.id===selected.id&&Date.now()-Date.parse(selected.observed_at)<8000;
 if(justObserved&&defensePulseId!==selected.id){defensePulseId=selected.id;defensePulseUntil=Date.now()+1300;}
 const animate=!!(justObserved&&Date.now()<defensePulseUntil);
 return '<article class="ex-panel def-panel"><div class="ex-header"><div><div class="ex-kicker">LIVE / NETWORK DEFENSE OPERATIONS</div><h3>Real-time IP and firewall defense</h3><p>Observed IP addresses, recorded verdicts and independently collected threat evidence.</p></div>'+tag(fresh?"LIVE LOG EVIDENCE":$("refreshMode").value!=="live"?"PAUSED":"WAITING / STALE",fresh?"good":"warn")+'</div>'+ (selected?'<div class="def-line def-event-label">'+tag(arrivalRecords.some(r=>r.id===selected.id)?"Observed since baseline":"Baseline log record",fresh?"good":"warn")+'<button data-defense-follow>Follow latest</button><span>'+scalar(selected.time)+' · '+scalar(selected.direction)+'</span></div>'+defenseGraph(selected,animate):unavailable("Waiting for a real Windows firewall log record."))+'<div class="def-legend"><span><i class="def-green"></i> ALLOW log verdict</span><span><i class="def-red"></i> DROP log verdict</span><span>Animation is schematic; not a captured network route or confirmed attack.</span></div><div class="def-peer-grid">'+defenseRanks(arrivalRecords,"source","Source IP activity")+defenseRanks(arrivalRecords,"destination","Destination IP activity")+'</div>'+defenseSocPanel(src)+'</article>';
}
function changeKey(row,keys,s){
 const fields=keys.filter(k=>!(s==="dns"&&k==="ttl")&&!(s==="intel"&&k==="matches"));
 return JSON.stringify(fields.map(k=>row[k]??null));
}
function sectionChanges(s,src){
 if(!src.available||!src.stamp)return null;
 const before=defenseSnapshots.get(s);
 if(before?.stamp===src.stamp)return before;
 const current=new Set(src.rows.map(r=>changeKey(r,src.keys,s)));
 const diff={stamp:src.stamp,current,added:before?[...current].filter(k=>!before.current.has(k)).length:null,removed:before?[...before.current].filter(k=>!current.has(k)).length:null};
 defenseSnapshots.set(s,diff);return diff;
}
function changePanel(s,src){
 const a=sectionChanges(s,src),[status,kind]=labStatus(src);
 return '<article class="ex-panel def-change"><div class="ex-header"><div><div class="ex-kicker">LIVE / SOURCE MONITOR</div><h3>Observed snapshot changes</h3><p>Compare successive readable bounded snapshots of this section.</p></div>'+tag(status,kind)+'</div><div class="ex-mini"><div><small>Latest source read</small><strong>'+labStamp(src.stamp)+'</strong></div><div><small>Distinct records in sample</small><strong>'+(a?num(a.current.size):"—")+'</strong></div><div><small>New in sample</small><strong class="ex-green">'+(a?.added==null?"—":num(a.added))+'</strong></div><div><small>No longer sampled</small><strong class="ex-red">'+(a?.removed==null?"—":num(a.removed))+'</strong></div></div><p class="ex-disclaimer">'+(a?.added==null?"Baseline only; waiting for a second readable snapshot.":"Sample differences are not proof of policy changes or network events. Check original audit records for confirmation.")+'</p></article>';
}
const defensePreviousRenderer=renderEvidenceExample;
renderEvidenceExample=function(s,src,st,matched){
 defensePreviousRenderer(s,src,st,matched);
 const node=$("labExamples");if(!node)return;
 if(s==="traffic"){node.insertAdjacentHTML("afterbegin",liveDefensePanel(src));if(!defenseArmed){defenseArmed=true;queueMicrotask(pollDefense);}return;}
 node.insertAdjacentHTML("afterbegin",changePanel(s,src));
};
// Preserve the snapshot change panel even when the policy lab has new evidence.
let defensePollAt=0,defenseBusy=false;
async function pollDefense(){
 if(!token||!data||page!=="traffic"||document.hidden||$("refreshMode").value!=="live"||defenseBusy||Date.now()-defensePollAt<35000)return;
 defenseBusy=true;defensePollAt=Date.now();
 try{await Promise.all([loadInventory("threats","",true),loadInventory("intel","",true)]);}
 finally{defenseBusy=false;if(page==="traffic"&&$("labExamples"))detail();}
}
setInterval(pollDefense,5000);

document.addEventListener("click",e=>{if(page==="traffic"&&e.target.closest("button[data-defense-follow]")){arrivalFocus=null;detail();}});

// Firewall Enforcement Observatory — approved Live Traffic design, no overview changes.
const obsIcons={
 shield:'<path d="M12 2 21 6v6c0 5-4 8-9 11-5-3-9-6-9-11V6Z"/><path d="m8 12 3 3 5-6"/>',
 drop:'<path d="M12 2 21 6v6c0 5-4 8-9 11-5-3-9-6-9-11V6Z"/><path d="m9 9 6 6m0-6-6 6"/>',
 bars:'<path d="M4 20V12m8 8V7m8 13V3" stroke-width="4"/>',
 stack:'<path d="m12 3 10 5-10 5L2 8Zm-10 9 10 5 10-5M2 16l10 5 10-5"/>',
 search:'<circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/>',
 monitor:'<rect x="3" y="3" width="18" height="13" rx="2"/><path d="M12 16v5m-5 0h10"/>',
 radio:'<circle cx="12" cy="9" r="2"/><path d="M8 4a7 7 0 0 0 0 10m8-10a7 7 0 0 1 0 10M12 11l-5 11m5-11 5 11M8 20h8"/>',
 clock:'<circle cx="12" cy="12" r="10"/><path d="M12 5v7l5 3"/>',
 list:'<path d="M9 5h12M9 12h12M9 19h12M3 5h1M3 12h1M3 19h1"/>',
 info:'<circle cx="12" cy="12" r="10"/><path d="M12 10v7m0-11v1"/>',
 warning:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>'
};
function obsIcon(name){return '<svg class="obs-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+(obsIcons[name]||obsIcons.info)+'</svg>';}
function obsHeading(t,icon,extra=""){return '<div class="obs-panel-head"><h3>'+obsIcon(icon)+escape(t)+'</h3>'+extra+'</div>';}
function obsCard(t,icon,body,extra=""){return '<article class="obs-panel">'+obsHeading(t,icon,extra)+'<div class="obs-pad">'+body+'</div></article>';}
function obsAddress(ip,port){return String(ip??"Unknown")+(port!=null&&port!=="-"?':' +port:"");}
function obsScene(rec,animate){
 const drop=rec?.action==="DROP",valid=!!rec&&["ALLOW","DROP"].includes(rec.action),ink=valid?(drop?"#ff6e7c":"#24e7c5"):"#648197";
 const active=valid?(animate?" obs-packet-animation":""):"";
 const label=(v)=>escape(String(v??"—"));
 const src=rec?obsAddress(rec.source,rec.source_port):"Awaiting log",dst=rec?obsAddress(rec.destination,rec.destination_port):"Awaiting log";
 const dstRadio=rec&&/multicast|broadcast/i.test(ipClass(rec.destination));
 const textSize=v=>String(v).length>28?10:String(v).length>20?12:16;
 const vents=Array.from({length:36},(_,i)=>'<circle cx="'+(553+i%9*4)+'" cy="'+(182+Math.floor(i/9)*5)+'" r="1.5" fill="#060e18" stroke="#264950" stroke-width=".3"/>').join("");
 const receiver=dstRadio?'<g stroke="#9ba9ff" stroke-width="3" fill="none" stroke-linecap="round"><path d="M724 189 750 125l25 64M734 174h31M750 125v58"/><circle cx="750" cy="124" r="6" fill="#a7baff"/><path d="M733 106q-16 18 0 36m34-36q16 18 0 36M719 95q-29 29 0 58m62-58q29 29 0 58"/></g>':'<g><path d="M716 121l42-18 34 12v73l-33 18-43-13z" fill="url(#obsCase)" stroke="#6a99b6"/><path d="M716 121l43 12 33-18-34-12z" fill="#6c8da8"/><path d="M759 133v73l33-18v-73" fill="#0a1b2c" stroke="#3e627c"/>'+[140,154,168,182].map(y=>'<path d="M722 '+y+'l30 8" stroke="#6c9ebb" stroke-width="2"/><circle cx="727" cy="'+(y+2)+'" r="1.8" fill="#37ebc7"/>').join("")+'</g>';
 return '<svg class="obs-scene" viewBox="0 0 930 310" role="img" aria-label="Schematic observed firewall verdict '+label(rec?.action)+'"><defs>'+
 '<linearGradient id="obsBg" x2="0" y2="1"><stop stop-color="#08101c"/><stop offset="1" stop-color="#0a2336"/></linearGradient>'+
 '<linearGradient id="obsCase" x2="1" y2="1"><stop stop-color="#4a6b8b"/><stop offset=".5" stop-color="#234764"/><stop offset="1" stop-color="#0b1a2b"/></linearGradient>'+
 '<linearGradient id="obsTop" x2="1" y2="1"><stop stop-color="#547c9c"/><stop offset=".45" stop-color="#17334e"/><stop offset="1" stop-color="#09192c"/></linearGradient>'+
 '<linearGradient id="obsFront" x2="0" y2="1"><stop stop-color="#152a40"/><stop offset=".25" stop-color="#0c1b2c"/><stop offset="1" stop-color="#060e18"/></linearGradient>'+
 '<linearGradient id="obsScreen" x2=".8" y2="1"><stop stop-color="#1f91d2"/><stop offset="1" stop-color="#0b263f"/></linearGradient>'+
 '<radialGradient id="obsGlow"><stop stop-color="#00c6fa" stop-opacity=".45"/><stop offset="1" stop-color="#00c6fa" stop-opacity="0"/></radialGradient>'+
 '<filter id="obsLight" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3" result="g"/><feMerge><feMergeNode in="g"/><feMergeNode in="SourceGraphic"/></feMerge></filter>'+
 '</defs><rect width="930" height="310" fill="url(#obsBg)"/><ellipse cx="465" cy="211" rx="390" ry="76" fill="url(#obsGlow)"/>'+
 '<g stroke="#26506a" stroke-width=".8" opacity=".45">'+Array.from({length:15},(_,i)=>'<path d="M465 65L'+(-850+i*190)+' 310"/>').join("")+[99,118,140,167,199,237,285].map(y=>'<path d="M0 '+y+'H930"/>').join("")+'</g>'+
 '<g fill="none" stroke="#389ad4" opacity=".6"><path d="M18 24h24m-24 0v24M912 24h-24m24 0v24M18 286v-24m0 24h24M912 286v-24m0 24h-24"/></g>'+
 '<g><path d="M59 203l92-35 87 27-88 39z" fill="#062437" stroke="#04bde6" stroke-width="2"/><path d="M59 203v8l91 31 88-39v-8l-88 39z" fill="#087394" stroke="#13cfff"/><path d="M83 124l86-29 10 8v75l-10 7-86 23z" fill="#1b3c59" stroke="#76b6df"/><path d="M83 124l86-29v79l-86 28z" fill="#06172b" stroke="#7cb2db" stroke-width="2"/><path d="M91 130l69-23v60l-69 23z" fill="url(#obsScreen)"/><path d="M110 145l12-4v10l-12 4zm22-7 12-4v10l-12 4zm-11 21 12-4v10l-12 4z" fill="#bcecff"/><path d="M119 192v13l-15 5 37 8 27-11-26-6v-16" fill="#2b4a64" stroke="#6694b6"/><path d="M183 118l28-10 14 5v73l-14 10-28-9z" fill="url(#obsCase)" stroke="#73acc8"/><path d="M183 118l28 5 14-10-14-5z" fill="#6c90a8"/><path d="M211 123v73l14-10v-73" fill="#0a1b2d"/><path d="M190 137l14 3m-14 8 14 3m-14 8 14 3" stroke="#5383a1"/><circle cx="194" cy="177" r="2" fill="#30ebbc"/></g>'+
 '<ellipse cx="467" cy="228" rx="164" ry="25" fill="url(#obsGlow)"/><path d="M326 210l42-21 235 1 25 20-39 25H334Z" fill="#06263a" stroke="#09b6e1" stroke-width="2"/><path d="M335 235h254l39-25v7l-39 25H335Z" fill="#066b93" stroke="#13c8eb"/>'+
 '<path d="M326 151l42-50h205l43 50v66l-27 9H326Z" fill="url(#obsCase)" stroke="#7795ac" stroke-width="1.5"/><path d="M326 151l42-50h205l43 50Z" fill="url(#obsTop)" stroke="#80a1bb" stroke-width="1.4"/><path d="M346 147l31-37h186l32 37Z" fill="#193954" stroke="#3d627f"/><path d="M425 112l27-7 28 7-4 13q-7 10-24 15-17-5-24-15z" fill="#12374d" stroke="#43c9fa" stroke-width="2"/><path d="m445 120 6 5 12-9" fill="none" stroke="#65e8ff" stroke-width="2.5" stroke-linecap="round"/>'+
 '<rect x="326" y="151" width="290" height="70" rx="5" fill="url(#obsFront)" stroke="#88a5ba" stroke-width="1.8"/><rect x="338" y="159" width="264" height="54" rx="3" fill="#081321" stroke="#30516c"/><rect x="339" y="163" width="4" height="43" rx="2" fill="#1ad7fc" filter="url(#obsLight)"/><path d="M360 167l15-5 15 5v15q0 12-15 20-15-8-15-20z" fill="#0c2737" stroke="#52bcdf" stroke-width="2"/><path d="m368 181 5 5 9-10" fill="none" stroke="#52ddfa" stroke-width="2"/><text x="397" y="181" fill="#edf7ff" font-size="19" font-weight="800">NETSHIELD</text><text x="397" y="197" fill="#a4bfd7" font-size="10" letter-spacing=".4">WINDOWS FIREWALL</text>'+vents+'<circle cx="572" cy="170" r="3" fill="#79ed98" filter="url(#obsLight)"/><circle cx="581" cy="170" r="3" fill="#26cfbc"/><circle cx="590" cy="170" r="3" fill="#72d997"/><circle cx="334" cy="156" r="2.4" fill="#0a1420" stroke="#587894"/><circle cx="609" cy="216" r="2.4" fill="#0a1420" stroke="#587894"/>'+
 '<path d="M687 206l67-31 71 22-69 32Z" fill="#083049" stroke="#1cbbec" stroke-width="2"/><path d="M687 206v7l69 23 69-32v-7l-69 32Z" fill="#086d98" stroke="#23c9ff"/>'+receiver+
 '<path d="M235 187H326" stroke="'+ink+'" stroke-width="3" fill="none"/>'+
 (valid?'<path d="M235 187H'+(drop?'310':'326')+'" stroke="'+ink+'" stroke-width="6" stroke-linecap="round" stroke-dasharray="1 13" class="obs-packet'+active+'" filter="url(#obsLight)"/>':'')+
 (drop?'<circle cx="322" cy="187" r="15" fill="#7c2738" stroke="#ff7686" stroke-width="2.5"/><path d="m315 180 14 14m0-14-14 14" stroke="#fff0f1" stroke-width="3"/><path d="M616 187H685" stroke="#75879d" stroke-width="2.5" stroke-dasharray="6 5"/><text x="652" y="170" fill="#a2b2c5" text-anchor="middle" font-size="10">NOT FORWARDED*</text>':'<path d="M616 187H685" stroke="'+ink+'" stroke-width="3" fill="none"/>'+(valid?'<path d="M617 187H675" stroke="'+ink+'" stroke-width="6" stroke-dasharray="1 13" stroke-linecap="round" class="obs-packet'+active+'" filter="url(#obsLight)"/><path d="m676 179 13 8-13 8z" fill="'+ink+'"/>':'') )+
 '<g><rect x="46" y="250" width="245" height="44" rx="7" fill="#102439" stroke="#496b87"/><text x="168" y="268" class="obs-ip-label" text-anchor="middle" font-size="'+textSize(src)+'">'+label(src)+'</text><text x="168" y="283" text-anchor="middle" font-size="11" fill="#b2c9df">'+label(rec?ipClass(rec.source):"Source · log field")+'</text>'+
 '<rect x="639" y="250" width="245" height="44" rx="7" fill="#102439" stroke="#496b87"/><text x="761" y="268" class="obs-ip-label" text-anchor="middle" font-size="'+textSize(dst)+'">'+label(dst)+'</text><text x="761" y="283" text-anchor="middle" font-size="11" fill="#b2c9df">'+label(rec?ipClass(rec.destination):"Destination · log field")+'</text>'+
 '<rect x="365" y="251" width="200" height="40" rx="6" fill="#0c192a" stroke="'+ink+'"/><text x="465" y="276" fill="'+ink+'" text-anchor="middle" font-weight="800" font-size="14">'+label(valid?rec.action+" · LOG VERDICT":"AWAITING EVIDENCE")+'</text></g>'+
 '<text x="46" y="41" fill="#92b1c8" font-size="12" letter-spacing="1">SOURCE ENDPOINT</text><text x="465" y="41" fill="#92b1c8" font-size="12" text-anchor="middle" letter-spacing="1">HOST ENFORCEMENT</text><text x="884" y="41" text-anchor="end" fill="#92b1c8" font-size="12" letter-spacing="1">INTENDED DESTINATION</text>'+
 '</svg>';
}
function obsLine(icon,name,value){return '<div class="obs-line">'+obsIcon(icon)+'<span>'+escape(name)+'</span><b>'+value+'</b></div>';}
function obsMetric(icon,label,value,note,kind){return '<div class="obs-kpi obs-'+kind+'">'+obsIcon(icon)+'<div><strong>'+scalar(value)+'</strong><b>'+escape(label)+'</b><small>'+escape(note)+'</small></div></div>';}
function obsTimeline(){
 const rows=trafficHistory.slice(-45).filter(p=>p.allow+p.drop>0);
 const y=v=>113-90*v,x=i=>43+(rows.length===1?0:(rows[i].t-rows[0].t)/Math.max(1,rows.at(-1).t-rows[0].t)*300);
 const path=k=>rows.map((r,i)=>(i?"L":"M")+x(i).toFixed(1)+" "+y(r[k]/(r.allow+r.drop)).toFixed(1)).join(" ");
 const curves=rows.length?["allow","drop"].map((k,i)=>'<path d="'+path(k)+'" fill="none" stroke="'+["#35ddbe","#ff7987"][i]+'" stroke-width="2.5"/><circle cx="'+x(rows.length-1)+'" cy="'+y(rows.at(-1)[k]/(rows.at(-1).allow+rows.at(-1).drop))+'" r="3" fill="'+["#35ddbe","#ff7987"][i]+'"/>').join(""):'<text x="190" y="72" fill="#a7bdd1" font-size="12" text-anchor="middle">Awaiting readable live history</text>';
 return '<div class="obs-timeline-legend"><span class="obs-green-text">● ALLOW</span><span class="obs-red-text">● DROP</span></div><svg class="obs-timeline" viewBox="0 0 358 142" role="img" aria-label="Recent sampled verdict percentages">'+[0,.25,.5,.75,1].map(v=>'<path d="M43 '+y(v)+'H343" stroke="#304860" stroke-width="1"/><text x="37" y="'+(y(v)+4)+'" fill="#9db4cc" text-anchor="end" font-size="10">'+(v*100)+'%</text>').join("")+curves+(rows.length?'<text x="43" y="135" fill="#9db4cc" font-size="9">'+escape(labStamp(new Date(rows[0].t).toISOString()))+'</text><text x="343" y="135" fill="#9db4cc" text-anchor="end" font-size="9">'+(rows.length>1?escape(labStamp(new Date(rows.at(-1).t).toISOString())):"")+'</text>':"")+'</svg><small>Latest '+rows.length+' nonempty sampled polls · not an attack rate</small>';
}
function obsDetection(src){
 const f=advancedCache.get("threats"),i=advancedCache.get("intel"),ok=r=>r?.status==="available",fresh=r=>ok(r)&&Date.now()-Date.parse(r.captured_at)<90000;
 const ips=new Set(ok(i)?i.data.filter(r=>r.expires_at>Date.now()/1000).map(r=>String(r.address).toLowerCase()):[]);
 const overlaps=new Set(src.rows.flatMap(r=>[r.source,r.destination]).map(v=>String(v).toLowerCase()).filter(v=>ips.has(v)));
 const status=r=>$("refreshMode").value!=="live"?(ok(r)?"Paused":"Unavailable"):!r?"Awaiting read":!ok(r)?"Unavailable":fresh(r)?"Readable":"Stale";
 return obsLine("stack","SOC findings",ok(f)?num(f.total)+" retained":"—")+obsLine("info","Finding source",tag(status(f),fresh(f)?"good":"warn"))+obsLine("search","Sample IP overlaps",ok(i)&&src.available?num(overlaps.size):"—")+obsLine("shield","Inline IPS",tag("Not integrated","warn"))+'<small>Independent SOC evidence. A DROP is not a confirmed attack.</small><button class="obs-textlink" data-go="threats">Open threat findings →</button>';
}
let obsSelected=null,obsQuery="",obsVerdict="",obsRows=[],obsPage=0,obsAnimationId=null;
function obsShell(){
 const node=$("detailContents");
 if(node.dataset.workspace==="observatory"&&$("obsMetrics"))return;
 node.dataset.workspace="observatory";
 node.innerHTML='<div class="obs-toolbar"><div><span class="obs-eyebrow">NETWORK DEFENSE / LIVE OBSERVATORY</span> <span id="obsStatus"></span></div><div class="obs-controls"><small id="obsPoll"></small><button id="obsFollow">Follow latest</button><button id="obsReload">↻ Refresh</button><button id="obsExport">↓ JSON</button></div></div><div id="obsMetrics" class="obs-metrics"></div><div class="obs-main-grid"><article class="obs-panel obs-topology">'+obsHeading("Firewall Enforcement Observatory","stack",'<span class="obs-mini-label">SCHEMATIC LOG PATH</span>')+'<div class="obs-scene-wrap"><div class="obs-legend"><span class="obs-green-text">● ALLOW</span><span class="obs-red-text">● DROP</span></div><div id="obsScene"></div></div><div id="obsEventStrip"></div></article><article class="obs-panel">'+obsHeading("Event Inspector","search")+'<div id="obsInspector" class="obs-pad"></div></article></div><div class="obs-lower-grid"><article class="obs-panel">'+obsHeading("Verdict Timeline","bars")+'<div id="obsTimeline" class="obs-pad"></div></article><article class="obs-panel">'+obsHeading("Endpoint Intelligence","monitor")+'<div id="obsEndpoints" class="obs-pad"></div></article><article class="obs-panel">'+obsHeading("Detection & Response","shield")+'<div id="obsDetection" class="obs-pad"></div></article></div><article class="obs-panel obs-table-panel">'+obsHeading("Recent Events (Live Traffic)","list",'<span id="obsRowCount" class="obs-mini-label"></span>')+'<div class="obs-filters"><input id="obsSearch" aria-label="Search firewall records" placeholder="Search IP, port, protocol or time…"><select id="obsVerdict" aria-label="Filter verdict"><option value="">All verdicts</option><option>ALLOW</option><option>DROP</option></select><button id="obsClear">Clear filters</button></div><div id="obsEvents"></div><div class="obs-pagination"><button id="obsPrev">â† Previous</button><small id="obsPageLabel"></small><button id="obsNext">Next →</button></div></article><div id="obsExtra"></div><p class="obs-foot">Read-only Windows Firewall log metadata · up to 200 displayed records; counts are bounded log samples, not total packets. Diagram depicts the observed verdict, not a verified packet route or delivery. *DROP recorded, so delivery is not established. Rule attribution is not collected.</p>';
 $("obsSearch").value=obsQuery;$("obsVerdict").value=obsVerdict;
}
function observatoryWorkspace(){
 const src=evidenceSource("traffic");obsShell();
 const fresh=src.available&&lastLiveStatus==="available"&&$("refreshMode").value==="live";
 const [status,kind]=labStatus(src);
 $("detailTitle").textContent="Live Firewall Traffic";$("detailStatus").textContent=status;
 $("obsStatus").innerHTML=tag(status,kind);$("obsPoll").textContent="Last read: "+labStamp(src.stamp);
 const l=src.stat,total=l?Number(l.allowed)+Number(l.denied):0;
 $("obsMetrics").innerHTML=obsMetric("shield","ALLOW",l?num(l.allowed):"—","Sampled log records","allow")+obsMetric("drop","DROP",l?num(l.denied):"—","Sampled log records","drop")+obsMetric("bars","SAMPLE DROP SHARE",l&&total?(100*l.denied/total).toFixed(1)+"%":"—","Not an attack rate","share")+obsMetric("stack","NEW OBSERVED",liveBaseline?num(observedAllow+observedDrop):"—","Since browser baseline","new");
 obsRows=src.rows.filter(r=>(!obsVerdict||r.action===obsVerdict)&&searchMatch(r,obsQuery));
 const rec=obsSelected||(obsQuery||obsVerdict?obsRows[0]:arrivalRecords[0]||obsRows[0])||null;
 const latest=!!rec&&!obsSelected&&!obsQuery&&!obsVerdict&&fresh&&arrivalRecords[0]?.id===rec.id&&Date.now()-Date.parse(rec.observed_at)<8000;
 const animate=!!(latest&&obsAnimationId!==rec.id);
 if(animate)obsAnimationId=rec.id;
 const sceneKey=rec?JSON.stringify([rec.id,rec.action,rec.source,rec.source_port,rec.destination,rec.destination_port]):"empty";
 const scene=$("obsScene");if(scene.dataset.key!==sceneKey||animate){scene.dataset.key=sceneKey;scene.innerHTML=obsScene(rec,animate);}
 const verdict=rec?tag(rec.action,rec.action==="DROP"?"bad":"good"):tag("NO EVENT","warn");
 const pinned=!!obsSelected;
 $("obsFollow").textContent=pinned?"Resume follow latest":"Following latest";$("obsFollow").disabled=!pinned&&!obsQuery&&!obsVerdict;
 $("obsEventStrip").innerHTML='<div class="obs-event-strip">'+verdict+'<b>'+scalar(rec?.protocol)+' · '+scalar(rec?.direction)+' · '+scalar(rec?.time)+'</b><span>'+ (pinned?"Pinned evidence":fresh?"Observed log verdict":"Last known / baseline")+' · schematic, not verified routing</span></div>';
 $("obsInspector").innerHTML=rec?obsLine("monitor","Source",scalar(obsAddress(rec.source,rec.source_port)))+obsLine("radio","Destination",scalar(obsAddress(rec.destination,rec.destination_port)))+obsLine("stack","Protocol",scalar(rec.protocol))+obsLine("clock","Log time",scalar(rec.time))+obsLine("shield","Verdict",verdict)+'<div class="obs-inspect-note">'+obsIcon("info")+'<div><b>Rule attribution</b><small>Not exposed by firewall log</small></div></div><div class="obs-inspect-note warning">'+obsIcon("warning")+'<div><b>Threat assessment</b><small>Not established by this verdict</small></div></div>':unavailable("No matching native log record.");
 $("obsTimeline").innerHTML=obsTimeline();
 $("obsEndpoints").innerHTML=rec?obsLine("monitor","Observed source",scalar(obsAddress(rec.source,rec.source_port)))+'<p class="obs-class">'+escape(ipClass(rec.source))+'</p>'+obsLine("radio","Intended destination",scalar(obsAddress(rec.destination,rec.destination_port)))+'<p class="obs-class">'+escape(ipClass(rec.destination))+'</p><small>Classification from address ranges only.</small>':unavailable("Awaiting log evidence.");
 $("obsDetection").innerHTML=obsDetection(src);
 obsPage=Math.max(0,Math.min(obsPage,Math.max(0,Math.ceil(obsRows.length/20)-1)));const visible=obsRows.slice(obsPage*20,obsPage*20+20);
 $("obsRowCount").textContent=num(obsRows.length)+" / "+num(src.rows.length)+" matching";
 $("obsEvents").innerHTML=src.available?table(["Time (log)","Source","Destination","Protocol","Direction","Verdict"],visible.map((r,j)=>['<button class="obs-record'+(rec?.id===r.id?' obs-selected':'')+'" data-obs-i="'+(obsPage*20+j)+'">'+scalar(r.time)+'</button>',scalar(obsAddress(r.source,r.source_port)),scalar(obsAddress(r.destination,r.destination_port)),scalar(r.protocol),scalar(r.direction),tag(r.action,r.action==="DROP"?"bad":"good")]),"No matching native records."):unavailable("Source unavailable; no fabricated records.");
 $("obsPrev").disabled=obsPage===0;$("obsNext").disabled=(obsPage+1)*20>=obsRows.length;$("obsPageLabel").textContent=obsRows.length?(obsPage*20+1)+"–"+(obsPage*20+visible.length)+" of "+obsRows.length:"No matching rows";
 const expanded=$("obsExtra").querySelector("details")?.open;
 $("obsExtra").innerHTML='<details class="obs-more"'+(expanded?" open":"")+'><summary>Advanced investigation · endpoint rankings and detection findings</summary><div class="def-peer-grid">'+defenseRanks(arrivalRecords,"source","Source IP activity")+defenseRanks(arrivalRecords,"destination","Destination IP activity")+'</div>'+defenseSocPanel(src)+'</details>';
 queueMicrotask(pollDefense);
}
const observatoryOldDetail=detail;
detail=function(){
 $("detail").classList.toggle("obs-active",page==="traffic");
 if(page==="traffic")return observatoryWorkspace();
 observatoryOldDetail();
};
document.addEventListener("input",e=>{if(page==="traffic"&&e.target.id==="obsSearch"){obsQuery=e.target.value;obsPage=0;obsSelected=null;detail();}});
document.addEventListener("change",e=>{if(page==="traffic"&&e.target.id==="obsVerdict"){obsVerdict=e.target.value;obsPage=0;obsSelected=null;detail();}});
document.addEventListener("click",e=>{
 if(page!=="traffic")return;const b=e.target.closest("button");if(!b)return;
 if(b.dataset.obsI!==undefined){const r=obsRows[Number(b.dataset.obsI)];if(r){obsSelected={...r};detail();}return;}
 if(b.id==="obsClear"||b.id==="obsFollow"){obsSelected=null;obsQuery="";obsVerdict="";obsPage=0;$("obsSearch").value="";$("obsVerdict").value="";detail();return;}
 if(b.id==="obsPrev"||b.id==="obsNext"){obsPage+=b.id==="obsNext"?1:-1;detail();return;}
 if(b.id==="obsReload"){if($("refreshMode").value==="live")pollLive();return;}
 if(b.id==="obsExport"){const src=evidenceSource("traffic"),blob=new Blob([JSON.stringify({exported_at:new Date().toISOString(),captured_at:src.stamp,scope:"Filtered bounded native log records",records:obsRows},null,2)],{type:"application/json"}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="NetShield-observatory-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
});

// NETSHIELD POLICY COMMAND CENTER — Security Rules only.
const pc={query:"",action:"",direction:"",profile:"",sort:"name",asc:true,offset:0,id:null,rows:[]};
const pcIcons={...obsIcons,check:'<circle cx="12" cy="12" r="9"/><path d="m7 12 3 3 7-7"/>',ban:'<circle cx="12" cy="12" r="9"/><path d="m5 19 14-14"/>',database:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0"/>',pie:'<path d="M11 2a10 10 0 1 0 11 11H11ZM14 2v8h8a10 10 0 0 0-8-8Z"/>',arrows:'<path d="M3 8h18l-4-4M21 16H3l4 4"/>',flask:'<path d="M9 3h6m-5 0v7L3 21h18l-7-11V3M7 16h10"/>',plus:'<circle cx="12" cy="12" r="9"/><path d="M7 12h10m-5-5v10"/>',minus:'<circle cx="12" cy="12" r="9"/><path d="M7 12h10"/>'};
function pcIcon(k){return '<svg class="pc-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+(pcIcons[k]||pcIcons.info)+'</svg>';}
function pcPanel(title,icon,id,extra=""){return '<article class="pc-panel"><header>'+pcIcon(icon)+'<h3>'+escape(title)+'</h3>'+extra+'</header><div class="pc-body" id="'+id+'"></div></article>';}
function pcMetric(icon,title,n,note,kind){return '<article class="pc-metric pc-'+kind+'"><div class="pc-symbol">'+pcIcon(icon)+'</div><div><strong>'+num(n)+'</strong><b>'+escape(title)+'</b><small>'+escape(note)+'</small></div></article>';}
function pcPct(n,total){return total?(100*n/total).toFixed(1)+"%":"—";}
function pcCount(rows,key){const m=new Map();for(const r of rows){const k=String(r[key]??"Unknown")||"Unknown";m.set(k,(m.get(k)||0)+1);}return m;}
function pcName(v){const s=String(v??"");const m=s.match(/^@\{([^_?}]+)_/);return m?m[1]:s||"Unnamed rule";}
function pcAction(v){const k=String(v??"Unknown");return tag(k.toUpperCase(),k==="Allow"?"good":k==="Block"?"bad":"warn");}
function pcOptions(id,values,selected,label){const el=$(id),options='<option value="">'+escape(label)+': All</option>'+[...new Set([...values,...(selected?[selected]:[])])].sort().map(v=>'<option value="'+escape(v)+'">'+escape(v)+'</option>').join("");if(el.innerHTML!==options)el.innerHTML=options;el.value=selected;}
function pcShell(){
 const node=$("detailContents");if(node.dataset.workspace==="policy-command"&&$("pcMetrics"))return;
 node.dataset.workspace="policy-command";
 node.innerHTML='<div class="pc-toolbar"><span class="pc-eyebrow">POLICY / COMMAND CENTER</span><span id="pcStatus"></span><span class="pc-spacer"></span><small id="pcRead"></small><button id="pcRefresh">↻ Refresh</button></div><div id="pcMetrics" class="pc-metrics"></div><div class="pc-charts">'+pcPanel("Action Composition","pie","pcActions")+pcPanel("Direction Distribution","arrows","pcDirections")+pcPanel("Profile Coverage","monitor","pcProfiles")+'</div><div class="pc-main">'+pcPanel("Policy Intelligence Matrix","list","pcMatrix",'<span id="pcCount" class="pc-muted"></span>')+pcPanel("Native Rule Inspector","shield","pcInspector")+'</div><div class="pc-bottom">'+pcPanel("Observed Snapshot Changes","stack","pcChanges")+pcPanel("Controlled Enforcement Lab","flask","labExamples",'<span class="pc-muted">Local WSL · manual launch only</span>')+'</div><footer class="pc-footer">'+pcIcon("info")+'<span id="pcFoot"></span><button id="pcExport">↓ JSON Export</button></footer>';
 $("pcMatrix").innerHTML='<div class="pc-filters"><input id="pcSearch" aria-label="Search rules" placeholder="Search rules (name, app, etc.)"><select id="pcAction" aria-label="Action"></select><select id="pcDirection" aria-label="Direction"></select><select id="pcProfile" aria-label="Profile"></select></div><div id="pcTable"></div><div class="pc-page"><button id="pcPrev">â† Previous</button><small id="pcRange"></small><button id="pcNext">Next →</button><button id="pcClear">Clear</button></div>';
 $("pcSearch").value=pc.query;
}
function pcCharts(src){
 const rows=src.available?src.rows:[],n=rows.length,a=pcCount(rows,"action"),d=pcCount(rows,"direction"),p=pcCount(rows,"profile");
 const actions=[["Allow",a.get("Allow")||0,"#2de3a6"],["Block",a.get("Block")||0,"#fa6676"],["Other",n-(a.get("Allow")||0)-(a.get("Block")||0),"#ffc469"]];
 let offset=0,circ=2*Math.PI*43;
 const arcs=actions.map(([k,v,c])=>{const len=n?circ*v/n:0,s='<circle cx="58" cy="58" r="43" fill="none" stroke="'+c+'" stroke-width="15" stroke-dasharray="'+len+' '+circ+'" stroke-dashoffset="'+(-offset)+'" transform="rotate(-90 58 58)"/>';offset+=len;return v?s:"";}).join("");
 $("pcActions").innerHTML='<div class="pc-chart-note">'+(src.available?num(n)+" sampled rules":"Source unavailable")+'</div><div class="pc-donut"><svg viewBox="0 0 116 116" role="img" aria-label="Configuration action composition"><circle cx="58" cy="58" r="43" stroke="#23374b" stroke-width="15" fill="none"/>'+arcs+'<text x="58" y="55" text-anchor="middle" fill="#f2f8ff" font-size="22" font-weight="700">'+(src.available?num(n):"—")+'</text><text x="58" y="70" text-anchor="middle" fill="#b3c7d8" font-size="10">RULES</text></svg><div class="pc-legend">'+actions.map(([k,v,c])=>'<div><i class="pc-dot pc-dot-'+(c==="#2de3a6"?"allow":c==="#fa6676"?"block":c==="#13b8bc"?"in":c==="#8e5be9"?"out":"other")+'"></i><b>'+escape(k.toUpperCase())+'</b><span>'+(src.available?num(v)+" ("+pcPct(v,n)+")":"—")+'</span></div>').join("")+'</div></div>';
 const directions=[["Inbound",d.get("Inbound")||0,"#13b8bc"],["Outbound",d.get("Outbound")||0,"#8e5be9"]];const other=n-directions[0][1]-directions[1][1];if(other)directions.push(["Other",other,"#8298ac"]);
 $("pcDirections").innerHTML='<div class="pc-chart-note">'+(src.available?num(n)+" sampled rules":"Source unavailable")+'</div><div class="pc-segments">'+(()=>{let x=0;return '<svg viewBox="0 0 360 34" role="img" aria-label="Direction distribution">'+directions.filter(v=>v[1]).map(([k,v,c])=>{const width=360*v/n;const result='<rect x="'+x+'" width="'+width+'" height="34" fill="'+c+'"/><text x="'+(x+width/2)+'" y="21" text-anchor="middle" fill="#fff" font-size="11" font-weight="700">'+(v/n>.16?num(v)+" ("+pcPct(v,n)+")":"")+'</text>';x+=width;return result;}).join("")+'</svg>';})()+'</div><div class="pc-dir-legend">'+directions.map(([k,v,c])=>'<div><i class="pc-dot pc-dot-'+(c==="#2de3a6"?"allow":c==="#fa6676"?"block":c==="#13b8bc"?"in":c==="#8e5be9"?"out":"other")+'"></i>'+escape(k)+' — '+(src.available?num(v)+" rules ("+pcPct(v,n)+")":"—")+'</div>').join("")+'</div>';
 $("pcProfiles").innerHTML='<div class="pc-chart-note">'+(src.available?num(n)+" sampled rules · exact profile groups":"Source unavailable")+'</div>'+([...p].sort((a,b)=>b[1]-a[1]).map(([k,v])=>'<div class="pc-profile"><span title="'+escape(k)+'">'+escape(k)+'</span><div><svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect width="100" height="6" fill="#203348"/><rect width="'+100*v/Math.max(1,n)+'" height="6" fill="#23c9ca"/></svg></div><b>'+num(v)+' ('+pcPct(v,n)+')</b></div>').join("")||'<div class="pc-muted">No readable records.</div>');
}
function pcInspector(rec){
 if(!rec){$("pcInspector").innerHTML=unavailable("Select a current native rule to inspect.");return;}
 const open=$("pcInspector").querySelector(".pc-raw")?.open;const k=inventoryKey("rule",rec.id),res=advancedCache.get(k),native=res?.status==="available"?res.data.find(v=>v.id===rec.id):null;
 const field=(name,value)=>'<div class="pc-field"><span>'+escape(name)+'</span><b>'+scalar(value)+'</b></div>';
 const a=String(rec.action||"Unknown"),enabled=String(rec.enabled)==="True";
 $("pcInspector").innerHTML='<div class="pc-rule-title">'+pcIcon("shield")+'<b title="'+escape(rec.name)+'">'+escape(pcName(rec.name))+'</b>'+pcAction(a)+'</div><div class="pc-fields"><div>'+field("Direction",rec.direction)+field("Profile",rec.profile)+field("Action (rule)",a)+field("Status",enabled?"Enabled":String(rec.enabled)==="False"?"Disabled":"Unknown")+field("Policy source",rec.source)+'</div><div>'+field("Protocol",native?.protocol)+field("Service",native?.service)+field("Local ports",native?.local_port)+field("Remote ports",native?.remote_port)+field("Address filter",native?String(native.local_address||"—")+" → "+String(native.remote_address||"—"):"Not yet inspected")+'</div></div><div class="pc-flow-title">'+pcIcon("arrows")+' Rule Flow <small>(configuration, not enforcement)</small></div><div class="pc-flow"><div class="pc-flow-in">'+pcIcon("arrows")+'<b>'+scalar(rec.direction)+'</b></div><span>→</span><div class="pc-flow-scope">'+pcIcon("stack")+'<b>Profile scope</b><small>'+scalar(rec.profile)+'</small></div><span>→</span><div class="pc-flow-result '+(!enabled?"pc-inactive":a==="Block"?"pc-denied":"pc-permitted")+'">'+pcIcon(!enabled?"info":a==="Block"?"ban":"check")+'<b>'+(enabled?"Configured "+escape(a.toUpperCase()):"Rule inactive / unknown")+'</b></div></div><div class="pc-hint">'+pcIcon("info")+' Configured rule scope and action only; not a packet verdict or rule hit.</div><div class="pc-inspect-controls"><button id="pcNative" '+(!rec.id||advancedPending.has(k)?"disabled":"")+'>'+(advancedPending.has(k)?"Reading native filters…":native?"Refresh native filters":"Inspect native filters →")+'</button><small>'+escape(native?"Captured "+labStamp(res.captured_at):res?.reason||"On-demand read-only lookup")+'</small></div>'+(native?'<details class="pc-raw"'+(open?' open':'')+'><summary>Native rule details</summary>'+field("Program",native.program)+field("Package",native.package)+field("Local addresses",native.local_address)+field("Remote addresses",native.remote_address)+field("Native ID",rec.id)+field("Original name",rec.name)+'</details>':'');
}
function pcLab(){
 const open=$("labExamples").querySelector(".pc-raw")?.open;const ev=policyLab?.status==="available"?policyLab.evidence:null;
 const state=ev?.status==="validated"?"VALIDATED":ev?.status==="cleanup_required"?"CLEANUP REQUIRED":ev?.status==="inconclusive"?"INCONCLUSIVE":ev?"TEST IN PROGRESS":"AWAITING EVIDENCE";
 const phases=[["baseline","Baseline connection"],["rule_enabled","Scoped block rule"],["rule_removed","Connection restored"]];
 $("labExamples").innerHTML='<div class="pc-lab-caption"><b>Validation Pipeline (Firewall Control Test)</b>'+tag(state,state==="VALIDATED"?"good":state==="CLEANUP REQUIRED"?"bad":"warn")+'</div><div class="pc-lab-stages">'+phases.map(([key,t],i)=>{const p=ev?.phases?.find(x=>x.phase===key),ok=p&&(key==="rule_enabled"?p.result==="not_connected":p.result==="connected");return (i?'<span class="pc-stage-arrow">→</span>':'')+'<div class="pc-stage"><div><i>'+ (i+1)+'</i><b>'+escape(t)+'</b></div><small class="'+(p?(ok?"pc-green":"pc-red"):"")+'">'+(p?escape(p.result==="connected"?"TCP connected":p.result==="not_connected"?"Connection failed":"Unexpected response"):"Awaiting evidence")+'</small>'+(p?'<small>'+scalar(p.elapsed_ms)+" ms · "+escape(labStamp(p.time))+'</small>':'')+'</div>';}).join("")+'</div><div class="pc-hint">'+pcIcon("info")+' '+escape(ev?.note||"No fabricated tests. Local lab evidence is read-only.")+'</div>'+(ev?'<details class="pc-raw"'+(open?' open':'')+'><summary>Lab evidence details</summary><p>Target: '+scalar(ev.target)+':'+scalar(ev.port)+' · Active rule verified: '+scalar(ev.active_rule_verified)+' · Cleanup: '+scalar(ev.cleanup)+'</p></details>':'');
}
function policyCommand(){
 const src=evidenceSource("rules");pcShell();const [status,kind]=labStatus(src);
 $("detailTitle").textContent=titles.rules;$("detailStatus").textContent=status;
 $("pcStatus").innerHTML=tag(status,kind);$("pcRead").textContent="Last read: "+labStamp(src.stamp);
 const r=src.stat,rows=src.available?src.rows:[];
 $("pcMetrics").innerHTML=pcMetric("stack","Native Rules",r?.total,"Total Windows Firewall rules","blue")+pcMetric("check","Enabled Rules",r?.enabled,"Rules enabled on this host","green")+pcMetric("ban","Enabled Block Rules",r?.blocked,"Configured block rules enabled","red")+pcMetric("database","Sampled Rules",src.available?rows.length:null,"Bounded workspace sample","blue");
 pcCharts(src);
 pcOptions("pcAction",pcCount(rows,"action").keys(),pc.action,"Action");pcOptions("pcDirection",pcCount(rows,"direction").keys(),pc.direction,"Direction");pcOptions("pcProfile",pcCount(rows,"profile").keys(),pc.profile,"Profile");
 pc.rows=rows.filter(r=>(!pc.action||r.action===pc.action)&&(!pc.direction||r.direction===pc.direction)&&(!pc.profile||r.profile===pc.profile)&&searchMatch(r,pc.query)).sort((a,b)=>{if(pc.sort==="name"){const ordinary=Number(String(a.name).startsWith("@"))-Number(String(b.name).startsWith("@"));if(ordinary)return ordinary;}return (pc.asc?1:-1)*String(a[pc.sort]??"").localeCompare(String(b[pc.sort]??""));});
 let rec=pc.rows.find(r=>r.id===pc.id);if(!rec){rec=pc.rows.find(r=>r.id===selectedRule)||pc.rows[0];pc.id=rec?.id||null;}
 pc.offset=Math.max(0,Math.min(pc.offset,Math.max(0,Math.ceil(pc.rows.length/7)-1)*7));
 const v=pc.rows.slice(pc.offset,pc.offset+7),heads=[["name","Rule name"],["direction","Direction"],["profile","Profile"],["action","Action"],["enabled","Enabled"],["source","Source"]];
 $("pcCount").textContent=num(pc.rows.length)+" / "+num(rows.length);
 $("pcTable").innerHTML=v.length?'<div class="pc-table-scroll"><table><thead><tr>'+heads.map(([k,t])=>'<th><button data-pc-sort="'+k+'">'+t+' '+(pc.sort===k?(pc.asc?"â†‘":"↓"):"â†•")+'</button></th>').join("")+'</tr></thead><tbody>'+v.map((x,i)=>'<tr class="'+(x.id===rec?.id?"pc-selected":"")+'"><td><button class="pc-rule-button" data-pc-index="'+(pc.offset+i)+'" title="'+escape(x.name)+'">'+pcIcon("shield")+escape(pcName(x.name))+'</button></td><td>'+scalar(x.direction)+'</td><td>'+scalar(x.profile)+'</td><td>'+pcAction(x.action)+'</td><td>'+tag(String(x.enabled)==="True"?"Enabled":String(x.enabled)==="False"?"Disabled":"Unknown",String(x.enabled)==="True"?"good":"warn")+'</td><td>'+scalar(x.source)+'</td></tr>').join("")+'</tbody></table></div>':unavailable(src.available?"No matching rules.":"Native rule source unavailable.");
 $("pcPrev").disabled=pc.offset===0;$("pcNext").disabled=pc.offset+7>=pc.rows.length;$("pcRange").textContent=v.length?(pc.offset+1)+"–"+(pc.offset+v.length)+" of "+pc.rows.length:"No rows";
 pcInspector(rec);
 const diff=sectionChanges("rules",src),items=[["database","Distinct Records",diff?.current.size,"Unique displayed configuration records"],["plus","New Records",diff?.added,"Not in previous snapshot"],["minus","No Longer Sampled",diff?.removed,"Previously observed in sample"]];
 $("pcChanges").innerHTML='<div class="pc-change-grid">'+items.map(([icon,t,n,desc],i)=>'<div class="pc-change pc-change-'+i+'">'+pcIcon(icon)+'<div><strong>'+num(n)+'</strong><b>'+escape(t)+'</b><small>'+escape(desc)+'</small></div></div>').join("")+'</div><div class="pc-hint">'+pcIcon("info")+' Bounded sample differences — not proof of policy changes. '+(diff?.added==null?"Baseline awaiting next snapshot.":"")+'</div>';
 pcLab();$("pcFoot").textContent="Evidence: "+(src.stamp?new Date(src.stamp).toLocaleString():"Not collected")+"  |  Native inventory: "+num(r?.total)+" rules  |  Read-only host monitor";
}
const pcPreviousDetail=detail;
detail=function(){const isRules=page==="rules";$("detail").classList.toggle("pc-active",isRules);if(isRules){$("detail").classList.remove("obs-active");return policyCommand();}return pcPreviousDetail();};
document.addEventListener("input",e=>{if(page==="rules"&&e.target.id==="pcSearch"){pc.query=e.target.value;pc.offset=0;pc.id=null;detail();}});
document.addEventListener("change",e=>{if(page!=="rules")return;const map={pcAction:"action",pcDirection:"direction",pcProfile:"profile"};if(map[e.target.id]){pc[map[e.target.id]]=e.target.value;pc.offset=0;pc.id=null;detail();}if(e.target.id==="refreshMode")detail();});
document.addEventListener("click",async e=>{
 if(page!=="rules")return;const b=e.target.closest("button");if(!b)return;
 if(b.dataset.pcIndex!==undefined){const r=pc.rows[Number(b.dataset.pcIndex)];if(r){pc.id=r.id;detail();}return;}
 if(b.dataset.pcSort){pc.asc=pc.sort===b.dataset.pcSort?!pc.asc:true;pc.sort=b.dataset.pcSort;pc.offset=0;detail();return;}
 if(b.id==="pcPrev"||b.id==="pcNext"){pc.offset+=b.id==="pcNext"?7:-7;detail();return;}
 if(b.id==="pcClear"){pc.query=pc.action=pc.direction=pc.profile="";pc.offset=0;pc.id=null;$("pcSearch").value="";detail();return;}
 if(b.id==="pcRefresh"){await refresh();if(page==="rules")detail();return;}
 if(b.id==="pcNative"){const id=pc.id;if(!id)return;const promise=loadInventory("rule",id,true);detail();await promise;if(page==="rules")detail();return;}
 if(b.id==="pcExport"){const src=evidenceSource("rules"),payload={exported_at:new Date().toISOString(),captured_at:src.stamp,scope:"Filtered bounded configuration records; not packet verdicts",inventory_counts:src.stat?{total:src.stat.total,enabled:src.stat.enabled,blocked:src.stat.blocked}:null,records:pc.rows,selected_native_filters:pc.id?advancedCache.get(inventoryKey("rule",pc.id))||null:null,controlled_lab:policyLab};const a=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(payload,null,2)],{type:"application/json"}));a.href=url;a.download="NetShield-policy-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
});

// NETSHIELD NAT TRANSLATION COMMAND CENTER — NAT Rules only.
const nt={kind:"auto",selected:"",query:"",offset:0};
const ntExample={nat:"Illustrative NAT",protocol:"TCP",internal_source:"192.168.50.10",internal_source_port:"51514",external_source:"203.0.113.10",external_source_port:"62001",internal_destination:"198.51.100.20",internal_destination_port:"443",external_destination:"198.51.100.20",external_destination_port:"443"};
const ntIcons={...pcIcons,cloud:'<path d="M6 18a5 5 0 1 1 1-9 7 7 0 0 1 13 2 4 4 0 0 1-1 8H6Z"/>',network:'<rect x="8" y="2" width="8" height="6" rx="1"/><path d="M12 8v5M4 16v-3h16v3"/><rect x="1" y="16" width="6" height="6" rx="1"/><rect x="17" y="16" width="6" height="6" rx="1"/>'};
function ntIcon(k){return '<svg class="nt-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+(ntIcons[k]||ntIcons.info)+'</svg>';}
function ntPanel(title,icon,id,extra=""){return '<article class="nt-panel"><header>'+ntIcon(icon)+'<h3>'+escape(title)+'</h3>'+extra+'</header><div class="nt-body" id="'+id+'"></div></article>';}
function ntMetric(icon,t,v,note,k){return '<article class="nt-metric nt-'+k+'">'+ntIcon(icon)+'<div><b>'+escape(t)+'</b><strong>'+scalar(v)+'</strong><small>'+escape(note)+'</small></div></article>';}
function ntEndpoint(addr,port){if(!addr)return "Not exposed";return String(addr)+(port==null||port===""?"":(String(addr).includes(":")?" · port ":":")+String(port));}
function ntProto(p){return ({6:"TCP",17:"UDP",1:"ICMP",58:"ICMPv6"})[String(p)]||String(p||"Not exposed");}
function ntSection(result,key){const v=result?.[key];return v&&Array.isArray(v.data)?v:{status:"not_collected",data:[],reason:"Native telemetry not collected yet."};}
function ntSourceStatus(r){return r?.status==="available"?"READABLE":r?.status==="unavailable"?"UNAVAILABLE":"NOT COLLECTED";}
function ntBadge(r){const s=ntSourceStatus(r);return tag(s,s==="READABLE"?"good":"warn");}
function ntValue(r){return r?.status==="available"?num(r.data.length):r?.status==="unavailable"?"Unavailable":"Not collected";}
function ntLinear(a){return escape(a??"—");}
function ntKey(r){return JSON.stringify([r.nat,r.protocol,r.internal_source,r.internal_source_port,r.external_source,r.external_source_port,r.internal_destination,r.internal_destination_port,r.external_destination,r.external_destination_port]);}
function ntMapKey(r){return JSON.stringify([r.nat,r.protocol,r.external_address,r.external_port,r.internal_address,r.internal_port,r.id]);}
function ntScene(rec,example,mapping){
 const a=mapping?ntEndpoint(rec.external_address,rec.external_port):ntEndpoint(rec.internal_source,rec.internal_source_port),b=mapping?ntEndpoint(rec.internal_address,rec.internal_port):ntEndpoint(rec.external_source,rec.external_source_port),c=mapping?"Internal destination":ntEndpoint(rec.external_destination,rec.external_destination_port);
 const label=(x,y,t)=>'<text x="'+x+'" y="'+y+'" text-anchor="middle" fill="#36e8d5" font-size="'+(String(t).length>26?10:14)+'" font-weight="700">'+escape(t)+'</text>';
 const cards=[[130,mapping?"External endpoint":example?"Private Client · example":"Internal source",a],[400,mapping?"NAT instance":example?"Translated Source · example":"External source",mapping?rec.nat:b],[670,mapping?"Internal service":example?"External Service · example":"External destination",mapping?b:c]];
 const grid=Array.from({length:15},(_,i)=>'<path d="M400 127 L'+(i*65-55)+' 275" stroke="#20465a" stroke-opacity=".6"/>').join("")+[150,174,201,232,271].map(y=>'<path d="M0 '+y+' H800" stroke="#20465a" stroke-opacity=".5"/>').join("");
 return '<svg class="nt-scene" viewBox="0 0 800 310" role="img" aria-label="NAT translation schematic, '+(example?"illustrative example":mapping?"configured mapping":"observed session fields")+'"><defs><linearGradient id="nt-metal" x2="1" y2="1"><stop stop-color="#527b9b"/><stop offset="1" stop-color="#102d45"/></linearGradient><linearGradient id="nt-screen" x2="1" y2="1"><stop stop-color="#142d55"/><stop offset="1" stop-color="#228fc5"/></linearGradient><linearGradient id="nt-cloud" x2="0" y2="1"><stop stop-color="#8bdcfc"/><stop offset="1" stop-color="#146da7"/></linearGradient><radialGradient id="nt-floor"><stop stop-color="#0c6178" stop-opacity=".4"/><stop offset="1" stop-color="#091726" stop-opacity="0"/></radialGradient><marker id="nt-arr" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 8 4 0 8Z" fill="#2ce6c8"/></marker><marker id="nt-back" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 8 4 0 8Z" fill="#bb8aff"/></marker></defs><rect width="800" height="310" fill="#091726"/><ellipse cx="400" cy="211" rx="380" ry="110" fill="url(#nt-floor)"/>'+grid+
 '<g fill="#123b51" stroke="#25c8e8"><path d="M47 190 131 151 220 187 132 224Z"/><path d="M285 201 405 150 526 198 405 243Z"/><path d="M585 190 670 151 755 187 670 224Z"/></g>'+
 '<g stroke="#2ce6c8" stroke-width="3" fill="none" marker-end="url(#nt-arr)"><path d="M193 132H291"/><path d="M506 132H599"/></g><g stroke="#bb8aff" stroke-width="3" fill="none" marker-end="url(#nt-back)"><path d="M291 160H193"/><path d="M599 160H506"/></g>'+
 '<g font-size="11" font-weight="600" text-anchor="middle"><rect x="197" y="102" width="105" height="21" rx="4" fill="#103c38" stroke="#2ce6c8"/><text x="249" y="116" fill="#70f2d7">'+(example?"Forward path":"Schematic path")+'</text><rect x="199" y="169" width="102" height="20" rx="4" fill="#322343" stroke="#bb8aff"/><text x="250" y="183" fill="#e0b8ff">Return path*</text></g>'+
 '<g stroke="#81b8d8" stroke-width="1.3"><path d="M76 83 165 57 176 144 85 170Z" fill="url(#nt-metal)"/><path d="M84 89 158 67 168 138 93 158Z" fill="url(#nt-screen)"/><path d="M85 170 176 144 211 168 116 198Z" fill="#7091ac"/><path d="M116 198 211 168 212 174 116 205 82 179 85 170Z" fill="#18384b"/><path d="M99 173 175 153 194 167 119 188Z" fill="#193a50"/><path d="M111 182 147 173 156 179 120 190Z" fill="#a8c2d1"/></g><path d="M112 104 128 100 128 117 114 121ZM131 99 148 94 149 112 132 116ZM114 125 128 121 129 138 115 143ZM132 120 150 116 151 132 133 137Z" fill="#b9ecff"/>'+
 '<g stroke="#78b4d2" stroke-width="1.7"><path d="M296 114 363 76 509 99 451 141Z" fill="url(#nt-metal)"/><path d="M296 114 451 141 451 207 296 181Z" fill="#102637"/><path d="M451 141 509 99 509 165 451 207Z" fill="#132e43"/><path d="M305 125 440 148 440 194 305 171Z" fill="#081827"/><path d="M465 148 497 126M465 160 497 138M465 173 497 151" stroke="#406a85"/></g><path d="M363 97 381 89 400 94 397 110Q382 121 367 112Z" fill="#123c54" stroke="#39e8d5" stroke-width="2"/><text x="382" y="106" fill="#54f6db" font-size="10" font-weight="700" text-anchor="middle">CS</text><text x="374" y="153" font-size="13" fill="#edf7ff" font-weight="800" text-anchor="middle">NETSHIELD</text><text x="374" y="168" font-size="11" fill="#a5d2ed" text-anchor="middle">NAT GATEWAY</text><circle cx="314" cy="157" r="3" fill="#3ded9d"/><circle cx="314" cy="164" r="3" fill="#48b8f0"/>'+
 '<g stroke="#8bd8f4" stroke-width="1.5"><path d="M606 159c-23-20-4-47 17-45-1-25 31-40 50-21 24-15 49 4 49 27 24-3 37 29 19 42-10 8-119 10-135-3Z" fill="url(#nt-cloud)"/><circle cx="670" cy="132" r="25" fill="none" stroke="#d7f5ff" stroke-width="2"/><ellipse cx="670" cy="132" rx="12" ry="25" fill="none" stroke="#d7f5ff"/><path d="M645 132h50M650 120h40M650 144h40" stroke="#d7f5ff"/></g>'+
 cards.map(([x,t,v])=>'<rect x="'+(x-111)+'" y="245" width="222" height="51" rx="6" fill="#122a3b" stroke="#456b83"/><text x="'+x+'" y="262" text-anchor="middle" fill="#d6e8f7" font-size="11">'+escape(t)+'</text>'+label(x,281,v)).join("")+'</svg>';
}
function ntShell(){const root=$("detailContents");if(root.dataset.workspace==="nat-command"&&$("ntMetrics"))return;root.dataset.workspace="nat-command";
 root.innerHTML='<div class="nt-toolbar"><b>NAT / TRANSLATION COMMAND CENTER</b><span id="ntFresh"></span><span class="nt-spacer"></span><small id="ntRead"></small><button id="ntRefresh">↻ Refresh</button><button id="ntExport">↓ JSON Export</button></div><div id="ntMetrics" class="nt-metrics"></div><div class="nt-main">'+ntPanel("NAT Translation Path","network","ntPath",'<span id="ntPathStatus"></span>')+ntPanel("Translation Inspector","search","ntInspector")+'</div><div class="nt-lower">'+ntPanel("Native NAT Inventory","stack","ntInventory")+ntPanel("Translation Sessions","arrows","ntSessions")+ntPanel("Source Coverage","monitor","ntCoverage")+'</div><div class="nt-bottom">'+ntPanel("Static Port Mappings","network","ntMappings")+ntPanel("Observed Snapshot Changes","clock","ntChanges")+'</div><p class="nt-foot">Native WinNAT evidence · bounded samples · no NAT, routing or firewall changes. WSL and Docker NAT may use other providers. *Arrows are explanatory, not captured packet paths.</p>';
}
function ntRowTable(headers,rows,empty){return rows.length?table(headers,rows,empty):unavailable(empty);}
function ntStatusEmpty(r,what){return r?.status==="available"?"0 "+what+" returned":r?.reason||what+" not collected";}
function natCommand(){
 const src=evidenceSource("nat"),result=advancedCache.get("nat");
 if(!result&&!advancedPending.has("nat")){inventoryRefreshed.set("nat",Date.now());loadInventory("nat");}
 ntShell();
 const sessions=ntSection(result,"sessions"),maps=ntSection(result,"mappings"),rows=src.available?src.rows:[],ss=sessions.status==="available"?sessions.data:[],mm=maps.status==="available"?maps.data:[];
 const [status,kind]=labStatus(src);$("detailTitle").textContent=titles.nat;$("detailStatus").textContent=status;$("ntFresh").innerHTML=tag(status,kind);$("ntRead").textContent="Last read: "+labStamp(src.stamp);
 $("ntMetrics").innerHTML=ntMetric("stack","Native NAT instances",src.available?num(rows.length):"—","Up to 100 native records","blue")+ntMetric("check","Active NAT instances",src.available?num(rows.filter(r=>String(r.active).toLowerCase()==="true").length):"—","Active within inventory sample","green")+ntMetric("arrows","Translation sessions",ntValue(sessions),"Up to 200 active WinNAT sessions","violet")+ntMetric("network","Static mappings",ntValue(maps),"Up to 100 configured mappings","violet");
 let rec=nt.kind==="auto"?ss[0]:nt.kind==="session"?ss.find(r=>ntKey(r)===nt.selected):nt.kind==="mapping"?mm.find(r=>ntMapKey(r)===nt.selected):null;
 const example=!rec,mapping=!!rec&&nt.kind==="mapping";if(!rec)rec=ntExample;
 const label=example?"ILLUSTRATIVE EXAMPLE · NOT LIVE SESSION":mapping?"NATIVE CONFIGURATION · NOT A SESSION":status.startsWith("LIVE")?"OBSERVED SESSION · SCHEMATIC":"LAST READ SESSION · SCHEMATIC";
 $("ntPathStatus").innerHTML=tag(label,example?"warn":"good");
 $("ntPath").innerHTML=ntScene(rec,example,mapping)+'<div class="nt-path-bar">'+ntIcon("info")+'<b>'+escape(example?"Example flow":mapping?"Static mapping":"Observed native translation")+'</b><span>'+escape(mapping?ntEndpoint(rec.external_address,rec.external_port)+" → "+ntEndpoint(rec.internal_address,rec.internal_port):ntEndpoint(rec.internal_source,rec.internal_source_port)+" → "+ntEndpoint(rec.external_source,rec.external_source_port)+" → "+ntEndpoint(rec.external_destination,rec.external_destination_port))+'</span><button id="ntExample">Example</button>'+(ss.length?'<button id="ntFirst">Follow live sessions</button>':'')+'</div><div class="nt-hint">'+ntIcon("info")+' '+escape(!src.available?"Native NAT inventory unavailable.":rows.length?num(rows.length)+" native instances returned. Select a session to inspect actual translation fields.":"No native NAT instance observed. This does not establish that WSL or Docker has no NAT.")+'</div>';
 const fields=mapping?[["NAT instance",rec.nat],["External endpoint",ntEndpoint(rec.external_address,rec.external_port)],["Internal endpoint",ntEndpoint(rec.internal_address,rec.internal_port)],["Protocol",ntProto(rec.protocol)],["Mapping type","Configured static mapping"],["Evidence state","Configuration only"]]:[["Original source",ntEndpoint(rec.internal_source,rec.internal_source_port)],["Translated source",ntEndpoint(rec.external_source,rec.external_source_port)],["External destination",ntEndpoint(rec.external_destination,rec.external_destination_port)],["Internal destination",ntEndpoint(rec.internal_destination,rec.internal_destination_port)],["Protocol",ntProto(rec.protocol)],["NAT instance",rec.nat],["Evidence state",example?"Example only":"Native session snapshot"]];
 $("ntInspector").innerHTML=fields.map(([k,v])=>'<div class="nt-field"><span>'+escape(k)+'</span><b>'+scalar(v)+'</b></div>').join("")+'<div class="nt-hint">'+ntIcon("info")+' '+escape(example?"Documentation addresses are illustrative only; no traffic generated.":mapping?"A mapping is configuration, not proof of traffic.":"Session fields are reported by Windows; packet route and delivery are not verified.")+'</div>';
 $("ntInventory").innerHTML=ntRowTable(["Name","Internal prefix","External prefix","Active"],rows.map(r=>[scalar(r.name),scalar(r.internal),scalar(r.external),tag(r.active,String(r.active).toLowerCase()==="true"?"good":"warn")]),ntStatusEmpty(result,"native NAT instances"));
 const matching=ss.filter(r=>searchMatch(r,nt.query));nt.offset=Math.min(nt.offset,Math.max(0,Math.ceil(matching.length/8)-1)*8);
 const q=$("ntSessions").querySelector("#ntSearch"),focus=q&&document.activeElement===q,selection=focus?q.selectionStart:null;
 $("ntSessions").innerHTML='<input id="ntSearch" aria-label="Filter NAT sessions" placeholder="Filter sessions by address, port or NAT…" value="'+escape(nt.query)+'">'+ntRowTable(["Internal source","External source","Destination","Proto"],matching.slice(nt.offset,nt.offset+8).map((r,i)=>['<button data-nt-session="'+(nt.offset+i)+'">'+scalar(ntEndpoint(r.internal_source,r.internal_source_port))+'</button>',scalar(ntEndpoint(r.external_source,r.external_source_port)),scalar(ntEndpoint(r.external_destination,r.external_destination_port)),scalar(ntProto(r.protocol))]),matching.length? "No matching sessions":ss.length?"No matching sessions":ntStatusEmpty(sessions,"translation sessions"))+'<div class="nt-pages"><button id="ntPrev" '+(!nt.offset?"disabled":"")+'>â†</button><small>'+num(matching.length)+' matching</small><button id="ntNext" '+(nt.offset+8>=matching.length?"disabled":"")+'>→</button></div>';if(focus){$("ntSearch").focus();$("ntSearch").setSelectionRange(selection,selection);}
 $("ntMappings").innerHTML=ntRowTable(["NAT","External endpoint","Internal endpoint","Protocol"],mm.map((r,i)=>[scalar(r.nat),'<button data-nt-map="'+i+'">'+scalar(ntEndpoint(r.external_address,r.external_port))+'</button>',scalar(ntEndpoint(r.internal_address,r.internal_port)),scalar(ntProto(r.protocol))]),ntStatusEmpty(maps,"static mappings"));
 $("ntCoverage").innerHTML=[["Windows Get-NetNat",result],["Windows Get-NetNatSession",sessions],["Windows Get-NetNatStaticMapping",maps]].map(([s,r])=>'<div class="nt-field"><span>'+escape(s)+'</span>'+ntBadge(r)+'</div>').join("")+'<div class="nt-field"><span>WSL / Docker NAT</span>'+tag("NOT VERIFIED","warn")+'</div><div class="nt-hint">Read-only native queries; no live gateway capture.</div>';
 const diff=sectionChanges("nat",src);
 $("ntChanges").innerHTML='<div class="nt-change">'+[["Distinct records",diff?.current.size,"database"],["New",diff?.added,"plus"],["Removed",diff?.removed,"minus"]].map(([s,v,k])=>'<div>'+ntIcon(k)+'<span>'+escape(s)+'<strong>'+num(v)+'</strong></span></div>').join("")+'</div><div class="nt-hint">Bounded native inventory differences only. Not proof of policy edits.</div>';
 nt.matching=matching;nt.sessions=ss;nt.maps=mm;
}
const ntPreviousDetail=detail;
detail=function(){const isNat=page==="nat";$("detail").classList.toggle("nt-active",isNat);if(isNat){$("detail").classList.remove("obs-active","pc-active");return natCommand();}return ntPreviousDetail();};
document.addEventListener("input",e=>{if(page==="nat"&&e.target.id==="ntSearch"){nt.query=e.target.value;nt.offset=0;detail();}});
document.addEventListener("click",e=>{if(page!=="nat")return;const b=e.target.closest("button");if(!b)return;if(b.id==="ntRefresh"){inventoryRefreshed.set("nat",Date.now());loadInventory("nat","",true);detail();return;}if(b.id==="ntExample"){nt.kind="example";nt.selected="";detail();return;}if(b.id==="ntFirst"){nt.kind="auto";nt.selected="";detail();return;}if(b.dataset.ntSession!==undefined){const r=nt.matching[Number(b.dataset.ntSession)];if(r){nt.kind="session";nt.selected=ntKey(r);detail();}return;}if(b.dataset.ntMap!==undefined){const r=nt.maps[Number(b.dataset.ntMap)];if(r){nt.kind="mapping";nt.selected=ntMapKey(r);detail();}return;}if(b.id==="ntPrev"||b.id==="ntNext"){nt.offset+=b.id==="ntNext"?8:-8;detail();return;}if(b.id==="ntExport"){const result=advancedCache.get("nat");const data={exported_at:new Date().toISOString(),scope:"Read-only bounded native NAT evidence; illustrative example excluded",native:result||null};const a=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));a.href=url;a.download="NetShield-nat-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}});

// NETSHIELD CONTROLLED WSL NAT LAB — native WinNAT counts remain separate.
const ntNativeCommand=natCommand;
natCommand=function(){
 ntNativeCommand();
 const root=$("ntMetrics");if(!root)return;
 let panel=$("ntLabPanel");
 if(!panel){panel=document.createElement("div");panel.id="ntLabPanel";panel.innerHTML=ntPanel("Controlled NAT Enforcement Lab","network","ntLabBody",'<span id="ntLabStatus"></span>');root.insertAdjacentElement("afterend",panel);}
 const body=$("ntLabBody"),r=advancedCache.get("nat")?.wsl_lab;
 const valid=r?.schema===1&&Array.isArray(r.sessions);
 if(!valid){$("ntLabStatus").innerHTML=tag("AWAITING LAB","warn");body.innerHTML='<div class="nt-hint">Run the controlled Ubuntu NAT experiment to collect real socket and connection-tracking evidence. This is separate from native Windows NAT.</div>';return;}
 const age=Date.now()-Date.parse(r.captured_at),live=r.state==="observing"&&age>=-5000&&age<45000;
 const status=live?"LAB ACTIVE · OBSERVED":r.state==="passed"?"LAST LAB · PASSED":r.state==="inconclusive"?"LAB INCONCLUSIVE":"LAST LAB · "+String(r.state).toUpperCase();
 $("ntLabStatus").innerHTML=tag(status,live||r.state==="passed"?"good":"warn");
 const ep=v=>Array.isArray(v)&&v.length===2?ntEndpoint(v[0],v[1]):"Not observed";
 const node=(title,value)=>'<div class="ntlab-node"><small>'+escape(title)+'</small><strong>'+escape(value)+'</strong></div>';
 const rows=r.sessions.slice(0,2).map(s=>'<div class="ntlab-session"><div class="ntlab-heading"><b>'+escape(s.kind)+'</b>'+tag(s.verified?"SOCKET EVIDENCE VERIFIED":"INCONCLUSIVE",s.verified?"good":"warn")+'</div><div class="ntlab-flow">'+node("Client socket",ep(s.client_local))+'<span>→</span>'+node("Client sees destination",ep(s.client_peer))+'<span>→</span>'+node("Server sees source",ep(s.server_peer))+'<span>→</span>'+node("Server socket",ep(s.server_local))+'</div></div>').join("");
 body.innerHTML='<div class="ntlab-meta"><span>Isolated Ubuntu WSL · actual TCP socket measurements</span><span>Observed: '+escape(labStamp(r.captured_at))+'</span><span>Cleanup: '+escape(r.cleanup||"pending")+'</span></div>'+(rows||'<p>Awaiting measured TCP session evidence.</p>')+'<div class="ntlab-raw"><b>Gateway conntrack evidence · last captured sample</b><pre>'+escape((Array.isArray(r.conntrack)?r.conntrack.slice(0,8).join("\n"):"")||"No readable matching records yet.")+'</pre></div>'+(r.error?'<div class="nt-hint">'+escape(r.error)+'</div>':'')+'<div class="nt-hint">Lab evidence only, not Windows WinNAT or production traffic. No external network contacted. Historical evidence remains after cleanup.</div>';
};

// NETSHIELD ADDRESS & ZONE INTELLIGENCE — live read-only, scoped pages.
const azState={objects:{q:"",filter:"",offset:0,selected:"",probe:"",probeOrigin:""},zones:{q:"",filter:"",offset:0,selected:""}};
function azParseIP(s){
 s=String(s??"").trim().split("%")[0];
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(s)){const p=s.split(".").map(Number);if(p.some(n=>n>255))return null;return {bits:32,v:p.reduce((a,n)=>(a<<8n)+BigInt(n),0n)};}
 if(!s.includes(":"))return null;
 if(s.includes(".")){const at=s.lastIndexOf(":");const v=azParseIP(s.slice(at+1));if(v?.bits!==32)return null;s=s.slice(0,at+1)+(v.v>>16n).toString(16)+":"+(v.v&65535n).toString(16);}
 const a=s.split("::");if(a.length>2)return null;const l=a[0]?a[0].split(":"):[],r=a.length===2&&a[1]?a[1].split(":"):[];let parts;
 if(a.length===2){const gap=8-l.length-r.length;if(gap<1)return null;parts=[...l,...Array(gap).fill("0"),...r];}else parts=l;
 if(parts.length!==8||parts.some(x=>! /^[0-9a-f]{1,4}$/i.test(x)))return null;
 return {bits:128,v:parts.reduce((acc,x)=>(acc<<16n)+BigInt("0x"+x),0n)};
}
function azTokens(s){return String(s??"").split(",").map(x=>x.trim()).filter(Boolean);}
function azType(t){if(t.toLowerCase()==="any")return "Any";if(azParseIP(t))return "Host";if(t.includes("/")&&azParseIP(t.split("/")[0]))return "Prefix";if(t.includes("-")&&t.split("-").length===2&&t.split("-").every(x=>azParseIP(x)))return "Range";return "Keyword / other";}
function azScopeMatch(scope,ip){
 if(!ip)return "Not tested";
 let unknown=false;
 for(const t of azTokens(scope)){
  if(t.toLowerCase()==="any")return "Match";
  const v=azParseIP(t);if(v){if(v.bits===ip.bits&&v.v===ip.v)return "Match";continue;}
  if(t.includes("/")){const [a,b,...rest]=t.split("/"),n=azParseIP(a),p=Number(b);if(!rest.length&&n&&/^\d+$/.test(b)&&p>=0&&p<=n.bits){if(n.bits===ip.bits){const shift=BigInt(n.bits-p);if((n.v>>shift)===(ip.v>>shift))return "Match";}continue;}}
  if(t.includes("-")){const [a,b,...rest]=t.split("-"),lo=azParseIP(a),hi=azParseIP(b);if(!rest.length&&lo&&hi&&lo.bits===hi.bits&&lo.v<=hi.v){if(ip.bits===lo.bits&&ip.v>=lo.v&&ip.v<=hi.v)return "Match";continue;}}
  unknown=true;
 }
 return unknown||!azTokens(scope).length?"Unresolved":"No match";
}
function azKey(r,s){return s==="objects"?JSON.stringify([r.id,r.local,r.remote]):JSON.stringify([r.index,r.name,r.category]);}
function azChart(rows,key,kind){const m=new Map();for(const r of rows){const vals=kind?new Set(azTokens(r[key]).map(azType)):[String(r[key]||"Not exposed")];for(const v of vals)m.set(v,(m.get(v)||0)+1);}return [...m].sort((a,b)=>b[1]-a[1]).map(([v,n])=>'<div class="az-bar"><span>'+escape(v)+'</span><b>'+n+'</b><i><em style="width:'+ (rows.length?100*n/rows.length:0)+'%"></em></i></div>').join("")||unavailable("No readable records");}
function azField(k,v){return '<div class="nt-field"><span>'+escape(k)+'</span><strong>'+scalar(v)+'</strong></div>';}
function azNode(title,value,sub){return '<div class="az-node"><div class="az-hardware">'+ntIcon("network")+'</div><small>'+escape(title)+'</small><strong>'+scalar(value)+'</strong><span>'+scalar(sub)+'</span></div>';}
function azShell(s){
 const root=$("detailContents");if(root.dataset.workspace==="az-"+s&&$("azMetrics"))return;
 root.dataset.workspace="az-"+s;
 root.innerHTML='<div class="nt-toolbar"><b>'+ (s==="objects"?"POLICY / ADDRESS INTELLIGENCE":"NETWORK / ZONE INTELLIGENCE")+'</b><span id="azFresh"></span><span class="nt-spacer"></span><small id="azRead"></small><button id="azRefresh">↻ Refresh</button><button id="azExport">↓ JSON Export</button></div><div class="nt-metrics" id="azMetrics"></div><div class="az-main">'+ntPanel(s==="objects"?"Address Scope Observatory":"Network Profile Topology","network","azScene")+ntPanel(s==="objects"?"Address Scope Inspector":"Zone Profile Inspector","search","azInspector")+'</div><div class="az-charts">'+ntPanel(s==="objects"?"Local Scope Composition":"Network Category Coverage","stack","azChartA")+ntPanel(s==="objects"?"Remote Scope Composition":"IPv4 Connectivity","network","azChartB")+ntPanel(s==="objects"?"Snapshot Monitor":"Firewall Profile Posture","monitor","azChartC")+'</div><article class="nt-panel"><header>'+ntIcon("stack")+'<h3>'+ (s==="objects"?"Native Address Filter Matrix":"Native Network Profile Matrix")+'</h3><span class="nt-spacer"></span><small id="azCount"></small></header><div class="nt-body"><div class="az-controls"><input id="azQuery" aria-label="Search inventory" placeholder="Search ID, IP, interface or profile"><select id="azFilter" aria-label="Filter inventory"></select><button id="azClear">Clear</button></div><div id="azTable"></div><div id="azPages" class="nt-pages"></div></div></article><p class="nt-foot">Read-only Windows native inventory · bounded data · no policy edits. Address scope matches are not packet verdicts; Windows network categories are not routed LAN/DMZ security zones.</p>';
}
function azRender(s){
 const st=azState[s],src=evidenceSource(s),result=advancedCache.get(s);
 if(!result&&!advancedPending.has(s)){inventoryRefreshed.set(s,Date.now());loadInventory(s);}
 azShell(s);const [status,kind]=labStatus(src),rows=src.available?src.rows:[],isObj=s==="objects";
 $("detailTitle").textContent=titles[s];$("detailStatus").textContent=status;$("azFresh").innerHTML=tag(status,kind);$("azRead").textContent="Last read: "+labStamp(src.stamp);
 const any=r=>azTokens(r.local).some(x=>x.toLowerCase()==="any")&&azTokens(r.remote).some(x=>x.toLowerCase()==="any");
 const scoped=r=>azTokens(r.local).concat(azTokens(r.remote)).some(x=>azType(x)!=="Any");
 const iprows=result?.addresses?.status==="available"&&Array.isArray(result.addresses.data)?result.addresses.data:null;
 const profiles=result?.firewall_profiles?.status==="available"&&Array.isArray(result.firewall_profiles.data)?result.firewall_profiles.data:null;
 const n=v=>src.available?num(v):"—";
 $("azMetrics").innerHTML=isObj?ntMetric("stack","Address filters",n(rows.length),"Up to 500 active-store records","blue")+ntMetric("network","Any → Any",n(rows.filter(any).length),"Both scope fields equal Any","violet")+ntMetric("check","Scoped filters",n(rows.filter(scoped).length),"Contains specific values / keywords","green")+ntMetric("arrows","Distinct scope pairs",n(new Set(rows.map(r=>JSON.stringify([r.local,r.remote]))).size),"Within sampled records","blue"):
 ntMetric("network","Network profiles",n(rows.length),"Native connection profiles","blue")+ntMetric("shield","Public category",n(rows.filter(r=>r.category==="Public").length),"Reported network category","violet")+ntMetric("check","Private / domain",n(rows.filter(r=>["Private","DomainAuthenticated"].includes(r.category)).length),"Reported category","green")+ntMetric("stack","Interface IP records",iprows?num(iprows.length):"—","Up to 300 native IP records","blue");
 const options=isObj?[["","All scopes"],["any","Any → Any"],["specific","Contains scoped values"]]:[["","All categories"],...Array.from(new Set(rows.map(r=>String(r.category||"")))).filter(Boolean).sort().map(v=>[v,v])];
 const f=$("azFilter"),html=options.map(([v,t])=>'<option value="'+escape(v)+'">'+escape(t)+'</option>').join("");if(f.innerHTML!==html)f.innerHTML=html;if(!options.some(([v])=>v===st.filter))st.filter="";f.value=st.filter;
 if($("azQuery").value!==st.q)$("azQuery").value=st.q;
 const filtered=rows.filter(r=>searchMatch(r,st.q)&&(!st.filter||(isObj?st.filter==="any"?any(r):scoped(r):r.category===st.filter)));
 st.offset=Math.max(0,Math.min(st.offset,Math.max(0,Math.floor((filtered.length-1)/12)*12)));
 const chosen=filtered.find(r=>azKey(r,s)===st.selected)||filtered[0];st.selected=chosen?azKey(chosen,s):"";
 const addr=chosen&&iprows?iprows.filter(a=>Number(a.index)===Number(chosen.index)):null;
 const profile=chosen&&profiles?profiles.find(p=>p.name===(chosen.category==="DomainAuthenticated"?"Domain":chosen.category)):null;
 if(!chosen){$("azScene").innerHTML=unavailable(src.loading?"Reading native source...":src.error||"No matching records");$("azInspector").innerHTML=unavailable("Select a readable record.");}
 else if(isObj){
 const sample=typeof single==="function"?(single("logs")?.items||[]).find(r=>azParseIP(r.source)):null;
 const parsed=azParseIP(st.probe),lm=azScopeMatch(chosen.local,parsed),rm=azScopeMatch(chosen.remote,parsed);
 const focus=document.activeElement?.id==="azProbe",pos=focus?document.activeElement.selectionStart:null;
 $("azScene").innerHTML='<div class="az-topo">'+azNode("Local endpoint scope",chosen.local,"Native filter value")+'<span class="az-arrow">â†”</span>'+azNode("Windows Firewall","ADDRESS FILTER","Scope predicate only")+'<span class="az-arrow">â†”</span>'+azNode("Remote endpoint scope",chosen.remote,"Native filter value")+'</div><div class="az-probe"><label for="azProbe">Check an IP against selected filter scopes</label><input id="azProbe" placeholder="Enter IPv4 or IPv6 address" value="'+escape(st.probe)+'">'+(sample?'<button id="azObservedIP">Use observed firewall log source: '+escape(sample.source)+'</button>':'')+(st.probeOrigin?'<small>'+escape(st.probeOrigin)+'</small>':'')+'<div>'+tag("Local: "+lm,lm==="Match"?"good":"warn")+' '+tag("Remote: "+rm,rm==="Match"?"good":"warn")+'</div><small>'+escape(st.probe&&!parsed?"Enter a valid IP address.":"Literal IPs, prefixes and ranges only; Windows dynamic keywords remain unresolved. Not a packet decision.")+'</small></div>';
 if(focus){$("azProbe").focus();$("azProbe").setSelectionRange(pos,pos);}
 $("azInspector").innerHTML=azField("Filter instance",chosen.id)+azField("Local address",chosen.local)+azField("Remote address",chosen.remote)+azField("Local scope classes",Array.from(new Set(azTokens(chosen.local).map(azType))).join(", "))+azField("Remote scope classes",Array.from(new Set(azTokens(chosen.remote).map(azType))).join(", "))+'<div class="nt-hint">Scope configuration only. Action, direction and rule precedence are not inferred from address filters.</div>';
 }else{
 const ips=addr?addr.map(a=>a.address+"/"+a.prefix).join(", "):"IP inventory unavailable";
 $("azScene").innerHTML='<div class="az-topo">'+azNode("Observed interface",chosen.interface,"Index "+chosen.index)+'<span class="az-arrow">â†”</span>'+azNode("Windows network profile",chosen.category,chosen.name)+'<span class="az-arrow">â†”</span>'+azNode("Host IP configuration",ips||"No matching IP records","Joined by interface index")+'</div><div class="nt-hint">Actual interface and profile association. Not a physical topology, VLAN, or verified traffic path.</div>';
 $("azInspector").innerHTML=azField("Network name",chosen.name)+azField("Interface",chosen.interface)+azField("Index",chosen.index)+azField("Category",chosen.category)+azField("IPv4",chosen.ipv4)+azField("IPv6",chosen.ipv6)+azField("Firewall profile",profile?.name)+azField("Firewall enabled",profile?.enabled)+azField("Default inbound",profile?.inbound)+azField("Default outbound",profile?.outbound)+'<div class="nt-hint">Reported profile defaults, not the verdict for a particular packet.</div>';
 }
 $("azChartA").innerHTML=azChart(rows,isObj?"local":"category",isObj);$("azChartB").innerHTML=azChart(rows,isObj?"remote":"ipv4",isObj);
 const diff=sectionChanges(s,src);
 $("azChartC").innerHTML=isObj?azField("Distinct sampled records",diff?.current.size)+azField("New in sample",diff?.added)+azField("No longer sampled",diff?.removed)+'<div class="nt-hint">Bounded snapshot changes, not audit-confirmed policy edits.</div>':profiles?profiles.map(p=>azField(p.name,p.enabled+" · in "+p.inbound+" / out "+p.outbound)).join(""):unavailable(result?.firewall_profiles?.reason||"Firewall profile source unavailable");
 const shown=filtered.slice(st.offset,st.offset+12);
 $("azCount").textContent=filtered.length+" / "+rows.length;
 $("azTable").innerHTML=shown.length?table(isObj?["Inspect","Filter instance","Local scope","Remote scope"]:["Inspect","Network","Interface","Category","IPv4","IPv6"],shown.map((r,i)=>['<button data-az-index="'+i+'" aria-label="Inspect row" '+(azKey(r,s)===st.selected?'class="az-selected"':'')+'>â†—</button>',...(isObj?[scalar(r.id),scalar(r.local),scalar(r.remote)]:[scalar(r.name),scalar(r.interface),scalar(r.category),scalar(r.ipv4),scalar(r.ipv6)])])):unavailable(src.loading?"Loading native inventory":src.error||"No matching records");
 $("azPages").innerHTML='<button id="azPrev" '+(st.offset===0?'disabled':'')+'>â† Previous</button><small>'+ (filtered.length?Math.floor(st.offset/12)+1:0)+' / '+Math.ceil(filtered.length/12)+'</small><button id="azNext" '+(st.offset+12>=filtered.length?'disabled':'')+'>Next →</button>';
 st.shown=shown;
}
const azPreviousDetail=detail;
detail=function(){if(page!=="objects"&&page!=="zones")return azPreviousDetail();$("detail").classList.remove("obs-active","pc-active");$("detail").classList.add("nt-active");return azRender(page);};
document.addEventListener("input",e=>{if(!azState[page])return;const st=azState[page];if(e.target.id==="azQuery"){st.q=e.target.value;st.offset=0;detail();}if(e.target.id==="azProbe"){st.probe=e.target.value;st.probeOrigin="Manual IP check";detail();}});
document.addEventListener("change",e=>{if(azState[page]&&e.target.id==="azFilter"){azState[page].filter=e.target.value;azState[page].offset=0;detail();}});
document.addEventListener("click",e=>{if(!azState[page])return;const b=e.target.closest("button");if(!b)return;const st=azState[page];if(b.id==="azObservedIP"&&page==="objects"){const r=(single("logs")?.items||[]).find(x=>azParseIP(x.source));if(r){st.probe=r.source;st.probeOrigin="Observed log source · "+String(r.time||"time unavailable")+" · membership check only";detail();}}else if(b.dataset.azIndex!==undefined){const r=st.shown[Number(b.dataset.azIndex)];if(r){st.selected=azKey(r,page);detail();}}else if(b.id==="azPrev"||b.id==="azNext"){st.offset+=b.id==="azPrev"?-12:12;detail();}else if(b.id==="azClear"){st.q="";st.filter="";st.offset=0;detail();}else if(b.id==="azRefresh"){inventoryRefreshed.set(page,Date.now());loadInventory(page,"",true);detail();}else if(b.id==="azExport"){const result=advancedCache.get(page);const url=URL.createObjectURL(new Blob([JSON.stringify({scope:"Native read-only bounded evidence",source:page,result},null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="NetShield-"+page+"-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}});

// NETSHIELD ADDRESS / ZONE ISOLATED ENFORCEMENT LAB.
const azNativeRender=azRender;
azRender=function(s){
 azNativeRender(s);
 const root=$("azMetrics");if(!root)return;
 let panel=$("azLabPanel");if(!panel){panel=document.createElement("div");panel.id="azLabPanel";panel.innerHTML=ntPanel("Controlled Address & Zone Enforcement Lab","shield","azLabBody",'<span id="azLabStatus"></span>');root.insertAdjacentElement("afterend",panel);}
 const r=advancedCache.get(s)?.wsl_zone_lab,body=$("azLabBody");
 if(r?.schema!==1||!Array.isArray(r.tests)){$("azLabStatus").innerHTML=tag("AWAITING LAB","warn");body.innerHTML='<div class="nt-hint">Run the isolated WSL enforcement experiment to collect actual TCP and firewall counter evidence.</div>';return;}
 const age=Date.now()-Date.parse(r.captured_at),active=["baseline","testing","starting"].includes(r.state)&&age>=-5000&&age<45000;
 $("azLabStatus").innerHTML=tag(r.state==="passed"?"LAST LAB · PASSED":active?"LAB RUNNING":r.state==="inconclusive"?"LAB INCONCLUSIVE":"LAST LAB · "+r.state,r.state==="passed"||active?"good":"warn");
 const rows=r.tests.slice(0,3).map(t=>'<div class="azlab-case"><div class="azlab-head"><b>'+escape(t.name)+'</b>'+tag(t.verified?"VERIFIED":"INCONCLUSIVE",t.verified?"good":"warn")+'</div><div class="azlab-flow">'+azNode(t.zone+" source",t.source,"Baseline: "+t.baseline)+'<span>→</span>'+azNode("Isolated Linux firewall",t.expected,"Matched packets: "+t.packets)+'<span>→</span>'+azNode("DMZ test service",t.destination,"TCP: "+t.observed)+'</div></div>').join("");
 body.innerHTML='<div class="azlab-meta">Isolated Ubuntu WSL · '+escape(labStamp(r.captured_at))+' · Cleanup: '+escape(r.cleanup||"pending")+'</div>'+(rows||'<p>Waiting for measured TCP evidence...</p>')+(r.error?'<div class="nt-hint">'+escape(r.error)+'</div>':'')+'<div class="nt-hint">Actual lab TCP outcomes and gateway rule counters; not Windows profile enforcement or production VLAN telemetry. A timeout without a positive rule counter is inconclusive.</div>';
};

// NETSHIELD IDS/IPS COMMAND — separate live findings and isolated evidence.
const ipsView={q:"",severity:"",selected:null,offset:0,shown:[]};
function ipsShell(){
 const root=$("detailContents");if(root.dataset.workspace==="ips-command"&&$("ipsMetrics"))return;
 root.dataset.workspace="ips-command";
 root.innerHTML='<div class="nt-toolbar"><b>PROTECTION / DETECTION & RESPONSE COMMAND</b><span id="ipsFresh"></span><span class="nt-spacer"></span><small id="ipsRead"></small><button id="ipsRefresh">↻ Refresh</button><button id="ipsExport">↓ JSON Export</button></div><div class="nt-metrics" id="ipsMetrics"></div><div class="ips-grid">'+ntPanel("Detection Evidence Observatory","shield","ipsScene")+ntPanel("Finding Inspector","search","ipsInspector")+'</div><div class="ips-grid">'+ntPanel("Controlled Intrusion Prevention Lab","shield","ipsLab",'<span id="ipsLabStatus"></span>')+ntPanel("Retained Severity Distribution","stack","ipsSeverity")+'</div><article class="nt-panel"><header>'+ntIcon("stack")+'<h3>Detection Evidence Matrix</h3><span class="nt-spacer"></span><small id="ipsCount"></small></header><div class="nt-body"><div class="az-controls"><input id="ipsSearch" placeholder="Search detection rule, IP, host, title..." aria-label="Search findings"><select id="ipsFilter" aria-label="Severity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select><button id="ipsClear">Clear</button></div><div id="ipsTable"></div><div id="ipsPages" class="nt-pages"></div></div></article><p class="nt-foot">CyberSentinel SOC findings · bounded retained database sample · independent loopback HTTP prevention experiment · no automatic Windows response.</p>';
}
function ipsField(k,v){return '<div class="nt-field"><span>'+escape(k)+'</span><b>'+scalar(v)+'</b></div>';}
function ipsTextTime(t){if(t==null)return "Not collected";const d=new Date(typeof t==="number"?t*1000:t);return Number.isFinite(d.getTime())?d.toLocaleString():"Not collected";}
function ipsLabHTML(r){
 if(!r||!Array.isArray(r.tests))return unavailable("No validated lab report yet. Run the isolated loopback experiment.");
 return '<div class="ips-lab-meta">Local HTTP signature prototype · '+escape(ipsTextTime(r.captured_at))+' · cleanup: '+scalar(r.cleanup)+'</div>'+r.tests.map(t=>'<div class="ips-case"><div class="azlab-head"><b>'+scalar(t.name)+'</b>'+tag(t.verified===true?"VERIFIED":"INCONCLUSIVE",t.verified===true?"good":"warn")+'</div><div class="ips-flow">'+azNode("Loopback client",t.source,"HTTP request")+'<span>→</span>'+azNode("Inspection proxy",t.signature||"No signature",t.mode==="prevent"?"Prevention mode":"Detection mode")+'<span>→</span>'+azNode("Isolated origin",t.origin_receipts===0?"Not reached":t.destination,"Origin receipts: "+t.origin_receipts)+'</div><div class="ips-case-result">'+tag("HTTP "+t.status,t.status===403?"bad":"good")+'<span>'+escape(t.origin_receipts===0?"Request stopped before origin":"Request reached origin")+'</span></div></div>').join("")+'<div class="nt-hint">Real requests and origin receipt counts. NS-LAB-001 is a harmless test marker, not an exploit. The proxy is isolated to loopback and is not the Windows firewall or a production IPS.</div>';
}
function ipsRender(){
 const src=evidenceSource("ips"),result=advancedCache.get("ips"),st=ipsView;
 if(!result&&!advancedPending.has("ips")){inventoryRefreshed.set("ips",Date.now());loadInventory("ips");}
 ipsShell();const [status,kind]=labStatus(src);$("detailTitle").textContent=titles.ips;$("detailStatus").textContent=status;$("ipsFresh").innerHTML=tag(status,kind);$("ipsRead").textContent="Last read: "+labStamp(src.stamp);
 const rows=src.available?src.rows:[],counts=src.severity||{},lab=result?.lab,n=v=>src.available?num(v):"—";
 const high=Object.entries(counts).filter(([k])=>["critical","high"].includes(k.toLowerCase())).reduce((s,[k,v])=>s+Number(v),0);
 $("ipsMetrics").innerHTML=ntMetric("stack","Retained findings",n(src.total),"Full local SOC database","blue")+ntMetric("shield","High / critical",src.available&&src.severity?num(high):"—","Retained severity counts","violet")+ntMetric("monitor","Recent findings",n(rows.length),"Up to 100 records","blue")+ntMetric("check","Lab verified",lab?lab.tests.filter(t=>t.verified===true).length+" / 4":"—","Isolated HTTP tests","green");
 const filtered=rows.filter(r=>(!st.severity||String(r.severity).toLowerCase()===st.severity)&&(!st.q||JSON.stringify(r).toLowerCase().includes(st.q.toLowerCase())));
 let r=filtered.find(x=>x.fingerprint===st.selected)||filtered[0];
 if(r)st.selected=r.fingerprint;
 $("ipsScene").innerHTML=r?'<div class="ips-banner">'+tag("RETAINED SOC FINDING","good")+'<b>'+scalar(r.title||r.rule_id)+'</b>'+severityTag(r.severity)+'</div><div class="ips-flow ips-scene">'+azNode("Reported source",r.source_ip||"Not reported",r.host||"Host not reported")+'<span>→</span>'+azNode("Detection engine",r.rule_id,"Finding captured")+'<span>→</span>'+azNode("Reported destination",r.destination_ip||"Not reported","No packet attribution")+'</div><div class="ips-context">'+ipsField("Risk model",r.risk_model||"Not collected")+ipsField("Evidence references",r.evidence_count??"Not collected")+ipsField("Review state",r.status)+ipsField("Recorded",ipsTextTime(r.created_at))+'</div><div class="nt-hint">Detection record, not a proven packet route or attack verdict. No automatic block is established by this finding.</div>':unavailable(src.loading?"Reading detection database":src.error||"No matching findings.");
 $("ipsInspector").innerHTML=r?'<div class="ips-banner">'+severityTag(r.severity)+'<b>'+scalar(r.rule_id)+'</b></div>'+ipsField("Risk score",r.risk_score)+ipsField("Host",r.host)+ipsField("Source IP",r.source_ip)+ipsField("Destination IP",r.destination_ip)+ipsField("Occurrences",r.occurrence_count)+ipsField("MITRE",Array.isArray(r.mitre)?r.mitre.join(", "):null)+ipsField("Status",r.status)+'<h4>Detection rationale</h4>'+(r.risk_reasons?.length?'<ul>'+r.risk_reasons.map(x=>'<li>'+escape(x)+'</li>').join("")+'</ul>':unavailable("No rationale collected")):unavailable("Select a finding to inspect.");
 $("ipsLabStatus").innerHTML=tag(lab?(lab.state==="passed"?"LAST LAB · PASSED":lab.state.toUpperCase()):"AWAITING LAB",lab?.state==="passed"?"good":"warn");
 $("ipsLab").innerHTML=ipsLabHTML(lab);
 const pairs=Object.entries(counts).sort((a,b)=>b[1]-a[1]);const max=Math.max(1,...pairs.map(x=>x[1]));
 $("ipsSeverity").innerHTML=src.available&&pairs.length?pairs.map(([k,v])=>'<div class="ips-severity"><span>'+severityTag(k)+'</span><b>'+num(v)+'</b><progress max="'+max+'" value="'+Number(v)+'"></progress></div>').join("")+'<div class="nt-hint">All retained findings grouped by recorded severity, not network attack rate.</div>':unavailable("No retained severity distribution.");
 if(document.activeElement!==$("ipsSearch"))$("ipsSearch").value=st.q;$("ipsFilter").value=st.severity;
 st.offset=Math.min(st.offset,Math.max(0,Math.floor((filtered.length-1)/15)*15));st.shown=filtered.slice(st.offset,st.offset+15);
 $("ipsCount").textContent=filtered.length+" / "+rows.length;
 $("ipsTable").innerHTML=st.shown.length?table(["Inspect","Detection rule","Severity","Risk","Reported destination","Review status","Recorded"],st.shown.map((x,i)=>['<button data-ips-row="'+i+'" aria-label="Inspect finding" '+(x.fingerprint===st.selected?'class="az-selected"':'')+'>â†—</button>',scalar(x.title||x.rule_id),severityTag(x.severity),scalar(x.risk_score),scalar(x.destination_ip),scalar(x.status),escape(ipsTextTime(x.created_at))])):unavailable("No matching findings.");
 $("ipsPages").innerHTML='<button id="ipsPrev" '+(!st.offset?'disabled':'')+'>â† Previous</button><small>'+ (filtered.length?Math.floor(st.offset/15)+1:0)+' / '+Math.ceil(filtered.length/15)+'</small><button id="ipsNext" '+(st.offset+15>=filtered.length?'disabled':'')+'>Next →</button>';
}
const ipsPreviousDetail=detail;
detail=function(){if(page!=="ips")return ipsPreviousDetail();$("detail").classList.remove("obs-active","pc-active");$("detail").classList.add("nt-active");return ipsRender();};
document.addEventListener("input",e=>{if(page==="ips"&&e.target.id==="ipsSearch"){ipsView.q=e.target.value;ipsView.offset=0;detail();}});
document.addEventListener("change",e=>{if(page==="ips"&&e.target.id==="ipsFilter"){ipsView.severity=e.target.value;ipsView.offset=0;detail();}});
document.addEventListener("click",e=>{if(page!=="ips")return;const b=e.target.closest("button");if(!b)return;
 if(b.dataset.ipsRow!==undefined){ipsView.selected=ipsView.shown[Number(b.dataset.ipsRow)]?.fingerprint;detail();}
 else if(b.id==="ipsPrev"||b.id==="ipsNext"){ipsView.offset+=b.id==="ipsPrev"?-15:15;detail();}
 else if(b.id==="ipsClear"){Object.assign(ipsView,{q:"",severity:"",offset:0});detail();}
 else if(b.id==="ipsRefresh"){inventoryRefreshed.set("ips",Date.now());loadInventory("ips","",true);detail();}
 else if(b.id==="ipsExport"){const a=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(advancedCache.get("ips")||{},null,2)],{type:"application/json"}));a.href=url;a.download="NetShield-IPS-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
});

// NETSHIELD APPLICATION CONTROL COMMAND — native scoped evidence.
const apState={q:"",kind:"connections",selected:null,offset:0,shown:[]};
function apPath(x){return String(x||"").trim().replace(/\//g,"\\").toLowerCase();}
function apMatch(path,rows){const p=apPath(path);return p?rows.filter(x=>apPath(x.program)===p):[];}
function apEndpoint(a,p){return (String(a||"").includes(":")?"["+a+"]":a||"—")+":"+String(p??"—");}
function apField(k,v){return '<div class="nt-field"><span>'+escape(k)+'</span><b>'+scalar(v)+'</b></div>';}
function apShell(){
 const root=$("detailContents");if(root.dataset.workspace==="application-command"&&$("apMetrics"))return;
 root.dataset.workspace="application-command";
 root.innerHTML='<div class="nt-toolbar"><b>PROTECTION / APPLICATION INTELLIGENCE</b><span id="apFresh"></span><span class="nt-spacer"></span><small id="apRead"></small><button id="apRefresh">↻ Refresh</button><button id="apExport">↓ JSON Export</button></div><div class="nt-metrics" id="apMetrics"></div><div class="ap-grid">'+ntPanel("Live Application Connection Observatory","network","apScene")+ntPanel("Process & Policy Inspector","search","apInspector")+'</div><div class="ap-grid">'+ntPanel("Controlled Application Enforcement Lab","shield","apLab",'<span id="apLabStatus"></span>')+ntPanel("Observed Application Activity","monitor","apActivity")+'</div><article class="nt-panel"><header>'+ntIcon("stack")+'<h3>Application Intelligence Matrix</h3><span class="nt-spacer"></span><small id="apCount"></small></header><div class="nt-body"><div class="az-controls"><input id="apQuery" aria-label="Search applications" placeholder="Search process, PID, IP, executable or filter"><select id="apKind" aria-label="Evidence type"><option value="connections">Live TCP connections</option><option value="filters">Native application filters</option></select><button id="apClear">Clear</button></div><div id="apTable"></div><div id="apPages" class="nt-pages"></div></div></article><p class="nt-foot">Native program/package filters and bounded Windows established TCP observations. Exact executable path associations are candidates, not verified rule hits. No layer-7 application identification or automatic response.</p>';
}
function apLabHTML(r){
 if(!r||!Array.isArray(r.tests))return unavailable("No lab evidence yet. Run the separately supplied controlled Windows/WSL application test.");
 return '<div class="ips-lab-meta">Dedicated WSL TCP service · '+scalar(r.target)+':'+scalar(r.port)+' · Cleanup: '+scalar(r.cleanup)+'</div>'+r.tests.map(t=>'<div class="ips-case"><div class="azlab-head"><b>'+scalar(t.name)+'</b>'+tag(t.verified===true?"VERIFIED":"INCONCLUSIVE",t.verified===true?"good":"warn")+'</div><div class="ips-flow">'+azNode("Client executable",t.program,"Windows process")+'<span>→</span>'+azNode("Scoped firewall test",t.name==="Target blocked"?"Block expected":"Connection expected",t.observed)+'<span>→</span>'+azNode("Dedicated WSL service",t.observed==="connected"?"Reached":t.observed==="not_connected"?"Not connected":"Unknown",t.elapsed_ms+" ms")+'</div></div>').join("")+'<div class="nt-hint">A temporary outbound rule applies only to the target executable, verified private WSL address and dedicated TCP port. Control application and recovery distinguish rule-specific enforcement from service failure. No production traffic is tested.</div>'+(r.note?'<p>'+scalar(r.note)+'</p>':"");
}
function apRender(){
 const src=evidenceSource("apps"),result=advancedCache.get("apps"),st=apState;
 if(!result&&!advancedPending.has("apps")){inventoryRefreshed.set("apps",Date.now());loadInventory("apps");}
 apShell();const [status,kind]=labStatus(src);$("detailTitle").textContent=titles.apps;$("detailStatus").textContent=status;$("apFresh").innerHTML=tag(status,kind);$("apRead").textContent="Last read: "+labStamp(src.stamp);
 const filters=src.available?src.rows:[], available=result?.connections?.status==="available", con=available?result.connections.data:[],lab=result?.app_lab;
 const distinct=new Set(con.map(x=>x.pid)), scoped=filters.filter(x=>x.program&&x.program.toLowerCase()!=="any"||x.package&&x.package.toLowerCase()!=="any");
 $("apMetrics").innerHTML=ntMetric("stack","Native application filters",src.available?num(filters.length):"—","Up to 500 active-store filters","blue")+ntMetric("shield","Program / package scopes",src.available?num(scoped.length):"—","Sampled non-Any scopes","violet")+ntMetric("monitor","Connected process IDs",available?num(distinct.size):"—","Up to 200 established TCP rows","blue")+ntMetric("check","Lab verified",lab?lab.tests.filter(t=>t.verified===true).length+" / 5":"—","Controlled application tests","green");
 const rows=st.kind==="connections"?con:filters,filtered=rows.filter(r=>!st.q||JSON.stringify(r).toLowerCase().includes(st.q.toLowerCase()));
 const key=r=>st.kind==="connections"?JSON.stringify([r.pid,r.local_address,r.local_port,r.remote_address,r.remote_port]):r.id;
 let r=filtered.find(x=>key(x)===st.selected)||filtered[0];if(r)st.selected=key(r);
 $("apScene").innerHTML=r?(st.kind==="connections"?'<div class="ips-banner">'+tag("OBSERVED TCP","good")+'<b>'+scalar(r.name||"Process unresolved")+'</b>'+tag("PID "+r.pid)+'</div><div class="ips-flow ips-scene">'+azNode("Local process",r.name||"Unresolved","PID "+r.pid)+'<span>→</span>'+azNode("Local endpoint",apEndpoint(r.local_address,r.local_port),"TCP · "+r.state)+'<span>â†”</span>'+azNode("Remote endpoint",apEndpoint(r.remote_address,r.remote_port),"Observed connection")+'</div><div class="nt-hint">Connection and process were sampled from Windows. PID reuse or process exit may prevent reliable identification; direction of initiation and firewall verdict are not inferred.</div>':'<div class="ips-banner">'+tag("NATIVE FILTER","good")+'<b>'+scalar(r.id)+'</b></div><div class="ips-flow ips-scene">'+azNode("Program scope",r.program,"Configured executable")+'<span>â†”</span>'+azNode("Windows firewall","Application filter","Scope predicate")+'<span>â†”</span>'+azNode("Package scope",r.package,"Configured package")+'</div><div class="nt-hint">A filter is not proof of execution, allow, or block.</div>'):unavailable("No matching evidence in this collection.");
 const matches=r&&st.kind==="connections"?apMatch(r.path,filters):[];
 $("apInspector").innerHTML=r?(st.kind==="connections"?apField("Process",r.name)+apField("PID",r.pid)+apField("Executable",r.path||"Not available")+apField("State",r.state)+apField("Exact path candidate filters",src.available?matches.length:"Not available")+'<h4>Candidate scope IDs</h4>'+(matches.length?'<ul>'+matches.slice(0,8).map(x=>'<li>'+scalar(x.id)+'</li>').join("")+'</ul>':unavailable("No literal path match in sampled filters; environment variables and wildcard scopes are not resolved.")):apField("Filter instance",r.id)+apField("Program",r.program)+apField("Package",r.package)+apField("Matching sampled connections",available?con.filter(x=>apPath(x.path)&&apPath(x.path)===apPath(r.program)).length:"Not available")+'<div class="nt-hint">No firewall verdict attributed.</div>'):unavailable("Select a record.");
 $("apLabStatus").innerHTML=tag(lab?(lab.state==="passed"?"LAST LAB · PASSED":lab.state.toUpperCase()):"AWAITING LAB",lab?.state==="passed"?"good":"warn");$("apLab").innerHTML=apLabHTML(lab);
 const counts=new Map();for(const x of con){const k=x.name||"Unresolved process";counts.set(k,(counts.get(k)||0)+1);}
 const top=[...counts].sort((a,b)=>b[1]-a[1]).slice(0,10),max=Math.max(1,...top.map(x=>x[1]));
 $("apActivity").innerHTML=top.length?top.map(([k,v])=>'<div class="ips-severity"><span>'+escape(k)+'</span><b>'+num(v)+'</b><progress max="'+max+'" value="'+v+'"></progress></div>').join("")+'<div class="nt-hint">Counts of sampled established TCP connections, not bytes or total application activity.</div>':unavailable(available?"No sampled connections":"Connection source unavailable");
 if(document.activeElement!==$("apQuery"))$("apQuery").value=st.q;$("apKind").value=st.kind;
 st.offset=Math.min(st.offset,Math.max(0,Math.floor((filtered.length-1)/15)*15));st.shown=filtered.slice(st.offset,st.offset+15);$("apCount").textContent=filtered.length+" / "+rows.length;
 $("apTable").innerHTML=st.shown.length?table(st.kind==="connections"?["Inspect","Process","PID","Local endpoint","Remote endpoint","Executable"]:["Inspect","Filter instance","Program","Package"],st.shown.map((x,i)=>['<button data-ap-row="'+i+'" aria-label="Inspect record" '+(key(x)===st.selected?'class="az-selected"':'')+'>â†—</button>',...(st.kind==="connections"?[scalar(x.name),scalar(x.pid),escape(apEndpoint(x.local_address,x.local_port)),escape(apEndpoint(x.remote_address,x.remote_port)),scalar(x.path)]:[scalar(x.id),scalar(x.program),scalar(x.package)])])):unavailable("No matching records.");
 $("apPages").innerHTML='<button id="apPrev" '+(!st.offset?'disabled':'')+'>â† Previous</button><small>'+ (filtered.length?Math.floor(st.offset/15)+1:0)+' / '+Math.ceil(filtered.length/15)+'</small><button id="apNext" '+(st.offset+15>=filtered.length?'disabled':'')+'>Next →</button>';
}
const apPreviousDetail=detail;
detail=function(){if(page!=="apps")return apPreviousDetail();$("detail").classList.remove("obs-active","pc-active");$("detail").classList.add("nt-active");return apRender();};
document.addEventListener("input",e=>{if(page==="apps"&&e.target.id==="apQuery"){apState.q=e.target.value;apState.offset=0;detail();}});
document.addEventListener("change",e=>{if(page==="apps"&&e.target.id==="apKind"){Object.assign(apState,{kind:e.target.value,selected:null,offset:0});detail();}});
document.addEventListener("click",e=>{if(page!=="apps")return;const b=e.target.closest("button");if(!b)return;
 if(b.dataset.apRow!==undefined){const x=apState.shown[Number(b.dataset.apRow)];if(x)apState.selected=apState.kind==="connections"?JSON.stringify([x.pid,x.local_address,x.local_port,x.remote_address,x.remote_port]):x.id;detail();}
 else if(b.id==="apPrev"||b.id==="apNext"){apState.offset+=b.id==="apPrev"?-15:15;detail();}
 else if(b.id==="apClear"){Object.assign(apState,{q:"",selected:null,offset:0});detail();}
 else if(b.id==="apRefresh"){inventoryRefreshed.set("apps",Date.now());loadInventory("apps","",true);detail();}
 else if(b.id==="apExport"){const a=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(advancedCache.get("apps")||{},null,2)],{type:"application/json"}));a.href=url;a.download="NetShield-Application-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
});

// NETSHIELD DNS & WEB FILTERING COMMAND — native cache plus isolated filtering.
const dwState={q:"",type:"",selected:null,offset:0,shown:[]};
function dwType(x){const s=String(x??"");return ({"1":"A","2":"NS","5":"CNAME","6":"SOA","12":"PTR","15":"MX","16":"TXT","28":"AAAA","33":"SRV","65":"HTTPS"})[s]||s||"Unknown";}
function dwName(r){return r.name||r.entry||"Not reported";}
function dwField(k,v){return '<div class="nt-field"><span>'+escape(k)+'</span><b>'+scalar(v)+'</b></div>';}
function dwKey(r){return JSON.stringify([r.entry,r.name,r.type,r.data]);}
function dwShell(){
 const root=$("detailContents");if(root.dataset.workspace==="dns-command"&&$("dwMetrics"))return;
 root.dataset.workspace="dns-command";
 root.innerHTML='<div class="nt-toolbar"><b>PROTECTION / DNS & WEB INTELLIGENCE</b><span id="dwFresh"></span><span class="nt-spacer"></span><small id="dwRead"></small><button id="dwRefresh">↻ Refresh</button><button id="dwExport">↓ JSON Export</button></div><div class="nt-metrics" id="dwMetrics"></div><div class="dw-grid">'+ntPanel("DNS Resolution Observatory","network","dwScene")+ntPanel("Domain Record Inspector","search","dwInspector")+'</div><div class="dw-grid">'+ntPanel("Controlled DNS & Web Filtering Lab","shield","dwLab",'<span id="dwLabStatus"></span>')+ntPanel("DNS Infrastructure & Record Types","stack","dwInfra")+'</div><article class="nt-panel"><header>'+ntIcon("stack")+'<h3>DNS Intelligence Matrix</h3><span class="nt-spacer"></span><small id="dwCount"></small></header><div class="nt-body"><div class="az-controls"><input id="dwQuery" aria-label="Search records" placeholder="Search domain, record value or resolver status"><select id="dwType" aria-label="Record type"></select><button id="dwClear">Clear</button></div><div id="dwTable"></div><div id="dwPages" class="nt-pages"></div></div></article><p class="nt-foot">Native Windows DNS cache and configured resolver addresses; not DNS packet capture, browser history, or policy verdicts. Lab is separate, loopback-only DNS and HTTP filtering, not a system-wide web filter.</p>';
}
function dwLabHTML(r){
 if(!r||!Array.isArray(r.tests))return unavailable("No lab evidence collected. Run the isolated DNS/web test.");
 const tests=r.tests, dns=tests.filter(t=>t.protocol==="DNS"),web=tests.filter(t=>t.protocol==="HTTP");
 const cards=rows=>rows.map(t=>'<div class="dw-test"><div class="azlab-head"><b>'+scalar(t.name)+'</b>'+tag(t.verified===true?"VERIFIED":"INCONCLUSIVE",t.verified===true?"good":"warn")+'</div><div class="dw-test-domain">'+scalar(t.domain)+'</div><div class="dw-test-result">'+tag(t.protocol==="HTTP"?"HTTP "+t.observed:t.observed,["403","REFUSED","NXDOMAIN"].includes(t.observed)?"bad":"good")+'<small>'+escape(t.protocol==="HTTP"?"Origin receipts: "+t.origin_receipts:"Actual UDP DNS response")+'</small></div><small>Endpoint: '+scalar(t.endpoint)+'</small></div>').join("");
 return '<div class="ips-lab-meta">Dedicated local services · '+escape(labStamp(r.captured_at))+' · Cleanup: '+scalar(r.cleanup)+'</div><h4>DNS filtering — query and response</h4><div class="dw-test-grid">'+cards(dns)+'</div><h4>HTTP host filtering — destination receipt verification</h4><div class="dw-test-grid">'+cards(web)+'</div><div class="nt-hint">The DNS service answers the reserved .test names over real UDP sockets. The HTTP reverse proxy independently checks the Host header; the denied request cannot reach the test origin. No upstream DNS, TLS inspection, browser proxy, or Windows configuration change.</div>'+(r.error?'<p>'+scalar(r.error)+'</p>':"");
}
function dwRender(){
 const src=evidenceSource("dns"),result=advancedCache.get("dns"),st=dwState;
 if(!result&&!advancedPending.has("dns")){inventoryRefreshed.set("dns",Date.now());loadInventory("dns");}
 dwShell();const [status,kind]=labStatus(src);$("detailTitle").textContent=titles.dns;$("detailStatus").textContent=status;$("dwFresh").innerHTML=tag(status,kind);$("dwRead").textContent="Last read: "+labStamp(src.stamp);
 const rows=src.available?src.rows:[],lab=result?.dns_lab,res=result?.resolvers,rr=res?.status==="available"&&Array.isArray(res.data)?res.data:[],servers=[...new Set(rr.flatMap(r=>Array.isArray(r.servers)?r.servers:[]).filter(Boolean))];
 const names=new Set(rows.map(r=>dwName(r).toLowerCase()).filter(x=>x!=="not reported")),types=[...new Set(rows.map(r=>dwType(r.type)))].sort();
 $("dwMetrics").innerHTML=ntMetric("stack","Cached DNS records",src.available?num(rows.length):"—","Up to 250 native records","blue")+ntMetric("network","Distinct cached names",src.available?num(names.size):"—","Names in bounded cache","violet")+ntMetric("monitor","Configured DNS servers",res?.status==="available"?num(servers.length):"—","Distinct reported addresses","blue")+ntMetric("check","Lab verified",lab?lab.tests.filter(t=>t.verified===true).length+" / 6":"—","Controlled DNS / HTTP tests","green");
 if(st.type&&!types.includes(st.type))st.type="";
 const filtered=rows.filter(r=>(!st.type||dwType(r.type)===st.type)&&(!st.q||JSON.stringify(r).toLowerCase().includes(st.q.toLowerCase())));
 let r=filtered.find(x=>dwKey(x)===st.selected)||filtered[0];if(r)st.selected=dwKey(r);
 $("dwScene").innerHTML=r?'<div class="ips-banner">'+tag("NATIVE DNS CACHE","good")+'<b>'+scalar(dwName(r))+'</b>'+tag(dwType(r.type))+'</div><div class="ips-flow ips-scene">'+azNode("Cached record name",dwName(r),"Windows DNS cache")+'<span>â†”</span>'+azNode("Record type",dwType(r.type),"TTL "+String(r.ttl??"—")+" sec")+'<span>â†”</span>'+azNode("Recorded answer",r.data||"Not reported",r.status||"Status not reported")+'</div><div class="nt-hint">This is a cached DNS record, not a verified query path, website visit or filtering decision. Its resolver and originating application are not attributed.</div>':unavailable(src.loading?"Reading Windows DNS cache":src.error||"No matching native records.");
 $("dwInspector").innerHTML=r?dwField("Entry",r.entry)+dwField("Record name",r.name)+dwField("Type",dwType(r.type))+dwField("Cache status",r.status)+dwField("TTL (seconds)",r.ttl)+dwField("Data",r.data)+dwField("Policy verdict","Not attributed")+'<div class="nt-hint">Only present cache data is reported; absence of a cached name is not evidence it was blocked.</div>':unavailable("Select a record.");
 $("dwLabStatus").innerHTML=tag(lab?(lab.state==="passed"?"LAST LAB · PASSED":lab.state.toUpperCase()):"AWAITING LAB",lab?.state==="passed"?"good":"warn");$("dwLab").innerHTML=dwLabHTML(lab);
 const counts=types.map(t=>[t,rows.filter(r=>dwType(r.type)===t).length]).sort((a,b)=>b[1]-a[1]);const max=Math.max(1,...counts.map(x=>x[1]));
 $("dwInfra").innerHTML='<h4>Configured resolver addresses</h4>'+(rr.length?rr.filter(x=>Array.isArray(x.servers)&&x.servers.length).slice(0,12).map(x=>dwField(x.interface,(x.servers||[]).join(", "))).join("")||unavailable("No configured server addresses in sample"):unavailable(res?.status==="available"?"No resolver records":"Resolver inventory unavailable"))+'<h4>Cache record composition</h4>'+(counts.length?counts.map(([k,v])=>'<div class="ips-severity"><span>'+escape(k)+'</span><b>'+num(v)+'</b><progress max="'+max+'" value="'+v+'"></progress></div>').join(""):unavailable("No cache records"))+'<div class="nt-hint">Configured DNS addresses do not establish which resolver answered a particular cache record.</div>';
 if(document.activeElement!==$("dwQuery"))$("dwQuery").value=st.q;const options='<option value="">All record types</option>'+types.map(t=>'<option value="'+escape(t)+'">'+escape(t)+'</option>').join("");if($("dwType").innerHTML!==options)$("dwType").innerHTML=options;$("dwType").value=st.type;
 st.offset=Math.min(st.offset,Math.max(0,Math.floor((filtered.length-1)/15)*15));st.shown=filtered.slice(st.offset,st.offset+15);$("dwCount").textContent=filtered.length+" / "+rows.length;
 $("dwTable").innerHTML=st.shown.length?table(["Inspect","Record name","Type","Status","TTL (s)","Data"],st.shown.map((x,i)=>['<button data-dw-row="'+i+'" aria-label="Inspect DNS record" '+(dwKey(x)===st.selected?'class="az-selected"':'')+'>â†—</button>',scalar(dwName(x)),scalar(dwType(x.type)),scalar(x.status),scalar(x.ttl),scalar(x.data)])):unavailable("No matching records.");
 $("dwPages").innerHTML='<button id="dwPrev" '+(!st.offset?'disabled':'')+'>â† Previous</button><small>'+ (filtered.length?Math.floor(st.offset/15)+1:0)+' / '+Math.ceil(filtered.length/15)+'</small><button id="dwNext" '+(st.offset+15>=filtered.length?'disabled':'')+'>Next →</button>';
}
const dwPreviousDetail=detail;
detail=function(){if(page!=="dns")return dwPreviousDetail();$("detail").classList.remove("obs-active","pc-active");$("detail").classList.add("nt-active");return dwRender();};
document.addEventListener("input",e=>{if(page==="dns"&&e.target.id==="dwQuery"){dwState.q=e.target.value;dwState.offset=0;detail();}});
document.addEventListener("change",e=>{if(page==="dns"&&e.target.id==="dwType"){Object.assign(dwState,{type:e.target.value,selected:null,offset:0});detail();}});
document.addEventListener("click",e=>{if(page!=="dns")return;const b=e.target.closest("button");if(!b)return;
 if(b.dataset.dwRow!==undefined){const x=dwState.shown[Number(b.dataset.dwRow)];if(x)dwState.selected=dwKey(x);detail();}
 else if(b.id==="dwPrev"||b.id==="dwNext"){dwState.offset+=b.id==="dwPrev"?-15:15;detail();}
 else if(b.id==="dwClear"){Object.assign(dwState,{q:"",type:"",selected:null,offset:0});detail();}
 else if(b.id==="dwRefresh"){inventoryRefreshed.set("dns",Date.now());loadInventory("dns","",true);detail();}
 else if(b.id==="dwExport"){const a=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(advancedCache.get("dns")||{},null,2)],{type:"application/json"}));a.href=url;a.download="NetShield-DNS-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
});


// NetShield provider health integration.
const reputationHealthDetail = detail;

detail = function() {
    reputationHealthDetail();

    if (page !== "intel") return;

    const body = $("investBody") || $("detailContents");
    const result = advancedCache.get("intel");
    if (!body || !result) return;

    $("providerHealthPanel")?.remove();

    const feeds = Object.values(result.feed_health || {});
    const rows = feeds.map(f => {
        const age = Date.now() - Date.parse(f.last_success);
        const fresh = Number.isFinite(age) &&
                      age >= 0 && age < 7 * 3600000;
        const healthy = f.status === "healthy" && fresh;

        return [
            scalar(f.provider),
            tag(healthy ? "Healthy" : "Review",
                healthy ? "good" : "warn"),
            scalar(f.validated_indicators),
            scalar(f.last_success ?
                new Date(f.last_success).toLocaleString() : null),
            scalar(f.last_attempt ?
                new Date(f.last_attempt).toLocaleString() : null)
        ];
    });

    body.insertAdjacentHTML("afterbegin",
        '<div class="invest-sub" id="providerHealthPanel">' +
        '<h3>Threat Intelligence Provider Health</h3>' +
        table(
            ["Provider", "Health", "Validated IPs",
             "Last success", "Last attempt"],
            rows,
            "No synchronization evidence available."
        ) +
        '<p class="detailnote">Scheduled refresh: every six hours. ' +
        'Automatic production blocking is disabled.</p></div>');
};


// NetShield full database browser (separate from bounded live sample).
let reputationOffset=0, reputationQuery="", reputationResult=null, reputationBusy=false, reputationError="";
async function reputationLoad(){
 if(reputationBusy)return; reputationBusy=true; reputationError="";
 try{
  const params=new URLSearchParams({offset:String(reputationOffset),limit:"100",q:reputationQuery});
  const response=await fetch("/api/inventory/intel?"+params,{headers:{Authorization:"Bearer "+token},cache:"no-store",signal:AbortSignal.timeout(10000)});
  if(!response.ok)throw Error("Database request failed: "+response.status);
  reputationResult=await response.json();
 }catch(e){reputationError=e.message;reputationResult=null;}
 finally{reputationBusy=false;if(page==="intel")detail();}
}
const reputationFinalDetail=detail;
detail=function(){
 reputationFinalDetail();
 if(page!=="intel")return;
 const root=$("detailContents"); if(!root)return;
 let panel=$("reputationFullPanel");
 if(!panel){root.insertAdjacentHTML("afterbegin",'<div class="invest-sub" id="reputationFullPanel"><h3>Full threat intelligence inventory</h3><p class="detailnote">Server-side search across all active IP and CIDR records. Live firewall sample matches below remain exact-IP only.</p><form id="reputationQueryForm"><input id="reputationQuery" maxlength="200" placeholder="IP, CIDR or provider"><button type="submit">Search database</button></form><div id="reputationFullRows"></div><button id="reputationPrev">Previous</button> <button id="reputationNext">Next</button> <button id="reputationReload">Reload</button><p id="reputationRange"></p><p class="detailnote">Enforcement: production blocking disabled. Isolated firewall lab evidence must be collected separately; no production enforcement claimed.</p></div>');$("reputationQuery").value=reputationQuery;}
 const r=reputationResult;
 $("reputationFullRows").innerHTML=r?table(["IP / CIDR","Source","Confidence","Expires"],r.data.map(x=>[scalar(x.address),scalar(x.source),scalar(x.confidence),scalar(new Date(x.expires_at*1000).toLocaleString())]),"No active records match."):unavailable(reputationError||"Click Reload to read the database.");
 $("reputationRange").textContent=r?(r.data.length?r.offset+1:0)+" - "+(r.offset+r.data.length)+" of "+r.total:"";
 $("reputationPrev").disabled=reputationBusy||reputationOffset===0;
 $("reputationNext").disabled=reputationBusy||!r||r.offset+r.data.length>=r.total;
};
document.addEventListener("submit",e=>{if(e.target.id!=="reputationQueryForm")return;e.preventDefault();if(reputationBusy)return;reputationQuery=$("reputationQuery").value;reputationOffset=0;reputationLoad();});
document.addEventListener("click",e=>{if(page!=="intel"||reputationBusy)return;const id=e.target.closest("button")?.id;if(id==="reputationPrev")reputationOffset=Math.max(0,reputationOffset-100);else if(id==="reputationNext")reputationOffset+=100;else if(id!=="reputationReload")return;reputationLoad();});


const reputationEvidenceDetail = detail;
detail = function() {
    reputationEvidenceDetail();
    if (page !== "intel") return;
    const root = $("detailContents");
    const result = advancedCache.get("intel");
    if (!root || !result) return;
    $("reputationLabPanel")?.remove();
    const lab = result.reputation_lab;
    root.insertAdjacentHTML("afterbegin",
        '<div class="invest-sub" id="reputationLabPanel">' +
        '<h3>Reputation Enforcement Validation</h3>' +
        (lab ?
            line("Laboratory result", tag("5/5 PASSED","good")) +
            line("Blocked packets", scalar(lab.packets)) +
            line("Blocked bytes", scalar(lab.bytes)) +
            line("Evidence captured", scalar(new Date(lab.captured_at).toLocaleString())) +
            line("Cleanup", tag("Complete","good"))
            : unavailable("Validated laboratory evidence unavailable.")) +
        '<p class="detailnote">Isolated firewall primitive only. Production automatic blocking remains disabled.</p></div>');
};

// networkTelemetryDetail: bounded read-only network extension.
const networkTelemetryDetail = detail;
let networkPrevious=null, networkCurrent=null, networkRates=new Map(), networkQuery="", networkProtocol="All";
function networkRateUpdate(){
 const stamp=Date.parse(data?.captured_at), rows=section("network_adapters");
 if(!rows||!Number.isFinite(stamp)||networkCurrent===stamp)return;
 const old=networkPrevious; networkRates=new Map();
 if(old&&stamp>old.stamp){for(const r of rows){const p=old.rows.get(r.id);if(!p||r.status!=="Up"||p.status!=="Up")continue;
 const rate=k=>r[k]!=null&&p[k]!=null&&Number(r[k])>=Number(p[k])?(Number(r[k])-Number(p[k]))*8/(stamp-old.stamp)/1000:null;
 networkRates.set(r.id,[rate("rx"),rate("tx")]);}}
 networkPrevious={stamp,rows:new Map(rows.map(r=>[r.id,r]))};networkCurrent=stamp;
}
function networkSocketRender(){
 const target=$("networkSocketRows"), s=single("network_sockets");if(!target||!s)return;
 const rows=s.items.filter(r=>(networkProtocol==="All"||r.protocol===networkProtocol)&&JSON.stringify(r).toLowerCase().includes(networkQuery.toLowerCase()));
 target.innerHTML=line("Matching sampled endpoints",num(rows.length))+table(["Protocol","Local IP","Port","Remote IP","Port","State","PID","Process"],rows.slice(0,500).map(r=>[r.protocol,r.local_address,r.local_port,r.remote_address,r.remote_port,r.state,r.pid,r.process].map(scalar)))+"<p>Showing up to 500 filtered rows. UDP entries are bound sockets, not verified flows.</p>";
}
detail=function(){
 networkTelemetryDetail();
 const root=$("detailContents");if(!root||!["interfaces","sessions","vpn"].includes(page))return;
 $("networkTelemetryPanel")?.remove();
 let html="";
 if(page==="interfaces"){
 networkRateUpdate();const rows=section("network_adapters");
 const rate=v=>v==null?"Awaiting sample":scalar(v.toFixed(3)+" Mbps");
 html="<h3>Live adapter counters and throughput</h3>"+(rows?table(["Adapter","Status","RX Mbps","TX Mbps","RX bytes","TX bytes","RX errors","TX errors","RX drops","TX drops"],rows.map(r=>[scalar(r.name),scalar(r.status),rate(networkRates.get(r.id)?.[0]),rate(networkRates.get(r.id)?.[1]),... [r.rx,r.tx,r.rx_errors,r.tx_errors,r.rx_drops,r.tx_drops].map(scalar)])):unavailable("Adapter statistics unavailable."))+"<p>Rates use successive snapshots; counter resets invalidate the interval. Virtual adapters may overlap physical traffic.</p>";
 }else if(page==="sessions"){
 const s=single("network_sockets");html="<h3>TCP and UDP endpoint investigation</h3>"+(s?line("TCP entries",num(s.tcp))+line("UDP bound endpoints",num(s.udp))+ '<div class="toolbar"><input id="networkSocketSearch" placeholder="Search IP, port, PID, process or state"><select id="networkSocketProtocol"><option>All</option><option>TCP</option><option>UDP</option></select></div><div id="networkSocketRows"></div><p>Maximum 2,000 entries per protocol; no firewall verdict attribution.</p>':unavailable("Socket telemetry unavailable."));
 }else{
 const result=advancedCache.get("vpn");html="<h3>Native VPN security configuration</h3>"+(result?.status==="available"?table(["Profile","Scope","State","Tunnel","Encryption policy","Authentication","Split tunnel"],result.data.map(r=>[r.name,r.scope,r.status,r.tunnel,r.encryption,r.authentication,r.split_tunnel].map(scalar)),"No native Windows VPN profiles found."):unavailable("VPN inventory not yet available."))+"<p>Configured security settings are not proof of negotiated encryption. Third-party VPNs may not appear.</p>";
 }
 root.insertAdjacentHTML("afterbegin",'<div class="invest-sub" id="networkTelemetryPanel">'+html+'</div>');
 if(page==="sessions"&&$("networkSocketSearch")){const q=$("networkSocketSearch"),p=$("networkSocketProtocol");q.value=networkQuery;p.value=networkProtocol;q.oninput=()=>{networkQuery=q.value;networkSocketRender();};p.onchange=()=>{networkProtocol=p.value;networkSocketRender();};networkSocketRender();}
};


// Final network refresh and VPN adapter visibility.
const networkFinalDetail = detail;
let networkRefreshBusy = false;

detail = function(){
    networkFinalDetail();

    if(page !== "vpn") return;

    const panel = $("networkTelemetryPanel");
    if(!panel) return;

    $("thirdPartyVpnPanel")?.remove();

    const adapters = section("network_adapters") || [];
    const candidates = adapters.filter(r =>
        /vpn|wireguard|wintun|openvpn|tailscale|tap-windows/i
        .test(r.name || "")
    );

    panel.insertAdjacentHTML("beforeend",
        '<div class="invest-sub" id="thirdPartyVpnPanel">' +
        '<h3>VPN Adapter Discovery</h3>' +
        table(
            ["Adapter","Status","Link speed","RX bytes","TX bytes"],
            candidates.map(r =>
                [r.name,r.status,r.speed,r.rx,r.tx].map(scalar)
            ),
            "No matching VPN adapter names detected."
        ) +
        '<p>Adapter-name discovery is heuristic. Adapter status does not verify tunnel encryption.</p></div>'
    );
};

async function networkFinalRefresh(){
    if(networkRefreshBusy || !token || document.hidden ||
       page!=="interfaces") return;

    networkRefreshBusy = true;

    try {
        await refresh();
        networkRateUpdate();
        if(page === "interfaces" || page === "vpn") detail();
    } catch(error) {
        console.warn("Network refresh unavailable", error);
    } finally {
        networkRefreshBusy = false;
    }
}

setInterval(networkFinalRefresh, 45000);

// NetShield dedicated Sessions / VPN command centers v1.
const svPreviousDetail=detail;
const svState=Object.fromEntries(["sessions","vpn"].map(k=>[k,{result:null,error:"",busy:false,last:0,history:[],seen:new Map(),rates:new Map(),query:"",filter:"",offset:0,selected:"",rows:[],diff:null}]));
const svEndpoint=(a,p)=>a==null?"Not reported":(String(a).includes(":")?"["+a+"]":a)+(p==null?"":":"+p);
const svKey=r=>JSON.stringify(r.kind==="adapter"?[r.kind,r.id||r.name]:r.kind==="profile"?[r.kind,r.scope,r.name]:[r.protocol,r.local_address,r.local_port,r.remote_address,r.remote_port,r.pid,r.created_at]);
const svList=(r,k)=>r?.[k]?.status==="available"?r[k].data:null;
const svSocket=(r,k)=>svList(r,k)?.[0]||null;
const svRows=(r,k)=>k==="sessions"?[...(svSocket(r,"tcp")?.items||[]),...(svSocket(r,"udp")?.items||[])]:["user_profiles","all_profiles","adapters"].flatMap(n=>svList(r,n)||[]);
const svActive=r=>r.kind==="adapter"?r.status==="Up":r.kind==="profile"?r.status==="Connected":r.protocol==="TCP"&&r.state==="Established";
function svAccept(k,r){
 const st=svState[k],stamp=Date.parse(r.captured_at),prev=Date.parse(st.result?.captured_at),rows=svRows(r,k);
 if(!Number.isFinite(stamp)||Number.isFinite(prev)&&stamp<=prev)return;
 const contiguous=Number.isFinite(prev)&&stamp-prev<=90000&&st.result?.status==="available"&&r.status==="available"&&!st.error;
 const before=contiguous?new Map(svRows(st.result,k).map(x=>[svKey(x),x])):new Map();
 const seen=new Map(),rates=new Map();
 for(const row of rows){
  const key=svKey(row),old=before.get(key);
  if(svActive(row))seen.set(key,old&&svActive(old)?st.seen.get(key)??stamp:stamp);
  if(row.kind==="adapter"&&old&&svActive(row)&&svActive(old)){
   const rate=f=>row[f]!=null&&old[f]!=null&&Number.isFinite(Number(row[f]))&&Number(row[f])>=Number(old[f])?(Number(row[f])-Number(old[f]))*8/(stamp-prev)/1000:null;
   rates.set(key,[rate("rx"),rate("tx")]);
  }
 }
 const currentKeys=new Set(rows.map(svKey));
 st.diff=contiguous?{added:[...currentKeys].filter(x=>!before.has(x)).length,removed:[...before.keys()].filter(x=>!currentKeys.has(x)).length}:null;
 st.seen=seen;st.rates=rates;st.result=r;
 if(Number.isFinite(prev)&&!contiguous)st.history.push({stamp:prev+1,complete:false});
 st.history.push({stamp,complete:r.status==="available",primary:k==="sessions"?svSocket(r,"tcp")?.established:svList(r,"adapters")?.filter(svActive).length,secondary:k==="sessions"?svSocket(r,"udp")?.total:[...(svList(r,"user_profiles")||[]),...(svList(r,"all_profiles")||[])].filter(svActive).length,rates:k==="vpn"?Object.fromEntries(rates):undefined});
 st.history=st.history.slice(-60);
}
function svFresh(st){
 if($("refreshMode").value!=="live")return ["PAUSED","warn"];
 if(st.error)return [st.result?"LAST KNOWN · STALE":"SOURCE UNAVAILABLE","warn"];
 if(!st.result)return [st.busy?"COLLECTING":"AWAITING SOURCE","warn"];
 if(Date.now()-Date.parse(st.result.captured_at)>90000)return ["LAST KNOWN · STALE","warn"];
 if(st.result.status==="partial")return ["PARTIAL NATIVE EVIDENCE","warn"];
 return ["LIVE READ-ONLY EVIDENCE","good"];
}
async function svPoll(k,force=false){
 const st=svState[k];if(!token||st.busy||(!force&&($("refreshMode").value!=="live"||document.hidden||Date.now()-st.last<15000)))return;
 st.busy=true;st.last=Date.now();if(page===k)svRender(k);
 try{
  const response=await fetch("/api/inventory/network-"+k,{headers:{Authorization:"Bearer "+token},cache:"no-store",signal:AbortSignal.timeout(55000)});
  if(!response.ok)throw Error("Network API HTTP "+response.status);
  const result=await response.json();
  if(!["available","partial"].includes(result.status)||!Number.isFinite(Date.parse(result.captured_at)))throw Error(result.reason||"Native source unavailable");
  svAccept(k,result);st.error="";
 }catch(e){st.error=e.message;st.seen=new Map();st.rates=new Map();st.diff=null;}
 finally{st.busy=false;st.last=Date.now();if(page===k)svRender(k);}
}
function svDuration(st,r){
 if(!r||!svActive(r))return "—";
 const end=Date.parse(st.result?.captured_at),native=Date.parse(r.created_at);
 const isNative=Number.isFinite(native)&&native<=end;
 const first=isNative?native:st.seen.get(svKey(r));
 if(!Number.isFinite(first))return "—";
 const sec=Math.max(0,Math.floor((end-first)/1000)),t=sec>=3600?Math.floor(sec/3600)+"h "+Math.floor(sec%3600/60)+"m":sec>=60?Math.floor(sec/60)+"m "+sec%60+"s":sec+"s";
 return t+(isNative?" since socket creation":" observed");
}
function svChart(rows,key){
 const counts=new Map();for(const x of rows){const label=String(x[key]||"Not reported");counts.set(label,(counts.get(label)||0)+1);}
 const sorted=[...counts].sort((a,b)=>b[1]-a[1]),top=sorted.slice(0,9);
 if(sorted.length>9)top.push(["Other ("+(sorted.length-9)+" groups)",sorted.slice(9).reduce((n,x)=>n+x[1],0)]);
 return top.map(([name,n])=>'<div class="az-bar"><span>'+escape(name)+'</span><b>'+n+'</b><i><em style="width:'+100*n/rows.length+'%"></em></i></div>').join("")||unavailable("No readable records.");
}
function svHistory(st,k,adapter){
 if(!st.history.length)return unavailable("Waiting for native samples.");
 const isRate=!!adapter, key=adapter?svKey(adapter):null;
 const series=isRate?st.history.map(x=>({...x,primary:x.rates?.[key]?.[0],secondary:x.rates?.[key]?.[1]})):st.history;
 const names=isRate?["RX Mbps","TX Mbps"]:k==="sessions"?["Established TCP","UDP endpoints"]:["Up adapter candidates","Connected native profiles"];
 const values=series.flatMap(x=>[x.primary,x.secondary]).filter(Number.isFinite);if(!values.length)return unavailable(isRate?"Two valid Up adapter counter samples are needed for a throughput trend.":"No complete observations yet.");
 const max=Math.max(isRate?0.001:1,...values);
 // Draw only consecutive complete observations; missing samples are gaps.
 const points=(key)=>series.map((x,i)=>x.complete&&Number.isFinite(x[key])?[22+i*356/Math.max(1,series.length-1),100-x[key]/max*77]:null);
 const draw=(key,color)=>points(key).map((p,i,a)=>p?(i&&a[i-1]?'<line x1="'+a[i-1][0]+'" y1="'+a[i-1][1]+'" x2="'+p[0]+'" y2="'+p[1]+'" stroke="'+color+'" stroke-width="2"/>':"")+'<circle cx="'+p[0]+'" cy="'+p[1]+'" r="2.5" fill="'+color+'"/>':"").join("");
 return '<svg class="sv-history" viewBox="0 0 400 120" role="img" aria-label="Observed snapshot trend"><path d="M22 15V100H378" fill="none" stroke="#456177"/><text x="3" y="14" fill="#a4bfce" font-size="9">'+(isRate?max.toFixed(3):max)+'</text>'+draw("primary","#39e5c9")+draw("secondary","#b391fb")+'</svg><div class="sv-legend"><span>'+escape(names[0])+'</span><span>'+escape(names[1])+'</span></div><small>'+st.history.filter(x=>x.complete).length+' complete snapshots · in-memory, up to 60 points · '+(isRate?'adapter counters, not verified tunnel bytes':'not packet volume')+'</small>';
}
function svShell(k){
 const root=$("detailContents");if(root.dataset.workspace==="sv-"+k&&$("svMetrics"))return;
 root.dataset.workspace="sv-"+k;
 root.innerHTML='<div class="nt-toolbar"><b>NETWORK / '+(k==="sessions"?"SESSION INTELLIGENCE":"VPN INTELLIGENCE")+'</b><span id="svFresh"></span><span class="nt-spacer"></span><small id="svRead"></small><button id="svRefresh">↻ Refresh</button><button id="svExport">↓ JSON Export</button></div><div class="nt-metrics" id="svMetrics"></div><div class="az-main">'+ntPanel(k==="sessions"?"Connection Observatory":"VPN Connection Observatory","network","svScene")+ntPanel(k==="sessions"?"Session & Reputation Inspector":"Tunnel & Adapter Inspector","search","svInspector")+'</div><div class="az-charts">'+ntPanel(k==="sessions"?"TCP State Distribution":"VPN Status Distribution","stack","svChartA")+ntPanel(k==="sessions"?"Top Established Processes":"Native Collection Coverage","monitor","svChartB")+ntPanel("Observed Snapshot History","clock","svHistory")+'</div><article class="nt-panel"><header>'+ntIcon("stack")+'<h3>'+(k==="sessions"?"Session Intelligence Matrix":"VPN Intelligence Matrix")+'</h3><small id="svCount"></small></header><div class="nt-body"><div class="az-controls"><input id="svQuery" placeholder="Search IP, port, process, name or status" aria-label="Search records"><select id="svFilter" aria-label="Record type"></select><button id="svClear">Clear</button></div><div id="svTable"></div><div class="nt-pages"><button id="svPrev">← Previous</button><small id="svPage"></small><button id="svNext">Next →</button></div></div></article><p class="nt-foot">Independent read-only Windows collection · history starts in this browser tab · no firewall edits, VPN initiation, or automatic response.</p>';
}
function svRender(k){
 const st=svState[k],r=st.result,rows=svRows(r,k),sess=k==="sessions",tcp=svSocket(r,"tcp"),udp=svSocket(r,"udp"),adapters=svList(r,"adapters"),profiles=[...(svList(r,"user_profiles")||[]),...(svList(r,"all_profiles")||[])],profilesKnown=svList(r,"user_profiles")!==null&&svList(r,"all_profiles")!==null;
 svShell(k);
 const [status,kind]=svFresh(st);
 $("detailTitle").textContent=titles[k];$("detailStatus").textContent=status;$("svFresh").innerHTML=tag(status,kind);
 $("svRead").textContent="Last successful sample: "+labStamp(r?.captured_at)+(st.busy?" · collecting…":"")+(st.error?" · "+st.error:"");
 $("svRefresh").disabled=st.busy;$("svExport").disabled=!r;
 const n=v=>v==null?"—":num(v);
 $("svMetrics").innerHTML=sess?ntMetric("network","TCP entries",n(tcp?.total),"Native total, bounded rows","blue")+ntMetric("check","Established TCP",n(tcp?.established),"Native state count","green")+ntMetric("stack","UDP endpoints",n(udp?.total),"Bound sockets, not flows","violet")+ntMetric("shield","Reputation matches",n(r?.intel?.matches),"Sampled established remote IPs","blue"):
 ntMetric("network","Native VPN profiles",profilesKnown?n(profiles.length):"—","Up to 100 profiles per scope","blue")+ntMetric("check","Connected profiles",profilesKnown?n(profiles.filter(svActive).length):"—","Native reported status","green")+ntMetric("stack","VPN adapter candidates",n(adapters?.length),"Name/description discovery","violet")+ntMetric("arrows","Up adapter candidates",n(adapters?.filter(svActive).length),"Link up does not establish tunnel","blue");
 const options=sess?[["","All endpoints"],["Established","Established TCP"],["TCP","All TCP"],["UDP","UDP endpoints"],["intel","Indicator matches"]]:[["","All sources"],["profile","Native profiles"],["adapter","Adapter candidates"],["active","Reported connected / up"]];
 const f=$("svFilter"),html=options.map(([v,l])=>'<option value="'+escape(v)+'">'+escape(l)+'</option>').join("");if(f.innerHTML!==html)f.innerHTML=html;f.value=st.filter;if($("svQuery").value!==st.query)$("svQuery").value=st.query;
 const filtered=rows.filter(x=>JSON.stringify(x).toLowerCase().includes(st.query.toLowerCase())&&(!st.filter||(sess?st.filter==="intel"?!!x.intel_match:st.filter===x.protocol||st.filter===x.state:st.filter==="active"?svActive(x):st.filter===x.kind)));
 st.offset=Math.max(0,Math.min(st.offset,Math.max(0,Math.floor((filtered.length-1)/15)*15)));
 const selected=filtered.find(x=>svKey(x)===st.selected)||filtered[0];st.selected=selected?svKey(selected):"";
 const hint=t=>'<div class="nt-hint">'+escape(t)+'</div>';
 const badge=x=>tag(x.status||x.state,svActive(x)?"good":"warn");
 const rate=v=>v==null?"—":v.toFixed(3)+" Mbps";
 if(!selected){$("svScene").innerHTML=unavailable(st.error||"No matching observed records.");$("svInspector").innerHTML=unavailable("Select a readable record.");}
 else if(sess){
 const x=selected,match=x.intel_match;
 $("svScene").innerHTML='<div class="az-topo">'+azNode("Local process",x.process||"Not identified","PID "+x.pid)+'<span class="az-arrow">→</span>'+azNode("Local endpoint",svEndpoint(x.local_address,x.local_port),x.protocol+" · "+x.state)+'<span class="az-arrow">↔</span>'+azNode("Remote endpoint",svEndpoint(x.remote_address,x.remote_port),x.protocol==="UDP"?"Not collected for UDP":"Observed socket tuple")+'</div>'+hint("Socket association only. Not a captured packet path, connection initiation direction, or firewall verdict.");
 $("svInspector").innerHTML=azField("Protocol",x.protocol)+azField("State",x.state)+azField("Process",x.process)+azField("PID",x.pid)+azField("Duration",svDuration(st,x))+azField("Indicator match",match?.indicator||(x.intel_checked?"No match in checked indicators":"Not checked"))+azField("Provider",match?.source)+azField("Confidence",match?.confidence)+hint("A matching active indicator is investigative evidence, not proof of malicious traffic. PID attribution is sampled.");
 }else{
 const x=selected,isAdapter=x.kind==="adapter",rr=st.rates.get(svKey(x));
 $("svScene").innerHTML='<div class="az-topo">'+azNode("Observed Windows host","VPN inventory","Read-only source")+'<span class="az-arrow">↔</span>'+azNode(isAdapter?"Adapter candidate":"Native VPN profile",x.name,x.status)+'<span class="az-arrow">↔</span>'+azNode(isAdapter?"Interface IPs":"Configured VPN server",isAdapter?(x.addresses||[]).join(", ")||"Not reported":x.server,isAdapter?"Link evidence only":x.tunnel)+'</div>'+hint("Configuration and link association only. Does not verify a tunnel, negotiated encryption, routing or traffic path.");
 $("svInspector").innerHTML=azField("Name",x.name)+azField("Kind",x.kind)+azField("Status",x.status)+azField("Observed active duration",svDuration(st,x))+(isAdapter?azField("Link speed",x.speed)+azField("RX bytes",x.rx)+azField("TX bytes",x.tx)+azField("RX rate",rate(rr?.[0]))+azField("TX rate",rate(rr?.[1])):azField("Profile scope",x.scope)+azField("Tunnel type",x.tunnel)+azField("Encryption policy",x.encryption)+azField("Authentication",x.authentication)+azField("Split tunnel",x.split_tunnel))+hint("Negotiated encryption: not verified.");
 }
 $("svChartA").innerHTML=svChart(sess?tcp?.items||[]:rows,sess?"state":"status")+hint(sess?"Sampled TCP states":"Native profiles and candidate adapters are distinct sources.");
 $("svChartB").innerHTML=sess?svChart((tcp?.items||[]).filter(svActive),"process")+hint("Sampled established TCP endpoints. Intel coverage: "+(r?.intel?.status||"unavailable")+"; "+(r?.intel?.checked??0)+" endpoints checked."):["user_profiles","all_profiles","adapters"].map((key,i)=>azField(["Current user profiles","All-user profiles","Adapter discovery"][i],r?.[key]?.status||"Not collected")).join("")+hint("Name/description discovery can miss third-party VPN clients.");
 $("svHistory").innerHTML=svHistory(st,k)+(!sess&&selected?.kind==="adapter"?'<h3>Selected adapter throughput</h3>'+svHistory(st,k,selected):"")+azField("New in consecutive sample",st.diff?.added)+azField("No longer sampled",st.diff?.removed)+hint("No longer sampled is not proof of disconnect; sample limits apply.");
 const shown=filtered.slice(st.offset,st.offset+15);st.rows=shown;const scrollTop=$("svTable").querySelector(".table-scroll")?.scrollTop||0;
 const inspect=(x,i)=>'<button class="'+(svKey(x)===st.selected?"az-selected":"")+'" data-sv-index="'+i+'" aria-label="Inspect record">↗</button>';
 $("svTable").innerHTML=sess?table(["Inspect","Protocol","Process / PID","Local endpoint","Remote endpoint","State","Duration","Reputation"],shown.map((x,i)=>[inspect(x,i),scalar(x.protocol),scalar((x.process||"—")+" / "+x.pid),scalar(svEndpoint(x.local_address,x.local_port)),scalar(svEndpoint(x.remote_address,x.remote_port)),badge(x),scalar(svDuration(st,x)),x.intel_match?tag("Match","warn"):scalar(x.intel_checked?"No match":"Not checked")]),"No matching native endpoints."):table(["Inspect","Name","Source","Status","Tunnel / link","RX bytes","TX bytes","Active duration"],shown.map((x,i)=>[inspect(x,i),scalar(x.name),scalar(x.scope||"Adapter candidate"),badge(x),scalar(x.tunnel||x.speed),scalar(x.rx),scalar(x.tx),scalar(svDuration(st,x))]),"No matching VPN records.");
 const scroll=$("svTable").querySelector(".table-scroll");if(scroll)scroll.scrollTop=scrollTop;
 $("svCount").textContent=filtered.length+" / "+rows.length+" sampled";
 $("svPage").textContent=(filtered.length?Math.floor(st.offset/15)+1:0)+" / "+Math.ceil(filtered.length/15);
 $("svPrev").disabled=st.offset===0;$("svNext").disabled=st.offset+15>=filtered.length;
}
detail=function(){
 if(!["sessions","vpn"].includes(page))return svPreviousDetail();
 const k=page;$("detail").classList.remove("obs-active","pc-active");$("detail").classList.add("nt-active");svRender(k);
 if(!svState[k].busy&&(!svState[k].result||Date.now()-svState[k].last>=15000)&&Date.now()-svState[k].last>=15000)svPoll(k);
};
document.addEventListener("input",e=>{if(!svState[page]||e.target.id!=="svQuery")return;const s=svState[page];s.query=e.target.value;s.offset=0;svRender(page);});
document.addEventListener("change",e=>{if(!svState[page])return;if(e.target.id==="svFilter"){const s=svState[page];s.filter=e.target.value;s.offset=0;svRender(page);}else if(e.target.id==="refreshMode"&&e.target.value==="live")svPoll(page,true);});
document.addEventListener("click",e=>{if(!svState[page])return;const b=e.target.closest("button");if(!b)return;const s=svState[page];
 if(b.id==="svRefresh"){svPoll(page,true);return;}
 if(b.id==="svExport"){if(!s.result)return;const url=URL.createObjectURL(new Blob([JSON.stringify({source:page,exported_at:new Date().toISOString(),status:svFresh(s)[0],evidence:s.result,history:s.history},null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="NetShield-"+page+"-command.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);return;}
 if(b.id==="svClear"){s.query="";s.filter="";s.offset=0;}else if(b.id==="svPrev")s.offset-=15;else if(b.id==="svNext")s.offset+=15;else if(b.dataset.svIndex!==undefined){const x=s.rows[Number(b.dataset.svIndex)];if(x)s.selected=svKey(x);}else return;svRender(page);
});
setInterval(()=>{if(svState[page]&&token&&!document.hidden){const s=svState[page],[label,kind]=svFresh(s);if($("svFresh"))$("svFresh").innerHTML=tag(label,kind);if($("detailStatus"))$("detailStatus").textContent=label;svPoll(page);}},5000);

// NetShield Operations command center v2.
const ocPreviousDetail=detail;
const ocPages=["threats","reports","audit"];
const ocState={threats:{value:null,error:"",busy:false,last:0,offset:0,query:"",severity:"",review:"",selected:""},audit:{value:null,error:"",busy:false,last:0,offset:0,query:"",filter:"",selected:""},reports:{value:null,error:"",busy:false,last:0}};
const ocAuditNames={4946:"Firewall rule added",4947:"Firewall rule modified",4948:"Firewall rule deleted",4949:"Firewall settings restored",4950:"Firewall setting changed",4951:"Rule ignored (major version)",4952:"Rule partially ignored (minor version)",4953:"Rule ignored (parse failure)",4954:"Group policy applied",4956:"Active firewall profile changed",4957:"Rule not applied",4958:"Rule not applied (missing items)",4719:"System audit policy changed",1102:"Security audit log cleared"};
const ocDate=v=>v&&Number.isFinite(Date.parse(v))?new Date(v).toLocaleString():v||"Not reported";
const ocHint=t=>'<div class="nt-hint">'+escape(t)+'</div>';
const ocFlag=(x)=>tag(x||"Unknown",["critical","high"].includes(String(x).toLowerCase())?"bad":x==="medium"?"warn":"");
const ocCount=(v)=>v==null?"—":num(v);
function ocFresh(s){
 if(s.error)return [s.value?"LAST KNOWN · STALE":"SOURCE UNAVAILABLE","warn"];
 if(!s.value)return [s.busy?"COLLECTING":"AWAITING COLLECTION","warn"];
 if(s===ocState.reports)return Object.values(s.value.sources).some(v=>ocSourceStatus(v)!=="available")?["CAPTURED · PARTIAL EVIDENCE","warn"]:["CAPTURED REPORT","good"];
 if($("refreshMode").value!=="live")return ["PAUSED","warn"];
 if(Date.now()-Date.parse(s.value.captured_at)>90000)return ["LAST KNOWN · STALE","warn"];
 return ["LIVE READ-ONLY EVIDENCE","good"];
}
async function ocRequest(path){
 const response=await fetch(path,{headers:{Authorization:"Bearer "+token},cache:"no-store",signal:AbortSignal.timeout(75000)});
 if(!response.ok)throw Error("HTTP "+response.status);
 const r=await response.json();
 if(!r||r.status==="unavailable")throw Error(r?.reason||"Source unavailable");
 return r;
}
function ocFindPath(s,limit=25){
 return "/api/inventory/operations-findings?"+new URLSearchParams({offset:String(s.offset||0),limit:String(limit),q:s.query||"",severity:s.severity||"",review:s.review||""});
}
async function ocRead(k,force=false){
 const s=ocState[k];
 if(!token||s.busy||(!force&&($("refreshMode").value!=="live"||document.hidden||Date.now()-s.last<30000)))return;
 s.busy=true;s.last=Date.now();if(page===k)ocRender(k);
 try{
  const value=await ocRequest(k==="threats"?ocFindPath(s):"/api/inventory/operations-audit");
  if(value.status!=="available"||!Array.isArray(value.data))throw Error("Invalid evidence");
  s.value=value;s.error="";
  if(k==="threats"&&s.offset&&s.offset>=value.filtered){s.offset=Math.max(0,Math.floor((value.filtered-1)/25)*25);s.last=0;s.value=null;}
 }catch(e){s.error=e.message;}
 finally{s.busy=false;if(s.last!==0)s.last=Date.now();if(page===k)ocRender(k);}
}
async function ocCollectReport(){
 const s=ocState.reports;if(!token||s.busy)return;s.busy=true;s.error="";if(page==="reports")ocRender("reports");
 const paths={snapshot:"/api/snapshot",findings:ocFindPath({},25),audit:"/api/inventory/operations-audit",intel:"/api/inventory/intel",sessions:"/api/inventory/network-sessions",vpn:"/api/inventory/network-vpn"};
 const entries=await Promise.all(Object.entries(paths).map(async ([key,path])=>{
  try{return [key,{status:"available",value:await ocRequest(path)}];}catch(e){return [key,{status:"unavailable",reason:e.message}];}
 }));
 s.value={captured_at:new Date().toISOString(),sources:Object.fromEntries(entries)};s.busy=false;s.last=Date.now();
 if(page==="reports")ocRender("reports");
}
function ocBars(entries){
 const rows=entries.filter(x=>Number.isFinite(Number(x[1]))).sort((a,b)=>b[1]-a[1]).slice(0,10),max=Math.max(1,...rows.map(x=>Number(x[1])));
 return rows.map(([key,v])=>'<div class="oc-bar"><span>'+escape(key)+'</span><b>'+num(v)+'</b><svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect width="100" height="6" fill="#294155"/><rect width="'+100*Number(v)/max+'" height="6" fill="#39d9c6"/></svg></div>').join("")||unavailable("No records to chart.");
}
function ocShell(k){
 const root=$("detailContents");if(root.dataset.workspace==="oc-"+k&&$("ocMetrics"))return;
 root.dataset.workspace="oc-"+k;
 const report=k==="reports",threat=k==="threats";
 root.innerHTML='<div class="nt-toolbar oc-hide-print"><b>OPERATIONS / '+(report?"SECURITY REPORTING":threat?"THREAT INVESTIGATION":"AUDIT INTELLIGENCE")+'</b><span id="ocFresh"></span><span class="nt-spacer"></span><small id="ocRead"></small><button id="ocRefresh">'+(report?"Collect report evidence":"↻ Refresh")+'</button><button id="ocExport">↓ Hashed JSON</button>'+(report?'<button id="ocPrint">Print / Save PDF</button>':'<button id="ocCSV">↓ CSV</button>')+'</div><div id="ocMetrics" class="nt-metrics"></div>'+
 (report?'<div id="ocReportDocument"></div>':'<div class="az-main">'+ntPanel(threat?"Finding Evidence Observatory":"Audit Event Observatory","network","ocScene")+ntPanel(threat?"Finding & Evidence Inspector":"Audit Record Inspector","search","ocInspector")+'</div><div class="az-charts">'+ntPanel(threat?"Retained Severity Distribution":"Recorded Event Types","stack","ocChartA")+ntPanel(threat?"Top Detection Rules":"Collection Coverage","monitor","ocChartB")+ntPanel(threat?"Review Status":"Recorded Event Chronology","clock","ocChartC")+'</div><article class="nt-panel"><header>'+ntIcon("stack")+'<h3>'+(threat?"Threat Investigation Matrix":"Windows Security Audit Matrix")+'</h3><small id="ocCount"></small></header><div class="nt-body"><div class="oc-controls"><input id="ocQuery" maxlength="200" placeholder="'+(threat?"Search rule, host, IP, MITRE or fingerprint":"Search event, record, rule or message")+'" aria-label="Search evidence"><select id="ocFilter" aria-label="Filter evidence"></select>'+(threat?'<select id="ocReview" aria-label="Review status"></select>':'')+'<button id="ocSearch">Search</button><button id="ocClear">Clear</button></div><div id="ocTable"></div><div class="nt-pages"><button id="ocPrev">← Previous</button><small id="ocPage"></small><button id="ocNext">Next →</button></div></div></article>')+'<p class="nt-foot">Local read-only evidence · no automatic response or firewall policy modification · review private host details before sharing.</p>';
 if(!report)$("ocQuery").value=ocState[k].query;
}
function ocSetOptions(id,options,value,disabled=false){
 const el=$(id),html=options.map(([v,t])=>'<option value="'+escape(v)+'">'+escape(t)+'</option>').join("");
 if(el.innerHTML!==html){el.innerHTML=html;el.value=value;}el.disabled=disabled;
}
function ocRender(k){
 const s=ocState[k],r=s.value;ocShell(k);
 const [label,kind]=ocFresh(s);$("detailTitle").textContent=titles[k];$("detailStatus").textContent=label;$("ocFresh").innerHTML=tag(label,kind);
 $("ocRead").textContent=(r?"Captured: "+ocDate(r.captured_at):"Not collected")+(s.busy?" · collecting…":"")+(s.error?" · "+s.error:"");
 $("ocRefresh").disabled=s.busy;$("ocExport").disabled=!r;
 if(k==="reports"){ocReport(r);$("ocPrint").disabled=!r;return;}
 const threat=k==="threats",rows=r?.data||[],count=r?.severity||{},high=r?(Number(count.high||0)+Number(count.critical||0)):null;
 const filtered=threat?rows:rows.filter(x=>(!s.filter||String(x.id)===s.filter)&&JSON.stringify(x).toLowerCase().includes(s.query.toLowerCase()));
 if(!threat)s.offset=Math.max(0,Math.min(s.offset,Math.max(0,Math.floor((filtered.length-1)/25)*25)));
 const shown=threat?filtered:filtered.slice(s.offset,s.offset+25);s.shown=shown;
 const key=x=>threat?x.fingerprint:String(x.record);
 const selected=shown.find(x=>key(x)===s.selected)||shown[0];s.selected=selected?key(selected):"";
 const categories=threat?[["","All severities"],...["critical","high","medium","low","info"].map(x=>[x,x])]:[["","All event IDs"],...Array.from(new Set(rows.map(x=>String(x.id)))).sort().map(x=>[x,x+" · "+(ocAuditNames[x]||"Recorded event")])];
 ocSetOptions("ocFilter",categories,threat?s.severity:s.filter,s.busy);if(threat)ocSetOptions("ocReview",[["","All review states"],...Object.keys(r?.review||{}).sort().map(x=>[x.toLowerCase(),x])],s.review,s.busy);
 $("ocQuery").disabled=s.busy;$("ocSearch").disabled=s.busy;$("ocClear").disabled=s.busy;
 if(threat){
 $("ocMetrics").innerHTML=ntMetric("stack","Retained findings",ocCount(r?.total),"Full local SOC database","blue")+ntMetric("shield","High / critical",ocCount(high),"Recorded severity, not attacks","violet")+ntMetric("check","Requires review",ocCount(r?Number(r.review?.requires_review||0):null),"Recorded review status","green")+ntMetric("search","Matching findings",ocCount(r?.filtered),"Server-side search","blue");
 $("ocChartA").innerHTML=ocBars(Object.entries(count));$("ocChartB").innerHTML=ocBars((r?.top_rules||[]).map(x=>[x.rule,x.count]));$("ocChartC").innerHTML=ocBars(Object.entries(r?.review||{}));
 if(selected){
 const x=selected;
 $("ocScene").innerHTML='<div class="az-topo">'+azNode("Reported source",x.source_ip||"Not reported",x.host||"Host not reported")+'<span class="az-arrow">→</span>'+azNode("Detection rule",x.rule_id,x.title||"Retained finding")+'<span class="az-arrow">→</span>'+azNode("Reported destination",x.destination_ip||"Not reported",x.status)+'</div>'+ocHint("Heuristic finding and original reported fields only. Not proof of an intrusion, packet path or blocking action.")+azField("Finding timestamp",ocDate(x.created_at))+azField("Fingerprint",x.fingerprint);
 $("ocInspector").innerHTML=azField("Severity",x.severity)+azField("Risk score",x.risk_score)+azField("Review state",x.status)+azField("Risk model",x.risk_model)+azField("MITRE",Array.isArray(x.mitre)?x.mitre.join(", "):x.mitre)+azField("Evidence references",x.evidence_count)+azField("Occurrences",x.occurrence_count)+'<h3>Detection rationale</h3>'+(x.risk_reasons?.length?'<ul>'+x.risk_reasons.map(v=>'<li>'+escape(v)+'</li>').join("")+'</ul>':unavailable("No rationale retained."))+'<h3>Original event keys (up to 8)</h3>'+(x.evidence_keys?.length?'<ul>'+x.evidence_keys.map(v=>'<li>'+escape(v)+'</li>').join("")+'</ul>':unavailable("No exposed event keys."));
 }
 }else{
 const firewall=rows.filter(x=>x.id>=4946&&x.id<=4958).length,context=rows.length-firewall;
 $("ocMetrics").innerHTML=ntMetric("stack","Security events",ocCount(r?rows.length:null),"Bounded seven-day sample","blue")+ntMetric("shield","Firewall event records",ocCount(r?firewall:null),"Native policy event IDs","violet")+ntMetric("monitor","Audit context records",ocCount(r?context:null),"Audit policy / log clearing","blue")+ntMetric("clock","Sample coverage",r?(r.truncated?"Capped":"Readable"):"—","Maximum 200 matching events","green");
 const groups={};for(const x of rows)groups[x.id]=(groups[x.id]||0)+1;
 $("ocChartA").innerHTML=ocBars(Object.entries(groups).map(([id,n])=>[id+" · "+(ocAuditNames[id]||"Recorded"),n]));
 $("ocChartB").innerHTML=azField("Channel","Windows Security")+azField("Window start",ocDate(r?.window_start))+azField("Sample limit",r?.max_records)+azField("Collection status",r?.status)+ocHint("Empty readable sample is not proof of no changes. Audit policy and log retention affect visibility.");
 $("ocChartC").innerHTML=rows.length?'<div class="oc-timeline">'+rows.slice(0,6).map(x=>'<div><b>'+escape(ocAuditNames[x.id]||"Recorded event")+'</b><small>'+escape(ocDate(x.time))+' · record '+escape(x.record)+'</small></div>').join("")+'</div>':unavailable("No matching retained records.");
 if(selected){
 const x=selected;
 $("ocScene").innerHTML='<div class="az-topo">'+azNode("Observed host",x.computer||"Not reported","Windows Security")+'<span class="az-arrow">→</span>'+azNode("Native audit record",String(x.id),ocAuditNames[x.id]||"Recorded event")+'<span class="az-arrow">→</span>'+azNode("Evidence record",String(x.record),ocDate(x.time))+'</div>'+ocHint("Observed Security event; no attribution beyond the recorded fields.")+'<h3>Original event description (bounded)</h3><pre class="oc-message">'+escape(x.message||"Description unavailable")+'</pre>';
 $("ocInspector").innerHTML=azField("Event ID",x.id)+azField("Record ID",x.record)+azField("Provider",x.provider)+azField("Computer",x.computer)+azField("Level",x.level)+'<h3>Native event fields (bounded)</h3>'+(Object.entries(x.fields||{}).map(([a,b])=>azField(a,b)).join("")||unavailable("No structured fields exposed."));
 }
 }
 if(!selected){$("ocScene").innerHTML=unavailable(s.error||"No matching evidence records.");$("ocInspector").innerHTML=unavailable("Select a readable record.");}
 const inspect=(x,i)=>'<button data-oc-row="'+i+'" aria-label="Inspect record" class="'+(key(x)===s.selected?"az-selected":"")+'">↗</button>';
 $("ocTable").innerHTML=threat?table(["Inspect","Created","Rule / title","Severity","Risk","Host","Review state"],shown.map((x,i)=>[inspect(x,i),scalar(ocDate(x.created_at)),scalar([x.rule_id,x.title].filter(Boolean).join(" · ")),ocFlag(x.severity),scalar(x.risk_score),scalar(x.host),scalar(x.status)]),"No matching retained findings."):table(["Inspect","Time","Event ID","Record ID","Recorded event","Computer"],shown.map((x,i)=>[inspect(x,i),scalar(ocDate(x.time)),scalar(x.id),scalar(x.record),scalar(ocAuditNames[x.id]||"Recorded event"),scalar(x.computer)]),"No matching retained audit events.");
 const total=threat?r?.filtered||0:filtered.length;
 $("ocCount").textContent=(shown.length?s.offset+1:0)+"–"+(shown.length?s.offset+shown.length:0)+" of "+total;
 $("ocPage").textContent=(total?Math.floor(s.offset/25)+1:0)+" / "+Math.ceil(total/25);
 $("ocPrev").disabled=s.busy||s.offset===0;$("ocNext").disabled=s.busy||s.offset+25>=total;$("ocCSV").disabled=!shown.length;
}
function ocSourceStatus(source){
 if(source?.status!=="available")return "unavailable";
 const r=source.value;if(r?.status==="partial")return "partial";
 if(r?.profiles&&["profiles","rules","interfaces","sessions","logs"].some(k=>r[k]?.status!=="available"))return "partial";
 return r?.status||"available";
}
function ocSummary(report){
 const s=report?.sources||{},v=k=>s[k]?.value,host=v("snapshot"),find=v("findings"),audit=v("audit"),intel=v("intel"),sessions=v("sessions"),vpn=v("vpn");
 const one=(obj,k)=>obj?.[k]?.status==="available"?obj[k].data?.[0]:null;
 const rules=one(host,"rules"),logs=one(host,"logs");
 return {s,find,audit,intel,host,
  metrics:[["Native firewall rules",rules?.total],["Enabled rules",rules?.enabled],["Allowed log sample",logs?.allowed],["Blocked log sample",logs?.denied],["Retained SOC findings",find?.total],["High / critical findings",find?Number(find.severity?.high||0)+Number(find.severity?.critical||0):null],["Active reputation indicators",intel?.total],["Matching retained audit sample",audit?.data?.length],["Established TCP",one(sessions,"tcp")?.established],["UDP endpoints",one(sessions,"udp")?.total],["VPN adapter candidates",vpn?.adapters?.status==="available"?vpn.adapters.data.length:null]]};
}
function ocReport(report){
 const node=$("ocReportDocument"),x=ocSummary(report),s=ocState.reports;
 if(!report){$("ocMetrics").innerHTML="";node.innerHTML=unavailable(s.busy?"Collecting six local sources…":"Click Collect report evidence.");return;}
 const accessible=Object.values(x.s).filter(v=>ocSourceStatus(v)==="available").length;
 $("ocMetrics").innerHTML=ntMetric("check","Readable API sources",accessible+" / 6","Partial source details shown below","green")+ntMetric("stack","Retained findings",ocCount(x.find?.total),"Full database count","blue")+ntMetric("shield","Active indicators",ocCount(x.intel?.total),"Full database count","violet")+ntMetric("clock","Audit sample",ocCount(x.audit?.data?.length),"Last seven days · bounded","blue");
 const sourceNames={snapshot:"Host firewall",findings:"SOC findings",audit:"Windows audit",intel:"Threat intelligence",sessions:"TCP / UDP",vpn:"VPN inventory"};
 const srcRows=Object.entries(x.s).map(([k,v])=>[scalar(sourceNames[k]||k),scalar(ocSourceStatus(v)),scalar(ocDate(v.value?.captured_at)),scalar(v.reason)]);
 const profileRows=x.host?.profiles?.status==="available"?(x.host.profiles.data||[]):[];
 node.innerHTML='<article class="nt-panel oc-report"><header>'+ntIcon("stack")+'<h3>CyberSentinel NetShield · Security Operations Report</h3></header><div class="nt-body"><h2>Security evidence summary</h2><p>Report collected: '+escape(ocDate(report.captured_at))+' · Independent source timestamps; not a synchronized packet capture.</p><div class="oc-report-grid">'+x.metrics.map(([name,value])=>azField(name,ocCount(value))).join("")+'</div><h3>Source availability and capture times</h3>'+table(["Source","Read status","Source capture","Details"],srcRows)+'<h3>Firewall profile configuration</h3>'+table(["Profile","Enabled","Default inbound","Default outbound"],profileRows.map(p=>[p.name,p.enabled,p.inbound,p.outbound].map(scalar)))+'<h3>Retained severity counts</h3>'+table(["Severity","Total"],Object.entries(x.find?.severity||{}).map(([k,n])=>[scalar(k),scalar(n)]))+'<h3>Latest retained findings (up to 10)</h3>'+table(["Created","Rule","Severity","Risk","Review"],(x.find?.data||[]).slice(0,10).map(v=>[ocDate(v.created_at),v.rule_id,v.severity,v.risk_score,v.status].map(scalar)))+'<h3>Latest native audit events (up to 10)</h3>'+table(["Time","Event ID","Record","Recorded type"],(x.audit?.data||[]).slice(0,10).map(v=>[ocDate(v.time),v.id,v.record,ocAuditNames[v.id]||"Recorded event"].map(scalar)))+ocHint("Limitations: native rule configuration is not packet enforcement; findings are heuristic; audit events depend on logging and retention. Counts and samples may overlap. VPN adapter evidence does not establish tunnel encryption. No automatic response is enabled by this report.")+'</div></article>';
}
function ocCSV(rows,fields){
 const cell=v=>{let t=typeof v==="object"&&v!==null?JSON.stringify(v):String(v??"");if(/^[\s\uFEFF]*[=+@-]/.test(t)||/^[\t\r\n]/.test(t))t="'"+t;return '"'+t.replaceAll('"','""')+'"';};
 return [fields.join(","),...rows.map(r=>fields.map(k=>cell(r[k])).join(","))].join("\r\n");
}
function ocDownload(name,text,type){const link=document.createElement("a"),url=URL.createObjectURL(new Blob([text],{type}));link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
async function ocExport(k){
 const s=ocState[k];if(!s.value)return;
 const payload=JSON.stringify({schema:1,source:k,exported_at:new Date().toISOString(),source_status:ocFresh(s)[0],scope:k==="reports"?"Bounded multisource report":k==="audit"?"Complete bounded audit sample; filter metadata describes displayed subset":"Current filtered and paginated findings",filters:k==="threats"?{query:s.query,severity:s.severity,review:s.review}:k==="audit"?{query:s.query,event_id:s.filter}:null,evidence:s.value});
 try{const bytes=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(payload)),sha256=Array.from(new Uint8Array(bytes),v=>v.toString(16).padStart(2,"0")).join("");ocDownload("NetShield-"+k+"-evidence.json",JSON.stringify({algorithm:"SHA-256",sha256,payload},null,2),"application/json");}catch(e){s.error="Export failed: "+e.message;if(page===k)ocRender(k);}
}
detail=function(){
 if(!ocPages.includes(page)){document.body.classList.remove("oc-printing");return ocPreviousDetail();}
 $("detail").classList.remove("obs-active","pc-active");$("detail").classList.add("nt-active");
 ocRender(page);
 if(page==="reports"){if(!ocState.reports.value&&!ocState.reports.busy&&token)ocCollectReport();}
 else ocRead(page);
};
document.addEventListener("click",e=>{
 if(!ocPages.includes(page))return;const b=e.target.closest("button");if(!b)return;
 const k=page,s=ocState[k];
 if(b.id==="ocRefresh"){if(k==="reports")ocCollectReport();else ocRead(k,true);return;}
 if(b.id==="ocExport"){ocExport(k);return;}
 if(b.id==="ocPrint"&&s.value){document.body.classList.add("oc-printing");try{window.print();}finally{document.body.classList.remove("oc-printing");}return;}
 if(b.id==="ocCSV"){ocDownload("NetShield-"+k+"-displayed.csv",ocCSV(s.shown||[],k==="threats"?["created_at","rule_id","title","severity","risk_score","host","status","fingerprint"]:["time","id","record","provider","computer","message","fields"]),"text/csv;charset=utf-8");return;}
 if(k==="reports"||s.busy)return;
 if(b.id==="ocSearch"||b.id==="ocClear"){
  if(b.id==="ocClear"){$("ocQuery").value="";$("ocFilter").value="";if(k==="threats")$("ocReview").value="";}
  s.query=$("ocQuery").value.trim();if(k==="threats"){s.severity=$("ocFilter").value;s.review=$("ocReview").value;}else s.filter=$("ocFilter").value;
  s.offset=0;s.selected="";if(k==="threats"){s.value=null;s.error="";ocRead(k,true);}else ocRender(k);return;
 }
 if(b.id==="ocPrev"||b.id==="ocNext"){s.offset=Math.max(0,s.offset+(b.id==="ocNext"?25:-25));s.selected="";if(k==="threats"){s.value=null;s.error="";ocRead(k,true);}else ocRender(k);return;}
 if(b.dataset.ocRow!==undefined){const x=s.shown?.[Number(b.dataset.ocRow)];if(x)s.selected=k==="threats"?x.fingerprint:String(x.record);ocRender(k);}
});
setInterval(()=>{if(["threats","audit"].includes(page)&&token&&!document.hidden){const [label,kind]=ocFresh(ocState[page]);if($("ocFresh"))$("ocFresh").innerHTML=tag(label,kind);if($("detailStatus"))$("detailStatus").textContent=label;ocRead(page);}},5000);
