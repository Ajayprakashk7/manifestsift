"use strict";
const get=id=>document.getElementById(id);
const set=(id,value)=>{get(id).textContent=value;};
let data,caseIndex=0,severity="all",file="all",selected=null,noticeTimer;
const reduced=matchMedia("(prefers-reduced-motion: reduce)");
function showNotice(text){
  set("toast",text); clearTimeout(noticeTimer); noticeTimer=setTimeout(()=>set("toast",""),2400);
}
function motion(target,from,vars){
  if(!target||!window.gsap||reduced.matches||(typeof target.length==="number"&&target.length===0))return;
  gsap.killTweensOf(target);
  gsap.fromTo(target,from,{...vars,clearProps:"opacity,transform",overwrite:"auto"});
}
reduced.addEventListener?.("change",()=>{
  if(reduced.matches&&window.gsap){
    const targets=document.querySelectorAll(".report-shell,.finding,.details-content,.severity-meter span");
    gsap.killTweensOf(targets); gsap.set(targets,{clearProps:"opacity,transform"});
  }
});
function setPressed(selector,predicate){
  document.querySelectorAll(selector).forEach(el=>el.setAttribute("aria-pressed",String(predicate(el))));
}
function node(tag,cls,value){
  const el=document.createElement(tag);
  if(cls)el.className=cls;
  if(value!==undefined)el.textContent=value;
  return el;
}
function count(item,sev){return item.report.findings.filter(x=>sev==="all"||x.severity===sev).length;}
function fileBadge(name,amount){
  const button=node("button","file-button");
  button.type="button";button.dataset.file=name;
  button.setAttribute("aria-pressed",String(file===name));
  const icon=node("span","file-icon","▤");icon.setAttribute("aria-hidden","true");
  const label=node("span","file-label",name==="all"?"All scanned files":name);
  const counter=node("span","file-count",String(amount));
  button.append(icon,label,counter);
  button.addEventListener("click",()=>{file=name;selected=null;render({focusFile:name,animate:true});});
  return button;
}
function render({animate=false,focusFile=null}={}){
  if(!data)return;
  const item=data.cases[caseIndex],report=item.report;
  const priorities={critical:0,high:1,medium:2,low:3};
  const filtered=report.findings.map((f,i)=>({...f,index:i})).filter(f=>(severity==="all"||f.severity===severity)&&(file==="all"||f.file===file)).sort((a,b)=>priorities[a.severity]-priorities[b.severity]||a.index-b.index);
  setPressed("[data-case]",el=>Number(el.dataset.case)===caseIndex);
  setPressed("[data-severity]",el=>el.dataset.severity===severity);
  set("total",String(report.findings.length));
  set("file-total",String(report.filesScanned));
  set("result-status",item.exit===0?"Below threshold":"Review required");
  get("result-status").dataset.exit=String(item.exit);
  set("result-exit","exit "+item.exit);
  set("case-caption",caseIndex===0?"Deliberately risky repository fixture":"Clean repository fixture");
  set("command",item.command);
  for(const sev of ["critical","high","medium","low","all"]){
    const label=get("count-"+sev); if(label)label.textContent=String(count(item,sev));
  }
  const denominator=Math.max(1,report.findings.length);
  document.querySelectorAll(".severity-meter [data-segment]").forEach(el=>{
    const amount=report.summary[el.dataset.segment]||0;
    el.style.setProperty("--part",String(amount/denominator));
    el.hidden=amount===0;
  });
  get("severity-meter").classList.toggle("empty",report.findings.length===0);
  const fileButtons=[fileBadge("all",report.findings.length),...report.files.map(name=>fileBadge(name,report.findings.filter(x=>x.file===name).length))];
  get("files").replaceChildren(...fileButtons);
  if(focusFile!==null)fileButtons.find(el=>el.dataset.file===focusFile)?.focus();
  if(!filtered.some(f=>f.index===selected))selected=filtered.length?filtered[0].index:null;
  const rowList=get("findings");
  const frag=document.createDocumentFragment();
  for(const f of filtered){
    const row=node("button","finding");
    row.type="button";row.dataset.finding=String(f.index);
    row.setAttribute("aria-pressed",String(f.index===selected));
    row.setAttribute("aria-label",f.severity+" "+f.ruleId+" "+f.title+" at "+f.file+" line "+f.line);
    const sev=node("span","severity "+f.severity,f.severity);
    const title=node("span","finding-title");title.append(node("span","rule-id",f.ruleId),node("span","finding-name",f.title));
    const loc=node("span","finding-location",f.file.split("/").pop()+":"+f.line);
    row.append(sev,title,loc);
    row.addEventListener("click",()=>{
      selected=f.index;setPressed("[data-finding]",el=>Number(el.dataset.finding)===selected);renderDetail({animate:true});
    });
    frag.append(row);
  }
  if(!filtered.length){
    const empty=node("div","empty-findings");
    empty.append(node("strong","",report.findings.length===0?"No findings in this fixture":"No findings match these filters"),
      node("p","",report.findings.length===0?"No supported rule triggered in the captured clean fixture. This does not certify the config.":"Choose another severity or scanned file to inspect more findings."));
    frag.append(empty);
  }
  rowList.replaceChildren(frag);
  set("visible-count",filtered.length+" of "+report.findings.length+" findings");
  renderDetail({animate});
  if(animate)motion(rowList.querySelectorAll(".finding"),{autoAlpha:.25,y:5},{autoAlpha:1,y:0,stagger:.025,duration:.24,ease:"power2.out"});
}
function renderDetail({animate=false}={}){
  const item=data.cases[caseIndex],finding=selected===null?null:item.report.findings[selected];
  if(!finding){
    set("detail-rule","Recorded result");
    set("detail-heading","Nothing selected");
    set("detail-location","Choose a finding to see its recorded remediation.");
    set("detail-fix",item.report.findings.length===0?"A clean fixture is not a complete security assessment. Continue reviewing the configuration and the agent’s actual access.":"Change the report filters to inspect a detected issue.");
    get("detail-badge").className="severity neutral";set("detail-badge","No selection");
  }else{
    set("detail-rule",finding.ruleId);
    set("detail-heading",finding.title);
    set("detail-location",finding.file+":"+finding.line);
    set("detail-fix",finding.remediation);
    get("detail-badge").className="severity "+finding.severity;set("detail-badge",finding.severity);
  }
  if(animate)motion(get("detail"),{opacity:.45,y:4},{opacity:1,y:0,duration:.22,ease:"power2.out"});
}
async function copyText(id){
  const text=get(id)?.textContent;
  if(!text)return;
  try{await navigator.clipboard.writeText(text);showNotice("Copied to clipboard.");}
  catch{const r=document.createRange();r.selectNodeContents(get(id));const s=window.getSelection();s.removeAllRanges();s.addRange(r);showNotice("Text selected. Copy it from the selection.");}
}
const INSTALL={
 action:{title:"GitHub Actions",desc:"Add the published action to your existing workflow. Review the referenced action release and required permissions before adopting it.",code:"- uses: actions/checkout@v4\n- uses: Ajayprakashk7/manifestsift@v1\n  with:\n    path: .\n    fail-on: high",file:".github/workflows/security.yml"},
 cli:{title:"Local CLI",desc:"Requires Node 22 or newer. Run directly from a reviewed source checkout; no npm package or dependency installation is required.",code:"git clone https://github.com/Ajayprakashk7/manifestsift.git\ncd manifestsift\nnode --experimental-strip-types src/cli.ts scan .",file:"Terminal"},
 sarif:{title:"SARIF export",desc:"Run from a trusted checkout against your own project. Review the report before sharing; configure GitHub code scanning permissions independently.",code:"node --experimental-strip-types src/cli.ts scan . --sarif > manifestsift.sarif",file:"Terminal"}
};
function selectInstall(mode){
  const item=INSTALL[mode];if(!item)return;
  setPressed("[data-install]",el=>el.dataset.install===mode);
  set("install-mode",item.title);set("install-desc",item.desc);set("install",item.code);set("install-file",item.file);
  motion(get("install-panel"),{autoAlpha:.55,y:4},{autoAlpha:1,y:0,duration:.24,ease:"power2.out"});
}
document.querySelectorAll("[data-copy]").forEach(b=>b.addEventListener("click",()=>copyText(b.dataset.copy)));
document.querySelectorAll("[data-install]").forEach(b=>b.addEventListener("click",()=>selectInstall(b.dataset.install)));
function githubUrl(path){return "https://github.com/"+data.owner+"/"+data.repo+path;}
async function request(url){
  const res=await fetch(url,{credentials:"omit",referrerPolicy:"no-referrer",headers:{Accept:"application/vnd.github+json"},signal:AbortSignal.timeout(9000)});
  if(!res.ok)throw new Error("GitHub API unavailable ("+res.status+")");return res.json();
}
function date(value){return typeof value==="string"&&/^\d{4}-\d{2}-\d{2}/.test(value)?value.slice(0,10):"Not available";}
async function refresh(){
  const endpoint="https://api.github.com/repos/"+data.owner+"/"+data.repo;
  try{
    const repo=await request(endpoint);
    if(repo.full_name.toLowerCase()!== (data.owner+"/"+data.repo).toLowerCase())throw new Error("Repository identity failed");
    set("stars",String(repo.stargazers_count));set("forks",String(repo.forks_count));set("updated",date(repo.pushed_at));
    if(typeof repo.description==="string")set("repo-description",repo.description);
    const branch=encodeURIComponent(repo.default_branch);get("readme-link").href=githubUrl("/blob/"+branch+"/README.md");
    const [release,head]=await Promise.allSettled([request(endpoint+"/releases/latest"),request(endpoint+"/commits/"+branch)]);
    let complete=true;
    if(release.status==="fulfilled"&&typeof release.value.tag_name==="string"){
      get("release").textContent=release.value.tag_name;get("release").href=githubUrl("/releases/tag/"+encodeURIComponent(release.value.tag_name));set("header-release",release.value.tag_name);
    }else complete=false;
    if(head.status==="fulfilled"&&/^[a-f0-9]{40}$/.test(head.value.sha)){
      get("head").textContent=head.value.sha.slice(0,8);get("head").href=githubUrl("/commit/"+head.value.sha);
    }else complete=false;
    set("live-status",complete?"Live GitHub repository data · checked "+new Date().toLocaleDateString():"Repository facts live; release or commit still shows the dated snapshot ("+date(data.snapshot)+").");
  }catch{set("live-status","GitHub API unavailable · showing snapshot from "+date(data.snapshot)+".");}
}
async function loadReadme(){
  set("readme","Loading current GitHub README…");
  try{
    const res=await fetch("https://api.github.com/repos/"+data.owner+"/"+data.repo+"/readme",{credentials:"omit",referrerPolicy:"no-referrer",headers:{Accept:"application/vnd.github.raw+json"},signal:AbortSignal.timeout(9000)});
    if(!res.ok)throw Error("unavailable");
    const content=await res.text();set("readme",content.slice(0,150000)+(content.length>150000?"\n… (open full README on GitHub)":""));
  }catch{set("readme","The current README could not be fetched. Use the GitHub source link below.");}
}
(async()=>{
  try{
    const response=await fetch("./data.json");if(!response.ok)throw Error("snapshot");data=await response.json();
    if(!Array.isArray(data.cases)||data.cases.some(item=>!item.report||!Array.isArray(item.report.findings)))throw Error("report");
    document.querySelectorAll("[data-case]").forEach(b=>b.addEventListener("click",()=>{
      caseIndex=Number(b.dataset.case);severity="all";file="all";selected=null;render({animate:true});
    }));
    document.querySelectorAll("[data-severity]").forEach(b=>b.addEventListener("click",()=>{severity=b.dataset.severity;selected=null;render({animate:true});}));
    document.querySelectorAll("details").forEach(d=>d.addEventListener("toggle",()=>{if(d.open)loadReadme();}));
    render();
    if("IntersectionObserver" in window){
      const observer=new IntersectionObserver(entries=>{
        if(entries.some(entry=>entry.isIntersecting)){
          motion(get("report-shell"),{opacity:.5,y:12},{opacity:1,y:0,duration:.55,ease:"power2.out"});
          observer.disconnect();
        }
      },{threshold:.12});observer.observe(get("report-shell"));
    }
    refresh();
  }catch{
    set("live-status","Live repository data unavailable. See the pinned source link.");
    set("visible-count","Interactive case data unavailable — recorded example shown.");
  }
})();
