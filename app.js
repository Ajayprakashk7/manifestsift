"use strict";
const get=id=>document.getElementById(id);
const set=(id,value)=>{get(id).textContent=value;};
let data;
let noticeTimer;
function showNotice(text){set("toast",text);clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>set("toast",""),2000);}
function selectCase(index){
  const item=data.cases[index]; if(!item)return;
  document.querySelectorAll("[data-case]").forEach(b=>b.setAttribute("aria-pressed",String(Number(b.dataset.case)===index)));
  get("result").dataset.exit=String(item.exit);
  set("exit","exit "+item.exit);set("verdict",item.verdict);set("subtitle",item.subtitle);
  const list=get("rows");list.replaceChildren(...item.rows.map(row=>{const el=document.createElement("li");el.textContent=row;return el;}));set("command",item.command);
}
async function copyText(id){
  const text=get(id).textContent;
  try{await navigator.clipboard.writeText(text);showNotice("Command copied.");}
  catch{const r=document.createRange();r.selectNodeContents(get(id));const s=window.getSelection();s.removeAllRanges();s.addRange(r);showNotice("Command selected. Copy it from the selection.");}
}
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
      get("release").textContent=release.value.tag_name;get("release").href=githubUrl("/releases/tag/"+encodeURIComponent(release.value.tag_name));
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
    if(!res.ok)throw Error("unavailable");const content=await res.text();set("readme",content.slice(0,150000)+(content.length>150000?"\n… (open full README on GitHub)":""));
  }catch{set("readme","The current README could not be fetched. Use the GitHub source link below.");}
}
(async()=>{
  try{const response=await fetch("./data.json");if(!response.ok)throw Error("snapshot");data=await response.json();
    document.querySelectorAll("[data-case]").forEach(b=>b.addEventListener("click",()=>selectCase(Number(b.dataset.case))));
    document.querySelectorAll("details").forEach(d=>d.addEventListener("toggle",()=>{if(d.open)loadReadme();}));
    refresh();
  }catch{set("live-status","Live examples unavailable. The initial captured example remains visible; see the source links.");}
  document.querySelectorAll("[data-copy]").forEach(b=>b.addEventListener("click",()=>copyText(b.dataset.copy)));
})();
