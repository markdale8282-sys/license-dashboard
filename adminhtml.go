package main

const adminHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>License Panel</title>
<style>
:root{--bg:#0b0d10;--card:#14171c;--line:#232830;--txt:#e6e9ef;--dim:#8b93a1;--acc:#5ad19a;--warn:#e0a24a;--bad:#e0575a}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:28px 18px 60px}
h1{font-size:18px;margin:0 0 4px;letter-spacing:.2px}
.sub{color:var(--dim);font-size:12px;margin-bottom:22px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
label{display:block;font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.6px;margin-bottom:6px}
input,select{background:#0e1116;border:1px solid var(--line);color:var(--txt);border-radius:8px;padding:9px 10px;font:inherit;outline:none}
input:focus{border-color:#3a4453}
input[type=number]{width:110px}
button{background:var(--acc);color:#06241a;border:0;border-radius:8px;padding:9px 14px;font-weight:600;cursor:pointer}
button.ghost{background:transparent;color:var(--txt);border:1px solid var(--line)}
button.danger{background:transparent;color:var(--bad);border:1px solid #3a2224}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--dim);font-weight:500;font-size:11px;text-transform:uppercase;letter-spacing:.5px;padding:8px 6px;border-bottom:1px solid var(--line)}
td{padding:9px 6px;border-bottom:1px solid #1b1f26;vertical-align:middle}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.k{color:var(--acc)}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;border:1px solid var(--line);color:var(--dim)}
.pill.ok{color:var(--acc);border-color:#1e4436}
.pill.bad{color:var(--bad);border-color:#40252a}
.stats{display:flex;gap:24px;flex-wrap:wrap}
.stat b{display:block;font-size:22px}
.stat span{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.5px}
.muted{color:var(--dim)}
#login{max-width:380px;margin:80px auto}
.toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:#1c2530;border:1px solid var(--line);padding:10px 16px;border-radius:10px;opacity:0;transition:.2s;pointer-events:none}
.toast.show{opacity:1}
</style></head><body>
<div class="wrap">
  <h1>License Panel</h1>
  <div class="sub">Signed lease issuer for the RosLicense client &middot; ECDSA P-256 / HMAC-SHA256</div>

  <div id="login" class="card" style="display:none">
    <label>Admin token</label>
    <div class="row"><input id="tok" type="password" placeholder="paste admin token" style="flex:1"><button onclick="login()">Enter</button></div>
  </div>

  <div id="app" style="display:none">
    <div class="card"><div class="stats" id="stats"></div></div>

    <div class="card">
      <div class="row">
        <div><label>Days</label><input id="days" type="number" value="365"></div>
        <div><label>Caps</label><input id="caps" type="number" value="7"></div>
        <div><label>Count</label><input id="count" type="number" value="1"></div>
        <div style="flex:1;min-width:160px"><label>Note</label><input id="note" placeholder="customer / order id" style="width:100%"></div>
        <button onclick="issue()">Issue key</button>
        <button class="ghost" onclick="showPub()">Panel public key</button>
      </div>
      <div id="out" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
        <label style="margin:0">Licenses</label>
        <button class="ghost" onclick="load()">Refresh</button>
      </div>
      <div style="overflow:auto"><table id="tbl"><thead><tr>
        <th>Key</th><th>Status</th><th>Expires</th><th>Binding</th><th>Seen</th><th>Note</th><th></th>
      </tr></thead><tbody></tbody></table></div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
let token = localStorage.getItem('rosadmin') || '';
const $ = s => document.querySelector(s);

function toast(m){const t=$('#toast');t.textContent=m;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),1800);}
async function api(path, opts){
  const r = await fetch('/admin/api/'+path, Object.assign({headers:{'X-Admin-Token':token,'Content-Type':'application/json'}}, opts||{}));
  if(r.status===401){ localStorage.removeItem('rosadmin'); token=''; $('#login').style.display='block'; $('#app').style.display='none'; throw new Error('unauthorized'); }
  return r.json();
}
function login(){
  token = $('#tok').value.trim();
  localStorage.setItem('rosadmin', token);
  load();
}
function fmt(ts){
  if(!ts) return '-';
  const d = new Date(ts*1000);
  return d.toISOString().slice(0,10);
}
async function load(){
  const s = await api('stats').catch(()=>null);
  if(!s) return;
  $('#login').style.display='none'; $('#app').style.display='block';
  const st = s.stats;
  $('#stats').innerHTML = ['total','bound','revoked','expired'].map(k=>'<div class="stat"><b>'+st[k]+'</b><span>'+k+'</span></div>').join('');
  const l = await api('list');
  const tb = $('#tbl tbody'); tb.innerHTML='';
  (l.licenses||[]).forEach(x=>{
    const now = Date.now()/1000;
    const stat = x.revoked ? '<span class="pill bad">revoked</span>'
               : (x.expires_at < now ? '<span class="pill bad">expired</span>' : '<span class="pill ok">active</span>');
    const b = x.hwid_hash ? '<code class="muted">'+x.hwid_hash.slice(0,10)+'…</code>' : '<span class="pill">unbound</span>';
    const tr = document.createElement('tr');
    tr.innerHTML = '<td><code class="k">'+x.key+'</code></td><td>'+stat+'</td><td>'+fmt(x.expires_at)+'</td><td>'+b+'</td><td>'+x.seen_count+'</td><td class="muted">'+(x.note||'')+'</td>';
    const td = document.createElement('td');
    td.style.whiteSpace='nowrap';
    td.innerHTML = '<button class="ghost" data-a="'+ (x.revoked?'unrevoke':'revoke') +'">'+(x.revoked?'Restore':'Revoke')+'</button> '
                 + '<button class="ghost" data-a="rebind">Unbind</button> '
                 + '<button class="ghost" data-a="setexpiry">+365d</button> '
                 + '<button class="danger" data-a="delete">Del</button>';
    td.querySelectorAll('button').forEach(b=>b.onclick=async()=>{
      await api(b.dataset.a+'?key='+encodeURIComponent(x.key)+'&days=365');
      toast(b.dataset.a+' ok'); load();
    });
    tr.appendChild(td);
    tb.appendChild(tr);
  });
}
async function issue(){
  const body = {days:+$('#days').value, caps:+$('#caps').value, count:+$('#count').value, note:$('#note').value};
  const r = await api('issue', {method:'POST', body: JSON.stringify(body)});
  if(!r.ok){ toast(r.message||'error'); return; }
  $('#out').innerHTML = '<div class="muted" style="margin-bottom:6px">Issued:</div>' + r.keys.map(k=>'<div><code class="k">'+k+'</code></div>').join('');
  toast('issued'); load();
}
async function showPub(){
  const r = await api('pubkey');
  $('#out').innerHTML = '<div class="muted" style="margin-bottom:6px">SPKI base64 — this is the string the DEX must hold:</div><textarea style="width:100%;height:90px;background:#0e1116;color:#e6e9ef;border:1px solid #232830;border-radius:8px;padding:8px" readonly>'+r.spki_base64+'</textarea>';
  $('#out').querySelector('textarea').select();
}
if(token) load(); else $('#login').style.display='block';
$('#tok').addEventListener('keydown', e=>{ if(e.key==='Enter') login(); });
</script>
</body></html>`
