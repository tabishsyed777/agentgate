function safeText(v){const el=document.createElement('span');el.textContent=v;return el.innerHTML}

async function copyCode(id,btn){try{await navigator.clipboard.writeText(document.getElementById(id).firstChild.textContent.trim());btn.textContent='Copied'}catch{btn.textContent='Select text to copy'}}

    
        const requests = [
          { id:"req_1041", tool:"fs.write", args:'{"path":"/sandbox/notes.txt","content":"Q4 summary"}', risk:"MEDIUM", status:"PENDING", idem:"k-1041" },
          { id:"req_1042", tool:"payment.refund", args:'{"order":"ORD-882","amount":420.00,"token":"[REDACTED]"}', risk:"HIGH", status:"PENDING", idem:"k-1042" },
          { id:"req_1043", tool:"http.post", args:'{"url":"https://hooks.partner.example/notify"}', risk:"MEDIUM", status:"PENDING", idem:"k-1043" },
          { id:"req_1039", tool:"fs.read", args:'{"path":"/sandbox/report.csv"}', risk:"LOW", status:"EXECUTED", idem:"k-1039" }
        ];
        let seq = 3;
        const audit = [
          { seq:1, event:"REQUEST_SUBMITTED", detail:"req_1039 fs.read -> ALLOW (#1)", prev:"00000000", hash:"a91f4c2b" },
          { seq:2, event:"REQUEST_EXECUTED", detail:"req_1039 executed once (1.2ms)", prev:"a91f4c2b", hash:"7d3e810c" },
          { seq:3, event:"REQUEST_SUBMITTED", detail:"req_1042 payment.refund -> REVIEW (redacted)", prev:"7d3e810c", hash:"e42b9a55" }
        ];
        function h32(s){ let h=2166136261; for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619);} return (h>>>0).toString(16).padStart(8,'0'); }
        function appendAudit(ev, det){ document.getElementById('chain-status').textContent='Check again';seq++; const prev=audit[audit.length-1].hash; audit.push({seq,event:ev,detail:det,prev,hash:h32(prev+'|'+seq+'|'+ev+'|'+det)}); renderAudit(); }
        function redact(o){return JSON.parse(JSON.stringify(o,(k,v)=>/token|secret|password|key|auth/i.test(k)?'[REDACTED]':v))}
        function switchTab(n){ document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('active',t.dataset.tab===n)); document.querySelectorAll('.panel').forEach(p=>p.classList.toggle('active',p.id==='panel-'+n)); }
        function loadPreset(k){
          const m = {
            read:{tool:'fs.read',args:'{"path":"/sandbox/summary.md"}'},
            write:{tool:'fs.write',args:'{"path":"/sandbox/notes.txt","content":"hi"}'},
            shell:{tool:'shell.run',args:'{"cmd":"rm -rf /tmp/cache","api_key":"sk-demo-123"}'},
            refund:{tool:'payment.refund',args:'{"order":"ORD-991","amount":350}'}
          }[k];
          document.getElementById('tool-name').value=m.tool;
          document.getElementById('tool-args').value=m.args;
          document.getElementById('idem-key').value='preset-'+k+'-'+seq;
        }
        function policyEval(tool,a){
          if((tool==='payment.refund'&&(!Number.isFinite(a.amount)||a.amount<=0))||(tool.startsWith('fs.')&&(typeof a.path!=='string'||a.path.split('/').includes('..'))))return {d:'DENY',p:'Invalid arguments',r:'HIGH'};if(tool==='fs.read'&&String(a.path||'').startsWith('/sandbox/')) return {d:'ALLOW',p:'#1 fs.read /sandbox/',r:'LOW'};
          if(tool==='shell.run'&&/rm\s+-rf|curl.*\|.*sh/i.test(String(a.cmd||''))) return {d:'DENY',p:'#2 shell.run regex',r:'CRITICAL'};
          if(tool==='fs.write'&&String(a.path||'').startsWith('/sandbox/')) return {d:'REQUIRE_APPROVAL',p:'#3 fs.write /sandbox/',r:'MEDIUM'};
          if(tool==='payment.refund'&&Number(a.amount||0)>=250) return {d:'REQUIRE_APPROVAL',p:'#4 refund >= 250',r:'HIGH'};
          if(tool==='payment.refund'&&Number(a.amount||0)<250) return {d:'ALLOW',p:'#5 refund < 250',r:'LOW'};
          if(tool==='http.post') return {d:'REQUIRE_APPROVAL',p:'#6 http.post external',r:'MEDIUM'};
          return {d:'DENY',p:'* default deny',r:'HIGH'};
        }
        function evaluateCall(){
          const tool=document.getElementById('tool-name').value.trim();
          const idem=document.getElementById('idem-key').value.trim()||('k-'+Date.now());
          const box=document.getElementById('eval-result');
          let parsed; try{parsed=JSON.parse(document.getElementById('tool-args').value||'{}');}catch{box.style.display='block';box.innerHTML='<span class="badge badge-err">Invalid JSON</span>';return;}
          if(!parsed||typeof parsed!=='object'||Array.isArray(parsed)||!tool){box.style.display='block';box.textContent='Enter a tool and a JSON object.';return}const ex=requests.find(r=>r.idem===idem);
          if(ex){box.style.display='block';box.innerHTML=`<div class="kv"><span>Idempotent Replay</span><code>${ex.id} (${ex.status})</code></div>`;return;}
          const res=policyEval(tool,parsed), red=JSON.stringify(redact(parsed)), id='req_'+(1043+requests.length);
          const status=res.d==='ALLOW'?'EXECUTED':res.d==='DENY'?'DENIED':'PENDING';
          requests.unshift({id,tool,args:red,risk:res.r,status,idem});
          appendAudit('REQUEST_SUBMITTED',`${id} ${tool} -> ${res.d}`);
          renderQueue();
          const cls=res.d==='ALLOW'?'badge-ok':res.d==='DENY'?'badge-err':'badge-warn';
          box.style.display='block';
          box.innerHTML=`<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><strong>${id}</strong><span class="badge ${cls}">${res.d}</span></div><div class="kv"><span>Rule</span><code>${res.p}</code></div><div class="kv"><span>Risk</span><code>${res.r}</code></div><div class="kv"><span>Stored Args</span><code>${safeText(red)}</code></div>`;
        }
        function act(id,a){
          const r=requests.find(x=>x.id===id); if(!r) return;
          if(a==='approve'&&r.status==='PENDING'){r.status='APPROVED';appendAudit('REQUEST_APPROVED',`${id} approved by acme-approver`);}
          if(a==='deny'&&r.status==='PENDING'){r.status='DENIED';appendAudit('REQUEST_DENIED',`${id} denied by acme-approver`);}
          if(a==='execute'&&r.status==='APPROVED'){r.status='EXECUTED';appendAudit('REQUEST_EXECUTED',`${id} executed once`);}
          renderQueue();
        }
        function renderQueue(){
          const p=requests.filter(r=>r.status==='PENDING').length;
          document.getElementById('pending-count-tab').textContent=p;
          document.getElementById('queue-badge').textContent=p+' pending';
          document.getElementById('queue-body').innerHTML=requests.map(r=>{
            const cls=r.status==='EXECUTED'||r.status==='APPROVED'?'badge-ok':r.status==='DENIED'?'badge-err':'badge-warn';
            const btn=r.status==='PENDING'?`<button class="btn btn-sm btn-ok" onclick="act('${r.id}','approve')">Approve</button> <button class="btn btn-sm btn-err" onclick="act('${r.id}','deny')">Deny</button>`:r.status==='APPROVED'?`<button class="btn btn-sm btn-primary" onclick="act('${r.id}','execute')">Execute</button>`:'<span style="color:var(--dim);font-size:12px">Final</span>';
            return `<tr><td class="mono">${r.id}</td><td class="mono">${safeText(r.tool)}</td><td class="mono" style="color:var(--muted);max-width:290px;word-break:break-word">${safeText(r.args)}</td><td class="mono">${r.risk}</td><td><span class="badge ${cls}">${r.status}</span></td><td style="white-space:nowrap">${btn}</td></tr>`;
          }).join('');
        }
        function renderAudit(){ document.getElementById('audit-list').innerHTML=[...audit].reverse().map(a=>`<div class="audit-row"><span class="mono" style="color:var(--accent)">#${a.seq}</span><span class="mono" style="font-weight:600">${a.event}</span><span style="color:var(--muted)">${safeText(a.detail)}</span><span class="hash">prev:${a.prev} → ${a.hash}</span></div>`).join(''); }
        function digestRow(r){return h32([r.prev,r.seq,r.event,r.detail].join('|'))}
audit.forEach((r,i)=>{r.prev=i?audit[i-1].hash:'00000000';r.hash=digestRow(r)})
function verifyChain(){const valid=audit.every((r,i)=>r.seq===i+1&&r.prev===(i?audit[i-1].hash:'00000000')&&r.hash===digestRow(r));document.getElementById('chain-status').textContent=valid?'Verified '+audit.length+' links':'Mismatch detected'}
        renderQueue(); renderAudit();
        
  