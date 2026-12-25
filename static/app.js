const $=id=>document.getElementById(id);
document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tab,.panel').forEach(x=>x.classList.remove('active'));b.classList.add('active');$(b.dataset.panel).classList.add('active')});
async function post(url,data){let r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}),j=await r.json();if(!r.ok||!j.ok)throw Error(j.error||'Request failed');return j}
function show(id,s){$(id).textContent=s}function fail(id,e){show(id,'ERROR: '+e.message)}
function toggleKey(){$('keyWrap').classList.toggle('hidden',$('cipherMode').value==='caesar')}
async function decodeInput(){try{show('decodeOutput',(await post('/api/decode',{mode:$('decodeMode').value,input:$('decodeInput').value})).result)}catch(e){fail('decodeOutput',e)}}
async function runCipher(){try{let j=await post('/api/classical',{mode:$('cipherMode').value,input:$('cipherInput').value,key:$('cipherKey').value});show('cipherOutput',Array.isArray(j.result)?j.result.map(x=>`SHIFT ${x.shift}: ${x.text}`).join('\n'):j.result)}catch(e){fail('cipherOutput',e)}}
async function aesAction(a){try{show('aesOutput',(await post('/api/aes/'+a,{input:$('aesInput').value,password:$('aesPassword').value})).result)}catch(e){fail('aesOutput',e)}}
async function analyze(){try{let j=await post('/api/analyze',{input:$('analyzeInput').value});show('analyzeOutput',`LENGTH: ${j.length}\nSHA-256: ${j.sha256}\n\nFORMAT HINTS:\n- ${j.hints.join('\n- ')}\n\nCHARACTER FREQUENCY:\n${j.frequency.join('\n')}`)}catch(e){fail('analyzeOutput',e)}}
async function hashText(){try{let j=await post('/api/hash',{input:$('analyzeInput').value});show('analyzeOutput',Object.entries(j.hashes).map(([k,v])=>k.toUpperCase()+': '+v).join('\n\n'))}catch(e){fail('analyzeOutput',e)}}
