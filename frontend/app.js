let csrf="";
const $=s=>document.querySelector(s);
function say(text,error=false){$("#message").textContent=text;$("#message").style.color=error?"#ffb5bc":"#70d8e8"}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function api(path,opts={}){const h=new Headers(opts.headers||{});if(opts.body)h.set("Content-Type","application/json");if(["POST","PATCH","PUT","DELETE"].includes(opts.method||"GET"))h.set("X-CSRF-Token",csrf);const r=await fetch(path,{...opts,headers:h,credentials:"same-origin"});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.detail||"Request failed");return d}
async function initCsrf(){csrf=(await api("/api/csrf")).csrf_token}
function money(minor,currency){return new Intl.NumberFormat(undefined,{style:"currency",currency}).format(minor/100)}
async function dashboard(){const me=await api("/api/me");$("#state").textContent="Signed in: "+me.user.email;$("#register").classList.add("hidden");$("#login").classList.add("hidden");$("#logout").classList.remove("hidden");await loadCases();await loadOrders()}
async function loadCases(){const d=await api("/api/cases");$("#cases").innerHTML=d.cases.map(c=>'<article class="card"><b>#'+c.id+' · '+esc(c.title)+'</b><p>'+esc(c.category)+' · '+esc(c.status)+' · '+esc(c.currency)+'</p><p>'+esc(c.description)+'</p></article>').join("")||'<p class="muted">No cases yet.</p>'}
async function loadProducts(){const d=await api("/api/products");$("#products").innerHTML=d.products.map(p=>'<article class="card"><b>'+esc(p.name)+'</b><p>'+esc(p.description)+'</p><p class="price">'+money(p.price_minor,p.currency)+'</p><button class="button secondary" data-buy="'+p.id+'">Request order</button></article>').join("")||'<p class="muted">Catalogue is being prepared.</p>';document.querySelectorAll("[data-buy]").forEach(b=>b.addEventListener("click",()=>order(Number(b.dataset.buy))))}
async function order(id){try{const d=await api("/api/orders",{method:"POST",body:JSON.stringify({product_id:id,quantity:1})});say(d.notice);await loadOrders()}catch(e){say(e.message,true)}}
async function loadOrders(){const d=await api("/api/orders");$("#orders").innerHTML=d.orders.map(o=>'<article class="card">Order #'+o.id+' · '+o.quantity+' item(s) · '+money(o.total_minor,o.currency)+' · payment not collected</article>').join("")}
async function auth(form,path){const data=Object.fromEntries(new FormData(form));try{await api(path,{method:"POST",body:JSON.stringify(data)});say("Account session ready.");await dashboard()}catch(e){say(e.message,true)}}
$("#register").addEventListener("submit",e=>{e.preventDefault();auth(e.currentTarget,"/api/auth/register")});
$("#login").addEventListener("submit",e=>{e.preventDefault();auth(e.currentTarget,"/api/auth/login")});
$("#logout").addEventListener("click",async()=>{try{await api("/api/auth/logout",{method:"POST"});location.reload()}catch(e){say(e.message,true)}});
$("#case-form").addEventListener("submit",async e=>{e.preventDefault();const v=Object.fromEntries(new FormData(e.currentTarget));v.amount_minor=v.amount_minor===""?null:Number(v.amount_minor);try{await api("/api/cases",{method:"POST",body:JSON.stringify(v)});e.currentTarget.reset();say("Case saved. Contact your bank using its official channel.");await loadCases()}catch(err){say(err.message,true)}});
function savings(){const t=Math.max(1,Number($("#target").value)||1),s=Math.max(0,Number($("#saved").value)||0),p=Math.min(100,Math.round(s/t*100));$("#progress").value=p;$("#percent").textContent=p+"% complete"}
$("#target").addEventListener("input",savings);$("#saved").addEventListener("input",savings);
(async()=>{try{await initCsrf();await loadProducts();await dashboard()}catch{say("Sign in to manage private recovery cases.")}savings();if("serviceWorker"in navigator)navigator.serviceWorker.register("/sw.js").catch(()=>{})})();
