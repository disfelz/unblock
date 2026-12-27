const {JSDOM}=require('jsdom'),fs=require('fs'),assert=require('node:assert/strict');
const path=require('path');
(async()=>{
const dist=path.resolve(process.argv[2]);const bundle=fs.readdirSync(path.join(dist,'assets')).find(v=>v.endsWith('.js'));
const {window:w}=new JSDOM('<div id="root"></div>',{runScripts:'outside-only',pretendToBeVisual:true,url:'http://localhost/'});
const init=['example.org','medal.tv','api.medal.tv','cdn.medal.tv'];
let requests=[],reject=false;
const router={ID:'router-1', Host:'192.168.10.1', Username:'root', Port:22, Fingerprint:'test', Name:'Тест', Preset:'blocked-only', Remembered:false,Pilot:'',Upstream:'', Checked:'2026-01-01T10:00:00Z'}
let updates=0,mode=false,switched=0,diagnostic=0,removed=0
const library={Active:router.ID,Routers:[router],Servers:[{Name:'Fixture',ID:'a',Protocol:'trojan',Host:'test.example',Port:443}],Selected:'a',Warning:''}

w.go={app:{App:{Library:async()=>structuredClone(library),
UpdateStatus:async()=>({current:'0.1.0-rc.2',auto:mode,preview:false,version:'',trusted:false,progress:-1,message:'Автономно'}),
ConfigureUpdates:async(auto)=>{mode=auto},CheckUpdates:async(v)=>{assert.equal(v,'');updates++},
SwitchServer:async(c,id,confirmed)=>{assert.equal(id,'a');assert.ok(confirmed);switched++;return {service_running:true,dns_ok:true,tunnel_https_ok:true}},
Diagnose:async(c,name)=>{diagnostic++;return {Domain:name,Health:{service_running:true,dns_ok:true,direct_https_ok:true,tunnel_https_ok:true,probe_notices:['HTTPS через туннель (curl 60)']}}},
DeleteProfile:async()=>{removed++;library.Servers=[];library.Selected=''},
Discover:async()=>[{ip:'192.0.2.1',ssh_open:true}],DetectLocalClientIP:async()=>'192.0.2.2',GetDomains:async()=>['new.example'],InspectRouter:async()=>({passport:{is_root:true,model:'TEST',os_type:'MiWiFi',permanent_installed:true},compat:{supported:true,driver_name:'MiWiFi',summary:'Fixture',checks:[]}}),LoadInstalledDomains:async()=>init,DefaultDomainPreset:async()=>['example.org','youtube.com'],UpdateRouterDomains:async(req)=>{requests.push(req);if(reject)throw Error('Список на роутере изменился');return {domain_count:req.domains.length,static_cidr_count:1,hot_reload:true,verify:{service_running:true,dns_ok:true,tunnel_https_ok:null,direct_https_ok:true}}}}}};
w.confirm=()=>true;w.eval(fs.readFileSync(path.join(dist,'assets',bundle),'utf8'));
const wait=()=>new Promise(r=>setTimeout(r,45));
const button=name=>[...w.document.querySelectorAll('button')].find(x=>x.textContent.trim()===name);
const edit=()=>[...w.document.querySelectorAll('textarea')].find(x=>x.closest('label')?.textContent.includes('Домены на роутере'));
const password=()=>w.document.querySelector('input[type=password]');
const fill=async(el,text)=>{Object.getOwnPropertyDescriptor(el.tagName==='TEXTAREA'?w.HTMLTextAreaElement.prototype:w.HTMLInputElement.prototype,'value').set.call(el,text);el.dispatchEvent(new w.Event('input',{bubbles:true}));await wait()};
const click=async(el)=>{assert(el&&!el.disabled);el.click();await wait()};
await wait();await wait()
assert.equal(switched+diagnostic+updates+requests.length,0)
assert.ok(w.document.body.textContent.includes('Не проверено'))
await click(button('Проверить обновления'));assert.equal(updates,1)
await click([...w.document.querySelectorAll('input[type=checkbox]')].find(x=>x.parentElement.textContent.includes('Автоматически обновлять')))
assert.equal(mode,true)
await fill(password(),'fixture');await click(button('Проверить'))
await click(button('Проверить службу, DNS и HTTPS'));assert.equal(diagnostic,1)
assert.ok(w.document.body.textContent.includes('Работает'));assert.ok(w.document.body.textContent.includes('(curl 60)'))
w.confirm=()=>false
await click(button('Применить «Fixture» на роутере'));assert.equal(switched,0)
w.confirm=()=>true
await click(button('Применить «Fixture» на роутере'));assert.equal(switched,1)

assert(w.document.body.textContent.includes('TEST · MiWiFi'));await fill(password(),'fixture');await click(button('Прочитать с роутера'));
const apply=()=>button('Применить изменения к роутеру');assert(apply().disabled);await click(button('Дополнить пресетом'));assert.equal(edit().value,init.concat('youtube.com').join('\n'));await click(button('Дополнить списком с ПК'));assert.equal(edit().value,init.concat('youtube.com','new.example').join('\n'));assert(!apply().disabled);
await fill(edit(),'example.org\nnot-valid');assert(apply().disabled);
await fill(edit(),'example.org\nnew.example');assert(apply().disabled);
await click([...w.document.querySelectorAll('input[type=checkbox]')].find(x=>x.parentElement.textContent.includes('Подтверждаю удаление')));assert(!apply().disabled);
await fill(edit(),'example.org\nnew.example\nyoutube.com');assert(apply().disabled);
await fill(edit(),init.concat('youtube.com').join('\n'));await click(apply());
assert(w.document.body.textContent.includes('Проверка после обновления'));assert(w.document.body.textContent.includes('Не измерено'));assert.equal(JSON.stringify(requests[0].expected_domains),JSON.stringify(init));assert.equal(JSON.stringify(requests[0].domains),JSON.stringify(init.concat('youtube.com')));assert(apply().disabled);
await fill(password(),'fixture');await fill(edit(),init.concat('youtube.com','new.example').join('\n'));reject=true;await click(apply());assert(apply().disabled);assert(w.document.body.textContent.includes('Перед применением прочитайте актуальный список'));assert.equal(edit().value,init.concat('youtube.com','new.example').join('\n'));assert.equal(requests.length,2);
await click(button('Серверы'))
w.confirm=()=>false
await click(button('Удалить'));assert.equal(removed,0)
w.confirm=()=>true
await click(button('Удалить'));assert.equal(removed,1)
w.close();console.log('PASS: built React UI with mock Wails (jsdom) — merge, diff, invalid entries, deletion confirmation, request baseline, health display, stale refusal');
})().catch(err=>{console.error(err);process.exit(1)});
