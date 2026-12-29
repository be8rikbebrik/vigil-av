'use strict';
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const send=s=>window.chrome.webview.postMessage(s);
const svg={
 shield:'M12 2 3.8 5.2v6.2C3.8 17.1 8 20.5 12 22c4-1.5 8.2-4.9 8.2-10.6V5.2Z M8.7 11.6l2.2 2.2 4.7-4.9',
 scan:'M8 3H5a2 2 0 0 0-2 2v3M16 3h3a2 2 0 0 1 2 2v3M8 21H5a2 2 0 0 1-2-2v-3m13 5h3a2 2 0 0 0 2-2v-3M2 12h20',
 history:'M3 11a9 9 0 1 1 2.5 7.3M3 5.5V11h5.5M12 7v5l3 2',
 settings:'M10 2h4l.7 2.3 1.9.8 2.1-1.2 2.7 3-1.2 2 .7 1.8 1.6.6v2.1l-2.1.9-.6 1.7 1 2-2.7 2.7-2.2-1.1-1.8.7-.7 2h-3l-.7-2-1.8-.7-2.2 1.1L3 18l1-2-.6-1.7-2.1-.9v-2.6l2.1-.8.7-1.8-1-2L6 3.6l2.1 1.1L9.4 4Z M15.7 12a3.7 3.7 0 1 1-7.4 0 3.7 3.7 0 0 1 7.4 0',
 activity:'M1 12h5l4-9 4.4 18 3.2-9H23',
 down:'m6 9 6 6 6-6',
 bug:'M6 9a6 6 0 0 1 12 0v6a6 6 0 0 1-12 0ZM6 10h12m-6 0v10M8 4 6 2m10 2 2-2M3 7l3 3m-4 3h4m-3 6 3-3M21 7l-3 3m4 3h-4m3 6-3-3',
 arrow:'M5 19 19 5M6 5h13v13',
 database:'M20 6c0 5-16 5-16 0s16-5 16 0Zm0 0v12c0 5-16 5-16 0V6m0 6c0 5 16 5 16 0',
 inbox:'M3 13 6 4h12l3 9v7H3Zm0 0h5l1 3h6l1-3h5M12 2v9m-3-3 3 3 3-3',
 file:'M5 2h9l5 5v15H5ZM14 2v6h5M9 12h6m-6 4h5',
 folder:'M2 6a2 2 0 0 1 2-2h6l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2Z',
 drive:'M3 13 6 5h12l3 8v6H3ZM3 13h18m-4 3h.1m-4 0h.1',
 bolt:'M14 2 4 14h7l-1 8L20 9h-7Z',
 download:'M12 2v13m-5-5 5 5 5-5M4 16v5h16v-5',
 close:'m5 5 14 14M19 5 5 19',
 warning:'M12 3 2 21h20ZM12 10v4m0 3h.01',
 check:'m4 12 5 5L20 6'
};
const art=k=>'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="'+svg[k]+'"/></svg>';
$$('[data-icon]').forEach(n=>n.innerHTML=art(n.dataset.icon));
const names={file:'Проверка файлов',drivers:'Проверка драйверов',folder:'Проверка папки',quick:'Быстрая проверка',full:'Полная проверка',deep:'Файл в Defender',watch:'Контроль загрузок',update:'Обновление баз'};
const labels={ok:'Завершено',cancel:'Остановлено',warning:'Требует внимания',error:'Ошибка',threat:'Обнаружена угроза'};
const local=r=>['file','folder','watch','drivers'].includes(r.kind);
let st={},engine={},logs=[],filter='all',page='home',job='',started=0,progress=null,watching=false,timer,toastTimer,modal='',pending=0;
function add(parent,tag,text,cls){
 const n=document.createElement(tag); if(text!=null)n.textContent=text; if(cls)n.className=cls;parent.append(n);return n;
}
function icon(p,k){const i=add(p,'i');i.innerHTML=art(k);return i}
function visiblePath(s){return String(s||'').replace(/[\u202A-\u202E\u2066-\u2069\u200e\u200f]/g,'⟨BIDI⟩')}
function stamp(s){return s?new Date(s).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'Нет данных'}
function clock(ms){
 const s=Math.floor(ms/1000);return [Math.floor(s/3600),Math.floor(s/60)%60,s%60].map(n=>(''+n).padStart(2,'0')).join(':')
}
function notify(text){
 const n=$('#toast');n.textContent=text;n.hidden=false;
 if($('#panel').open)$('#panel').append(n);else document.body.append(n);
 clearTimeout(toastTimer);toastTimer=setTimeout(()=>{n.hidden=true},5200)
}
function matrix(value){
 const glyphs=['0e11131519110e','040c040404040e','0e11010204081f','1e01010e01011e','02060a121f0202','1f10101e01011e','0e10101e11110e','1f010204080808','0e11110e11110e','0e11110f01010e'];
 const digits=String(value).padStart(2,'0');
 let circles='';
 [...digits].forEach((d,i)=>glyphs[+d].match(/../g).forEach((bar,y)=>{
  for(let x=0;x<5;x++)if(parseInt(bar,16)&(16>>x))circles+='<circle cx="'+(i*6+x+.5)+'" cy="'+(y+.5)+'" r=".392"/>';
 }));
 $('#active').innerHTML='<svg class="matrix" role="img" aria-label="'+value+'" viewBox="0 0 '+(digits.length*6-1)+' 7">'+circles+'</svg>';
}
function lastDate(){return [st.full,st.quick].filter(Boolean).map(d=>new Date(d)).sort((a,b)=>b-a)[0]}
function refresh(){
 const threat=st.active>0,unknown=st.enabled==null||st.live==null,ok=st.enabled&&st.live;
 const accent=threat?'#ff6464':unknown?'#aaa':ok?'#adff70':'#ffb95d';
 document.documentElement.style.setProperty('--accent',accent);
 $('#headline').innerHTML=threat?'Есть<br>угрозы':unknown?'Статус<br>неизвестен':ok?'Защита<br>активна':'Защита<br>отключена';
 $('#headline').classList.toggle('small',!ok);
 $('#live').textContent=ok?'REALTIME':unknown?'UNKNOWN':'OFFLINE';
 $('#primary span').textContent=job?'Ход проверки':threat?'Открыть угрозы':'Проверить файлы';
 if(st.active!=null)matrix(st.active);else $('#active').textContent='—';
 $('#active').style.color=threat?accent:'';
 const date=lastDate();
 let last='Нет данных';
 if(date){
  const before=new Date();before.setDate(before.getDate()-1);
  const day=date.toDateString()===new Date().toDateString()?'Сегодня':date.toDateString()===before.toDateString()?'Вчера':date.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'});
  last=day+', '+date.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});
 }
 $('#last').textContent=last;
 $('#fresh').textContent=st.stale===false?'Актуальны':st.stale===true?'Устарели':'Нет данных';
 $('#fresh').style.setProperty('--status',st.stale===false?'var(--green)':st.stale===true?'#ffb95d':'#777');
 $('#engines').textContent=engine.error?'Ошибка движка':engine.amsi?'YARA-X  +  AMSI':engine.rules?'YARA-X  /  без AMSI':'Движок Vigil';
}
function slide(){
 const b=$('nav [aria-current]');$('#slider').style.width=b.offsetWidth+'px';$('#slider').style.transform='translateX('+b.offsetLeft+'px)'
}
function go(name){
 if(name===page)return;
 const from=['home','scan','log'].indexOf(page),to=['home','scan','log'].indexOf(name);
 page=name;$$('nav button').forEach(b=>b.dataset.page===name?b.setAttribute('aria-current','page'):b.removeAttribute('aria-current'));
 $$('.page').forEach(s=>s.hidden=s.id!==page);slide();window.scrollTo(0,0);
 const view=$('#'+page);
 if(page==='log')journal();
 if(!still.matches){
  view.getAnimations().forEach(a=>a.cancel());
  view.animate([{transform:'translateX('+(from<to?36:-36)+'px) scale(.98)',opacity:.15,filter:'blur(3px)'},{transform:'none',opacity:1,filter:'none'}],{duration:420,easing:'cubic-bezier(.15,.83,.3,1)'});
 }
}
const panel=$('#panel'),body=$('#body'),buttons=$('#buttons');
function openPanel(title,type='info'){
 modal=type;$('#modalHead').textContent=title;body.replaceChildren();buttons.replaceChildren();
 if(!panel.open)panel.showModal();panel.scrollTop=0;
 if(!still.matches)panel.animate([{opacity:.25,transform:'translateY(25px) scale(.92)'},{opacity:1,transform:'none'}],{duration:300,easing:'cubic-bezier(.2,1.15,.36,1)'});
}
function info(k,v){const n=add(body,'div',null,'info');add(n,'span',k);add(n,'b',v??'Нет данных')}
function note(s){return add(body,'p',s)}
function action(label,fn,secondary=false){const b=add(buttons,'button',label,secondary?'ghost':'white');b.onclick=()=>{panel.close();fn()};return b}
function flag(v){return v==null?'Нет данных':v?'Вкл.':'Выкл.'}
function settings(){
 openPanel('Настройки');
 info('Защита в реальном времени',flag(st.live));info('Анализ поведения',flag(st.behavior));info('Проверка загрузок Windows',flag(st.downloads));info('Защита от изменений',flag(st.tamper));
 info('Контроль загрузок Vigil',watching?'Вкл.':'Выкл.');
 note('Vigil наблюдает за новыми и изменёнными файлами в корне «Загрузок» только до закрытия приложения. Системные параметры меняются в Windows.');
 action(watching?'Остановить контроль':'Следить за загрузками',()=>send('watch'));action('Защита Windows',()=>send('health'),true);
}
function engines(){
 openPanel('Движок Vigil');
 if(engine.error)note(engine.error);
 info('Правила YARA-X',engine.rules);info('Хеши SHA-256',engine.hashes);info('Провайдер AMSI',engine.amsi?'Инициализирован':'Нет данных');
 note('Правила, имена файлов и известные уязвимые драйверы дают предупреждения. Совпадение с вредоносным хешем или обнаружение антивирусом отмечается как угроза.');
 note('Vigil не удаляет файлы. Лимит файла 64 МиБ, вложения ZIP до 16 МиБ. История последних 60 заданий шифруется для текущего пользователя Windows.');
 action('Перейти к сканеру',()=>go('scan'));
}
function threats(){
 openPanel('Активные угрозы');info('Microsoft Defender',st.active);
 for(const name of st.threats||[])note(visiblePath(name));
 note('Здесь показаны активные угрозы по данным Defender. Результаты локальных правил Vigil доступны в журнале.');
 action('Журнал Windows',()=>send('quarantine'));action('Журнал Vigil',()=>go('log'),true);
}
function launch(kind){
 if(job){running();return}
 if(kind==='file'||kind==='folder'){send(kind);return}
 if(kind==='drivers'){openPanel(names.drivers);note('Vigil проверит файлы .sys в системной папке драйверов Windows. Совпадения с уязвимыми версиями попадут в предупреждения.');action('Запустить',()=>send(kind));action('Отмена',()=>{},true);return}
 openPanel(names[kind]);note(kind==='full'?'Проверка дисков может занять несколько часов.':kind==='deep'?'Выберите один файл для проверки в Microsoft Defender.':'Defender проверит основные области риска.');
 note('Windows может автоматически изолировать или удалить обнаруженные угрозы согласно вашим системным настройкам.');
 action(kind==='deep'?'Выбрать файл':'Запустить',()=>send(kind));action('Отмена',()=>{},true);
}
function running(){
 if(!job)return;
 openPanel(names[job],'run');
 add(body,'div',clock(Date.now()-started)).id='elapsed';add(body,'div',null,'busybar');
 note('Подготовка…').id='current';note('').id='filename';
 action('В фоне',()=>{});
 if(!['update','deep'].includes(job))action('Остановить',()=>{
  if(['quick','full'].includes(job)){
   openPanel('Остановить проверку?'); note('Запрос остановки относится к активным быстрым и полным проверкам Defender в системе.');
   action('Остановить',()=>send('cancel'));action('Назад',running,true)
  }else send('cancel')
 },true);
 updateRun();
}
function updateRun(){
 if(!job||!$('#elapsed'))return;
 $('#elapsed').textContent=clock(Date.now()-started);
 $('#current').textContent=progress?'Проверено '+progress.count+'   ·   Пропущено '+progress.skip:job==='update'?'Поиск обновлений…':job==='file'||job==='folder'||job==='drivers'?'Подготовка движка…':'Microsoft Defender выполняет проверку…';
 $('#filename').textContent=progress?visiblePath(progress.path):'';
}
function result(r){
 openPanel(labels[r.state]||'Отчёт');
 note(names[r.kind]+' · '+stamp(r.time)+' · '+clock(r.elapsed));
 note(visiblePath(r.target));
 if(local(r)){
  info('Проверено, включая вложения',r.scanned);info('Внутри ZIP',r.members);
  info('Угрозы / предупреждения',r.threats+' / '+r.warnings);info('Пропуски / пустые файлы',r.skipped+' / '+r.empty);
  if(r.hash)note('SHA-256 · '+r.hash);
  if(r.state==='ok')note('В проверенном содержимом совпадений не найдено.');
  if(r.threats||r.warnings)note('Не открывайте подозрительный объект до выяснения причин. Vigil не менял файлы.');
 }
 if(r.note)note(r.note);
 for(const f of r.details||[]){
  const p=note(visiblePath(f.path)+' — '+f.reason);
  p.style.color=f.level==='threat'?'#ff8383':f.level==='skip'?'#bcbcbc':'#ffce87';
 }
 if(r.threats+r.skipped+r.warnings>100)note('Показано до 100 записей.');
 if(!local(r)||r.state!=='ok')action('Защита Windows',()=>send('health'));
 action('К журналу',()=>go('log'),buttons.children.length>0);
}
function journal(){
 const list=$('#entries');list.replaceChildren();$('#export').disabled=!logs.length;
 const items=logs.filter(r=>filter==='all'||(filter==='watch'?r.kind==='watch':['error','threat','warning'].includes(r.state)));
 if(!items.length){const box=add(list,'div',null,'empty');icon(box,'history');add(box,'p',filter==='all'?'Проверок Vigil пока нет':'Нет записей по этому фильтру');const btn=add(box,'button','Открыть сканер','ghost');btn.onclick=()=>go('scan')}
 for(const r of items){
  const row=add(list,'button',null,'row');
  icon(row,r.state==='ok'?'check':r.state==='cancel'?'close':'warning').style.color=r.state==='ok'?'var(--green)':r.state==='threat'?'#ff7777':'#ffc566';
  const span=add(row,'span',names[r.kind]);add(span,'small',labels[r.state]+' · '+visiblePath(r.target));add(row,'time',stamp(r.time));icon(row,'arrow');row.onclick=()=>result(r)
 }
}
$('#close').onclick=()=>panel.close();panel.onclose=()=>{if(!panel.open)modal=''};
$('#options').onclick=settings;$('#engines').onclick=engines;$('#threats').onclick=threats;
$('#lastScan').onclick=()=>{openPanel('Проверки Defender');info('Быстрая',stamp(st.quick));info('Полная',stamp(st.full));action('Журнал Vigil',()=>go('log'));action('Журнал Windows',()=>send('quarantine'),true)};
$('#definitions').onclick=()=>{openPanel('Базы Defender');info('Версия',st.version);info('Обновлено',stamp(st.updated));info('Движок',st.engine);note('Обновление относится к Microsoft Defender. Хеши и правила Vigil поставляются с приложением.');action('Проверить обновления',()=>job?running():send('update'))};
$('#primary').onclick=()=>job?running():st.active>0?threats():launch('file');
$('#watchLine').onclick=()=>send('watch');
$('#export').onclick=()=>{openPanel('Экспорт журнала');note('Файл JSON сохранится без шифрования. Он может содержать имена и пути к вашим файлам.');action('Выбрать место',()=>send('export'))};
$$('[data-page]').forEach(n=>n.onclick=()=>go(n.dataset.page));
$$('[data-run]').forEach(n=>n.onclick=()=>launch(n.dataset.run));
$$('[data-filter]').forEach(n=>n.onclick=()=>{filter=n.dataset.filter;$$('[data-filter]').forEach(i=>i.setAttribute('aria-pressed',String(i===n)));journal()});
window.ondragover=e=>{e.preventDefault();if(!job&&!panel.open)$('#dropLayer').hidden=false};
window.ondragleave=e=>{if(!e.relatedTarget)$('#dropLayer').hidden=true};
window.ondrop=e=>{e.preventDefault();$('#dropLayer').hidden=true;if(!job&&!panel.open)window.chrome.webview.postMessageWithAdditionalObjects('drop',[...e.dataTransfer.files])};
window.chrome.webview.addEventListener('message',({data:{type,data}})=>{
 switch(type){
  case 'status':st=data;refresh();break;
  case 'engine':engine=data;refresh();break;
  case 'history':logs=data;if(page==='log')journal();break;
  case 'watch':watching=data;$('#watch').setAttribute('aria-checked',String(data));notify(data?'Контроль загрузок включён до выхода':'Контроль загрузок выключен');break;
  case 'start':job=data;started=Date.now();progress=null;refresh();running();timer=setInterval(updateRun,500);break;
  case 'progress':progress=data;updateRun();break;
  case 'result':clearInterval(timer);job='';refresh();result(data);break;
  case 'watched':notify('Загрузки · '+labels[data.state]+'. Подробности в журнале.');break;
  case 'notice':notify(data);break;
 }
});
new ResizeObserver(slide).observe($('nav'));slide();
setInterval(()=>{if(!document.hidden)send('refresh')},45000);
window.addEventListener('focus',()=>send('refresh'));
send('ready');
startField();
