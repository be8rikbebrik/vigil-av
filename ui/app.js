'use strict';
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const send=s=>window.chrome.webview.postMessage(s);
const svg={
 lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
 info:'M12 8v.1M12 11v5M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0Z',
 cube:'M12 2 3 7v10l9 5 9-5V7ZM3 7l9 5 9-5M12 12v10',
 layers:'M12 2 2 7l10 5 10-5ZM2 12l10 5 10-5M2 17l10 5 10-5',
 power:'M12 2v10M6.5 5.2a9 9 0 1 0 11 0',
 cycle:'M3 9a9 9 0 0 1 16-3l1 2M20 3v5h-5M21 15a9 9 0 0 1-16 3l-1-2M4 21v-5h5',
 plus:'M12 4v16M4 12h16',
 search:'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0ZM16 16l5 5',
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
const names={file:'Проверка файлов',drivers:'Проверка драйверов',folder:'Проверка папки',quick:'Быстрая проверка',full:'Проверка дисков',watch:'Контроль загрузок',sandbox:'Песочница'};
const labels={ok:'Совпадений нет',cancel:'Остановлено',partial:'Неполная проверка',signal:'Сигнал модели',warning:'Есть предупреждения',error:'Ошибка',threat:'Совпадение по хешу'};
let engine={},logs=[],filter='all',page='home',job='',started=0,progress=null,watching=false,timer,toastTimer,modal='';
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
function matrix(value,node=$('#active')){
 if(node.dataset.count===String(value)&&node.firstElementChild)return;
 node.dataset.count=String(value);
 const glyphs=['0e11131519110e','040c040404040e','0e11010204081f','1e01010e01011e','02060a121f0202','1f10101e01011e','0e10101e11110e','1f010204080808','0e11110e11110e','0e11110f01010e'];
 const digits=String(value).padStart(2,'0');
 let circles='';
 [...digits].forEach((d,i)=>glyphs[+d].match(/../g).forEach((bar,y)=>{
  for(let x=0;x<5;x++)if(parseInt(bar,16)&(16>>x))circles+='<circle cx="'+(i*6+x+.5)+'" cy="'+(y+.5)+'" r=".392"/>';
 }));
 node.innerHTML='<svg class="matrix" role="img" aria-label="'+value+'" viewBox="0 0 '+(digits.length*6-1)+' 7">'+circles+'</svg>';
 if(!still.matches)node.firstElementChild.animate([{transform:'translateY(7px) scaleY(.88)',filter:'blur(2px)'},{transform:'none',filter:'none'}],{duration:420,easing:'cubic-bezier(.16,.88,.25,1.15)'});
}
function refresh(){
 const r=logs[0], failed=!!engine.error, ready=!!engine.rules;
 const attention=r&&(r.threats||r.warnings||r.signals||r.skipped||r.state==='error');
 const event=unreadAlert();
 $('#alertText').hidden=!event;
 if(event)$('#alertText').textContent=(event.level==='threat'?'Совпадение в папке':'Событие агента')+' · Открыть журнал';
 const accent=failed||r?.threats||event?.level==='threat'?'#ff6464':attention||event?'#ffbd73':ready?'#adff70':'#888';
 document.documentElement.style.setProperty('--accent',accent);
 let title=failed?'Ошибка<br>движка':!ready?'Запуск<br>сканера':job?'Идёт<br>проверка':
    r?.threats?'Есть<br>совпадения':r?.warnings?'Есть<br>находки':r?.skipped?'Есть<br>пропуски':
    r?.state==='error'?'Ошибка<br>проверки':r?.signals?'Сигнал<br>модели':'Сканер<br>готов';
 if($('#headline').innerHTML!==title) $('#headline').innerHTML=title;
 $('#headline').classList.toggle('small',title.includes('совпадения')||title.includes('пропуски')||title.includes('проверк'));
 $('#live').textContent=failed?'ERROR':job?'SCANNING':watching?'WATCH':'LOCAL';
 $('#primary span').textContent=job?'Ход проверки':failed?'Проверить движок':attention?'Открыть отчёт':'Проверить файлы';
 $('#primary').disabled=!ready&&!failed;
 if(ready)matrix(engine.hashes);else $('#active').textContent='—';
 $('#last').textContent=r?stamp(r.time):'Проверок нет';
 $('#fresh').textContent=guardTitle(true);
 $('#fresh').style.setProperty('--status',guardState?.frozen?'#ffbf6a':watching?'var(--green)':'#777');
 $('#engines').textContent=failed?'Ошибка движка':'VIGIL PE  /  YARA-X  /  SHA-256';
}
function slide(){
 const b=$('nav [aria-current]');$('#slider').style.width=b.offsetWidth+'px';$('#slider').style.transform='translateX('+b.offsetLeft+'px)'
}
function go(name){
 if(name===page)return;
 const from=['home','scan','guard','vault','log'].indexOf(page),to=['home','scan','guard','vault','log'].indexOf(name);
 page=name;$$('nav button').forEach(b=>b.dataset.page===name?b.setAttribute('aria-current','page'):b.removeAttribute('aria-current'));
 $$('.page').forEach(s=>s.hidden=s.id!==page);slide();window.scrollTo(0,0);
 const view=$('#'+page);
 if(page==='guard'){renderGuard();send('guard-status')}
 if(page==='vault'){renderShelf();send('vault-list')}
 if(page==='log')journal();
 if(!still.matches){
  view.getAnimations().forEach(a=>a.cancel());
  view.animate([{transform:'translateX('+(from<to?36:-36)+'px) scale(.98)',opacity:.15,filter:'blur(3px)'},{transform:'none',opacity:1,filter:'none'}],{duration:420,easing:'cubic-bezier(.15,.83,.3,1)'});
 }
}
const panel=$('#panel'),body=$('#body'),buttons=$('#buttons');
function openPanel(title,type='info'){
 modal=type;panel.dataset.mode=type;$('#modalHead').textContent=title;body.replaceChildren();buttons.replaceChildren();
 if(!panel.open)panel.showModal();panel.scrollTop=0;
 if(!still.matches)panel.animate([{opacity:.25,transform:'translateY(25px) scale(.92)'},{opacity:1,transform:'none'}],{duration:300,easing:'cubic-bezier(.2,1.15,.36,1)'});
}
function info(k,v){const n=add(body,'div',null,'info');add(n,'span',k);add(n,'b',v??'Нет данных')}
function note(s){return add(body,'p',s)}
function action(label,fn,secondary=false){const b=add(buttons,'button',label,secondary?'ghost':'white');b.onclick=()=>{panel.close();fn()};return b}
function settings(){
 openPanel('Настройки Vigil');
 info('Фоновая защита',guardTitle());
 info('База',engine.revision?'VDB '+engine.revision:'Не загружена');
 info('Журнал','60 проверок · DPAPI');
 info('Движение',still.matches?'Уменьшено':'Системный режим');
 note('Проверки выполняются на этом компьютере. Для обновления базы Vigil загружает общий подписанный пакет с GitHub. Имена, хеши и содержимое проверенных файлов не отправляются.');
 action('Настроить защиту',()=>go('guard'));action('База и правила',engines,true);
}
function engines(){
 openPanel('База Vigil','database');
 if(engine.error)note(engine.error);
 else {
  info('Подписанная версия',String(engine.revision));
  info('Известные SHA-256',engine.hashes.toLocaleString('ru-RU'));
  info('EMBER2024 / ESET',engine.ember+' / '+engine.eset);
  info('Вредоносные драйверы',engine.known);
  info('Уязвимые драйверы',engine.vulnerable);
  info('Ваш список SHA-256',engine.custom);
  info('Правила YARA-X',engine.rules);
  info('Модель Vigil PE',engine.trees+' деревьев');
  note('Сигнал модели, срабатывание правила или уязвимая версия драйвера требуют проверки. Точные совпадения SHA-256 показаны отдельно.');
 }
 note('Обновление загружает подписанный пакет из репозитория Vigil на GitHub.');
 action('Проверить обновления',()=>send('update'));action('Перечитать',()=>send('reload'),true);
}
function launch(kind){
 if(job){running();return}
 if(engine.error){engines();return}
 if(kind==='file'||kind==='folder'){send(kind);return}
 if(kind==='sandbox'){
  openPanel('Проверка в изоляции');
  note('Vigil передаст содержимое одного файла до 64 МиБ в отдельный процесс Windows AppContainer без сетевых разрешений. Сам файл не запускается.');
  note('Используются подписанная база Vigil, модель и встроенные правила. При недоступной изоляции проверка прервётся.');
  action('Выбрать файл',()=>send(kind));action('Отмена',()=>{},true);return;
 }
 openPanel(names[kind]);
 note(({drivers:'Проверим файлы .sys в системной папке драйверов. Совпадения с уязвимыми версиями попадут в предупреждения.',
  quick:'Проверим файлы в папке «Загрузки» и в папках автозагрузки пользователя и системы, включая вложенные каталоги.',
  full:'Vigil прочитает доступные файлы на всех подключённых стационарных дисках. Это может занять несколько часов. Проверку можно остановить.'})[kind]);
 note('Анализ выполняется локально. Для файлов больше 64 МиБ сверяем только SHA-256.');
 action('Запустить',()=>send(kind));action('Отмена',()=>{},true);
}
function running(){
 if(!job)return;
 openPanel(names[job],'run');
 add(body,'div',clock(Date.now()-started)).id='elapsed';add(body,'div',null,'busybar');
 note('Подготовка…').id='current';note('').id='filename';
 action('В фоне',()=>{});
 action('Остановить',()=>send('cancel'),true);
 updateRun();
}
function updateRun(){
 if(!job||!$('#elapsed'))return;
 $('#elapsed').textContent=clock(Date.now()-started);
 $('#current').textContent=progress?'Проверено '+progress.count+'   ·   Пропущено '+progress.skip:'Подготовка движка…';
 $('#filename').textContent=progress?visiblePath(progress.path):'';
}
function result(r){
 openPanel(labels[r.state]||'Отчёт');
 note(names[r.kind]+' · '+stamp(r.time)+' · '+clock(r.elapsed));
 note(visiblePath(r.target));
 const priority={threat:0,warning:1,signal:2,skip:3};
 const items=[...r.details].sort((a,b)=>priority[a.level]-priority[b.level]);
 function finding(f){
  const level={threat:'Совпадение',warning:'Предупреждение',signal:'Сигнал модели',skip:'Пропуск'}[f.level];
  const p=note((f.path===r.target?'':visiblePath(f.path)+' · ')+f.reason);
  p.className='reason '+f.level;
  p.setAttribute('aria-label',level+' · '+p.textContent);
  if(f.digest&&f.digest!==r.hash)note('SHA-256 · '+f.digest).className='digest';
 }
 if(items.length)finding(items[0]);
 if(r.warnings&&!r.threats)note('Предупреждение само по себе не подтверждает заражение.');
 if(r.threats)note('Проверьте источник совпадения. Vigil не менял файлы.');
 if(r.note)note(r.note);
 info('Проверено, включая вложения',r.scanned);
 if(r.members)info('Внутри ZIP',r.members);
 info('Совпадения / предупреждения',r.threats+' / '+r.warnings);
 info('Пропуски / пустые файлы',r.skipped+' / '+r.empty);
 if(r.hashOnly)info('Из пропусков сверено по хешу',r.hashOnly);
 if(r.revision)info('Версия базы',r.revision);
 if(r.peCount)info('Программы / сигналы модели',r.peCount+' / '+(r.signals||0));
 if(r.score!=null){
  info('Балл модели / порог',r.score.toFixed(5)+' / '+r.threshold.toFixed(5));
  note('Балл отражает сходство структуры файла с обучающими примерами. Это не вероятность заражения.');
 }
 if(r.publisher){
  const p=r.publisher;
  info('Подпись',({valid:'Подтверждена',modified:'Файл изменён',unsigned:'Нет встроенной подписи',unknown:'Не определена',unverified:'Не подтверждена'})[p.status]);
  if(p.name)info('Издатель',visiblePath(p.name));
  if(p.issuer)info('Удостоверяющий центр',visiblePath(p.issuer));
  if(p.historyAvailable)info('Встречено / с предупреждением',p.files+' / '+p.alerts);
  note('Встроенная подпись проверена локально без онлайн-проверки отзыва. История по сертификату хранит до 64 разных файлов этого профиля.');
 }
 if(r.hash)note('SHA-256 · '+r.hash).className='digest';
 if(r.state==='ok')note('В проверенном содержимом совпадений не найдено.');
 items.slice(1).forEach(finding);
 if(r.threats+r.skipped+r.warnings+(r.signals||0)>100)note('Показано до 100 записей.');
 const index=logs.findIndex(item=>item.time===r.time&&item.hash===r.hash);
 if(index>=0&&r.hash&&['file','sandbox'].includes(r.kind)&&!r.hashOnly&&r.scanned>0&&!['error','cancel'].includes(r.state)){
  action('В карантин',()=>send('quarantine/'+index+'/'+r.hash),true);
 }
 action('К журналу',()=>go('log'),buttons.children.length>0);
}
function journal(){
 const list=$('#entries');list.replaceChildren();$('#export').disabled=!logs.length;
 if(filter==='watch'){renderEvents(list);return}
 const items=logs.filter(r=>filter==='all'||(filter==='watch'?r.kind==='watch':['error','threat','warning','partial','signal'].includes(r.state)));
 if(!items.length){const box=add(list,'div',null,'empty');icon(box,'history');add(box,'p',filter==='all'?'Проверок Vigil пока нет':'Нет записей по этому фильтру');const btn=add(box,'button','Открыть сканер','ghost');btn.onclick=()=>go('scan')}
 for(const r of items){
  const row=add(list,'button',null,'row');
  icon(row,r.state==='ok'?'check':r.state==='cancel'?'close':'warning').style.color=r.state==='ok'?'var(--green)':r.state==='threat'?'#ff7777':'#ffc566';
  const span=add(row,'span',names[r.kind]);add(span,'small',labels[r.state]+' · '+visiblePath(r.target));add(row,'time',stamp(r.time));icon(row,'arrow');row.onclick=()=>result(r)
 }
}
$('#close').onclick=()=>panel.close();panel.onclose=()=>{if(!panel.open)modal=''};
$('#options').onclick=settings;$('#engines').onclick=engines;
$('#hashes').onclick=engines;
$('#lastScan').onclick=()=>logs[0]?result(logs[0]):go('scan');
$('#downloads').onclick=()=>go('guard');
$('#primary').onclick=()=>{
 const r=logs[0];
 if(job)running();
 else if(engine.error)engines();
 else if(r&&(r.threats||r.warnings||r.signals||r.skipped||r.state==='error'))result(r);
 else launch('file');
};
initPanes();
$('#export').onclick=()=>{openPanel('Экспорт журнала');note('Файл JSON сохранится без шифрования. Он может содержать имена и пути к вашим файлам.');action('Выбрать место',()=>send('export'))};
$$('[data-page]').forEach(n=>n.onclick=()=>go(n.dataset.page));
$$('[data-run]').forEach(n=>n.onclick=()=>launch(n.dataset.run));
$$('[data-filter]').forEach(n=>n.onclick=()=>{filter=n.dataset.filter;$$('[data-filter]').forEach(i=>i.setAttribute('aria-pressed',String(i===n)));journal()});
window.ondragover=e=>{e.preventDefault();if(!job&&!panel.open)$('#dropLayer').hidden=false};
window.ondragleave=e=>{if(!e.relatedTarget)$('#dropLayer').hidden=true};
window.ondrop=e=>{e.preventDefault();$('#dropLayer').hidden=true;if(!job&&!panel.open)window.chrome.webview.postMessageWithAdditionalObjects('drop',[...e.dataTransfer.files])};
window.chrome.webview.addEventListener('message',({data:{type,data}})=>{
 switch(type){
  case 'engine':if(engine.rules||engine.error)notify(data.error?'Ошибка чтения баз':'Базы перечитаны');engine=data;refresh();break;
  case 'history':logs=data;refresh();if(page==='log')journal();break;
  case 'guard':receiveGuard(data);break;
  case 'recovering':openPanel('Восстановление','recover');note('Подготовка…').id='recoverText';add(body,'div',null,'busybar');action('Остановить',()=>send('cancel'),true);break;
  case 'recoverCount':if($('#recoverText'))$('#recoverText').textContent='Обработано '+data.count+' из '+data.total;break;
  case 'recovered':openPanel(data.error?'Ошибка восстановления':data.cancelled?'Восстановление остановлено':'Восстановление завершено');
   if(data.error)note(visiblePath(data.error));else{
    info('Восстановлено',data.restored+' / '+data.total);info('Ошибки',data.failed);note(visiblePath(data.folder));
    if(data.firstError)note(visiblePath(data.firstError));note('Зашифрованные копии остались на месте.');
   }
   action('Готово',()=>{});break;
  case 'openGuard':go('guard');break;
  case 'vault':shelf=data;renderShelf();break;
  case 'openVault':selectShelf(data);go('vault');break;
  case 'acting':acting=data;renderGuard();if(data==='update')notify('Загрузка и проверка подписи базы…');break;
  case 'start':job=data;started=Date.now();progress=null;refresh();running();timer=setInterval(updateRun,500);break;
  case 'progress':progress=data;updateRun();break;
  case 'result':clearInterval(timer);job='';refresh();result(data);break;
  case 'notice':notify(data);break;
 }
});
new ResizeObserver(slide).observe($('nav'));slide();
send('ready');
startField();
