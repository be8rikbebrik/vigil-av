'use strict';
let noticeSeen='',guardData={},guardState=null,acting='',shelf=null,section='quarantine',limit=30;
const countText=n=>Number(n||0).toLocaleString('ru-RU');
const bytesText=n=>n>1048575?(n/1048576).toFixed(1)+' МиБ':n>1023?Math.ceil(n/1024)+' КиБ':countText(n)+' Б';
const baseName=path=>visiblePath(path).split('\\').pop();
function unreadAlert(){
 const evt=guardState?.events?.find(e=>['threat','warning','error'].includes(e.level));
 if(evt&&evt.utc!==noticeSeen)return evt;
 return null;
}
function guardTitle(short=false){
 if(guardData.error)return 'Нет данных';
 if(guardData.locked&&!watching)return guardState?.running?'Нет ответа':'Запуск…';
 if(guardState?.error&&!watching)return 'Ошибка агента';
 if(watching&&guardState.frozen)return 'Есть событие';
 if(watching)return short?'Включена':guardState.initializing?'Первый обход':'Агент работает';
 return short?'Выключена':'Агент выключен';
}
function receiveGuard(data){
 const old=guardState?.events?.[0]?.utc;
 guardData=data;guardState=data.state;
 watching=!!(data.locked&&guardState?.Alive);
 if(old!==guardState?.events?.[0]?.utc&&page==='log'&&filter==='watch')journal();
 renderGuard();refresh();
}
function renderGuard(){
 const cfg=guardData.config,st=guardState,locked=!!guardData.locked;
 $('#guardStatus').textContent=guardTitle();
 $('#guardMode').textContent=watching?'Vigil Guard  /  Active':'Vigil Guard  /  Local';
 $('#guard').classList.toggle('on',watching);
 $('#guardHint').textContent=visiblePath(guardData.error||st?.error||(locked&&!watching?'Ждём ответ агента. Защита пока не подтверждена.':
   watching?'Пропущено '+countText(st.skipped)+'  ·  В очереди '+countText(st.queued)+'  ·  Копий '+countText(st.copies)+'. Для настройки остановите агент.':
   'После запуска агент проверит эту папку и новые записи. Он продолжит работу при закрытом окне.'));
 $('#guardPath').textContent=visiblePath(cfg?.folder||'Выберите локальную папку');
 $('#guardPath').title=$('#guardPath').textContent;
 $('#guardFolder').disabled=locked||!!acting;
 for(const b of $$('[data-setting]')){
  b.disabled=locked||!!acting;b.setAttribute('aria-checked',String(!!cfg?.[b.dataset.setting]));
 }
 $('#guardButton').disabled=!!acting||!cfg||locked&&!st;
 $('#guardButton span').textContent=locked?'Остановить':'Запустить защиту';
 $('#guardButton').classList.toggle('stop',locked);
 $('#resume').hidden=!st?.frozen;
 $('#guardEvents').textContent=String(st?.events?.length||0).padStart(2,'0');
 matrix(st?.scanned||0,$('#guardTotal'));
}
function guardDetails(){
 openPanel('Фоновая проверка');
 const s=guardState;
 info('Состояние',guardTitle());
 note(visiblePath(guardData.config?.folder||'Папка не выбрана'));
 if(s){
  info('Последний ответ',stamp(s.updated));info('База агента',s.revision);
  info('Файлов / пропусков',s.scanned+' / '+s.skipped);
  info('Совпадений SHA-256',s.threats);info('Перенесено в карантин',s.isolated||0);info('Предупреждений / сигналов',s.warnings+' / '+s.signals);
  if(s.processes){info('Процессов / недоступно',s.observed+' / '+s.inaccessible);info('Замечено запусков',s.launches)}
  if(s.recovery)info('Копий / объём',s.copies+' / '+bytesText(s.copyBytes));
  if(s.overflows)info('Переполнений очереди',s.overflows);
  if(s.last)note('Последний файл · '+visiblePath(s.last));
  if(s.updateResult)note(s.updateResult);
 }
 note('Проверяются файлы в выбранной папке и её подпапках. Агент работает в вашем сеансе Windows до остановки или выхода из системы.');
 note('При включённом анализе процессов Vigil следит за счётчиками записи в текущем сеансе и проверяет новые программы из наблюдаемой и временной папок. Быстрые запуски между замерами могут быть пропущены.');
 action('События агента',showEvents);action('Хранилище',()=>go('vault'),true);
}
function serviceDetails(){
 openPanel('Служба Windows');
 info('VigilGuard',({Running:'Работает',Stopped:'Остановлена',absent:'Не установлена'})[guardData.service]||'Нет данных');
 note('Необязательная служба запускается вместе с Windows. Она проверяет одну доступную ей папку от имени LocalService и пишет события в журнал Windows «Приложение».');
 note('Установка выполняется администратором из папки tools по инструкции в README. Служба и агент пользователя работают раздельно.');
 note('Переключатели на экране «Защита» управляют пользовательским агентом. Служба не создаёт копии и не анализирует процессы пользователя.');
 action('Закрыть',()=>{});
}
function explainSetting(key){
 const cfg=guardData.config;if(!cfg)return;
 const commit=()=>send('guard-'+key);
 if(cfg[key]||key==='quarantine'){commit();return}
 if(key==='recovery'){
  openPanel('Копии документов');
  note('Агент шифрует первую проверенную копию поддерживаемых документов и изображений в этой папке. Размер одного файла до 8 МиБ. Общий предел — 2 048 копий или 512 МиБ исходных данных.');
  note('Копии сохраняются в этом профиле Windows. При массовых изменениях агент приостанавливает создание новых копий. Для актуальных версий по-прежнему нужны регулярные резервные копии.');
 }else if(key==='updates'){
  openPanel('Ежедневное обновление');note('Агент проверит подписанную базу при запуске и затем раз в сутки, пока работает. Для этого используется подключение к GitHub.');
 }else{
  openPanel('Активность процессов');note('Vigil раз в две секунды проверит доступные процессы сеанса, отметит всплески записи и проверит новые программы из выбранной и временной папок. Командные строки не собираются.');
 }
 action('Включить',commit);action('Отмена',()=>{},true);
}
function showEvents(){
 filter='watch';$$('[data-filter]').forEach(n=>n.setAttribute('aria-pressed',String(n.dataset.filter===filter)));
 go('log');journal();
}
const eventName={burst:'Массовое изменение документов',io:'Всплеск записи',process:'Запуск программы',watch:'Изменение файла',coverage:'Проверка неполная',recovery:'Копии документов',overflow:'Переполнение очереди',guard:'Агент остановлен'};
function renderEvents(list){
 if(unreadAlert()){noticeSeen=unreadAlert().utc;refresh()}
 $('#export').disabled=true;
 const events=guardState?.events||[];
 if(!events.length){
  const box=add(list,'div',null,'empty');icon(box,'activity');add(box,'p','Нет событий агента для этой папки');
  add(box,'button','Открыть защиту','ghost').onclick=()=>go('guard');return;
 }
 for(const e of events){
  const row=add(list,'button',null,'row');
  icon(row,e.level==='info'?'activity':'warning').style.color=e.level==='threat'?'#ff8080':e.level==='info'?'#ddd':'#ffc566';
  const span=add(row,'span',eventName[e.kind]||'Событие');
  add(span,'small',visiblePath(e.reason));add(row,'time',stamp(e.utc));icon(row,'arrow');
  row.onclick=()=>{
   openPanel(eventName[e.kind]||'Событие агента');
   note(stamp(e.utc)+' · '+visiblePath(e.source));note(visiblePath(e.path));note(visiblePath(e.reason)).className='reason '+e.level;
   if(e.digest)note('SHA-256 · '+e.digest).className='digest';
   if(['io','process','watch'].includes(e.kind))action('Проверить заново',()=>send('review/'+e.utc));
   if(e.kind==='burst'||e.kind==='recovery')action('Открыть копии',()=>{selectShelf('recovery');go('vault')});
   action('К защите',()=>go('guard'),true);
  };
 }
}
function selectShelf(name){
 section=name;limit=30;$('#query').value='';
 $$('[data-shelf]').forEach(n=>n.setAttribute('aria-pressed',String(n.dataset.shelf===section)));
 renderShelf();
}
function storedDetail(f){
 openPanel(f.kind==='recovery'?'Копия документа':'Файл в карантине');
 note(visiblePath(f.path));
 info('Сохранено',stamp(f.saved));info('Размер',bytesText(f.size));info('Причина',f.reason);
 note('SHA-256 · '+f.digest).className='digest';
 note('Выберите свободное имя в локальной папке. Восстановление не заменяет существующие файлы и не запускает их.');
 action('Восстановить',()=>send('restore/'+f.kind+'/'+f.id));
 if(!guardData.locked)action('Удалить копию',()=>send('forget/'+f.kind+'/'+f.id),true);
 else note('Для удаления копий остановите фоновый агент.');
}
function renderShelf(){
 const items=shelf?.[section]||[], recovery=section==='recovery';
 $('#recoverAll').hidden=!recovery||!items.length;
 matrix(items.length,$('#storedCount'));
 $('#storedSpace').textContent=!shelf?'Чтение хранилища…':bytesText(items.reduce((a,f)=>a+f.size,0))+(recovery?' / 512 МиБ':' · в карантине');
 $('#badCopies').hidden=!shelf?.broken;
 $('#badCopies').textContent='Не удалось прочитать копий — '+String(shelf?.broken||0)+'. Проверьте профиль Windows.';
 $('#vaultSearch').hidden=items.length<5;
 const list=$('#storedItems');list.replaceChildren();
 if(!shelf)return;
 const q=$('#vaultSearch').hidden?'':$('#query').value.toLowerCase().trim();
 const matches=items.filter(f=>!q||f.path.toLowerCase().includes(q)||f.digest.includes(q));
 if(!matches.length){
  const n=add(list,'div',null,'shelfEmpty');
  add(n,'h3',q?'Ничего не найдено':recovery?'Копий пока нет':'Карантин пуст');
  add(n,'p',q?'Введите часть имени файла или SHA-256.':recovery?'Включите копирование в разделе «Защита». Vigil сохранит первую проверенную версию каждого поддерживаемого документа.':'Перенести файл сюда можно из отчёта после проверки. Копии зашифрованы и доступны в этом профиле Windows.');
  if(!q)add(n,'button',recovery?'Настроить защиту':'Выбрать файл','ghost').onclick=()=>recovery?go('guard'):launch('file');
  return;
 }
 for(const f of matches.slice(0,limit)){
  const row=add(list,'button',null,'row');
  icon(row,recovery?'layers':'lock');const name=add(row,'span',baseName(f.path));
  add(name,'small',stamp(f.saved)+'  ·  '+bytesText(f.size));icon(row,'arrow');row.onclick=()=>storedDetail(f);
 }
 if(matches.length>limit)add(list,'button','Показать ещё','ghost').onclick=()=>{limit+=30;renderShelf()};
}
function initPanes(){
 $('#events').onclick=showEvents;
 $('#alertText').onclick=showEvents;
 $('#recoverAll').onclick=()=>send('recover-all');
 $('#guardButton').onclick=()=>send(guardData.locked?'guard-stop':'guard-start');
 $('#guardFolder').onclick=()=>send('guard-folder');
 $('#guardDetails').onclick=guardDetails;$('#guardService').onclick=serviceDetails;
 $$('[data-setting]').forEach(b=>b.onclick=()=>explainSetting(b.dataset.setting));
 $('#resume').onclick=()=>{
  openPanel('Копирование приостановлено');
  note('Сначала проверьте, почему изменилась большая группа файлов или прервался мониторинг. Прежние копии сохранены.');
  if(guardData.locked)note('Остановите агент перед снятием паузы. Запустите его заново, когда убедитесь, что папка в порядке.');
  else action('Снять паузу',()=>send('guard-ack'));
  action('Показать события',showEvents,true);
 };
 $('#vaultAdd').onclick=()=>{
  openPanel('Перемещение в карантин');
  note('Выберите один файл до 64 МиБ для проверки. В отчёте нажмите «В карантин» и подтвердите перемещение. По результату проверки файлы автоматически не удаляются.');
  action('Выбрать файл',()=>launch('file'));action('Отмена',()=>{},true);
 };
 $('#reloadVault').onclick=()=>send('vault-list');
 $$('[data-shelf]').forEach(n=>n.onclick=()=>selectShelf(n.dataset.shelf));
 $('#query').oninput=()=>{limit=30;renderShelf()};
 document.addEventListener('pointerdown',e=>{if(e.pointerType==='touch'&&e.target.closest('button:not(:disabled)')&&navigator.vibrate&&!still.matches)navigator.vibrate(7)});
 for(const b of $$('.round,.actions button')){
  b.onpointermove=e=>{
   if(still.matches||e.pointerType!=='mouse')return;
   const box=b.getBoundingClientRect();
   const x=(e.clientX-box.x-box.width/2)*.07,y=(e.clientY-box.y-box.height/2)*.09;
   b.style.translate=x+'px '+y+'px';
  };b.onpointerleave=()=>b.style.removeProperty('translate');
 }
 initDisplays();
}
function initDisplays(){
 const canvases=[$('#pulse'),$('#contour')],contexts=canvases.map(c=>c.getContext('2d'));
 let t=0,last=0;
 function plot(i){
  const c=canvases[i],ctx=contexts[i],w=c.clientWidth,h=c.clientHeight;
  if(!w||!h||!ctx)return;
  const scale=Math.min(2,window.devicePixelRatio||1);
  if(c.width!==Math.round(w*scale)||c.height!==Math.round(h*scale)){c.width=Math.round(w*scale);c.height=Math.round(h*scale)}
  ctx.setTransform(scale,0,0,scale,0,0);ctx.clearRect(0,0,w,h);
  const rad=Math.min(h,w)*(i?.312:.402);
  ctx.translate(w*.5,h*(i?.447:.5));
  const tau=Math.PI*2;
  if(!i){
   ctx.lineWidth=1;
   for(let j=0;j<90;j++){
    const a=j*tau/90;
    const r=rad+7*Math.sin(3*a+t*.65)+3*Math.sin(6*a-t*.34);
    const l=(j%5===0?13:5)+(watching?9*(1+Math.sin(4*a+t*3)):0);
    ctx.strokeStyle=j%5===0?'#aaa':'#444';
    ctx.beginPath();ctx.moveTo(r*Math.cos(a),r*Math.sin(a));ctx.lineTo((r+l)*Math.cos(a),(r+l)*Math.sin(a));ctx.stroke();
   }
   for(let k=0;k<8;k++){
    ctx.strokeStyle=k===0?'#f5f5f5':'rgba(255,255,255,'+(.34-.039*k)+')';ctx.beginPath();
    for(let n=0;n<=200;n++){
     const a=tau*n/200,taper=.91-k*.021;
     const r=rad*(taper+.045*Math.cos(3*a+t*.4+k*.28)+.024*Math.sin(4*a-t*.7+k*.27));
     ctx.lineTo(r*Math.cos(a),r*Math.sin(a));
    }
    ctx.stroke();
   }
   const a=t*(watching?.8:.2)-1.4;
   if(watching)for(let k=1;k<24;k++){
    ctx.fillStyle='rgba(173,255,112,'+(.5-k/48)+')';
    ctx.beginPath();ctx.arc(rad*Math.cos(a-k*.03),rad*Math.sin(a-k*.03),2.5-k*.09,0,tau);ctx.fill();
   }
   ctx.fillStyle=guardState?.frozen?'#ffbf6a':watching?'#adff70':'#fff';ctx.beginPath();ctx.arc(rad*Math.cos(a),rad*Math.sin(a),5,0,tau);ctx.fill();
  } else {
   for(let k=0;k<41;k++){
    ctx.lineWidth=k%8?.84:1.55;ctx.strokeStyle='rgba(0,0,0,'+(.8-Math.abs(20-k)*.023)+')';
    ctx.beginPath();
    for(let n=0;n<=175;n++){
     const a=tau*n/175;
     const r=rad*(1.4-.024*k+.16*Math.cos(3*a+t*.23+k*.047)+.094*Math.sin(2*a-t*.31-k*.063));
     ctx.lineTo(r*Math.cos(a+.009*k),r*Math.sin(a+.009*k));
    }ctx.closePath();ctx.stroke();
   }
  }
 }
 function frame(now){
  const dt=Math.min(.045,(now-last)/1000);last=now;
  if(!still.matches&&!document.hidden&&(page==='guard'||page==='vault')){t+=dt;plot(page==='vault'?1:0)}
  requestAnimationFrame(frame);
 }
 const size=new ResizeObserver(()=>{plot(0);plot(1)});
 canvases.forEach(c=>size.observe(c));requestAnimationFrame(frame);
}
