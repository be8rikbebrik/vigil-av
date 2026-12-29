'use strict';
const still = window.matchMedia('(prefers-reduced-motion: reduce)');
function startField() {
 const canvas=document.getElementById('field'), parent=canvas.parentElement;
 const gl=canvas.getContext('webgl',{alpha:true,antialias:true,premultipliedAlpha:true});
 const pi=Math.PI;
 let t=0,last=0,rx=0,ry=0,x=0,y=0,vx=0,vy=0,drag=0,spin=0,burst=0,frames=0;
 let draw;
 if(gl){
  const program=gl.createProgram();
  function shader(type,code){
   const s=gl.createShader(type);
   gl.shaderSource(s,code);gl.compileShader(s);
   if(!gl.getShaderParameter(s,gl.COMPILE_STATUS))throw Error(gl.getShaderInfoLog(s));
   gl.attachShader(program,s);
  }
  shader(gl.VERTEX_SHADER,`
   precision highp float;
   attribute vec2 uv;
   uniform vec2 viewport,point;
   uniform float time,scale,shift,pulse;
   varying float opacity;
   mat2 rot(float a){float c=cos(a),s=sin(a);return mat2(c,s,-s,c);}
   void main(){
    float u=uv.x, v=uv.y, f=time*.26;
    float wave=sin(3.*u+f)*.10 + .075*cos(2.*v+3.*u-f*.7);
    float rad=.67+.085*cos(3.*u-f)+.045*sin(u*2.+f);
    float r=.352+wave*.58+.048*sin(5.*u+v+f);
    float a=v+.72*sin(2.*u+f)+.29*sin(3.*u-f);
    vec3 p=vec3((rad+r*cos(a))*cos(u),(rad+r*cos(a))*sin(u),r*sin(a)+.21*cos(2.*u+f));
    p.xy=rot(.36*p.z+.19*sin(p.y*3.+f))*p.xy;
    p.yz=rot(.79+.12*sin(f*1.6)+point.y*.39)*p.yz;
    p.xz=rot(-.26+.2*sin(f)+point.x*.33)*p.xz;
    p.xy=rot(.55+.16*sin(.7*f)+shift+time*.04)*p.xy;
    float q=.5+.5*cos(v*3.+u*2.-f*2.);
    float w=.5+.5*sin(u*4.+v-f*.5);
    float depth=clamp(.53+p.z*.69,.0,1.);
    float stripe=.5+.5*cos(u*3.-v*2.+f);
    float len=length(p.xy);
    float bloom=sin(u*93.+v*317.)*sin(u*71.-v*209.);
    p.xy+=pulse*.18*bloom*normalize(p.xy+.0001);
    float persp=1.+p.z*.14;
    gl_Position=vec4(p.xy*persp*min(viewport.x,viewport.y)*.783/viewport,0.,1.);
    gl_PointSize=scale*(1.12+depth*1.14+.61*w+.10*bloom);
    opacity=(.13+.73*pow(depth,1.4))*(.32+.52*stripe+.36*q)+.045;
   }`);
  shader(gl.FRAGMENT_SHADER,`
   precision mediump float;
   varying float opacity;
   void main(){
    float radius=length(gl_PointCoord-.5);
    float alpha=(1.-smoothstep(.26,.5,radius))*opacity;
    gl_FragColor=vec4(vec3(alpha),alpha);
   }`);
  gl.linkProgram(program);if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(program));
  gl.useProgram(program);
  const pts=[];
  for(let i=0;i<355;i++) for(let j=0;j<125;j++) pts.push(i/355*2*pi,j/125*2*pi);
  gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(pts),gl.STATIC_DRAW);
  let loc=gl.getAttribLocation(program,'uv');
  gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
  gl.enable(gl.BLEND);gl.blendFunc(gl.ONE,gl.ONE);gl.clearColor(0,0,0,0);
  const uniform=name=>gl.getUniformLocation(program,name);
  const time=uniform('time'),point=uniform('point'),viewport=uniform('viewport'),scale=uniform('scale'),shift=uniform('shift'),pulse=uniform('pulse');
  draw=(w,h)=>{
   gl.viewport(0,0,w,h);gl.clear(gl.COLOR_BUFFER_BIT);
   gl.uniform1f(time,t);gl.uniform2f(point,x,y);gl.uniform2f(viewport,w,h);
   gl.uniform1f(scale,Math.min(w,h)/460);gl.uniform1f(shift,spin);gl.uniform1f(pulse,burst);
   gl.drawArrays(gl.POINTS,0,pts.length/2);
  };
 }else{
  const c=canvas.getContext('2d');
  draw=(w,h)=>{
   c.clearRect(0,0,w,h);c.fillStyle='white';
   let k=Math.min(w,h)*.42;
   for(let j=0;j<64;j++) for(let i=0;i<200;i++){
    let u=i*pi/100,v=j*pi/32+Math.sin(2*u+t*.24),r=.68+.34*Math.cos(v)+.08*Math.sin(3*u+t*.2);
    let a=u+.5+.05*t+spin,z=Math.sin(v);
    c.globalAlpha=.35+z*.22;
    c.beginPath();c.arc(w/2+k*r*Math.cos(a),h/2+k*(r*Math.sin(a)*.78+.22*z+.1*Math.cos(3*u+x)),k*.006,0,2*pi);c.fill();
   }
  };
 }
 function render(){
  const w=Math.round(canvas.clientWidth*devicePixelRatio),h=Math.round(canvas.clientHeight*devicePixelRatio);
  if(!w||!h)return;
  if(canvas.width!==w||canvas.height!==h){canvas.width=w;canvas.height=h}
  draw(w,h);frames++;
 }
 function tick(ts){
  let dt=Math.min(.04,(ts-last)*.001);last=ts;
  if(!still.matches && !document.hidden && canvas.offsetWidth){
   t+=dt;
   vx+=(rx-x)*dt*55-vx*dt*12;vy+=(ry-y)*dt*55-vy*dt*12;x+=vx*dt;y+=vy*dt;
   burst=Math.max(0,burst-dt*1.7);render();
  }
  requestAnimationFrame(tick);
 }
 parent.onpointermove=e=>{
  const b=parent.getBoundingClientRect();
  rx=(e.clientX-b.left)/b.width-.5;ry=(e.clientY-b.top)/b.height-.5;
  if(drag && !still.matches){spin+=(e.clientX-drag)*.009;drag=e.clientX}
 };
 parent.onpointerdown=e=>{drag=e.clientX;parent.setPointerCapture(e.pointerId);burst=.45};
 parent.onlostpointercapture=()=>drag=0;
 parent.onpointerleave=()=>{rx=ry=0};
 new ResizeObserver(render).observe(canvas);render();requestAnimationFrame(tick);
 window.fieldStats=()=>({frames,renderer:gl?'WebGL':'Canvas2D'});
}
