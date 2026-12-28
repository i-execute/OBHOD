import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const OUT = join(ROOT, 'Storage', 'readme');
const W = 880;

const THEMES = {
  dark: {bg:'#0a0a0a', panel:'#111111', raised:'#1c1c1c', line:'#353535', text:'#f5f5f5', muted:'#b6b6b6', dim:'#858585', accent:'#ffffff', terminal:'#080808'},
  light:{bg:'#fafafa', panel:'#ffffff', raised:'#f0f0f0', line:'#d1d1d1', text:'#111111', muted:'#505050', dim:'#666666', accent:'#111111', terminal:'#111111'}
};

const ESC = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]));
const rect = (x,y,w,h,fill,stroke='none',r=14) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${fill}" stroke="${stroke}"/>`;
const text = (x,y,str,fill,size=20,weight=500,extra='') => `<text x="${x}" y="${y}" fill="${fill}" font-size="${size}" font-weight="${weight}" ${extra}>${ESC(str)}</text>`;
const label = (x,y,str,p,extra='') => text(x,y,str,p.dim,12,700,`letter-spacing="1.8" ${extra}`);
const mono = (x,y,str,fill,size=15,extra='') => text(x,y,str,fill,size,500,`font-family="ui-monospace,SFMono-Regular,Consolas,Liberation Mono,monospace" ${extra}`);
const line = (x1,y1,x2,y2,stroke,width=1,extra='') => `<path d="M${x1} ${y1}H${x2}${y1!==y2?`V${y2}`:''}" stroke="${stroke}" stroke-width="${width}" fill="none" stroke-linecap="round" ${extra}/>`;
const glyphs = {
  xray:'M5 5l14 14M19 5L5 19M12 2v4M12 18v4',
  free:'M3 7l9-4 9 4v10l-9 4-9-4zM3 7l9 5 9-5M12 12v9',
  shield:'M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM8 12l3 3 5-6',
  pulse:'M2 12h5l3-7 4 14 3-7h5',
  link:'M8 15l8-6M6 17l-2 2a3 3 0 0 1-4-4l5-5a3 3 0 0 1 4 0M18 7l2-2a3 3 0 0 1 4 4l-5 5a3 3 0 0 1-4 0',
  desktop:'M3 4h18v13H3zM8 21h8M12 17v4',
  phone:'M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM10 19h4',
  terminal:'M3 4h18v16H3zM6 8l4 4-4 4M13 16h4',
  telegram:'M3 11l18-7-4 17-5-7-5 3 1-5zM8 12l9-5',
  server:'M4 3h16v7H4zM4 14h16v7H4zM7 6.5h2M7 17.5h2',
  proxy:'M3 6h18M3 18h18M16 2l5 4-5 4M8 14l-5 4 5 4'
};
const icon = (x,y,name,p,s=24) => `<g transform="translate(${x} ${y}) scale(${s/24})" fill="none" stroke="${p.text}" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="${glyphs[name]}"/></g>`;
const chip = (x,y,w,str,p) => rect(x,y,w,30,p.raised,p.line,8)+text(x+w/2,y+20,str,p.muted,12,650,'text-anchor="middle"');
const section = (num,heading,sub,p) => label(28,30,num,p)+text(28,62,heading,p.text,29,730)+text(28,86,sub,p.muted,15,450);
const base = (key,h,title,desc,p,body,style='') => `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${h}" viewBox="0 0 ${W} ${h}" role="img" aria-labelledby="${key}-title ${key}-desc"><title id="${key}-title">${ESC(title)}</title><desc id="${key}-desc">${ESC(desc)}</desc><style>text{font-family:Inter,Arial,Helvetica,sans-serif}${style}</style>${rect(0.5,0.5,W-1,h-1,p.bg,p.line,20)}${body}</svg>\n`;

function mark(p) {
  return `<g transform="translate(27 24)">
    <rect x="0" y="0" width="204" height="204" rx="28" fill="#080808" stroke="#313131"/>
    <g fill="none" stroke="#242424" stroke-width="1">
      <path d="M24 53H180M24 102H180M24 151H180M53 24V180M102 24V180M151 24V180"/>
      <circle cx="102" cy="102" r="77"/><circle cx="102" cy="102" r="61"/>
    </g>
    <g class="orbit"><circle cx="102" cy="102" r="77" fill="none" stroke="#d3d3d3" stroke-width="2.2" stroke-dasharray="48 436" stroke-linecap="round"/><circle cx="179" cy="102" r="4" fill="#fff"/><circle cx="25" cy="102" r="3" fill="#bcbcbc"/></g>
    <g fill="none" stroke="#fff" stroke-width="7" stroke-linecap="round">
      <path d="M80 66h44a18 18 0 0 1 18 18v14M142 119v1a18 18 0 0 1-18 18H80a18 18 0 0 1-18-18v-14M62 84v-1a17 17 0 0 1 18-17"/>
      <path d="M83 115l38-26"/>
    </g>
    <circle cx="83" cy="115" r="5" fill="#fff"/><circle cx="121" cy="89" r="5" fill="#fff"/>
  </g>`;
}
function hero(p) {
  const bgLines = [0,1,2,3].map(i=>line(770+i*20,24,770+i*20,228,p.line,1,'opacity=".36"')).join('');
  return base('hero',252,'OBHOD','Telegram control plane for Xray and FreeTurn on Linux. Independent network exits and native firewall controls.',p,
    bgLines+mark(p)+label(258,46,'NETWORK CONTROL / LINUX',p)+text(255,111,'OBHOD',p.text,66,780,'letter-spacing="-2"')+
    text(259,143,'One entry. Two network cores.',p.muted,20,550)+
    text(259,170,'Telegram panel  /  Terminal setup  /  SOCKS5 egress',p.muted,15,450)+
    chip(259,194,114,'XRAY / VLESS',p)+chip(381,194,145,'FREETURN / WG',p)+chip(534,194,131,'NATIVE GUARD',p)+chip(673,194,153,'TELETHON',p),
    '.orbit{transform-origin:102px 102px;animation:orbit 3.2s linear infinite}@keyframes orbit{to{transform:rotate(360deg)}}@media (prefers-reduced-motion:reduce){.orbit{animation:none}}');
}
function coreCard(x,p,num,kind,heading,sub,rows,chips) {
  return rect(x,105,406,220,p.panel,p.line,16)+rect(x+18,124,42,42,p.raised,p.line,10)+icon(x+27,133,kind,p)+label(x+70,138,num,p)+
    text(x+70,163,heading,p.text,25,720)+text(x+18,191,sub,p.muted,15,550)+
    rows.map((r,i)=>`<circle cx="${x+22}" cy="${218+i*24}" r="2.5" fill="${p.dim}"/>`+text(x+34,223+i*24,r,p.text,14,450)).join('')+
    chips.map((c,i)=>chip(x+18+i*183,281,175,c,p)).join('');
}
function cores(p) {
  return base('cores',352,'Two independent network cores','Xray supports VLESS with REALITY or TLS. FreeTurn transports WireGuard through VK TURN. Network exits are configured per managed connection.',p,
    section('01 / NETWORK CORES','Equal control. Separate transports.','Manage the installed service without changing another connection.',p)+
    coreCard(24,p,'CORE 01','xray','Xray','VLESS / REALITY / TLS',['Manage individual inbounds','Independent SOCKS5 exit','Subscription metadata and clients'],['INBOUND CONTROL','VLESS'])+
    coreCard(450,p,'CORE 02','free','FreeTurn','WireGuard / VK TURN',['Manage the installed plan','Independent SOCKS5 exit','Managed relay and peer controls'],['PLAN CONTROL','WIREGUARD']));
}
const node = (x,y,w,h,p,kind,name,sub) => rect(x,y,w,h,p.panel,p.line,12)+icon(x+12,y+15,kind,p,22)+text(x+43,y+30,name,p.text,16,700)+text(x+12,y+56,sub,p.muted,12,450);
function architecture(p) {
  const wire = p.dim;
  return base('architecture',328,'Selectable per-connection routing','Existing clients enter the same managed host. Both cores direct traffic to the current server or a configured SOCKS5 exit. Direct fallback is off by default.',p,
    section('02 / NETWORK EXIT','Choose the route, not a new client.','The client configuration stays pointed at the entry server.',p)+
    node(24,128,168,75,p,'desktop','Clients','Existing configs')+
    node(228,105,190,75,p,'xray','Xray inbound','VLESS')+
    node(228,204,190,75,p,'free','FreeTurn plan','WireGuard / VK TURN')+
    node(469,105,190,75,p,'server','Current server','Direct egress')+
    node(469,204,190,75,p,'proxy','SOCKS5 exit','Configured proxy')+
    rect(699,128,157,75,p.raised,p.line,12)+text(777,159,'Internet',p.text,17,720,'text-anchor="middle"')+text(777,181,'Observed exit',p.muted,12,500,'text-anchor="middle"')+
    `<g fill="none" stroke="${wire}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M192 165H210V142.5H228M210 165V241.5H228M418 142.5H444V241.5H469M418 241.5H444V142.5H469M659 142.5H680V165H699M659 241.5H680V165"/><path d="M222 138l6 4.5-6 4.5M222 237l6 4.5-6 4.5M463 138l6 4.5-6 4.5M463 237l6 4.5-6 4.5M693 161l6 4.5-6 4.5"/></g>`+
    text(24,306,'Direct fallback is opt-in. Proxy credentials remain configured for recovery.',p.muted,14,500));
}
const mini = (x,y,w,p,kind,title,lines) => rect(x,y,w,126,p.panel,p.line,14)+rect(x+14,y+13,36,36,p.raised,p.line,9)+icon(x+22,y+21,kind,p,20)+text(x+60,y+36,title,p.text,18,700)+lines.map((s,i)=>text(x+15,y+70+i*21,s,p.muted,13,450)).join('');
function operations(p) {
  return base('operations',264,'Shared operations','Native scoped nftables guard, verified proxy exit labels, Tailscale subscriptions and managed relay observations.',p,
    section('03 / SHARED SYSTEMS','Operate the same host.','Independent controls, common diagnostics.',p)+
    mini(24,105,268,p,'shield','Native guard',['Scoped nftables rules','Allowlist / exceptions / bans','Validated source updates'])+
    mini(306,105,268,p,'pulse','Route health',['Verified public IP and country','Optional direct fallback','Relay peer observation'])+
    mini(588,105,268,p,'link','Subscriptions',['Tailscale publication','Preserved manual profile name','Route-aware status labels']));
}
function clients(p) {
  return base('clients',250,'Client compatibility','INCY for VLESS, turn-proxy-android for FreeTurn on Android and vk-turn-proxy-ios for FreeTurn on iOS.',p,
    section('04 / CLIENTS','Use a compatible client.','Recommended client projects by transport.',p)+
    mini(24,105,268,p,'desktop','INCY',['VLESS','Multi-platform'])+
    mini(306,105,268,p,'phone','TURN / Android',['FreeTurn','turn-proxy-android'])+
    mini(588,105,268,p,'phone','TURN / iOS',['FreeTurn','vk-turn-proxy-ios']));
}
function install(p) {
  return base('install',260,'Install and operate','Root systemd Linux host with Python 3.13 or above. Telegram panel and terminal management command sudo obhod.',p,
    section('05 / SETUP','Bring the control plane online.','Systemd Linux host / root / Python 3.13+',p)+
    rect(24,105,406,130,p.terminal,'#383838',14)+
    rect(40,119,30,30,'#252525','#4a4a4a',8)+icon(45,124,'terminal',{text:'#fff'},20)+
    text(80,141,'Terminal', '#f5f5f5',18,700)+mono(42,185,'$ sudo obhod','#ffffff',20)+text(42,213,'Setup and maintenance TUI','#b9b9b9',13,450)+
    rect(450,105,406,130,p.panel,p.line,14)+rect(466,119,30,30,p.raised,p.line,8)+icon(471,124,'telegram',p,20)+
    text(506,141,'Telegram panel',p.text,18,700)+text(466,183,'Telethon / MTProto',p.text,19,700)+text(466,213,'Private owner control and runtime actions',p.muted,13,450));
}

const RENDER = {hero,cores,architecture,operations,clients,install};
export function renderAll() {
  const assets = new Map();
  for (const [theme,p] of Object.entries(THEMES)) {
    for (const [name,render] of Object.entries(RENDER)) assets.set(`${name}-${theme}.svg`,render(p));
  }
  return assets;
}
export async function publish({check=false}={}) {
  const assets = renderAll();
  if (!check) await mkdir(OUT,{recursive:true});
  for (const [name,svg] of assets) {
    const target = join(OUT,name);
    if (check) {
      if (await readFile(target,'utf8') !== svg) throw new Error(`Stale SVG: ${name}`);
    } else await writeFile(target,svg,'utf8');
  }
  return assets.size;
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  if (args.some(arg=>arg!=='--check')) throw new Error('usage: node scripts/readme/generate.mjs [--check]');
  console.log(`${await publish({check:args.includes('--check')})} deterministic SVGs`);
}
