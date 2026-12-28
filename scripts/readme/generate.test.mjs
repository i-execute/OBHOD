import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { renderAll, publish } from './generate.mjs';

const out = fileURLToPath(new URL('../../Storage/readme', import.meta.url));
const names = ['hero','cores','architecture','operations','clients','install'];
const expected = names.flatMap(name=>['dark','light'].map(theme=>`${name}-${theme}.svg`)).sort();

test('exact generated assets match committed SVG bytes', async () => {
  const assets = renderAll();
  assert.deepEqual([...assets.keys()].sort(), expected);
  assert.deepEqual([...assets], [...renderAll()]);
  assert.deepEqual((await readdir(out)).sort(),expected);
  for (const [file,body] of assets) assert.equal(await readFile(join(out,file),'utf8'), body);
  assert.equal(await publish({check:true}),12);
});

test('SVGs are self-contained accessible monochrome cards', () => {
  for (const [file,svg] of renderAll()) {
    assert.match(svg,/^<svg xmlns="http:\/\/www.w3.org\/2000\/svg" width="880" height="\d+" viewBox="0 0 880 \d+" role="img" aria-labelledby="[a-z]+-title [a-z]+-desc">/);
    assert.match(svg,/<title id="[a-z]+-title">[^<]+<\/title><desc id="[a-z]+-desc">[^<]+<\/desc>/);
    assert.doesNotMatch(svg,/<(?:script|foreignObject|image|iframe|a)(?:\s|>)|\bon[a-z]+\s*=|\bhref\s*=|<!DOCTYPE|<!ENTITY|@import/iu);
    for(const match of svg.matchAll(/#[\da-f]{6}/gi)) {
      const [r,g,b] = match[0].slice(1).match(/../g);
      assert.equal(r,g, file);
      assert.equal(g,b, file);
    }
    assert.ok(svg.length<10000);
    assert.ok(svg.endsWith('</svg>\n'));
  }
});

test('both core panels use equal geometry and accurate service names', () => {
  for (const theme of ['dark','light']) {
    const svg = renderAll().get(`cores-${theme}.svg`);
    assert.match(svg,/<rect x="24" y="105" width="406" height="220"/);
    assert.match(svg,/<rect x="450" y="105" width="406" height="220"/);
    assert.match(svg,/>Xray<\/text>/);
    assert.match(svg,/>FreeTurn<\/text>/);
    assert.match(svg,/VLESS \/ REALITY \/ TLS/);
    assert.match(svg,/WireGuard \/ VK TURN/);
    assert.equal((svg.match(/Independent SOCKS5 exit/g)||[]).length,2);
  }
});

test('both hero themes keep dark original mark and reduced motion', () => {
  for (const theme of ['dark','light']) {
    const svg = renderAll().get(`hero-${theme}.svg`);
    assert.match(svg,/<rect x="0" y="0" width="204" height="204" rx="28" fill="#080808"/);
    assert.match(svg,/<g class="orbit"><circle/);
    assert.match(svg,/animation:orbit 3\.2s linear infinite/);
    assert.match(svg,/@media \(prefers-reduced-motion:reduce\)\{\.orbit\{animation:none\}\}/);
  }
  assert.notEqual(renderAll().get('hero-dark.svg'),renderAll().get('hero-light.svg'));
});

test('network and operations reflect configured controls without live claims', () => {
  for (const theme of ['dark','light']) {
    const assets = renderAll();
    const routes = assets.get(`architecture-${theme}.svg`);
    assert.match(routes,/Direct fallback is opt-in/);
    assert.match(routes,/Current server/);
    assert.match(routes,/SOCKS5 exit/);
    const ops = assets.get(`operations-${theme}.svg`);
    assert.match(ops,/Verified public IP and country/);
    assert.match(ops,/Scoped nftables rules/);
    assert.match(ops,/Tailscale publication/);
    assert.doesNotMatch(ops,/100%|zero downtime|all users|always secure/i);
  }
});
