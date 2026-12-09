const fs = require('fs');
const P = 'ex/package/';
const CH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function decode(topo, objName) {
  const { scale: s, translate: t } = topo.transform;
  const arcs = topo.arcs.map(arc => {
    let x = 0, y = 0;
    return arc.map(([dx, dy]) => { x += dx; y += dy; return [x*s[0]+t[0], y*s[1]+t[1]]; });
  });
  const arcOf = i => (i < 0 ? arcs[~i].slice().reverse() : arcs[i]);
  const ring = idxs => { const o=[]; for (const i of idxs){ const a=arcOf(i);
    for (let k=o.length?1:0;k<a.length;k++) o.push(a[k]); } return o; };
  const out = [];
  for (const g of topo.objects[objName].geometries) {
    const polys = g.type==='Polygon'?[g.arcs] : g.type==='MultiPolygon'?g.arcs : null;
    if (!polys) continue;
    out.push({ id:g.id, name:(g.properties&&g.properties.name)||'',
               rings: polys.map(p=>p.map(ring)) });
  }
  return out;
}

// Ramer-Douglas-Peucker: drops points that sit within tol of the line they lie on.
function rdp(pts, tol) {
  if (pts.length < 3) return pts;
  const keep = new Uint8Array(pts.length); keep[0]=keep[pts.length-1]=1;
  const stack=[[0,pts.length-1]];
  while (stack.length) {
    const [a,b]=stack.pop();
    let md=-1, mi=-1;
    const [ax,ay]=pts[a], [bx,by]=pts[b];
    const dx=bx-ax, dy=by-ay, dd=dx*dx+dy*dy;
    for (let i=a+1;i<b;i++){
      const [px,py]=pts[i];
      let d;
      if (dd===0) d=Math.hypot(px-ax,py-ay);
      else { let t=((px-ax)*dx+(py-ay)*dy)/dd; t=t<0?0:t>1?1:t;
             d=Math.hypot(px-(ax+t*dx), py-(ay+t*dy)); }
      if (d>md){md=d;mi=i;}
    }
    if (md>tol){ keep[mi]=1; stack.push([a,mi],[mi,b]); }
  }
  return pts.filter((_,i)=>keep[i]);
}

const TOL = 0.06;      // degrees ~ 1/3 of a texture pixel at 2048 wide
const Q   = 20;        // 0.05 deg grid
const MIN_SPAN = 0.6;  // drop islands smaller than this; invisible at this size

function packVar(nums){ let s='';
  for (let n of nums){ let z = n<0 ? (-n*2-1) : n*2;
    do { let c=z&31; z>>>=5; s+=CH[c|(z?32:0)]; } while(z); } return s; }

function build(feats, onlyId) {
  const out = [];
  for (const f of feats) {
    if (onlyId && String(f.id) !== String(onlyId) && f.name !== "India") continue;
    for (const poly of f.rings) {
      let r = poly[0]; if (!r || r.length < 4) continue;
      let xs=r.map(p=>p[0]), ys=r.map(p=>p[1]);
      const span = Math.max(Math.max(...xs)-Math.min(...xs), Math.max(...ys)-Math.min(...ys));
      if (span < MIN_SPAN) continue;
      r = rdp(r, TOL);
      let px=0,py=0,d=[],n=0;
      for (let i=0;i<r.length;i++){
        const x=Math.round(r[i][0]*Q), y=Math.round(r[i][1]*Q);
        if (i && x===px && y===py) continue;
        d.push(x-px,y-py); px=x; py=y; n++;
      }
      if (n<4) continue;
      out.push(packVar(d));
    }
  }
  return out;
}

const landTopo = JSON.parse(fs.readFileSync(P+'land-50m.json','utf8'));
const land = build(decode(landTopo,'land'));
const ctryTopo = JSON.parse(fs.readFileSync(P+'countries-50m.json','utf8'));
const india = build(decode(ctryTopo,'countries'), '356');

const landStr = land.join('|'), indiaStr = india.join('|');
console.log('land rings  :', land.length,  (landStr.length/1024).toFixed(1)+' KB');
console.log('india rings :', india.length, (indiaStr.length/1024).toFixed(1)+' KB');

// ---- night lights: 1-deg grid from real settlements, RLE'd (ocean is all zeros)
const cities = JSON.parse(fs.readFileSync('exc/package/cities.json','utf8'));
const W=360,H=180, grid=new Uint32Array(W*H);
for (const c of cities){ const lo=+c.lng, la=+c.lat;
  if(!isFinite(lo)||!isFinite(la)) continue;
  grid[Math.min(H-1,Math.max(0,Math.floor(90-la)))*W + Math.min(W-1,Math.max(0,Math.floor(lo+180)))]++; }
const lvl=new Uint8Array(W*H);
for(let i=0;i<grid.length;i++) lvl[i]= grid[i]? Math.min(15, 1+Math.floor(Math.log2(grid[i]+1)*2.4)) : 0;
// RLE: alternating (run of zeros, then run of literals)
const toks=[]; let i2=0;
while(i2<lvl.length){
  let z=0; while(i2<lvl.length && lvl[i2]===0){z++;i2++;}
  let lit=[]; while(i2<lvl.length && lvl[i2]!==0){lit.push(lvl[i2]);i2++;}
  toks.push(z, lit.length, ...lit);
}
const lightsStr = packVar(toks);
console.log('lights      :', (lightsStr.length/1024).toFixed(1)+' KB',
            '(lit cells', lvl.filter(v=>v).length + ')');

fs.writeFileSync('geodata.js',
 'var AG_LAND='+JSON.stringify(landStr)+',AG_INDIA='+JSON.stringify(indiaStr)+
 ',AG_LIGHTS='+JSON.stringify(lightsStr)+';\n');
console.log('TOTAL geodata.js:', (fs.statSync('geodata.js').size/1024).toFixed(1)+' KB');
