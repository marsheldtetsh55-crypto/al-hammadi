// أدوات مشتركة: حجم الملف + قراءة بيانات الـAPK تلقائيًا
const AR=s=>String(s).replace(/\d/g,d=>"٠١٢٣٤٥٦٧٨٩"[d]).replace(/\./g,"٫");
const fmtSize=b=>b>=1073741824?AR((b/1073741824).toFixed(1))+" غيغابايت":b>=1048576?AR((b/1048576).toFixed(1))+" ميغابايت":AR(Math.max(1,Math.round(b/1024)))+" كيلوبايت";
// يحوّل أي حجم مكتوب يدويًا (6.2 MB) إلى: ٦٫٢ ميغابايت
const normSize=s=>s?AR(String(s).replace(/GB/gi,"غيغابايت").replace(/MB/gi,"ميغابايت").replace(/KB/gi,"كيلوبايت")):"";
const ANDROID={19:"4.4",21:"5.0",22:"5.1",23:"6.0",24:"7.0",25:"7.1",26:"8.0",27:"8.1",28:"9",29:"10",30:"11",31:"12",32:"12L",33:"13",34:"14",35:"15",36:"16"};
async function head(file){
  const r=await fetch(file,{method:"HEAD"});if(!r.ok)throw 0;
  const lm=r.headers.get("last-modified");
  return{size:+r.headers.get("content-length")||0,date:lm?new Date(lm):null};
}
async function range(file,a,b){
  const r=await fetch(file,{headers:{Range:`bytes=${a}-${b}`}});
  if(r.status!==206)throw 0;return new DataView(await r.arrayBuffer());
}
async function inflate(u8){
  const s=new Blob([u8]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  return new DataView(await new Response(s).arrayBuffer());
}
// يقرأ AndroidManifest من داخل الـAPK (إصدار التطبيق، الحزمة، أدنى أندرويد)
async function readApk(file,size){
  const tail=await range(file,Math.max(0,size-65557),size-1);
  let e=-1;for(let i=tail.byteLength-22;i>=0;i--)if(tail.getUint32(i,true)===0x06054b50){e=i;break}
  if(e<0)throw 0;
  const cdSize=tail.getUint32(e+12,true),cdOff=tail.getUint32(e+16,true);
  const cd=await range(file,cdOff,cdOff+cdSize-1),td=new TextDecoder();
  let p=0,ent=null;
  while(p+46<=cd.byteLength&&cd.getUint32(p,true)===0x02014b50){
    const nl=cd.getUint16(p+28,true),xl=cd.getUint16(p+30,true),cl=cd.getUint16(p+32,true);
    const name=td.decode(new Uint8Array(cd.buffer,p+46,nl));
    if(name==="AndroidManifest.xml"){ent={m:cd.getUint16(p+10,true),cs:cd.getUint32(p+20,true),off:cd.getUint32(p+42,true)};break}
    p+=46+nl+xl+cl;
  }
  if(!ent)throw 0;
  const lh=await range(file,ent.off,ent.off+29+512+ent.cs);
  const st=30+lh.getUint16(26,true)+lh.getUint16(28,true);
  let raw=new Uint8Array(lh.buffer,st,ent.cs);
  return parseAxml(ent.m===8?await inflate(raw):new DataView(raw.buffer,raw.byteOffset,raw.length));
}
function parseAxml(v){
  let p=8,S=[];
  const out={};
  while(p<v.byteLength){
    const t=v.getUint16(p,true),hs=v.getUint16(p+2,true),sz=v.getUint32(p+4,true);
    if(t===1){
      const n=v.getUint32(p+8,true),fl=v.getUint32(p+16,true),ss=v.getUint32(p+20,true),u8=fl&256;
      for(let i=0;i<n;i++){
        let o=p+ss+v.getUint32(p+hs+i*4,true);
        if(u8){let l=v.getUint8(o++);if(l&128)o++;let b=v.getUint8(o++);if(b&128){b=((b&127)<<8)|v.getUint8(o++)}
          S.push(new TextDecoder().decode(new Uint8Array(v.buffer,v.byteOffset+o,b)))}
        else{let l=v.getUint16(o,true);o+=2;if(l&32768){l=((l&32767)<<16)|v.getUint16(o,true);o+=2}
          let s="";for(let k=0;k<l;k++)s+=String.fromCharCode(v.getUint16(o+k*2,true));S.push(s)}
      }
    }else if(t===0x102){
      const el=S[v.getUint32(p+20,true)],ac=v.getUint16(p+28,true);
      for(let i=0;i<ac;i++){
        const o=p+36+i*20,nm=S[v.getUint32(o+4,true)],raw=v.getInt32(o+8,true);
        const val=raw>=0?S[raw]:v.getUint32(o+16,true);
        if(el==="manifest"&&nm==="versionName")out.version=val;
        if(el==="manifest"&&nm==="package")out.pkg=val;
        if(el==="uses-sdk"&&nm==="minSdkVersion")out.minSdk=val;
      }
    }
    p+=sz;
  }
  return out;
}
