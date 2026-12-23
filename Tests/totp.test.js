// RFC 6238 の付録 B の値と、入力の形の確認
const fs=require('fs');global.window=globalThis;new Function(fs.readFileSync(require('path').join(__dirname,'../WebResources/TotpButton.js'),'utf8')+';globalThis.T=TotpButton')();
const b32=s=>{const A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let b='',o='';for(const c of Buffer.from(s))b+=c.toString(2).padStart(8,'0');for(let i=0;i<b.length;i+=5)o+=A[parseInt(b.slice(i,i+5).padEnd(5,'0'),2)];return o};
const d='1234567890',K={SHA1:d.repeat(2),SHA256:d.repeat(3)+'12',SHA512:d.repeat(6)+'1234'};
const V=[[59,'94287082','46119246','90693936'],[1111111109,'07081804','68084774','25091201'],[1111111111,'14050471','67062674','99943326'],[1234567890,'89005924','91819424','93441116'],[2000000000,'69279037','90698825','38618901'],[20000000000,'65353130','77737706','47863826']];
let ng=0;const ok=(n,a,e)=>{if(a!==e){ng++;console.log('NG',n,a,e)}};
(async()=>{for(const [t,...e] of V)for(const [i,a] of Object.keys(K).entries())ok(a+t,await T.generate(T.parse(`otpauth://totp/x:y?secret=${b32(K[a])}&algorithm=${a}&digits=8`),t),e[i]);
ok('plain',await T.generate(T.parse('gezd gnbv-gy3tqojqgezdgnbvgy3tqojq '),59),'287082');ok('10B',await T.generate(T.parse('GEZDGNBVGY3TQOJQ'),59),'263420');
ok('26 文字',T.parse(b32('1234567890123456')).bytes.length,16);
for(const s of ['ABC1','A','otpauth://hotp/x?secret=GEZDGNBV','otpauth://totp/x?issuer=a','otpauth://totp/x?secret=GEZDGNBV&digits=9','otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5']){let m='';try{T.parse(s)}catch(e){m=e.message}if(!m)ng++;console.log(s,'→',m)}
console.log('NG',ng);process.exitCode=ng?1:0})()
