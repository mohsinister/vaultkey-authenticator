export type TotpAccount={id:string;issuer:string;name:string;secret:string;algorithm:'SHA1'|'SHA256'|'SHA512';digits:6|8;period:number;createdAt:number};
const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
// Web Crypto's strict BufferSource typings require an ArrayBuffer-backed copy.
function toArrayBuffer(bytes:Uint8Array):ArrayBuffer{const copy=new Uint8Array(bytes.byteLength);copy.set(bytes);return copy.buffer;}
export function base32Decode(input:string):Uint8Array{
  const s=input.toUpperCase().replace(/=+$/,'').replace(/[\s-]/g,''); let bits='';
  for(const c of s){const i=alphabet.indexOf(c);if(i<0)throw new Error('Secret is not valid Base32');bits+=i.toString(2).padStart(5,'0');}
  const bytes:number[]=[];for(let i=0;i+8<=bits.length;i+=8)bytes.push(parseInt(bits.slice(i,i+8),2));return new Uint8Array(bytes);
}
export function base32Encode(bytes:Uint8Array){let bits='';for(const b of bytes)bits+=b.toString(2).padStart(8,'0');let out='';for(let i=0;i<bits.length;i+=5)out+=alphabet[parseInt(bits.slice(i,i+5).padEnd(5,'0'),2)];return out;}
export async function generateTotp(secret:string,algorithm:'SHA1'|'SHA256'|'SHA512'='SHA1',digits:6|8=6,period=30,now=Date.now()):Promise<string>{
 const hashName:Record<'SHA1'|'SHA256'|'SHA512','SHA-1'|'SHA-256'|'SHA-512'>={SHA1:'SHA-1',SHA256:'SHA-256',SHA512:'SHA-512'};
 const key=await crypto.subtle.importKey('raw',toArrayBuffer(base32Decode(secret)),{name:'HMAC',hash:hashName[algorithm]},false,['sign']);
 const counter=BigInt(Math.floor(now/1000/period));const msg=new Uint8Array(8);let n=counter;for(let i=7;i>=0;i--){msg[i]=Number(n&255n);n>>=8n;}
 const mac=new Uint8Array(await crypto.subtle.sign('HMAC',key,msg));const offset=mac[mac.length-1]&15;const bin=((mac[offset]&127)<<24)|(mac[offset+1]<<16)|(mac[offset+2]<<8)|mac[offset+3];return String(bin%(10**digits)).padStart(digits,'0');
}
export function parseOtpAuth(uri:string):Omit<TotpAccount,'id'|'createdAt'>{
 const u=new URL(uri);if(u.protocol!=='otpauth:'||u.hostname!=='totp')throw new Error('This is not a TOTP QR code');const p=u.searchParams;const secret=p.get('secret');if(!secret)throw new Error('QR code has no secret');
 const label=decodeURIComponentSafe(u.pathname.replace(/^\//,''));const issuer=p.get('issuer')||label.split(':')[0]||'Account';const name=label.includes(':')?label.split(':').slice(1).join(':').trim():label;
 const algorithm=(p.get('algorithm')||'SHA1').toUpperCase();if(!['SHA1','SHA256','SHA512'].includes(algorithm))throw new Error('Unsupported hash algorithm');const digits=Number(p.get('digits')||6);if(digits!==6&&digits!==8)throw new Error('Only 6 or 8 digit OTPs are supported');const period=Number(p.get('period')||30);if(!Number.isInteger(period)||period<10||period>120)throw new Error('Invalid TOTP period');
 base32Decode(secret);return {issuer,name:name||issuer,secret:secret.replace(/\s/g,''),algorithm:algorithm as any,digits:digits as any,period};
}
function decodeURIComponentSafe(s:string){try{return decodeURIComponent(s)}catch{return s}}
export function makeAccount(data:Omit<TotpAccount,'id'|'createdAt'>):TotpAccount{return {...data,id:crypto.randomUUID(),createdAt:Date.now()};}
