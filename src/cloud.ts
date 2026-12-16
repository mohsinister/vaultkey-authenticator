import {doc,getDoc,getDocFromCache,getDocFromServer,setDoc,updateDoc,serverTimestamp,collection,getDocs} from 'firebase/firestore';import {db} from './firebase';import type {CloudVault} from './cryptoVault';
export async function getVault(uid:string){
 const ref=doc(db,'users',uid,'vault','main');
 try{
  const s=await getDoc(ref);
  return s.exists()?s.data() as {cloud:CloudVault}:null;
 }catch(error){
  // If the device is offline, use a previously cached encrypted vault.
  try{
   const cached=await getDocFromCache(ref);
   if(cached.exists())return cached.data() as {cloud:CloudVault};
  }catch{}
  throw error;
 }
}
export async function putVault(uid:string,cloud:CloudVault){await setDoc(doc(db,'users',uid,'vault','main'),{cloud,updatedAt:serverTimestamp()});}
export async function registerDevice(uid:string,id:string,label:string){await setDoc(doc(db,'users',uid,'devices',id),{label,createdAt:serverTimestamp(),lastSeen:serverTimestamp(),revoked:false});}
export async function touchDevice(uid:string,id:string){await updateDoc(doc(db,'users',uid,'devices',id),{lastSeen:serverTimestamp()});}
export async function deviceRevoked(uid:string,id:string):Promise<boolean|null>{
 try{
  const s=await getDocFromServer(doc(db,'users',uid,'devices',id));
  return !s.exists()||s.data().revoked===true;
 }catch(error:any){
  // A network failure means revocation status is unknown, not that the device was revoked.
  if(['unavailable','deadline-exceeded','network-request-failed'].includes(error?.code))return null;
  throw error;
 }
}
export async function listDevices(uid:string){
 const s=await getDocs(collection(db,'users',uid,'devices'));
 const cutoff=Date.now()-5*60*1000;
 const millis=(value:any)=>typeof value?.toMillis==='function'?value.toMillis():value instanceof Date?value.getTime():typeof value==='number'?value:0;
 // Show only non-revoked devices that have checked in during the last five minutes.
 return s.docs.map(d=>({id:d.id,...d.data()})).filter((d:any)=>d.revoked!==true&&millis(d.lastSeen)>=cutoff);
}
export async function revokeDevice(uid:string,id:string){await updateDoc(doc(db,'users',uid,'devices',id),{revoked:true,revokedAt:serverTimestamp()});}
