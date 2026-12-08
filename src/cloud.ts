import {doc,getDoc,setDoc,updateDoc,serverTimestamp,collection,getDocs} from 'firebase/firestore';import {db} from './firebase';import type {CloudVault} from './cryptoVault';
export async function getVault(uid:string){const s=await getDoc(doc(db,'users',uid,'vault','main'));return s.exists()?s.data() as {cloud:CloudVault}:null;}
export async function putVault(uid:string,cloud:CloudVault){await setDoc(doc(db,'users',uid,'vault','main'),{cloud,updatedAt:serverTimestamp()});}
export async function registerDevice(uid:string,id:string,label:string){await setDoc(doc(db,'users',uid,'devices',id),{label,createdAt:serverTimestamp(),lastSeen:serverTimestamp(),revoked:false});}
export async function touchDevice(uid:string,id:string){await updateDoc(doc(db,'users',uid,'devices',id),{lastSeen:serverTimestamp()});}
export async function deviceRevoked(uid:string,id:string){const s=await getDoc(doc(db,'users',uid,'devices',id));return !s.exists()||s.data().revoked===true;}
export async function listDevices(uid:string){const s=await getDocs(collection(db,'users',uid,'devices'));return s.docs.map(d=>({id:d.id,...d.data()}));}
export async function revokeDevice(uid:string,id:string){await updateDoc(doc(db,'users',uid,'devices',id),{revoked:true,revokedAt:serverTimestamp()});}
