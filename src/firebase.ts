import { initializeApp } from 'firebase/app';
import { getAuth, setPersistence, browserLocalPersistence } from 'firebase/auth';
import { getFirestore } from 'firebase/firestore';

const config = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId: import.meta.env.VITE_FIREBASE_APP_ID
};
export const firebaseConfigured = Object.values(config).every(v => !!v && !String(v).includes('replace_me'));
const app = initializeApp(firebaseConfigured ? config : { apiKey:'demo', authDomain:'demo.firebaseapp.com', projectId:'demo' });
export const auth = getAuth(app);
export const db = getFirestore(app);
export async function persistAuth(){ await setPersistence(auth,browserLocalPersistence); }
