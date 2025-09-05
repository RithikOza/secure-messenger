// --- Utility: base64 helpers ---
const enc = new TextEncoder();
const dec = new TextDecoder();

function toB64(buf) { return btoa(String.fromCharCode(...new Uint8Array(buf))); }
function fromB64(b64) { return Uint8Array.from(atob(b64), c => c.charCodeAt(0)); }

// --- Crypto: derive key ---
async function deriveKey(passphrase, room) {
  const salt = enc.encode(`secure-messenger|room:${room}`);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt','decrypt']
  );
}

async function encryptText(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext));
  return { iv: toB64(iv), ct: toB64(ct) };
}
async function decryptText(key, { iv, ct }) {
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv) }, key, fromB64(ct));
    return dec.decode(pt);
  } catch { return null; }
}

// --- UI wiring ---
const nameEl = document.getElementById('name');
const roomEl = document.getElementById('room');
const passEl = document.getElementById('pass');
const joinBtn = document.getElementById('joinBtn');
const chatSec = document.getElementById('chat');
const roomLabel = document.getElementById('roomLabel');
const messagesEl = document.getElementById('messages');
const presenceEl = document.getElementById('presence');
const typingEl = document.getElementById('typing');
const sendForm = document.getElementById('sendForm');
const messageInput = document.getElementById('messageInput');

let socket=null, key=null, room=null, displayName=null, typingTimer=null;

function addMessage({ from, text, ts, self=false, failed=false }) {
  const div=document.createElement('div');
  div.className=`msg ${self?'self':''}`;
  const name=from?.name||'unknown';
  const time=new Date(ts||Date.now()).toLocaleTimeString();
  const safe=(text||'').replace(/</g,'&lt;');
  div.innerHTML=`<div class="meta"><b>${name}</b> <span class="time">${time}</span></div>
                 <div class="bubble ${failed?'failed':''}">${safe}</div>`;
  messagesEl.appendChild(div);
  messagesEl.scrollTop=messagesEl.scrollHeight;
}
function setPresence(n){ presenceEl.textContent=`${n} online`; }

joinBtn.addEventListener('click', async () => {
  displayName=nameEl.value.trim()||`user-${Math.random().toString(36).slice(2,6)}`;
  room=roomEl.value.trim();
  const passphrase=passEl.value;
  if(!room||!passphrase){ alert('Enter room and passphrase.'); return; }
  key=await deriveKey(passphrase, room);

  socket=io();
  socket.on('connect', ()=>{ socket.emit('join',{room,name:displayName});
    chatSec.classList.remove('hidden'); roomLabel.textContent=room; });
  socket.on('presence',(evt)=>{ if(evt.memberCount!=null)setPresence(evt.memberCount);
    addMessage({ from:{name:'system'}, text:evt.type==='join'?`${evt.name} joined`:`${evt.name} left`, ts:Date.now() }); });
  socket.on('ciphertext', async ({from,msg,ts})=>{
    const pt=await decryptText(key,msg);
    addMessage({ from, text:pt??'[unable to decrypt — wrong passphrase?]', ts, failed:pt===null });
  });
  socket.on('typing',({name,isTyping})=>{ typingEl.textContent=isTyping?`${name} is typing…`:''; });
  nameEl.disabled=roomEl.disabled=passEl.disabled=joinBtn.disabled=true;
});

sendForm.addEventListener('submit', async (e)=>{
  e.preventDefault();
  const text=messageInput.value.trim();
  if(!text||!socket||!key) return;
  const msg=await encryptText(key,text);
  const payload={ room, fromName:displayName, msg, ts:Date.now() };
  socket.emit('ciphertext',payload);
  addMessage({ from:{name:displayName}, text, ts:payload.ts, self:true });
  messageInput.value='';
  socket.emit('typing',{room,name:displayName,isTyping:false});
});
messageInput.addEventListener('input',()=>{
  if(!socket||!room) return;
  socket.emit('typing',{room,name:displayName,isTyping:true});
  clearTimeout(typingTimer);
  typingTimer=setTimeout(()=>{socket.emit('typing',{room,name:displayName,isTyping:false});},1000);
});
