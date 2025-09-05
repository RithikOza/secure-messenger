require('dotenv').config();
const path = require('path');
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const helmet = require('helmet');
const compression = require('compression');
const cors = require('cors');

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 3000;

// Basic hardening
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      "default-src": ["'self'"],
      "script-src": ["'self'", "'unsafe-inline'"],
      "style-src": ["'self'", "'unsafe-inline'"],
      "connect-src": ["'self'"],
      "img-src": ["'self'", 'data:']
    }
  }
}));
app.use(compression());
app.use(cors({ origin: [/^http:\/\/localhost:\d+$/] }));

// Static client
app.use(express.static(path.join(__dirname, 'public')));

const io = new Server(server, {
  cors: { origin: [/^http:\/\/localhost:\d+$/] },
  maxHttpBufferSize: 1e6 // ~1MB per message
});

// In-memory presence only (no message storage)
const roomMembers = new Map(); // room -> Set of socket.id

io.on('connection', (socket) => {
  let currentRoom = null;
  let displayName = `user-${socket.id.slice(0,4)}`;

  socket.on('join', ({ room, name }) => {
    currentRoom = String(room || '').trim().slice(0,64);
    displayName = String(name || '').trim().slice(0,48) || displayName;
    if (!currentRoom) return;

    socket.join(currentRoom);

    if (!roomMembers.has(currentRoom)) roomMembers.set(currentRoom, new Set());
    roomMembers.get(currentRoom).add(socket.id);

    // Presence update
    io.to(currentRoom).emit('presence', {
      type: 'join',
      id: socket.id,
      name: displayName,
      memberCount: roomMembers.get(currentRoom).size
    });
  });

  // Relay ciphertext as-is
  socket.on('ciphertext', (payload) => {
    const { room, fromName, msg, ts } = payload || {};
    if (!room || !msg) return;

    io.to(room).emit('ciphertext', {
      from: { id: socket.id, name: String(fromName || '').slice(0,48) },
      msg,
      ts: ts || Date.now()
    });
  });

  socket.on('typing', ({ room, name, isTyping }) => {
    if (!room) return;
    socket.to(room).emit('typing', { id: socket.id, name, isTyping: !!isTyping });
  });

  socket.on('disconnect', () => {
    if (currentRoom && roomMembers.has(currentRoom)) {
      const set = roomMembers.get(currentRoom);
      set.delete(socket.id);
      io.to(currentRoom).emit('presence', {
        type: 'leave',
        id: socket.id,
        name: displayName,
        memberCount: set.size
      });
      if (set.size === 0) roomMembers.delete(currentRoom);
    }
  });
});

server.listen(PORT, () => {
  console.log(`Secure Messenger running at http://localhost:${PORT}`);
});
