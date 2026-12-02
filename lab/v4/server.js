// A Socket.IO 4 server with access control mistakes built in. For trying socketio-probe. Local use only.
const http = require("http");
const { Server } = require("socket.io");

const USERS = {
  "lab-token-alice": { name: "alice", email: "alice@shop.example", role: "customer" },
  "lab-token-bob": { name: "bob", email: "bob@shop.example", role: "customer" },
};
const ORDERS = {
  1001: { id: 1001, owner: "alice", item: "Laptop", total: 1899.0, address: "12 Vitosha Blvd, Sofia" },
  1002: { id: 1002, owner: "bob", item: "Monitor", total: 349.5, address: "4 Rakovski St, Plovdiv" },
};

const server = http.createServer((req, res) => {
  res.writeHead(req.url === "/health" ? 200 : 404).end(req.url === "/health" ? "ok" : "");
});
// Mistake 1: every website may connect, with cookies.
const io = new Server(server, { cors: { origin: true, credentials: true } });

// The default namespace is public on purpose: a price ticker.
io.on("connection", (socket) => {
  socket.emit("welcome", { motd: "Shop live prices" });
  const timer = setInterval(() => socket.emit("ticker", { item: "Laptop", price: 1899.0 }), 1000);
  socket.on("disconnect", () => clearInterval(timer));
});

// /orders checks the token on connect (correct) ...
const orders = io.of("/orders");
orders.use((socket, next) => {
  const user = USERS[socket.handshake.auth.token];
  if (!user) return next(new Error("not authorised"));
  socket.data.user = user;
  next();
});
orders.on("connection", (socket) => {
  const user = socket.data.user;
  socket.emit("order:update", Object.values(ORDERS).filter((o) => o.owner === user.name));
  socket.on("order:list", (ack) => ack(Object.values(ORDERS).filter((o) => o.owner === user.name)));
  // Mistake 2: ... but returns any order to any signed-in user.
  socket.on("order:get", (query, ack) => ack(ORDERS[query && query.id] || { error: "not found" }));
  socket.on("profile:get", (ack) => ack(user));
});

// Mistake 3: /admin has no check at all, and pushes personal data.
const admin = io.of("/admin");
admin.on("connection", (socket) => {
  const send = () => socket.emit("audit", { event: "login", user: "alice@shop.example", ip: "203.0.113.7" });
  send();
  const timer = setInterval(send, 1000);
  socket.on("users:list", (ack) => ack(Object.values(USERS)));
  socket.on("disconnect", () => clearInterval(timer));
});

// /support signs in by cookie. With mistake 1, another website can open this connection in a visitor's browser.
const support = io.of("/support");
support.use((socket, next) => {
  const cookie = socket.handshake.headers.cookie || "";
  const match = cookie.match(/session=([^;]+)/);
  const user = match && USERS[match[1]];
  if (!user) return next(new Error("sign in first"));
  socket.data.user = user;
  next();
});
support.on("connection", (socket) => {
  socket.emit("ticket", { id: 77, owner: socket.data.user.name, text: "Where is my order?" });
});

server.listen(3000, "0.0.0.0");
