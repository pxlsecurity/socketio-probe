// The same idea on Socket.IO 2 (protocol version 3), which many older applications still run. Local use only.
const http = require("http");
const server = http.createServer((req, res) => {
  res.writeHead(req.url === "/health" ? 200 : 404);
  res.end(req.url === "/health" ? "ok" : "");
});
const io = require("socket.io")(server);
const USERS = { "lab-token-alice": { name: "alice", email: "alice@shop.example" } };

io.on("connection", (socket) => socket.emit("welcome", { motd: "Shop live prices (old server)" }));

// Token in the query string, checked on connect.
const orders = io.of("/orders");
orders.use((socket, next) => {
  const user = USERS[socket.handshake.query.token];
  if (!user) return next(new Error("not authorised"));
  socket.user = user;
  next();
});
orders.on("connection", (socket) => {
  socket.emit("order:update", [{ id: 1001, owner: socket.user.name, item: "Laptop" }]);
  socket.on("profile:get", (ack) => ack(socket.user));
});

// No check at all.
const admin = io.of("/admin");
admin.on("connection", (socket) => {
  socket.emit("audit", { event: "login", user: "alice@shop.example" });
  socket.on("users:list", (ack) => ack(Object.values(USERS)));
});

server.listen(3000, "0.0.0.0");
