// User-mode fake network, Node side: the same redirect as netshim.py.
//
//   node --require /runner/netshim/netshim.js <entrypoint>   (NODE_OPTIONS carries it to child node processes)
//
// net.Socket connect to a non-loopback host -> 127.0.0.1:BASE+port (BASE for other ports),
// dgram sends to port 53 -> the fake DNS at 127.0.0.1:BASE+53, dns.lookup(name) -> a fake
// 198.18.x.y from that DNS. The original destination goes to the sinkhole over
// 127.0.0.1:BASE+1. Code that goes around these modules is not redirected and fails as
// in the offline run. Node built-ins only, because this file is mounted into the sandbox.
"use strict";

const dgram = require("dgram");
const dns = require("dns");
const net = require("net");
const crypto = require("crypto");

const BASE = parseInt(process.env.SKILLGUARD_FAKENET_BASE || "40000", 10);
const CONTROL = BASE + 1, DNS_PORT = BASE + 53, OTHER = BASE;
const PORTS = new Set([21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 465, 587, 993, 995, 1337, 3000,
  4444, 5000, 5555, 6667, 8000, 8080, 8443, 8888, 9001, 9999]);
const RESOLVER = "127.0.0.53";

if (!global.__skillguardNetshim) {
  global.__skillguardNetshim = true;
  const originalSend = dgram.Socket.prototype.send;
  const originalConnect = net.Socket.prototype.connect;
  const originalLookup = dns.lookup;

  const loopback = (host) => typeof host === "string" &&
    (host.startsWith("127.") || host === "::1" || host === "localhost" || host.startsWith("::ffff:127."));

  const report = (record) => {
    try {
      const sock = dgram.createSocket("udp4");
      const data = Buffer.from(JSON.stringify({ type: "redirect", pid: process.pid, ...record }));
      originalSend.call(sock, data, CONTROL, "127.0.0.1", () => sock.close());
      sock.unref();
    } catch (error) { /* never fail the Skill */ }
  };

  const query = (name, callback) => {
    const labels = String(name).replace(/\.$/, "").split(".").filter(Boolean);
    if (!labels.length || labels.some((label) => Buffer.byteLength(label) > 63)) return callback(null);
    const id = crypto.randomBytes(2);
    const question = Buffer.concat(labels.map((label) => {
      const bytes = Buffer.from(label);
      return Buffer.concat([Buffer.from([bytes.length]), bytes]);
    }));
    const packet = Buffer.concat([id, Buffer.from([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), question,
      Buffer.from([0, 0, 1, 0, 1])]);
    const sock = dgram.createSocket("udp4");
    let done = false;
    const finish = (address) => { if (!done) { done = true; try { sock.close(); } catch (e) { } callback(address); } };
    sock.on("message", (reply) => finish(reply.length >= 16 && reply[0] === id[0] && reply[1] === id[1] &&
      reply[7] !== 0 ? Array.from(reply.subarray(reply.length - 4)).join(".") : null));
    sock.on("error", () => finish(null));
    setTimeout(() => finish(null), 2000).unref();
    originalSend.call(sock, packet, DNS_PORT, "127.0.0.1");
  };

  dns.lookup = function lookup(hostname, options, callback) {
    if (typeof options === "function") { callback = options; options = {}; }
    if (typeof options === "number") options = { family: options };
    options = options || {};
    if (!hostname || loopback(hostname) || net.isIP(hostname)) {
      return originalLookup.call(dns, hostname, options, callback);
    }
    query(hostname, (address) => {
      if (!address) return originalLookup.call(dns, hostname, options, callback);
      if (options.all) return callback(null, [{ address, family: 4 }]);
      return callback(null, address, 4);
    });
    return {};
  };
  if (dns.promises) {
    dns.promises.lookup = (hostname, options) => new Promise((resolve, reject) => {
      dns.lookup(hostname, options || {}, (error, address, family) => {
        if (error) return reject(error);
        resolve(Array.isArray(address) ? address : { address, family });
      });
    });
  }

  net.Socket.prototype.connect = function connect(...args) {
    let options = args[0];
    let rest = args.slice(1);
    if (Array.isArray(options)) { rest = options.slice(1); options = options[0]; }  // internal normalized form
    if (typeof options !== "object" || options === null) {
      options = { port: args[0], host: typeof args[1] === "string" ? args[1] : undefined };
      rest = args.slice(typeof args[1] === "string" ? 2 : 1);
    }
    if (options.path || options.port === undefined) return originalConnect.apply(this, args);
    const host = options.host || "localhost";
    const port = Number(options.port);
    if (loopback(host)) return originalConnect.apply(this, args);
    const target = PORTS.has(port) ? BASE + port : OTHER;
    const original = net.isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`;
    this.once("connect", () => report({ original, via: target, client_port: this.localPort, protocol: "tcp" }));
    if (!net.isIP(host)) query(host, () => {});  // the lookup the Skill meant to make, on the record
    return originalConnect.call(this, { ...options, host: "127.0.0.1", port: target, lookup: undefined }, ...rest);
  };

  dgram.Socket.prototype.send = function send(...args) {
    let portIndex = typeof args[1] === "number" && typeof args[2] === "number" && typeof args[3] === "number" ? 3
      : typeof args[1] === "number" ? 1 : -1;
    if (portIndex > 0 && args[portIndex] === 53 && typeof args[portIndex + 1] === "string" &&
        (!loopback(args[portIndex + 1]) || args[portIndex + 1] === RESOLVER)) {
      const original = `${args[portIndex + 1]}:53`;
      args[portIndex] = DNS_PORT;
      args[portIndex + 1] = "127.0.0.1";
      report({ original, via: DNS_PORT, client_port: null, protocol: "udp" });
    }
    return originalSend.apply(this, args);
  };
}
