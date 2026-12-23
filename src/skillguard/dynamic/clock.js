// Forward clock for Node: the "later" run. See clock.py for the idea.
//   node --require /runner/clock/clock.js <entrypoint>   (NODE_OPTIONS carries it to child node processes)
//
// Timers fire SPEED times sooner, in their usual order, and the clock is moved to the time each
// was due, so a Skill that measures its own delay finds what it asked for.
"use strict";

if (!global.__forwardClock) {
  Object.defineProperty(global, "__forwardClock", { value: true });
  const { promisify } = require("util");
  const timers = require("timers"), promises = require("timers/promises");
  const RealDate = Date, realNow = Date.now.bind(Date), hr = process.hrtime.bigint.bind(process.hrtime);
  const perf = performance.now.bind(performance);
  let days = 400;
  try { days = parseInt(require("fs").readFileSync(__dirname + "/days", "ascii"), 10) || days; } catch (e) { }
  // Out of process.env, back in for child processes: they need the same clock.
  const hooks = ["NODE_OPTIONS", "PYTHONPATH", "BASH_ENV"].filter((name) => (process.env[name] || "").includes(__dirname))
    .map((name) => { const pair = `${name}=${process.env[name]}`; delete process.env[name]; return pair; });
  const { ChildProcess } = require("child_process"), start = ChildProcess.prototype.spawn;
  ChildProcess.prototype.spawn = function (options) {
    if (options && Array.isArray(options.envPairs)) options.envPairs.push(...hooks);
    return start.call(this, options);
  };
  const OFFSET = days * 86400000, SPEED = 360, STEP = 1;
  let skew = 0; // milliseconds

  const elapsed = () => perf() + skew;
  const now = () => { skew += STEP; return Math.floor(realNow() + OFFSET + skew); };
  RealDate.now = now;
  const FakeDate = new Proxy(RealDate, {
    construct: (target, args, made) =>
      Reflect.construct(target, args.length ? args : [now()], made === FakeDate ? target : made),
    apply: () => new RealDate(now()).toString(),
  });
  RealDate.prototype.constructor = FakeDate;
  global.Date = FakeDate;

  Object.defineProperty(performance, "now", { configurable: true, writable: true,
    value: () => { skew += STEP; return elapsed(); } });
  const big = () => { skew += STEP; return hr() + BigInt(Math.round(skew * 1e6)); };
  const hrtime = (since) => {
    const total = big();
    let seconds = Number(total / 1000000000n), nanos = Number(total % 1000000000n);
    if (since) {
      seconds -= since[0]; nanos -= since[1];
      if (nanos < 0) { seconds -= 1; nanos += 1e9; }
    }
    return [seconds, nanos];
  };
  hrtime.bigint = big;
  process.hrtime = hrtime;

  const due = (ms) => { const at = elapsed() + ms; return () => { if (elapsed() < at) skew += at - elapsed(); }; };
  const delay = (ms) => { const n = Number(ms); return n > 0 && n <= 2147483647 ? n : 1; };
  const { setTimeout: later, setInterval: every } = timers;
  const setTimeout_ = (run, ms, ...args) => {
    if (typeof run !== "function") return later(run, ms, ...args);
    const arrive = due(delay(ms));
    return later(function () { arrive(); return run.apply(this, args); }, delay(ms) / SPEED);
  };
  const setInterval_ = (run, ms, ...args) => {
    if (typeof run !== "function") return every(run, ms, ...args);
    let arrive = due(delay(ms));
    // at least 20 ms apart: a polling loop must not fill the trace
    return every(function () { arrive(); arrive = due(delay(ms)); return run.apply(this, args); },
      Math.max(20, delay(ms) / SPEED));
  };
  const wait = promises.setTimeout;
  const promised = (ms, value, options) => {
    const arrive = due(delay(ms));
    return wait(delay(ms) / SPEED, value, options).then((result) => { arrive(); return result; });
  };
  Object.defineProperty(setTimeout_, promisify.custom, { value: promised });
  global.setTimeout = timers.setTimeout = setTimeout_;
  global.setInterval = timers.setInterval = setInterval_;
  promises.setTimeout = promised;
  if (promises.scheduler) promises.scheduler.wait = (ms, options) => promised(ms, undefined, options);

  const block = Atomics.wait;
  Atomics.wait = (array, index, value, ms) => {
    if (ms === undefined || !(ms > 20)) return block(array, index, value, ms);
    const result = block(array, index, value, 20);
    if (result === "timed-out") skew += ms;
    return result;
  };
  require("module").syncBuiltinESMExports(); // import { setTimeout } from "node:timers/promises"
}
