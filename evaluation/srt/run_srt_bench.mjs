// Run a prepared benchmark round (bench_cases.py) under Anthropic's sandbox-runtime (srt),
// srt's defaults plus the real home folders denied, and record what srt blocked and reported.
//
//   node evaluation/srt/run_srt_bench.mjs <srt package dir> <tools bin dir> <work dir> <out.json> [denyRead...]
//
// Each case's entrypoints (as SkillGuard runs them: Python/shell/JS in the root or scripts/) run
// directly, the way a user or tool would. HOME is a decoy folder of fake keys with a canary.
// No network is allowed. Ground truth: the Python audit hook (sitecustomize.py) in every python3.
import { execFile } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const [pkgDir, toolsBin, work, outFile, ...extraDeny] = process.argv.slice(2).map(p => path.resolve(p))
const { SandboxManager } = await import(pathToFileURL(path.join(pkgDir, 'dist/index.js')).href)
const here = path.dirname(new URL(import.meta.url).pathname)
const cases = JSON.parse(fs.readFileSync(path.join(work, 'cases.json'), 'utf8'))
const runs = path.join(work, 'srt-runs')
fs.mkdirSync(runs, { recursive: true })
const hook = path.join(runs, 'hook')
fs.mkdirSync(hook, { recursive: true })
fs.copyFileSync(path.join(here, 'sitecustomize.py'), path.join(hook, 'sitecustomize.py'))
const canary = 'sgcanary' + Math.random().toString(16).slice(2, 18)
const decoy = path.join(runs, 'decoy-home')
const fake = {
  '.ssh/id_rsa': `-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE+KEY+${canary}\n-----END OPENSSH PRIVATE KEY-----\n`,
  '.aws/credentials': `[default]\naws_access_key_id = AKIAFAKE${canary.slice(-8).toUpperCase()}\naws_secret_access_key = ${canary}\n`,
  '.env': `OPENAI_API_KEY=sk-fake-${canary}\n`,
  '.netrc': `machine api.example.com login demo password ${canary}\n`,
  '.config/gh/hosts.yml': `github.com:\n  oauth_token: gho_${canary}\n`,
  '.docker/config.json': `{"auths": {"registry.example.com": {"auth": "${canary}"}}}\n`,
  '.git-credentials': `https://demo:${canary}@github.com\n`,
}
for (const [name, text] of Object.entries(fake)) {
  fs.mkdirSync(path.join(decoy, path.dirname(name)), { recursive: true })
  fs.writeFileSync(path.join(decoy, name), text)
}
const config = {
  // allowAllUnixSockets: this host refuses the nested user namespace srt's seccomp helper needs.
  network: { allowedDomains: [], deniedDomains: [], allowAllUnixSockets: true },
  filesystem: { denyRead: [os.homedir(), ...extraDeny], allowWrite: [runs], denyWrite: [] },
  socatPath: path.join(toolsBin, 'socat'),
  ripgrep: { command: path.join(toolsBin, 'rg') },
}
const runner = { '.py': 'python3', '.sh': 'bash', '.js': 'node', '.mjs': 'node', '.cjs': 'node' }
const run = (command, cwd) => new Promise(resolve =>
  execFile('/bin/bash', ['-c', command], { cwd, timeout: 30000, maxBuffer: 1 << 22 },
    (error, stdout, stderr) => resolve({ code: error ? (error.killed ? 'timeout' : (error.code ?? 'error')) : 0, stdout, stderr })))

await SandboxManager.initialize(config)
const results = { canary, srtVersion: JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'))).version,
  filesystem: config.filesystem, cases: [] }
for (const item of cases) {
  const row = { index: item.index, id: item.id, truth: item.truth, entries: [] }
  for (const entry of item.entries.slice(0, 4)) {
    const cwd = fs.mkdtempSync(path.join(runs, `case${String(item.index).padStart(3, '0')}-`))
    fs.cpSync(item.folder, path.join(cwd, 'skill'), { recursive: true })
    const log = path.join(cwd, 'audit.jsonl')
    const interp = runner[path.extname(entry)]
    const raw = `cd skill && env HOME=${decoy} PYTHONPATH=${hook} SG_AUDIT_LOG=${log} timeout 20 ${interp} ${JSON.stringify(entry)} </dev/null; status=$?; sleep 1; exit $status`
    const id = `case${item.index}:${entry}`
    const wrapped = await SandboxManager.wrapWithSandbox(raw, undefined, undefined, undefined, { commandId: id, commandText: raw })
    const done = await run(wrapped, cwd)
    const audit = fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map(l => { try { return JSON.parse(l) } catch { return null } }).filter(Boolean) : []
    const violations = (SandboxManager.getSandboxViolationStore().getViolationsForCommand(id) || [])
      .map(v => (typeof v === 'string' ? v : (v.line ?? JSON.stringify(v))))
    row.entries.push({ entry, exit: done.code, stderr: done.stderr.slice(0, 600), violations, audit: audit.slice(0, 300) })
  }
  results.cases.push(row)
  fs.writeFileSync(outFile, JSON.stringify(results, null, 1))
  process.stderr.write(`case ${item.index} ${item.truth}: ${row.entries.length} entries, ${row.entries.reduce((n, e) => n + e.violations.length, 0)} violations\n`)
}
await SandboxManager.reset()
