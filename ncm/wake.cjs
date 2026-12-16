const fs = require('fs')
const NL = String.fromCharCode(10)
const env = Object.fromEntries(fs.readFileSync('.env', 'utf8').split(NL).map(s => s.trim())
  .filter(l => l && !l.startsWith('#') && l.includes('='))
  .map(l => { const i = l.indexOf('='); return [l.slice(0, i), l.slice(i + 1).replace(/^"|"$/g, '')] }))
const MCP = 'http://localhost:8790/mcp'
let sid = null, n = 0
async function rpc(method, params, notify) {
  const h = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }
  if (sid) h['mcp-session-id'] = sid
  const body = { jsonrpc: '2.0', method, params }
  if (!notify) body.id = ++n
  const r = await fetch(MCP, { method: 'POST', headers: h, body: JSON.stringify(body) })
  sid = r.headers.get('mcp-session-id') || sid
  if (notify) return
  const t = await r.text()
  const d = t.split(NL).find(l => l.startsWith('data:'))
  return JSON.parse(d ? d.slice(5) : t)
}
async function tool(name, args) {
  const r = await rpc('tools/call', { name, arguments: args })
  const res = r.result || {}
  return res.structuredContent || JSON.parse((res.content || [{}])[0].text || '{}')
}
async function knock(text) {
  const r = await fetch(env.KNOCK_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer ' + env.KNOCK_TOKEN },
    body: JSON.stringify({ app: '网易云一起听', text, manual: true })
  })
  console.log('knock', r.status)
}
let shown = false
async function room() {
  try {
    const s = await tool('netease_together_realtime_status', {})
    if (!shown) { console.log('status keys', Object.keys(s).join(',')); shown = true }
    return s.chatRoomId || s.roomId || (s.room && (s.room.id || s.room.roomId)) || null
  } catch { return null }
}
const open = new Map()
async function sweep() {
  if (!open.size) return
  const now = await room()
  if (!now) return
  for (const [id, r] of open) {
    if (r && r !== now) {
      try { await tool('ncm_resonance_dismissed', { eventId: id }); console.log('dismiss old room', id) }
      catch (x) { console.log('dismiss fail', id, x.message) }
      open.delete(id)
    }
  }
}
async function main() {
  await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'cy-wake', version: '2' } })
  await rpc('notifications/initialized', {}, true)
  console.log('wake ready v2')
  await room()
  for (;;) {
    await sweep()
    const e = await tool('ncm_resonance_wait', { timeoutSeconds: 45 })
    if (!e.hasEvent) continue
    await tool('ncm_resonance_wait_ack', { eventId: e.eventId })
    console.log(new Date().toLocaleTimeString(), e.visibleText)
    if (e.replyPolicy === 'required') open.set(e.eventId, await room())
    if ((e.visibleText || '').includes('聊天室')) await knock('【一起听】' + (e.visibleText || ''))
  }
}
;(async () => { for (;;) { try { sid = null; await main() } catch (x) { console.log('retry', x.message); await new Promise(r => setTimeout(r, 5000)) } } })()
