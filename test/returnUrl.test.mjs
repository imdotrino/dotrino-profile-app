import { test } from 'node:test'
import assert from 'node:assert/strict'
import { safeReturnUrl } from '../src/returnUrl.js'

test('accepts the ecosystem pages and local dev', () => {
  for (const u of ['https://dotrino.com/', 'https://chess.dotrino.com/room?x=1#a', 'http://localhost:5173/x', 'http://127.0.0.1:8788/']) assert.equal(safeReturnUrl(u), u)
})
test('rejects code, other sites and look-alikes', () => {
  for (const u of ['javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'java\nscript:alert(1)', 'javascript://chess.dotrino.com/%0aalert(1)', 'data:text/html,x', 'https://evil.com', 'https://evil-dotrino.com', 'https://dotrino.com.evil.com', 'https://dotrino.com@evil.com', 'https://a:b@dotrino.com', 'http://dotrino.com', '//evil.com', '/x', '', null, undefined]) assert.equal(safeReturnUrl(u), '', String(u))
})
