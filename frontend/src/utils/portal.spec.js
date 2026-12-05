import { describe, it, expect } from 'vitest'
import { buildPreview, nextStep } from './portal.js'
import { localRequestAllowed } from '../../vite.config.js'

describe('Portal security and navigation', () => {
  it('requires a selected network and distinct adapters and SSID', () => {
    expect(() => nextStep(0, {})).toThrow('Select')
    expect(nextStep(0, {target_ssid:'Reference', target_bssid:'aa'})).toBe(1)
    expect(() => nextStep(2,{interface:'a',monitor_interface:'a',ssid:'Lab',target_ssid:'Reference'})).toThrow()
    expect(() => nextStep(2,{interface:'a',monitor_interface:'b',ssid:'Reference',target_ssid:'Reference'})).toThrow()
    expect(nextStep(2,{interface:'a',monitor_interface:'b',ssid:'Lab',target_ssid:'Reference'})).toBe(3)
  })
  it('isolates preview networking and disables scripts by default', () => {
    const template = {html:'<h1>Lab</h1>',css:'body{}',javascript:'alert(1)'}
    expect(buildPreview(template)).toContain("script-src 'none'")
    expect(buildPreview(template)).not.toContain('alert(1)')
    expect(buildPreview(template,true)).toContain('alert(1)')
    expect(buildPreview(template,true)).toContain("connect-src 'none'")
    expect(buildPreview(template,true)).toContain("form-action 'none'")
  })
  it('local proxy rejects remote peers, hostile origins, DNS rebinding and cross-site fetches', () => {
    const request = {socket:{remoteAddress:'127.0.0.1'},headers:{host:'localhost:5173',origin:'http://localhost:5173','sec-fetch-site':'same-origin'}}
    expect(localRequestAllowed(request)).toBe(true)
    expect(localRequestAllowed({...request,socket:{remoteAddress:'192.168.1.3'}})).toBe(false)
    for(const headers of [{host:'evil.example:5173'},{origin:'https://evil.example'},{'sec-fetch-site':'cross-site'}]) {
      expect(localRequestAllowed({...request,headers:{...request.headers,...headers}})).toBe(false)
    }
  })
})
