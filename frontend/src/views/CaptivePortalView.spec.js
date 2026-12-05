// @vitest-environment jsdom
import { mount, flushPromises } from '@vue/test-utils'
import { vi, expect, it } from 'vitest'
import CaptivePortalView from './CaptivePortalView.vue'
import AppSidebar from '../components/AppSidebar.vue'

vi.mock('../api/index.js', () => ({api:{
  portal:vi.fn(async (path) => {
    if(path==='/configuration') return {}
    if(path==='/templates') return {templates:[{id:'welcome',name:'Welcome',html:'<h1>Hi</h1>',css:'',javascript:''}]}
    if(path==='/diagnostics') return {backend:true,adapters:[]}
    if(path==='/networks') return {networks:[{BSSID:'AA:BB:CC:DD:EE:FF',ESSID:'Reference',channel:'6',Power:'-40',Privacy:'WPA2'}]}
    if(path.startsWith('/captures')) return {captures:[]}
    return {state:'stopped',clients:[],services:{},logs:[]}
  }), toolCheck:vi.fn(async()=>({tools:{}}))
}}))

it('exposes one captive portal navigation item', async () => {
  const wrapper=mount(AppSidebar)
  await flushPromises()
  expect(wrapper.text()).toContain('Captive Portal')
  expect(wrapper.text()).not.toContain('Handshake Verification')
  wrapper.unmount()
})
it('selects a real scan result and advances through the unified workflow', async () => {
  const wrapper=mount(CaptivePortalView)
  await flushPromises()
  expect(wrapper.text()).toContain('Reference')
  const select=wrapper.findAll('button').find(b=>b.text()==='Select')
  await select.trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain('Discover and validate saved handshake')
  expect(wrapper.text()).toContain('AA:BB:CC:DD:EE:FF')
  expect(wrapper.find('input[type="password"]').exists()).toBe(true)
  const next=wrapper.findAll('button').find(b=>b.text()==='Next')
  await next.trigger('click')
  expect(wrapper.text()).toContain('Select captive portal adapter')
  wrapper.unmount()
})
