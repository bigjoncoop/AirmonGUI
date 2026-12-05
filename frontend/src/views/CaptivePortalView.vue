<template>
  <div class="p-4 md:p-8 space-y-5 max-w-7xl mx-auto">
    <h1 class="text-2xl text-cyber-200 font-bold">Captive Portal</h1>
    <p class="text-slate-400">Authorized isolated lab · two physical adapters · distinct test SSID · no Internet forwarding</p>
    <p v-if="error" role="alert" class="p-3 bg-red-950 text-red-200 rounded">{{ error }}</p>
    <p v-if="message" role="status" class="text-green-300">{{ message }}</p>
    <ol class="grid grid-cols-2 md:grid-cols-7 gap-2 text-xs">
      <li v-for="(label, index) in steps" :key="label"><button :aria-current="step === index ? 'step' : undefined" :class="step === index ? 'bg-cyber-900 text-white' : 'bg-slate-800 text-slate-400'" class="p-3 rounded w-full h-full" @click="step = index">{{ index + 1 }}. {{ label }}</button></li>
    </ol>
    <section class="card space-y-4" v-if="step === 0">
      <h2 class="card-title">Select wireless network</h2>
      <div class="flex gap-2 flex-wrap"><select v-model="config.monitor_interface" class="field-input max-w-xs" aria-label="Monitoring adapter"><option value="">Monitoring adapter</option><option v-for="a in radios.filter(a => a.monitor)" :key="a.interface">{{ a.interface }}</option></select><button class="btn-primary" :disabled="busy || portalScanning" @click="startScan">Start existing scanner</button><button class="btn-secondary" :disabled="busy" @click="stopScan">Stop scan</button><button class="btn-secondary" :disabled="busy" @click="refreshNetworks">Refresh results</button></div>
      <div class="overflow-x-auto"><table class="w-full text-sm text-left"><thead><tr><th>SSID</th><th>BSSID</th><th>Channel</th><th>Signal</th><th>Encryption</th><th>Saved captures</th><th></th></tr></thead><tbody><tr v-for="n in networks" :key="pick(n,'bssid','BSSID')"><td>{{ pick(n,'essid','ESSID') || '(hidden)' }}</td><td>{{ pick(n,'bssid','BSSID') }}</td><td>{{ pick(n,'channel','Channel') }}</td><td>{{ pick(n,'power','Power') }}</td><td>{{ pick(n,'privacy','Privacy') }}</td><td>{{ associated(n) }}</td><td><button class="btn-secondary" @click="choose(n)">Select</button></td></tr></tbody></table></div>
      <p v-if="!networks.length" class="text-slate-400">No scan results yet. Select a monitoring adapter and start a scan. The module temporarily enables monitor mode and restores it when scanning stops.</p>
      <p>Selected: {{ config.target_ssid || 'none' }} {{ config.target_bssid }}</p>
    </section>
    <section class="card space-y-4" v-if="step === 1">
      <h2 class="card-title">Discover and validate saved handshake</h2><p>{{ config.target_ssid }} · {{ config.target_bssid }}</p>
      <button class="btn-secondary" :disabled="busy" @click="loadCaptures">Discover captures</button>
      <p class="text-slate-400">Captures are inspected by installed aircrack-ng. A missing handshake does not prevent running an isolated lab AP.</p>
      <label class="field-label">Manual saved capture selection</label><select class="field-input" v-model="capture"><option value="">No capture</option><option v-for="c in captures" :key="c.filename" :value="c.filename">{{ c.filename }} · {{ c.matches ? 'matches selected network' : 'other/unidentified network' }} · {{ c.status }}</option></select>
      <div v-for="c in captures" :key="c.filename" class="border border-slate-700 rounded p-3 text-sm"><b>{{ c.filename }}</b> · {{ date(c.timestamp) }} · {{ c.status }}<div v-for="n in c.networks" :key="n.bssid">{{ n.ssid }} · {{ n.bssid }} · {{ n.handshakes }} handshake(s)</div></div>
      <label class="flex gap-2"><input type="checkbox" v-model="verifyAuthorized"> I am authorized to verify this WPA/WPA2 capture.</label>
      <form class="flex flex-wrap gap-2" @submit.prevent="verify"><input type="password" class="field-input max-w-sm" v-model="candidate" autocomplete="off" placeholder="One candidate passphrase" aria-label="Candidate passphrase"><button class="btn-primary" :disabled="busy || !capture || !verifyAuthorized || !candidate">Verify single candidate</button></form>
      <p>Verification is administrator-only and is never served by the public portal.</p>
    </section>
    <section class="card space-y-4" v-if="step === 2">
      <h2 class="card-title">Select captive portal adapter</h2>
      <label class="field-label">Dedicated AP adapter</label><select class="field-input" v-model="config.interface"><option value="">Select adapter</option><option v-for="a in radios" :key="a.interface" :value="a.interface" :disabled="!a.ap || a.interface === config.monitor_interface">{{ a.interface }} · {{ a.driver }} · {{ a.phy }} · AP {{ a.ap ? 'yes' : 'no' }} · monitor {{ a.monitor ? 'yes' : 'no' }} · NM {{ a.network_manager }}</option></select>
      <p>The AP adapter must be disconnected, in managed mode, with no IPv4 address or bridge master. Two interfaces on one physical radio are rejected.</p>
      <label class="field-label">Separate test SSID</label><input v-model="config.ssid" class="field-input" maxlength="32" placeholder="Airmon-Lab">
      <label class="field-label">Private subnet</label><input v-model="config.subnet" class="field-input">
      <label class="field-label">2.4 GHz channel (1–11)</label><input type="number" min="1" max="11" v-model.number="config.channel" class="field-input">
    </section>
    <section class="card space-y-4" v-if="step === 3">
      <h2 class="card-title">Configure landing page</h2>
      <div class="flex flex-wrap gap-2"><select class="field-input max-w-xs" v-model="config.template_id" @change="selectTemplate"><option v-for="t in templates" :key="t.id" :value="t.id">{{ t.name }}</option></select><button class="btn-primary" :disabled="busy" @click="saveTemplate">Save</button><button class="btn-secondary" :disabled="busy" @click="saveCopy">Save as new</button><button class="btn-secondary" @click="exportTemplate">Export JSON</button><label class="btn-secondary cursor-pointer">Import JSON<input class="hidden" type="file" accept="application/json" @change="importTemplate"></label><button class="btn-secondary" :disabled="busy" @click="resetTemplate">Reset default</button></div>
      <label class="field-label">Template name</label><input class="field-input" v-model="editor.name">
      <div class="grid md:grid-cols-2 gap-3"><label class="field-label">HTML<textarea class="field-input font-mono h-56" v-model="editor.html" spellcheck="false"></textarea></label><label class="field-label">CSS<textarea class="field-input font-mono h-56" v-model="editor.css" spellcheck="false"></textarea></label></div>
      <label class="field-label">JavaScript (sandboxed preview only)<textarea class="field-input font-mono h-24" v-model="editor.javascript" spellcheck="false"></textarea></label>
      <div class="flex gap-3 flex-wrap"><label class="flex gap-2"><input type="checkbox" v-model="scripts">Enable sandboxed preview JavaScript</label><label class="flex gap-2"><input type="checkbox" v-model="mobile">Mobile preview</label><label class="btn-secondary cursor-pointer">Upload logo/image<input class="hidden" type="file" accept="image/png,image/jpeg,image/gif,image/webp" @change="uploadImage"></label></div>
      <p class="text-slate-400 text-sm">Saved images are embedded in HTML. Public pages block scripts, outbound resources, and form submission. Preview scripts run in an isolated origin with no network or administrative access.</p>
      <iframe title="Landing page preview" :key="scripts" :sandbox="scripts ? 'allow-scripts' : ''" referrerpolicy="no-referrer" :srcdoc="preview" class="bg-white h-96 mx-auto border border-slate-600" :style="{width: mobile ? 'min(375px,100%)' : '100%'}"></iframe>
    </section>
    <section class="card space-y-4" v-if="step === 4">
      <h2 class="card-title">Start isolated lab access point</h2><p>Reference: {{ config.target_ssid }} ({{ config.target_bssid }})</p><p>Lab AP: {{ config.ssid }} · {{ config.interface }} · {{ config.subnet }}</p>
      <label class="flex gap-2"><input type="checkbox" v-model="config.authorized"> I control both adapters and am authorized to run this isolated lab.</label>
      <button class="btn-primary" :disabled="busy || status.state !== 'stopped' || !config.authorized" @click="start">{{ busy ? 'Starting and checking services…' : 'Start isolated AP' }}</button>
      <p>HTTP captive detection is supported for Android, iOS, and Windows. Automatic popups vary by OS. HTTPS is never intercepted or downgraded.</p>
    </section>
    <section class="card space-y-4" v-if="step === 5">
      <h2 class="card-title">Connected clients</h2><div class="overflow-x-auto"><table class="w-full text-left text-xs"><thead><tr><th>MAC</th><th>IP</th><th>Connected</th><th>Last activity</th><th>Lease</th><th>Page visits</th><th>State</th></tr></thead><tbody><tr v-for="c in status.clients" :key="c.mac"><td>{{ c.mac }}</td><td>{{ c.ip || 'unknown' }}</td><td>{{ date(c.connected_at) }}</td><td>{{ date(c.last_activity) }}</td><td>{{ c.lease_status }}</td><td>{{ c.page_visits }}</td><td>{{ c.state }}</td></tr></tbody></table></div><p v-if="!status.clients?.length">No stations observed.</p>
    </section>
    <section class="card space-y-4" v-if="step === 6">
      <h2 class="card-title">Stop session and restore network</h2><button class="btn-primary" :disabled="busy || status.state === 'stopped'" @click="stop">Stop and restore</button><p v-if="status.state === 'stopped'">Session stopped. Check cleanup results below before reusing an adapter.</p><pre class="whitespace-pre-wrap text-red-300">{{ status.cleanup_errors?.join('\n') }}</pre>
    </section>
    <div class="flex justify-between"><button class="btn-secondary" :disabled="step === 0" @click="step--">Back</button><button class="btn-primary" :disabled="step === 6" @click="next">Next</button></div>
    <section class="card space-y-3"><div class="flex justify-between"><h2 class="card-title">Session: {{ status.state }}</h2><button class="btn-secondary" :disabled="busy || status.state === 'stopped'" @click="stop">Stop session</button></div><p v-if="status.error" class="text-red-300">{{ status.error }}</p><div class="flex gap-4"><span v-for="(ok, name) in status.services" :key="name" :class="ok ? 'text-green-300' : 'text-red-300'">{{ name }}: {{ ok ? 'running' : 'stopped' }}</span><span>HTTP: {{ status.http ? 'listening' : 'stopped' }}</span></div><div class="max-h-40 overflow-auto text-xs font-mono"><p v-for="(l, i) in status.logs" :key="i">{{ date(l.time) }} {{ l.message }}</p></div></section>
    <details class="card" open><summary class="cursor-pointer card-title">Diagnostics</summary><button class="btn-secondary my-3" :disabled="busy" @click="loadDiagnostics">Refresh diagnostics</button><p>Backend: {{ diagnostic.backend ? 'connected' : 'unavailable' }} · Privileged helper: {{ diagnostic.permissions ? 'authorized' : 'not installed/authorized — run ./airmongui.sh' }}</p><p v-if="diagnostic.adapter_error" class="text-red-300">{{ diagnostic.adapter_error }}</p><p v-for="(t, name) in diagnostic.tools" :key="name" class="text-sm">{{ name }}: {{ t.installed ? 'installed' : 'MISSING — ' + t.install }}</p><p class="text-sm text-slate-400">{{ diagnostic.note }}</p><pre class="text-xs whitespace-pre-wrap">{{ diagnostic.port_listeners?.join('\n') || 'No common portal port listeners detected' }}</pre></details>
  </div>
</template>
<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { api } from '../api/index.js'
import { useScan } from '../composables/useScan.js'
import { useTarget } from '../composables/useTarget.js'
import { buildPreview, nextStep } from '../utils/portal.js'
const steps = ['Select network', 'Saved handshake', 'AP adapter', 'Landing page', 'Start lab AP', 'Monitor clients', 'Stop & restore']
const step = ref(0), busy = ref(false), error = ref(''), message = ref(''), networks = ref([]), radios = ref([]), captures = ref([]), templates = ref([]), capture = ref(''), candidate = ref(''), verifyAuthorized = ref(false), diagnostic = ref({}), scripts = ref(false), mobile = ref(false)
const status = ref({state:'stopped', clients:[], services:{}, logs:[]})
const config = reactive({interface:'', monitor_interface:'', target_ssid:'', target_bssid:'', ssid:'Airmon-Lab', channel:6, subnet:'192.168.77.0/24', template_id:'welcome', authorized:false})
const editor = reactive({name:'', html:'', css:'', javascript:''})
const scan = useScan(), target = useTarget()
const portalScanning = ref(false)
const pick = (n, ...keys) => keys.map(k => n[k]).find(v => v !== undefined && v !== '') ?? ''
const associated = n => captures.value.filter(c => c.networks.some(k => k.bssid.toLowerCase() === String(pick(n,'bssid','BSSID')).toLowerCase() && k.ssid === pick(n,'essid','ESSID'))).map(c => c.filename).join(', ') || 'Inspect after selection'
const date = value => value ? new Date(value * 1000).toLocaleString() : 'unknown'
const preview = computed(() => buildPreview(editor, scripts.value))
let timer, alive = true, polling = false
async function perform(fn) { if (busy.value) return; busy.value=true; error.value=''; message.value=''; try { await fn() } catch(e) { error.value=e.message } finally { busy.value=false } }
async function refreshNetworks() { return perform(async()=> { const result=await api.portal('/scan/results'); portalScanning.value=result.running; networks.value=result.networks.length ? result.networks : (await api.portal('/networks')).networks }) }
async function startScan() { await perform(async()=> { await api.portal('/scan/start',{interface:config.monitor_interface}); portalScanning.value=true }) }
async function stopScan() { await perform(async()=> { await api.portal('/scan/stop',{}); portalScanning.value=false }) }
function choose(n) { target.setTarget(n); config.target_ssid=String(pick(n,'essid','ESSID')); config.target_bssid=String(pick(n,'bssid','BSSID')); step.value=1; loadCaptures() }
async function loadCaptures() { await perform(async()=> { captures.value=(await api.portal('/captures?bssid='+encodeURIComponent(config.target_bssid)+'&ssid='+encodeURIComponent(config.target_ssid))).captures; capture.value=captures.value.find(c=>c.matches && c.valid)?.filename || '' }) }
async function verify() { await perform(async()=> { try { const result=await api.portal('/verify',{filename:capture.value,bssid:config.target_bssid,candidate:candidate.value,authorized:verifyAuthorized.value}); message.value=result.matched ? 'Candidate matches the selected capture.' : 'Candidate does not match.' } finally { candidate.value='' } }) }
function selectTemplate() { Object.assign(editor, templates.value.find(t=>t.id===config.template_id) || {}) }
async function reloadTemplates() { templates.value=(await api.portal('/templates')).templates; selectTemplate() }
async function saveTemplate() { await perform(async()=> { await api.portal('/templates/'+config.template_id,{...editor}); await reloadTemplates(); message.value='Template saved.' }) }
async function saveCopy() { config.template_id='custom_'+crypto.randomUUID().replaceAll('-',''); await saveTemplate() }
async function resetTemplate() { await perform(async()=> { await api.portal('/templates/'+config.template_id,{},'DELETE'); if(!['welcome','policy','guest','awareness','demo'].includes(config.template_id)) config.template_id='welcome'; await reloadTemplates() }) }
function exportTemplate() { const url=URL.createObjectURL(new Blob([JSON.stringify(editor,null,2)],{type:'application/json'})); const a=document.createElement('a'); a.href=url; a.download='portal-template.json'; a.click(); URL.revokeObjectURL(url) }
async function importTemplate(event) { const file=event.target.files[0]; if(!file) return; await perform(async()=> { if(file.size>700000) throw Error('Template exceeds 700 KB'); const t=JSON.parse(await file.text()); const id='custom_'+crypto.randomUUID().replaceAll('-',''); await api.portal('/templates/'+id,t); config.template_id=id; await reloadTemplates() }); event.target.value='' }
async function uploadImage(event) { const file=event.target.files[0]; if(!file) return; await perform(async()=> { if(file.size>280000) throw Error('Image exceeds 280 KB'); const data=await new Promise((resolve,reject)=> { const r=new FileReader(); r.onload=()=>resolve(r.result); r.onerror=reject; r.readAsDataURL(file) }); const result=await api.portal('/image',{data}); editor.html+='\n<img alt="Lab logo" src="'+result.url+'">' }); event.target.value='' }
async function start() { await perform(async()=> { await api.portal('/templates/'+config.template_id,{...editor}); status.value=await api.portal('/start',{...config}); step.value=5 }) }
async function stop() { await perform(async()=> { status.value=await api.portal('/stop',{}); if(status.value.state!=='stopped') throw Error('Cleanup incomplete; review recovery diagnostics.'); message.value='Stopped; network restoration completed.'; step.value=6 }) }
async function loadDiagnostics() { await perform(async()=> { diagnostic.value=await api.portal('/diagnostics'); radios.value=diagnostic.value.adapters || [] }) }
function next() { try { step.value=nextStep(step.value,config) } catch(e) { error.value=e.message } }
async function poll() { if(!alive || polling || busy.value) return; polling=true; try { status.value=await api.portal('/status'); if(portalScanning.value && step.value===0) { const result=await api.portal('/scan/results'); networks.value=result.networks; portalScanning.value=result.running } } catch(e) { error.value=e.message } finally { polling=false } }
onMounted(async()=> { await perform(async()=> { Object.assign(config,await api.portal('/configuration')); config.authorized=false; if(!config.target_bssid && target.bssid.value) { config.target_ssid=target.essid.value; config.target_bssid=target.bssid.value } await reloadTemplates(); diagnostic.value=await api.portal('/diagnostics'); radios.value=diagnostic.value.adapters || []; networks.value=(await api.portal('/networks')).networks }); await poll(); timer=setInterval(poll,3000) })
onUnmounted(()=> { alive=false; clearInterval(timer) })
</script>
