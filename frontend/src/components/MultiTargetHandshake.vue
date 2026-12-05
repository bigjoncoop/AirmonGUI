<template>
  <div class="space-y-5">
    <div class="alert-info">
      <span class="text-xl shrink-0">🤝</span>
      <div>
        <p class="font-bold">Multi-Target Capture — up to {{ MAX_ROWS }} adapters at once</p>
        <p class="mt-1 text-cyber-400/80">
          Pair each wireless adapter with one network. <strong>Start All</strong> locks every adapter
          to its own BSSID/channel and captures in parallel. Give every row its own adapter.
        </p>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h3 class="card-title">Capture Targets</h3>
        <div class="flex items-center gap-2">
          <span v-if="capturedCount" class="badge-success">{{ capturedCount }} 🎉 captured</span>
          <span v-if="runningCount" class="badge-success">{{ runningCount }} running</span>
          <span v-else-if="!capturedCount" class="badge-neutral">Idle</span>
        </div>
      </div>

      <div class="space-y-4">
        <div
          v-for="(row, i) in rows"
          :key="i"
          class="rounded-xl border p-4"
          :class="row.handshake
            ? 'border-green-600/50 bg-green-950/20'
            : row.running
            ? 'border-amber-600/40 bg-amber-950/10'
            : row.error
            ? 'border-red-600/40 bg-red-950/10'
            : 'border-slate-700/60 bg-slate-900/40'"
        >
          <div class="flex items-center justify-between mb-3">
            <div class="flex items-center gap-2">
              <span
                class="w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold"
                :class="row.running ? 'bg-amber-500 text-slate-950' : row.handshake ? 'bg-green-500 text-slate-950' : 'bg-slate-800 text-slate-400 border border-slate-600'"
              >{{ i + 1 }}</span>
              <span class="text-sm font-semibold text-slate-300">Adapter → Network</span>
              <span v-if="row.running" class="flex items-center gap-1.5 text-xs text-amber-400">
                <span class="w-1.5 h-1.5 bg-amber-500 rounded-full animate-pulse"></span>
                capturing · {{ elapsed(row) }}s
              </span>
              <span v-if="row.handshake" class="text-xs text-green-300 font-bold">🎉 handshake</span>
            </div>
            <div class="flex gap-1">
              <button
                v-if="row.running"
                @click="stopRow(row)"
                class="btn-ghost btn-sm text-red-400 hover:text-red-300"
              >⏹ Stop</button>
              <button
                v-else
                @click="startOne(row)"
                :disabled="!isActive(row)"
                class="btn-ghost btn-sm text-cyber-400 hover:text-cyber-300 disabled:opacity-30"
              >▶ Start</button>
              <button
                v-if="row.capPath && !row.running"
                @click="crack(row)"
                class="btn-ghost btn-sm text-green-400 hover:text-green-300"
              >🔓 Crack</button>
              <button
                v-if="!row.running && (isActive(row) || row.jobId)"
                @click="clearRow(row)"
                class="btn-ghost btn-sm text-slate-500 hover:text-slate-300"
              >Clear</button>
            </div>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <!-- Adapter -->
            <div>
              <label class="field-label">Adapter *</label>
              <select v-model="row.interface" :disabled="row.running" class="field-select">
                <option value="" disabled>Select…</option>
                <option v-for="iface in interfaces" :key="iface.interface" :value="iface.interface">
                  {{ iface.interface }}{{ iface.monitor_mode ? ' ✓' : '' }}
                </option>
              </select>
            </div>

            <!-- Network pick -->
            <div>
              <label class="field-label">Network</label>
              <select
                :value="''"
                @change="applyNetwork(row, $event)"
                :disabled="row.running"
                class="field-select"
              >
                <option value="">{{ networks.length ? 'Pick from scan…' : 'No scan results' }}</option>
                <option v-for="(net, n) in networks" :key="n" :value="n">
                  {{ netLabel(net) }}
                </option>
              </select>
            </div>

            <!-- BSSID -->
            <div>
              <label class="field-label">Target BSSID *</label>
              <input
                v-model="row.bssid"
                :disabled="row.running"
                class="field-input"
                placeholder="AA:BB:CC:DD:EE:FF"
                spellcheck="false"
              />
            </div>

            <!-- Channel -->
            <div>
              <label class="field-label">Channel *</label>
              <input
                v-model="row.channel"
                :disabled="row.running"
                class="field-input"
                placeholder="e.g. 6"
                spellcheck="false"
              />
            </div>

            <!-- Output prefix -->
            <div>
              <label class="field-label">Output prefix</label>
              <input
                v-model="row.outputPrefix"
                :disabled="row.running"
                class="field-input"
                placeholder="auto"
                spellcheck="false"
              />
            </div>
          </div>

          <!-- Per-row status -->
          <div v-if="row.error" class="mt-3 text-xs text-red-300 font-mono">⚠ {{ row.error }}</div>
          <div v-else-if="row.jobId || row.capPath" class="mt-3 text-xs space-y-1">
            <div class="flex flex-wrap items-center gap-2">
              <span
                :class="row.handshake ? 'badge-success' : row.running ? 'badge-warning' : 'badge-neutral'"
              >{{ row.handshake ? 'handshake captured' : row.running ? 'waiting for handshake…' : 'stopped' }}</span>
              <span v-if="row.status?.cap_size" class="text-slate-500">{{ formatSize(row.status.cap_size) }}</span>
            </div>
            <div v-if="row.capPath" class="font-mono text-slate-400 break-all">{{ row.capPath }}</div>
            <div v-if="row.status?.log_tail" class="terminal mt-1 max-h-28 overflow-y-auto whitespace-pre-wrap" :class="row.handshake && 'text-green-300'">{{ row.status.log_tail }}</div>
          </div>
        </div>
      </div>

      <div class="flex flex-wrap gap-3 mt-5">
        <button @click="onStartAll" :disabled="!activeRows.length || starting" class="btn-primary">
          <span v-if="starting" class="inline-block w-3 h-3 border-2 border-white/30 border-t-white rounded-full animate-spin mr-1"></span>
          ▶ Start All ({{ activeRows.length }})
        </button>
        <button @click="stopAll" :disabled="!anyRunning" class="btn-danger">⏹ Stop All</button>
        <p class="text-xs text-slate-500 self-center">
          Run a scan first to pick networks from the dropdowns, or type BSSID/channel by hand.
          Use the Deauth tool (multi-target) to force reconnects while these capture.
        </p>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useInterfaces } from '../composables/useInterfaces.js'
import { useScan } from '../composables/useScan.js'
import { useHandshakeMulti } from '../composables/useHandshakeMulti.js'
import { useTarget } from '../composables/useTarget.js'
import { useNav } from '../composables/useNav.js'

const { interfaces } = useInterfaces()
const { results } = useScan()
const { setCrackFile } = useTarget()
const { navigate } = useNav()
const {
  rows, MAX_ROWS, activeRows, anyRunning, runningCount, capturedCount,
  isActive, startRow, startAll, pollAll, stopRow, stopAll, clearRow, resume,
} = useHandshakeMulti()

const starting = ref(false)
let pollTimer = null

const networks = computed(() => results.networks || [])

function pick(obj, keys) {
  for (const key of keys) {
    const v = obj[key]
    if (v && String(v).trim() !== '') return String(v).trim()
  }
  return ''
}

function netLabel(net) {
  const essid = pick(net, ['ESSID', 'essid']) || '<hidden>'
  const bssid = pick(net, ['BSSID', 'bssid'])
  const ch = pick(net, ['channel', 'Channel', ' channel'])
  return `${essid} · ${bssid}${ch ? ` · CH${ch}` : ''}`
}

function applyNetwork(row, event) {
  const idx = event.target.value
  if (idx === '' || idx == null) return
  const net = networks.value[Number(idx)]
  if (!net) return
  row.bssid = pick(net, ['BSSID', 'bssid'])
  const ch = pick(net, ['channel', 'Channel', ' channel'])
  if (ch) row.channel = ch
  const essid = pick(net, ['ESSID', 'essid'])
  if (essid) row.essid = essid
  event.target.value = ''
}

function elapsed(row) {
  if (row.status?.elapsed != null && row.running) return row.status.elapsed
  if (!row.startedAt) return 0
  return Math.max(0, Math.round((Date.now() - row.startedAt) / 1000))
}

function formatSize(bytes) {
  if (!bytes) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}

function crack(row) {
  if (row.capPath) setCrackFile(row.capPath)
  navigate('crack')
}

async function startOne(row) {
  try { await startRow(row) } catch { /* error surfaced on row */ }
}

async function onStartAll() {
  starting.value = true
  try {
    await startAll()
  } finally {
    starting.value = false
  }
}

onMounted(async () => {
  await resume()
  clearInterval(pollTimer)
  pollTimer = setInterval(pollAll, 2000)
})

onUnmounted(() => clearInterval(pollTimer))
</script>
