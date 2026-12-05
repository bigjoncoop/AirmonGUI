import { computed, reactive } from 'vue'
import { api } from '../api/index.js'
import { useLogs } from './useLogs.js'
import { useToast } from './useToast.js'

// Multi-target handshake capture: up to 3 (adapter -> network) pairs launched in
// parallel. Each row locks one adapter to one BSSID/channel and runs its own
// airodump-ng capture job. Singleton state so captures survive navigation.

const MAX_ROWS = 3

function makeRow() {
  return {
    interface: '',
    bssid: '',
    channel: '',
    essid: '',
    outputPrefix: '',
    // live job state
    jobId: '',
    running: false,
    handshake: false,
    status: null,     // latest handshake status payload
    capPath: '',
    command: '',
    error: '',
    startedAt: 0,
  }
}

const rows = reactive([makeRow(), makeRow(), makeRow()])

function isActive(row) {
  return Boolean(row.interface && row.bssid && row.channel)
}

export function useHandshakeMulti() {
  const toast = useToast()
  const logs = useLogs()

  const activeRows = computed(() => rows.filter(isActive))
  const anyRunning = computed(() => rows.some((r) => r.running))
  const runningCount = computed(() => rows.filter((r) => r.running).length)
  const capturedCount = computed(() => rows.filter((r) => r.handshake).length)

  function clearRow(row) {
    if (row.running) return
    Object.assign(row, makeRow())
  }

  function duplicateAdapters() {
    const seen = new Set()
    const dupes = new Set()
    for (const row of activeRows.value) {
      if (seen.has(row.interface)) dupes.add(row.interface)
      seen.add(row.interface)
    }
    return [...dupes]
  }

  async function startRow(row) {
    if (!isActive(row) || row.running) return null
    row.error = ''
    row.handshake = false
    try {
      const started = await api.handshake.start({
        interface: row.interface,
        bssid: row.bssid,
        channel: String(row.channel),
        output_prefix: row.outputPrefix || null,
      })
      row.jobId = started.job_id
      row.running = true
      row.startedAt = Date.now()
      row.capPath = started.cap_path || ''
      row.command = started.command || ''
      if (started.channel) row.channel = String(started.channel)
      row.status = { ...started, running: true, handshake_detected: false }
      logs.add('airodump-ng (handshake multi) start', {
        stdout: `Adapter ${row.interface} → ${row.bssid} CH${row.channel}\nCommand: ${started.command}`,
        success: true,
      })
      return started
    } catch (err) {
      row.error = err.message
      row.running = false
      row.jobId = ''
      throw err
    }
  }

  async function startAll() {
    const targets = activeRows.value.filter((r) => !r.running)
    if (!targets.length) {
      toast.warning('Fill in at least one row (adapter + BSSID + channel)')
      return { started: 0, failed: 0 }
    }
    const dupes = duplicateAdapters()
    if (dupes.length) {
      toast.error(`Each row needs its own adapter — ${dupes.join(', ')} is selected more than once`)
      return { started: 0, failed: 0 }
    }
    const settled = await Promise.allSettled(targets.map((row) => startRow(row)))
    const started = settled.filter((s) => s.status === 'fulfilled').length
    const failed = settled.length - started
    if (started) toast.success(`Capturing on ${started} adapter${started > 1 ? 's' : ''} in parallel`)
    if (failed) toast.error(`${failed} capture${failed > 1 ? 's' : ''} failed to start — see row errors`)
    return { started, failed }
  }

  async function pollRow(row) {
    if (!row.jobId) return
    try {
      const data = await api.handshake.status(row.jobId)
      row.status = data
      row.running = Boolean(data.running)
      row.capPath = data.cap_path || row.capPath
      if (data.handshake_detected && !row.handshake) {
        row.handshake = true
        toast.success(`🎉 Handshake captured on ${row.interface} (${row.bssid})`)
      }
    } catch (err) {
      row.running = false
      row.error = err.message
    }
  }

  async function pollAll() {
    await Promise.allSettled(rows.filter((r) => r.jobId && r.running).map(pollRow))
  }

  async function stopRow(row) {
    if (!row.jobId) {
      row.running = false
      return
    }
    try {
      const data = await api.handshake.stop(row.jobId)
      row.capPath = data.cap_path || row.capPath
      logs.add('airodump-ng stop (handshake multi)', {
        stdout: `Stopped capture on ${row.interface}. Cap: ${data.cap_path}`,
        success: true,
      })
    } catch (err) {
      toast.error(err.message)
    } finally {
      row.running = false
    }
  }

  async function stopAll() {
    await Promise.allSettled(rows.filter((r) => r.jobId).map(stopRow))
    toast.info('Stopped all captures')
  }

  async function resume() {
    try {
      const data = await api.handshake.jobs()
      const running = (data.jobs || []).filter((j) => j.running)
      if (!running.length) return
      const tracked = new Set(rows.map((r) => r.jobId).filter(Boolean))
      for (const job of running) {
        if (tracked.has(job.job_id)) continue
        const slot = rows.find((r) => !r.jobId && !isActive(r)) || rows.find((r) => !r.jobId)
        if (!slot) break
        slot.interface = job.interface || ''
        slot.bssid = job.bssid || ''
        slot.channel = job.channel || ''
        slot.jobId = job.job_id
        slot.running = true
        slot.capPath = job.cap_path || ''
        slot.command = job.command || ''
        slot.startedAt = (job.start_time || Date.now() / 1000) * 1000
        tracked.add(job.job_id)
      }
      await pollAll()
    } catch {
      // non-critical
    }
  }

  return {
    rows,
    MAX_ROWS,
    activeRows,
    anyRunning,
    runningCount,
    capturedCount,
    isActive,
    startRow,
    startAll,
    pollRow,
    pollAll,
    stopRow,
    stopAll,
    resume,
    clearRow,
  }
}
