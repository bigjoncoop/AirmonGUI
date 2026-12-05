import { computed, reactive } from 'vue'
import { api } from '../api/index.js'
import { useLogs } from './useLogs.js'
import { useToast } from './useToast.js'

// Multi-target deauth: up to 3 (adapter -> network) pairs launched in parallel.
// Each row maps one wireless adapter to one target network and tracks its own
// background aireplay-ng job. State is a singleton so running jobs survive view
// navigation and can be re-adopted by resume().

const MAX_ROWS = 3

function makeRow() {
  return {
    interface: '',
    bssid: '',
    channel: '',
    client: '',
    count: 10,
    // live job state
    jobId: '',
    running: false,
    status: null,     // latest deauthStatus payload
    error: '',
    startedAt: 0,
  }
}

const rows = reactive([makeRow(), makeRow(), makeRow()])

function isActive(row) {
  return Boolean(row.interface && row.bssid)
}

export function useDeauthMulti() {
  const toast = useToast()
  const logs = useLogs()

  const activeRows = computed(() => rows.filter(isActive))
  const anyRunning = computed(() => rows.some((r) => r.running))
  const runningCount = computed(() => rows.filter((r) => r.running).length)

  function reset() {
    rows.forEach((row) => Object.assign(row, makeRow()))
  }

  function clearRow(row) {
    if (row.running) return
    Object.assign(row, makeRow())
  }

  // Validate adapters are distinct across the rows the user intends to launch.
  // A single radio cannot sit on three channels at once, so each pair needs its
  // own adapter.
  function duplicateAdapters() {
    const seen = new Set()
    const dupes = new Set()
    for (const row of activeRows.value) {
      const key = row.interface
      if (seen.has(key)) dupes.add(key)
      seen.add(key)
    }
    return [...dupes]
  }

  async function startRow(row) {
    if (!isActive(row) || row.running) return null
    row.error = ''
    try {
      const started = await api.aireplay.startDeauth({
        interface: row.interface,
        bssid: row.bssid,
        client: row.client || null,
        count: Number.isFinite(row.count) ? row.count : 0,
        channel: row.channel ? parseInt(row.channel) : null,
      })
      row.jobId = started.job_id
      row.running = true
      row.startedAt = Date.now()
      row.status = { ...started, success: true, running: true, returncode: null, stdout: '', stderr: '' }
      logs.add('aireplay-ng --deauth (multi) start', {
        stdout: `Adapter ${row.interface} → ${row.bssid}${row.channel ? ` CH${row.channel}` : ''}\nCommand: ${started.command}`,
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
      toast.warning('Fill in at least one row (adapter + target BSSID)')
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
    if (started) toast.success(`Started ${started} deauth job${started > 1 ? 's' : ''} in parallel`)
    if (failed) toast.error(`${failed} job${failed > 1 ? 's' : ''} failed to start — see row errors`)
    return { started, failed }
  }

  async function pollRow(row) {
    if (!row.jobId) return
    try {
      const data = await api.aireplay.deauthStatus(row.jobId)
      row.status = data
      row.running = Boolean(data.running)
      if (!data.running) {
        logs.add(data.stopped ? 'aireplay-ng --deauth (multi) cancelled' : 'aireplay-ng --deauth (multi)', data)
        row.jobId = data.stopped ? '' : row.jobId
      }
    } catch (err) {
      // A 404 means the job is gone (server restart) — mark it stopped.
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
      const data = await api.aireplay.stopDeauth(row.jobId)
      row.status = data
      row.running = false
      logs.add('aireplay-ng --deauth (multi) cancelled', data)
    } catch (err) {
      toast.error(err.message)
    } finally {
      row.running = false
      row.jobId = ''
    }
  }

  async function stopAll() {
    await Promise.allSettled(rows.filter((r) => r.jobId).map(stopRow))
    toast.info('Stopped all deauth jobs')
  }

  // Re-adopt any deauth jobs still running on the backend (after navigation or a
  // UI reload) into free rows so they keep showing live status.
  async function resume() {
    try {
      const data = await api.aireplay.deauthJobs()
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
        slot.client = job.client || ''
        slot.count = job.count ?? 0
        slot.jobId = job.job_id
        slot.running = true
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
    isActive,
    startRow,
    startAll,
    pollRow,
    pollAll,
    stopRow,
    stopAll,
    resume,
    reset,
    clearRow,
  }
}
