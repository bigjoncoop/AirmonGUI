export function buildPreview(template, scripts = false) {
  const csp = `default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src ${scripts ? "'unsafe-inline'" : "'none'"}; connect-src 'none'; form-action 'none'; base-uri 'none'`
  return `<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="${csp}"><meta name="viewport" content="width=device-width,initial-scale=1"><style>${template.css || ''}</style></head><body>${template.html || ''}${scripts ? '<script>' + (template.javascript || '') + '</script>' : ''}</body></html>`
}
export function nextStep(step, config) {
  if (step === 0 && (!config.target_ssid || !config.target_bssid)) throw Error('Select a visible network first.')
  if (step === 2 && (!config.interface || !config.monitor_interface || config.interface === config.monitor_interface || !config.ssid || config.ssid.toLowerCase() === config.target_ssid.toLowerCase())) throw Error('Select two independent adapters and a distinct test SSID.')
  return Math.min(step + 1, 6)
}
