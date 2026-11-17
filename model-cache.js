// Where the AI model is kept in the browser (Cache Storage), shared by the page and worker.js.
// Kept free of other imports so the page can check or delete the model without starting the worker.
export const MODEL_BASE = new URL('./model/g2pii-v1/', import.meta.url).href
export const MODEL_CACHE = 'gliner2-pii-v2'
export const OLD_CACHES = ['gliner2-pii-q4-v1'] // earlier 470 MB model: removed to free space

export async function openModelCache() {
  try { return await caches.open(MODEL_CACHE) } catch { return null } // no Cache Storage (private mode, http)
}

// True when the manifest, tokenizer and every model part are stored.
export async function isModelCached() {
  try { if (!(await caches.has(MODEL_CACHE))) return false } catch { return false } // checking must not create it
  const c = await openModelCache()
  if (!c) return false
  try {
    const m = await c.match(MODEL_BASE + 'manifest.json')
    if (!m) return false
    const { parts } = await m.json()
    for (const f of ['tokenizer.json', 'tokenizer_config.json', ...parts]) if (!(await c.match(MODEL_BASE + f))) return false
    return true
  } catch { return false }
}

export async function deleteModelCaches() {
  for (const name of [MODEL_CACHE, ...OLD_CACHES]) { try { await caches.delete(name) } catch { /* ignore */ } }
}
