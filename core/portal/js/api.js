// Explicit HTTP boundary for portal API requests.

export function createApiClient(fetchFn = globalThis.fetch) {
  return async function api(method, path, body) {
    const upper = String(method || 'GET').toUpperCase();
    const isMutation = upper === 'POST' || upper === 'PUT' || upper === 'PATCH';
    const hasPayload = body !== undefined || isMutation;
    const r = await fetchFn('/api' + path, {
      method: upper,
      headers: hasPayload ? { 'Content-Type': 'application/json' } : {},
      body: hasPayload ? JSON.stringify(body !== undefined ? body : {}) : undefined,
      cache: 'no-store',
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      const err = new Error((data && data.error) || ('HTTP ' + r.status));
      err.status = r.status;
      throw err;
    }
    return data;
  };
}
