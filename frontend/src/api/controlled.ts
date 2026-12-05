/** 受控报告包接口封装：与后端 /api/controlled-* 路由一一对应。 */
import { request } from './client'

export type Json = Record<string, any>

async function send<T = Json>(path: string, init?: RequestInit): Promise<T> {
  const response = await request(path, init)
  const text = await response.text()
  let data: any = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = { raw: text }
  }
  if (!response.ok) {
    throw new Error(data?.message ?? `接口返回 ${response.status}`)
  }
  return data as T
}

function post(path: string, body?: unknown): Promise<Json> {
  return send(path, { method: 'POST', body: JSON.stringify(body ?? {}) })
}

function get(path: string): Promise<Json> {
  return send(path)
}

export const controlledApi = {
  createPackage: (payload: unknown) => post('/api/controlled-packages', payload),
  listPackages: () => get('/api/controlled-packages?size=100'),
  getPackage: (id: string) => get(`/api/controlled-packages/${encodeURIComponent(id)}`),
  internalReport: (id: string) => get(`/api/controlled-packages/${encodeURIComponent(id)}/internal`),
  externalReport: (id: string) => get(`/api/controlled-packages/${encodeURIComponent(id)}/external`),
  versions: (id: string) => get(`/api/controlled-packages/${encodeURIComponent(id)}/versions`),
  trace: (id: string, conclusionId: string) =>
    get(`/api/controlled-packages/${encodeURIComponent(id)}/trace/${encodeURIComponent(conclusionId)}`),
  packageEvidence: (id: string) =>
    get(`/api/controlled-packages/${encodeURIComponent(id)}/evidence`),
  addOpinion: (id: string, content: string, author = '内部法务') =>
    post(`/api/controlled-packages/${encodeURIComponent(id)}/opinions`, { author, content }),

  listRecipients: () => get('/api/controlled-recipients'),
  registerRecipient: (payload: unknown) => post('/api/controlled-recipients', payload),
  revokeRecipient: (id: string, reason: string) =>
    post(`/api/controlled-recipients/${encodeURIComponent(id)}/revoke`, { reason }),

  listIssuances: () => get('/api/controlled-issuances'),
  issue: (payload: unknown) => post('/api/controlled-issuances', payload),
  issuanceEvidence: (id: string) =>
    get(`/api/controlled-issuances/${encodeURIComponent(id)}/evidence`),
  revokeIssuance: (id: string, reason: string) =>
    post(`/api/controlled-issuances/${encodeURIComponent(id)}/revoke`, { reason }),

  createClaim: (payload: unknown) => post('/api/controlled-claims', payload),
  beginClaim: (payload: unknown) => post('/api/controlled-claims', { ...(payload as Json), stage: 'begin' }),
  listClaims: () => get('/api/controlled-claims'),
  getClaim: (id: string) => get(`/api/controlled-claims/${encodeURIComponent(id)}`),
  advanceClaim: (id: string) => post(`/api/controlled-claims/${encodeURIComponent(id)}/advance`),
  completeClaim: (id: string) => post(`/api/controlled-claims/${encodeURIComponent(id)}/complete`),
  claimPackage: (id: string) => get(`/api/controlled-claims/${encodeURIComponent(id)}/package`),
  claimFileUrl: (id: string, format: 'json' | 'md' = 'md') =>
    `/api/controlled-claims/${encodeURIComponent(id)}/file?format=${format}`,
  listReceipts: () => get('/api/controlled-receipts'),

  gateArm: (claimId: string, point: string) =>
    post('/api/controlled-gate/arm', { claim_id: claimId, point }),
  gateRelease: (claimId: string, point: string) =>
    post('/api/controlled-gate/release', { claim_id: claimId, point }),
  gateStatus: () => get('/api/controlled-gate/status'),
}
