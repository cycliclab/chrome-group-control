import {
  CGC_PROTOCOL_HEADER,
  CGC_PROTOCOL_VERSION,
  type AuditLog,
  type CreateTasksRequest,
  type CreateTasksResponse,
  type FleetSettings,
  type HealthResponse,
  type Node,
  type NodeConfigUpdate,
  type NodeFrameResult,
  type TaskDetailResponse,
} from '../shared/types.js'

export interface ControlPlaneClientOptions {
  controlPlaneUrl: string
  apiToken: string
  requestTimeoutMs?: number
  actorId?: string
  fetchImpl?: typeof fetch
}

export class ControlPlaneApiError extends Error {
  readonly status: number
  readonly code: string
  readonly details?: Record<string, unknown>

  constructor(
    status: number,
    code: string,
    message: string,
    details?: Record<string, unknown>,
  ) {
    super(message)
    this.name = 'ControlPlaneApiError'
    this.status = status
    this.code = code
    this.details = details
  }
}

export class ProtocolMismatchError extends ControlPlaneApiError {
  readonly clientVersion: string
  readonly serverVersion: string

  constructor(clientVersion: string, serverVersion: string, message?: string) {
    super(
      426,
      'PROTOCOL_VERSION_MISMATCH',
      message ??
        `Control Plane protocol mismatch: thin client uses v${clientVersion}, server requires v${serverVersion}. Please upgrade @cycliclab/dsh-chrome-group-control.`,
      { client_version: clientVersion, supported_version: serverVersion },
    )
    this.name = 'ProtocolMismatchError'
    this.clientVersion = clientVersion
    this.serverVersion = serverVersion
  }
}

/**
 * 100% stateless HTTP client for the Cloud Control Plane Operator REST API.
 * Holds zero fleet inventory, node leases, task queues, or SSH/Tailscale secrets.
 * Every request injects `X-CGC-Protocol-Version: 1` and fails fast with
 * `ProtocolMismatchError` on `426 Upgrade Required` or response header mismatch.
 */
export class ControlPlaneClient {
  private readonly baseUrl: string
  private readonly apiToken: string
  private readonly timeoutMs: number
  private readonly actorId: string
  private readonly fetchImpl: typeof fetch

  constructor(options: ControlPlaneClientOptions) {
    this.baseUrl = options.controlPlaneUrl.replace(/\/+$/, '')
    this.apiToken = options.apiToken
    this.timeoutMs = options.requestTimeoutMs ?? 15000
    this.actorId = options.actorId ?? 'dsh-thin-client'
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch
  }

  private buildHeaders(extra?: Record<string, string>): Record<string, string> {
    return {
      [CGC_PROTOCOL_HEADER]: CGC_PROTOCOL_VERSION,
      Authorization: `Bearer ${this.apiToken}`,
      'X-CGC-Actor-ID': this.actorId,
      Accept: 'application/json',
      ...extra,
    }
  }

  private checkProtocolHeader(res: Response, body?: Record<string, unknown>): void {
    const serverVer = res.headers.get(CGC_PROTOCOL_HEADER)?.trim()
    if (res.status === 426) {
      const supported =
        (typeof body?.supported_version === 'string' && body.supported_version) ||
        serverVer ||
        'unknown'
      const msg = typeof body?.message === 'string' ? body.message : undefined
      throw new ProtocolMismatchError(CGC_PROTOCOL_VERSION, supported, msg)
    }
    if (serverVer && serverVer !== CGC_PROTOCOL_VERSION) {
      throw new ProtocolMismatchError(CGC_PROTOCOL_VERSION, serverVer)
    }
  }

  private async requestJson<T>(
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    path: string,
    body?: unknown,
  ): Promise<T> {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      const headers = this.buildHeaders(
        body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
      )
      const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      })

      let parsed: Record<string, unknown> | undefined
      const contentType = res.headers.get('content-type') ?? ''
      if (contentType.includes('application/json')) {
        parsed = (await res.json()) as Record<string, unknown>
      }

      this.checkProtocolHeader(res, parsed)

      if (!res.ok) {
        const code =
          typeof parsed?.error === 'string' ? parsed.error : `HTTP_${res.status}`
        const message =
          typeof parsed?.message === 'string'
            ? parsed.message
            : `Control Plane request failed with status ${res.status}`
        throw new ControlPlaneApiError(res.status, code, message, parsed)
      }

      return parsed as T
    } finally {
      clearTimeout(timer)
    }
  }

  async healthz(): Promise<HealthResponse> {
    return this.requestJson<HealthResponse>('GET', '/healthz')
  }

  async listNodes(): Promise<Node[]> {
    const res = await this.requestJson<{ nodes: Node[] }>('GET', '/api/v1/nodes')
    return res.nodes ?? []
  }

  async updateNodeConfig(nodeId: string, update: NodeConfigUpdate): Promise<Node> {
    return this.requestJson<Node>(
      'PUT',
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/config`,
      update,
    )
  }

  async getNodeFrame(nodeId: string, ifNoneMatch?: string): Promise<NodeFrameResult> {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      const extraHeaders: Record<string, string> = { Accept: 'image/webp, image/*;q=0.8' }
      if (ifNoneMatch) {
        extraHeaders['If-None-Match'] = ifNoneMatch
      }
      const res = await this.fetchImpl(
        `${this.baseUrl}/api/v1/nodes/${encodeURIComponent(nodeId)}/frame`,
        {
          method: 'GET',
          headers: this.buildHeaders(extraHeaders),
          signal: controller.signal,
        },
      )

      if (res.status === 426) {
        let parsed: Record<string, unknown> | undefined
        try {
          parsed = (await res.json()) as Record<string, unknown>
        } catch {
          // ignore non-json 426 body
        }
        this.checkProtocolHeader(res, parsed)
      }

      this.checkProtocolHeader(res)

      const etag = res.headers.get('etag') ?? undefined
      const frameVersion = res.headers.get('x-cgc-frame-version') ?? undefined
      const capturedAt = res.headers.get('x-cgc-captured-at') ?? undefined

      if (res.status === 304) {
        return {
          notModified: true,
          contentType: 'image/webp',
          etag,
          frameVersion,
          capturedAt,
        }
      }

      if (!res.ok) {
        let parsed: Record<string, unknown> | undefined
        try {
          parsed = (await res.json()) as Record<string, unknown>
        } catch {
          // ignore non-json error body
        }
        const code =
          typeof parsed?.error === 'string' ? parsed.error : `HTTP_${res.status}`
        const message =
          typeof parsed?.message === 'string'
            ? parsed.message
            : `Failed to fetch static WebP frame for node ${nodeId}`
        throw new ControlPlaneApiError(res.status, code, message, parsed)
      }

      const buf = new Uint8Array(await res.arrayBuffer())
      return {
        notModified: false,
        contentType: res.headers.get('content-type') ?? 'image/webp',
        data: buf,
        etag,
        frameVersion,
        capturedAt,
      }
    } finally {
      clearTimeout(timer)
    }
  }

  async getSettings(): Promise<FleetSettings> {
    return this.requestJson<FleetSettings>('GET', '/api/v1/settings')
  }

  async updateSettings(settings: FleetSettings): Promise<FleetSettings> {
    return this.requestJson<FleetSettings>('PUT', '/api/v1/settings', settings)
  }

  async createTasks(req: CreateTasksRequest): Promise<CreateTasksResponse> {
    return this.requestJson<CreateTasksResponse>('POST', '/api/v1/tasks', req)
  }

  async getTask(taskId: string): Promise<TaskDetailResponse> {
    return this.requestJson<TaskDetailResponse>(
      'GET',
      `/api/v1/tasks/${encodeURIComponent(taskId)}`,
    )
  }

  async listAuditLogs(limit = 100): Promise<AuditLog[]> {
    const safeLimit = Math.max(1, Math.min(1000, Math.trunc(limit)))
    const res = await this.requestJson<{ logs: AuditLog[] }>(
      'GET',
      `/api/v1/audit?limit=${safeLimit}`,
    )
    return res.logs ?? []
  }

  async downloadTaskArtifact(
    taskId: string,
    filename: string,
  ): Promise<{ contentType: string; sha256?: string; data: Uint8Array }> {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      const res = await this.fetchImpl(
        `${this.baseUrl}/api/v1/tasks/${encodeURIComponent(taskId)}/artifacts/${encodeURIComponent(filename)}`,
        {
          method: 'GET',
          headers: this.buildHeaders({ Accept: 'application/octet-stream' }),
          signal: controller.signal,
        },
      )
      this.checkProtocolHeader(res)
      if (!res.ok) {
        let parsed: Record<string, unknown> | undefined
        try {
          parsed = (await res.json()) as Record<string, unknown>
        } catch {
          // non-json error
        }
        throw new ControlPlaneApiError(
          res.status,
          typeof parsed?.error === 'string' ? parsed.error : `HTTP_${res.status}`,
          typeof parsed?.message === 'string' ? parsed.message : `Failed to download artifact ${filename}`,
          parsed,
        )
      }
      return {
        contentType: res.headers.get('content-type') ?? 'application/octet-stream',
        sha256: res.headers.get('x-cgc-artifact-sha256') ?? undefined,
        data: new Uint8Array(await res.arrayBuffer()),
      }
    } finally {
      clearTimeout(timer)
    }
  }
}
