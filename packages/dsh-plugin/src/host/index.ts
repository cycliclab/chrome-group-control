import {
  CreateTasksRequestSchema,
  FleetSettingsSchema,
  NodeConfigUpdateSchema,
  PLUGIN_SETTINGS_SCHEMA,
  parsePluginConfig,
} from '../shared/schemas.js'
import {
  CGC_PROTOCOL_HEADER,
  CGC_PROTOCOL_VERSION,
  type CordisHostContext,
  type PluginHttpRequest,
  type PluginHttpResponse,
  type ThinClientPluginConfig,
} from '../shared/types.js'
import {
  ControlPlaneApiError,
  ControlPlaneClient,
  ProtocolMismatchError,
} from './control-plane-client.js'

export const name = 'chrome-group-control'
// Plain string array required by DSH 0.3.x Cordis boot validation
export const inject = ['server']

export const ROUTE_PREFIX = '/api/plugins/chrome-group-control'

/**
 * Layer 1 DSH Native Plugin Settings descriptor (`Settings -> Plugins`).
 */
export const Config = {
  fields: PLUGIN_SETTINGS_SCHEMA,
  parse: parsePluginConfig,
}

function errorToResponse(err: unknown): PluginHttpResponse {
  if (err instanceof ProtocolMismatchError) {
    return {
      status: 426,
      headers: { [CGC_PROTOCOL_HEADER]: CGC_PROTOCOL_VERSION },
      body: {
        error: err.code,
        message: err.message,
        client_version: err.clientVersion,
        supported_version: err.serverVersion,
      },
    }
  }
  if (err instanceof ControlPlaneApiError) {
    return {
      status: err.status,
      headers: { [CGC_PROTOCOL_HEADER]: CGC_PROTOCOL_VERSION },
      body: {
        error: err.code,
        message: err.message,
        ...(err.details ?? {}),
      },
    }
  }
  const message = err instanceof Error ? err.message : String(err)
  return {
    status: 500,
    headers: { [CGC_PROTOCOL_HEADER]: CGC_PROTOCOL_VERSION },
    body: {
      error: 'INTERNAL_PROXY_ERROR',
      message,
    },
  }
}

export interface ThinHostApplyOptions {
  fetchImpl?: typeof fetch
}

/**
 * Stateless DSH Host Plugin entry point.
 * Mounts thin REST proxy routes that forward Operator UI requests directly to
 * the Cloud Control Plane with `X-CGC-Protocol-Version: 1`.
 * Holds zero fleet inventory, node leases, task queues, or SSH/Tailscale secrets.
 */
export function apply(
  ctx: CordisHostContext,
  rawConfig: ThinClientPluginConfig | Record<string, unknown>,
  options?: ThinHostApplyOptions,
): ControlPlaneClient {
  const config = parsePluginConfig(rawConfig)
  const client = new ControlPlaneClient({
    controlPlaneUrl: config.controlPlaneUrl,
    apiToken: config.apiToken,
    requestTimeoutMs: config.requestTimeoutMs,
    fetchImpl: options?.fetchImpl,
  })

  const okHeaders = { [CGC_PROTOCOL_HEADER]: CGC_PROTOCOL_VERSION }

  ctx.server.route('GET', `${ROUTE_PREFIX}/healthz`, async (): Promise<PluginHttpResponse> => {
    try {
      const health = await client.healthz()
      return {
        status: 200,
        headers: okHeaders,
        body: {
          ...health,
          control_plane_url: config.controlPlaneUrl,
          require_broadcast_approval: config.requireBroadcastApproval,
          frame_poll_interval_ms: config.framePollIntervalMs,
        },
      }
    } catch (err) {
      return errorToResponse(err)
    }
  })

  ctx.server.route('GET', `${ROUTE_PREFIX}/nodes`, async (): Promise<PluginHttpResponse> => {
    try {
      const nodes = await client.listNodes()
      return { status: 200, headers: okHeaders, body: { nodes } }
    } catch (err) {
      return errorToResponse(err)
    }
  })

  ctx.server.route(
    'PUT',
    `${ROUTE_PREFIX}/nodes/:id/config`,
    async (req: PluginHttpRequest): Promise<PluginHttpResponse> => {
      const nodeId = req.params.id
      if (!nodeId) {
        return {
          status: 400,
          headers: okHeaders,
          body: { error: 'BAD_REQUEST', message: 'node id is required' },
        }
      }
      const parsed = NodeConfigUpdateSchema.safeParse(req.body)
      if (!parsed.success) {
        return {
          status: 400,
          headers: okHeaders,
          body: {
            error: 'BAD_REQUEST',
            message: parsed.error.issues.map((i) => i.message).join('; '),
          },
        }
      }
      try {
        const updated = await client.updateNodeConfig(nodeId, parsed.data)
        return { status: 200, headers: okHeaders, body: updated }
      } catch (err) {
        return errorToResponse(err)
      }
    },
  )

  ctx.server.route(
    'GET',
    `${ROUTE_PREFIX}/nodes/:id/frame`,
    async (req: PluginHttpRequest): Promise<PluginHttpResponse> => {
      const nodeId = req.params.id
      if (!nodeId) {
        return {
          status: 400,
          headers: okHeaders,
          body: { error: 'BAD_REQUEST', message: 'node id is required' },
        }
      }
      try {
        const ifNoneMatch =
          req.headers['if-none-match'] ?? req.headers['If-None-Match']
        const frame = await client.getNodeFrame(nodeId, ifNoneMatch)
        const headers: Record<string, string> = {
          ...okHeaders,
          'Content-Type': frame.contentType,
        }
        if (frame.etag) headers.ETag = frame.etag
        if (frame.frameVersion) headers['X-CGC-Frame-Version'] = frame.frameVersion
        if (frame.capturedAt) headers['X-CGC-Captured-At'] = frame.capturedAt

        if (frame.notModified) {
          return { status: 304, headers }
        }
        return { status: 200, headers, binaryBody: frame.data }
      } catch (err) {
        return errorToResponse(err)
      }
    },
  )

  ctx.server.route('GET', `${ROUTE_PREFIX}/settings`, async (): Promise<PluginHttpResponse> => {
    try {
      const settings = await client.getSettings()
      return { status: 200, headers: okHeaders, body: settings }
    } catch (err) {
      return errorToResponse(err)
    }
  })

  ctx.server.route(
    'PUT',
    `${ROUTE_PREFIX}/settings`,
    async (req: PluginHttpRequest): Promise<PluginHttpResponse> => {
      const parsed = FleetSettingsSchema.safeParse(req.body)
      if (!parsed.success) {
        return {
          status: 400,
          headers: okHeaders,
          body: {
            error: 'BAD_REQUEST',
            message: parsed.error.issues.map((i) => i.message).join('; '),
          },
        }
      }
      try {
        const updated = await client.updateSettings(parsed.data)
        return { status: 200, headers: okHeaders, body: updated }
      } catch (err) {
        return errorToResponse(err)
      }
    },
  )

  ctx.server.route(
    'POST',
    `${ROUTE_PREFIX}/tasks`,
    async (req: PluginHttpRequest): Promise<PluginHttpResponse> => {
      const parsed = CreateTasksRequestSchema.safeParse(req.body)
      if (!parsed.success) {
        return {
          status: 400,
          headers: okHeaders,
          body: {
            error: 'BAD_REQUEST',
            message: parsed.error.issues.map((i) => i.message).join('; '),
          },
        }
      }
      if (
        config.requireBroadcastApproval &&
        parsed.data.node_ids.length > 1 &&
        !parsed.data.approved
      ) {
        return {
          status: 403,
          headers: okHeaders,
          body: {
            error: 'APPROVAL_REQUIRED',
            message: 'Multi-node broadcast requires explicit operator confirmation (approved=true).',
            node_count: parsed.data.node_ids.length,
          },
        }
      }
      try {
        const result = await client.createTasks(parsed.data)
        return { status: 202, headers: okHeaders, body: result }
      } catch (err) {
        return errorToResponse(err)
      }
    },
  )

  ctx.server.route(
    'GET',
    `${ROUTE_PREFIX}/tasks/:id`,
    async (req: PluginHttpRequest): Promise<PluginHttpResponse> => {
      const taskId = req.params.id
      if (!taskId) {
        return {
          status: 400,
          headers: okHeaders,
          body: { error: 'BAD_REQUEST', message: 'task id is required' },
        }
      }
      try {
        const detail = await client.getTask(taskId)
        return { status: 200, headers: okHeaders, body: detail }
      } catch (err) {
        return errorToResponse(err)
      }
    },
  )

  ctx.server.route(
    'GET',
    `${ROUTE_PREFIX}/tasks/:id/artifacts/:filename`,
    async (req: PluginHttpRequest): Promise<PluginHttpResponse> => {
      const taskId = req.params.id
      const filename = req.params.filename
      if (!taskId || !filename) {
        return {
          status: 400,
          headers: okHeaders,
          body: { error: 'BAD_REQUEST', message: 'task id and filename are required' },
        }
      }
      try {
        const art = await client.downloadTaskArtifact(taskId, filename)
        const headers: Record<string, string> = {
          ...okHeaders,
          'Content-Type': art.contentType,
          'Content-Disposition': `attachment; filename="${filename.replace(/"/g, '')}"`,
        }
        if (art.sha256) headers['X-CGC-Artifact-SHA256'] = art.sha256
        return { status: 200, headers, binaryBody: art.data }
      } catch (err) {
        return errorToResponse(err)
      }
    },
  )

  ctx.server.route(
    'GET',
    `${ROUTE_PREFIX}/audit`,
    async (req: PluginHttpRequest): Promise<PluginHttpResponse> => {
      const rawLimit = req.query.limit
      const parsedLimit = rawLimit ? Number.parseInt(rawLimit, 10) : 100
      const limit = Number.isFinite(parsedLimit) ? parsedLimit : 100
      try {
        const logs = await client.listAuditLogs(limit)
        return { status: 200, headers: okHeaders, body: { logs } }
      } catch (err) {
        return errorToResponse(err)
      }
    },
  )

  ctx.logger?.info('Mounted stateless Chrome Group Control thin host proxy', {
    controlPlaneUrl: config.controlPlaneUrl,
    protocolVersion: CGC_PROTOCOL_VERSION,
  })

  return client
}

export {
  ControlPlaneApiError,
  ControlPlaneClient,
  ProtocolMismatchError,
} from './control-plane-client.js'
