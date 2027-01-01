import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import {
  PANEL_ID,
  apply as applyClient,
  buildStaticFrameUrl,
  computeNormalizedCoords,
  inject as clientInject,
} from '../src/client/index.js'
import {
  ROUTE_PREFIX,
  apply as applyHost,
  inject as hostInject,
} from '../src/host/index.js'
import {
  CGC_PROTOCOL_HEADER,
  CGC_PROTOCOL_VERSION,
  type CordisClientContext,
  type CordisHostContext,
  type CordisSlotDescriptor,
  type PluginHttpRequest,
  type PluginRouteHandler,
} from '../src/shared/types.js'

function createMockHostContext() {
  const routes = new Map<string, PluginRouteHandler>()
  const ctx: CordisHostContext = {
    server: {
      route(method, path, handler) {
        routes.set(`${method} ${path}`, handler)
      },
    },
  }
  return { ctx, routes }
}

function makeReq(overrides: Partial<PluginHttpRequest> = {}): PluginHttpRequest {
  return {
    method: 'GET',
    path: '/',
    params: {},
    query: {},
    headers: {},
    ...overrides,
  }
}

describe('Thin Host Proxy & Client Slot Registration', () => {
  it('keeps Cordis inject as plain string arrays for DSH 0.3.x boot validation', () => {
    expect(Array.isArray(hostInject)).toBe(true)
    expect(hostInject).toEqual(['server'])
    expect(Array.isArray(clientInject)).toBe(true)
    expect(clientInject).toEqual(['slots'])
  })

  it('enforces multi-node broadcast approval (403 APPROVAL_REQUIRED) before hitting Control Plane', async () => {
    const fetchMock = vi.fn()
    const { ctx, routes } = createMockHostContext()

    applyHost(
      ctx,
      {
        controlPlaneUrl: 'https://cp.tailnet.ts.net:8443',
        apiToken: 'tok-secret',
        requireBroadcastApproval: true,
      },
      { fetchImpl: fetchMock as unknown as typeof fetch },
    )

    const postTasks = routes.get(`POST ${ROUTE_PREFIX}/tasks`)
    expect(postTasks).toBeDefined()

    const res = await postTasks!(
      makeReq({
        method: 'POST',
        body: {
          node_ids: ['node-1', 'node-2'],
          action: { type: 'click', x_norm: 0.42, y_norm: 0.68 },
          approved: false,
        },
      }),
    )

    expect(res.status).toBe(403)
    expect((res.body as { error: string }).error).toBe('APPROVAL_REQUIRED')
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('propagates 426 PROTOCOL_VERSION_MISMATCH from Control Plane to UI', async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          error: 'PROTOCOL_VERSION_MISMATCH',
          message: 'upgrade required',
          supported_version: '2',
        }),
        {
          status: 426,
          headers: {
            'content-type': 'application/json',
            [CGC_PROTOCOL_HEADER]: '2',
          },
        },
      ),
    )

    const { ctx, routes } = createMockHostContext()
    applyHost(
      ctx,
      {
        controlPlaneUrl: 'https://cp.tailnet.ts.net:8443',
        apiToken: 'tok-secret',
      },
      { fetchImpl: fetchMock as unknown as typeof fetch },
    )

    const getNodes = routes.get(`GET ${ROUTE_PREFIX}/nodes`)
    const res = await getNodes!(makeReq())
    expect(res.status).toBe(426)
    expect((res.body as { supported_version: string }).supported_version).toBe('2')
    expect(res.headers?.[CGC_PROTOCOL_HEADER]).toBe(CGC_PROTOCOL_VERSION)
  })

  it('mounts a single sidebar.panellist entry and keyed main slot via declaration-aware inject', () => {
    const registered: CordisSlotDescriptor[] = []
    const injectedSlots: string[] = []

    const ctx: CordisClientContext = {
      slots: {
        inject(slotName, cb) {
          injectedSlots.push(slotName)
          cb()
        },
        register(descriptor) {
          registered.push(descriptor)
        },
      },
    }

    applyClient(ctx)

    expect(injectedSlots).toEqual(['sidebar.panellist', 'main'])
    expect(registered).toHaveLength(2)
    expect(registered[0]).toMatchObject({ name: 'sidebar.panellist', id: PANEL_ID })
    expect(registered[1]).toMatchObject({ name: 'main', key: PANEL_ID })
  })

  it('computes normalized click coordinates and builds static WebP frame URLs', () => {
    const coords = computeNormalizedCoords(142, 168, {
      left: 100,
      top: 100,
      width: 100,
      height: 100,
    })
    expect(coords).toEqual({ xNorm: 0.42, yNorm: 0.68 })
    expect(buildStaticFrameUrl('node-a', 3)).toBe(
      '/api/plugins/chrome-group-control/nodes/node-a/frame?v=3',
    )
  })

  it('strictly forbids <video>, <iframe>, and WebRTC/QUIC decoders in GroupControlWall', () => {
    const wallPath = resolve(process.cwd(), 'src/client/GroupControlWall.tsx')
    const source = readFileSync(wallPath, 'utf-8')
    expect(source).not.toMatch(/<video\b/i)
    expect(source).not.toMatch(/<iframe\b/i)
    expect(source).not.toMatch(/RTCPeerConnection|WebTransport|new WebSocket/i)
    expect(source).toMatch(/<img\b/)
  })
})
