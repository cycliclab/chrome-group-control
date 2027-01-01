import { describe, expect, it, vi } from 'vitest'
import {
  ControlPlaneApiError,
  ControlPlaneClient,
  ProtocolMismatchError,
} from '../src/host/control-plane-client.js'
import { CGC_PROTOCOL_HEADER, CGC_PROTOCOL_VERSION } from '../src/shared/types.js'

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      [CGC_PROTOCOL_HEADER]: CGC_PROTOCOL_VERSION,
      ...extraHeaders,
    },
  })
}

describe('ControlPlaneClient (stateless protocol v1)', () => {
  it('injects X-CGC-Protocol-Version: 1 and Bearer auth on every request', async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = init?.headers as Record<string, string>
      expect(headers[CGC_PROTOCOL_HEADER]).toBe('1')
      expect(headers.Authorization).toBe('Bearer test-operator-token')
      return jsonResponse({
        nodes: [
          {
            id: 'node-a',
            hostname: 'node-a.ts.net',
            tailscale_tag: 'tag:chrome-node',
            role: 'worker',
            status: 'online',
            fence_token: 4,
            chrome_profile_dir: '/var/lib/cgc/profiles/node-a',
            chrome_download_dir: '/var/lib/cgc/downloads/node-a',
            width: 1920,
            height: 1080,
            group_name: 'batch-1',
            updated_at: '2027-01-01T00:00:00Z',
          },
        ],
      })
    })

    const client = new ControlPlaneClient({
      controlPlaneUrl: 'https://cp.tailnet.ts.net:8443/',
      apiToken: 'test-operator-token',
      fetchImpl: fetchMock as unknown as typeof fetch,
    })

    const nodes = await client.listNodes()
    expect(nodes).toHaveLength(1)
    expect(nodes[0]?.id).toBe('node-a')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('throws ProtocolMismatchError on 426 Upgrade Required', async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse(
        {
          error: 'PROTOCOL_VERSION_MISMATCH',
          message: 'unsupported protocol version "1"',
          supported_version: '2',
        },
        426,
        { [CGC_PROTOCOL_HEADER]: '2' },
      ),
    )

    const client = new ControlPlaneClient({
      controlPlaneUrl: 'https://cp.tailnet.ts.net:8443',
      apiToken: 'tok',
      fetchImpl: fetchMock as unknown as typeof fetch,
    })

    await expect(client.listNodes()).rejects.toBeInstanceOf(ProtocolMismatchError)
    try {
      await client.listNodes()
    } catch (err) {
      const mismatch = err as ProtocolMismatchError
      expect(mismatch.status).toBe(426)
      expect(mismatch.clientVersion).toBe('1')
      expect(mismatch.serverVersion).toBe('2')
    }
  })

  it('handles 304 Not Modified and 200 image/webp for static node frames', async () => {
    const webpBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46])
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(webpBytes, {
          status: 200,
          headers: {
            'content-type': 'image/webp',
            etag: '"abc123"',
            'x-cgc-frame-version': '7',
            'x-cgc-captured-at': '2027-01-01T00:00:00Z',
            [CGC_PROTOCOL_HEADER]: '1',
          },
        }),
      )
      .mockResolvedValueOnce(
        new Response(null, {
          status: 304,
          headers: {
            etag: '"abc123"',
            'x-cgc-frame-version': '7',
            [CGC_PROTOCOL_HEADER]: '1',
          },
        }),
      )

    const client = new ControlPlaneClient({
      controlPlaneUrl: 'https://cp.tailnet.ts.net:8443',
      apiToken: 'tok',
      fetchImpl: fetchMock as unknown as typeof fetch,
    })

    const first = await client.getNodeFrame('node-a')
    expect(first.notModified).toBe(false)
    expect(first.etag).toBe('"abc123"')
    expect(first.frameVersion).toBe('7')
    expect(first.data).toEqual(webpBytes)

    const second = await client.getNodeFrame('node-a', '"abc123"')
    expect(second.notModified).toBe(true)
    expect(second.etag).toBe('"abc123"')
  })

  it('surfaces 400 INVALID_PATH on node config update failure', async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse(
        {
          error: 'INVALID_PATH',
          message: 'path "/etc/passwd" targets sensitive directory "/etc"',
        },
        400,
      ),
    )

    const client = new ControlPlaneClient({
      controlPlaneUrl: 'https://cp.tailnet.ts.net:8443',
      apiToken: 'tok',
      fetchImpl: fetchMock as unknown as typeof fetch,
    })

    await expect(
      client.updateNodeConfig('node-a', { chrome_profile_dir: '/etc/passwd' }),
    ).rejects.toMatchObject({
      status: 400,
      code: 'INVALID_PATH',
    } satisfies Partial<ControlPlaneApiError>)
  })

  it('re-hydrates seamlessly after simulated dsh web restart (new client instance)', async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        task: {
          id: 'task-99',
          node_id: 'node-a',
          fence_token: 3,
          state: 'running',
          action: { type: 'navigate', url: 'https://example.com' },
          created_by: 'operator',
          created_at: '2027-01-01T00:00:00Z',
          updated_at: '2027-01-01T00:00:05Z',
        },
        artifacts: [],
      }),
    )

    const clientBeforeRestart = new ControlPlaneClient({
      controlPlaneUrl: 'https://cp.tailnet.ts.net:8443',
      apiToken: 'tok',
      fetchImpl: fetchMock as unknown as typeof fetch,
    })
    const before = await clientBeforeRestart.getTask('task-99')
    expect(before.task.state).toBe('running')

    // Simulate systemd restarting dsh web: fresh stateless client instance
    const clientAfterRestart = new ControlPlaneClient({
      controlPlaneUrl: 'https://cp.tailnet.ts.net:8443',
      apiToken: 'tok',
      fetchImpl: fetchMock as unknown as typeof fetch,
    })
    const after = await clientAfterRestart.getTask('task-99')
    expect(after.task.id).toBe('task-99')
    expect(after.task.state).toBe('running')
  })
})
