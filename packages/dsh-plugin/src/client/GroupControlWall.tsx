import { useCallback, useEffect, useState, type FC, type MouseEvent } from 'react'
import {
  CGC_PROTOCOL_HEADER,
  CGC_PROTOCOL_VERSION,
  type CreateTasksResponse,
  type FleetSettings,
  type FleetTask,
  type Node,
  type TaskArtifact,
} from '../shared/types.js'

const API_BASE = '/api/plugins/chrome-group-control'

export interface PendingBroadcast {
  nodeIds: string[]
  xNorm: number
  yNorm: number
}

interface HealthSummary {
  status: string
  protocol_version: string
  control_plane_url?: string
  require_broadcast_approval?: boolean
}

export function buildStaticFrameUrl(nodeId: string, frameVersion: number): string {
  return `${API_BASE}/nodes/${encodeURIComponent(nodeId)}/frame?v=${frameVersion}`
}

export function computeNormalizedCoords(
  clientX: number,
  clientY: number,
  rect: { left: number; top: number; width: number; height: number },
): { xNorm: number; yNorm: number } {
  const safeWidth = rect.width > 0 ? rect.width : 1
  const safeHeight = rect.height > 0 ? rect.height : 1
  const xNorm = Math.min(1, Math.max(0, Number(((clientX - rect.left) / safeWidth).toFixed(4))))
  const yNorm = Math.min(1, Math.max(0, Number(((clientY - rect.top) / safeHeight).toFixed(4))))
  return { xNorm, yNorm }
}

/**
 * Zero-video-stream GroupControlWall for DSH 0.3.0-rc.4.
 * - Renders node cards exclusively via on-demand static WebP `<img>` elements
 *   (strictly zero HTML video tags, iframe embeds, or real-time stream decoders).
 * - Enforces explicit operator confirmation before multi-node broadcast actions.
 * - Embeds Layer 2 In-Wall Fleet & Node Configuration Panel backed by Control Plane
 *   PostgreSQL REST endpoints so it works on non-loopback Tailnet browser origins (#9103).
 */
export const GroupControlWall: FC = () => {
  const [nodes, setNodes] = useState<Node[]>([])
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [frameVersions, setFrameVersions] = useState<Record<string, number>>({})
  const [health, setHealth] = useState<HealthSummary | null>(null)
  const [settings, setSettings] = useState<FleetSettings | null>(null)
  const [tasks, setTasks] = useState<FleetTask[]>([])
  const [artifactsByTask, setArtifactsByTask] = useState<Record<string, TaskArtifact[]>>({})

  const [protocolWarning, setProtocolWarning] = useState<string | null>(null)
  const [errorBanner, setErrorBanner] = useState<string | null>(null)
  const [statusMessage, setStatusMessage] = useState<string | null>(null)
  const [pendingBroadcast, setPendingBroadcast] = useState<PendingBroadcast | null>(null)
  const [configOpen, setConfigOpen] = useState<boolean>(false)

  // Per-node editable form draft state (persisted only to Control Plane DB on save)
  const [editingNodeId, setEditingNodeId] = useState<string | null>(null)
  const [draftProfileDir, setDraftProfileDir] = useState<string>('')
  const [draftDownloadDir, setDraftDownloadDir] = useState<string>('')
  const [draftGroupName, setDraftGroupName] = useState<string>('')

  // Global fleet settings form draft
  const [draftControllerLocal, setDraftControllerLocal] = useState<boolean>(false)
  const [draftAnsiblePath, setDraftAnsiblePath] = useState<string>('')
  const [draftTimeoutSec, setDraftTimeoutSec] = useState<number>(120)
  const [draftPrefixesText, setDraftPrefixesText] = useState<string>('/var/lib/cgc, /home')

  const apiFetch = useCallback(async (path: string, init?: RequestInit): Promise<Response> => {
    const res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: {
        [CGC_PROTOCOL_HEADER]: CGC_PROTOCOL_VERSION,
        ...(init?.headers ?? {}),
      },
    })
    if (res.status === 426) {
      let msg = `Protocol version mismatch (client v${CGC_PROTOCOL_VERSION}). Please upgrade @cycliclab/dsh-chrome-group-control.`
      try {
        const body = (await res.json()) as { message?: string; supported_version?: string }
        if (body.supported_version) {
          msg = `Protocol version mismatch: client v${CGC_PROTOCOL_VERSION}, Control Plane requires v${body.supported_version}. Upgrade @cycliclab/dsh-chrome-group-control.`
        } else if (body.message) {
          msg = body.message
        }
      } catch {
        // fallback message already set
      }
      setProtocolWarning(msg)
      throw new Error(msg)
    }
    return res
  }, [])

  const rehydrate = useCallback(async () => {
    try {
      setErrorBanner(null)
      const [healthRes, nodesRes, settingsRes] = await Promise.all([
        apiFetch('/healthz'),
        apiFetch('/nodes'),
        apiFetch('/settings'),
      ])
      if (healthRes.ok) {
        const h = (await healthRes.json()) as HealthSummary
        setHealth(h)
      }
      if (nodesRes.ok) {
        const payload = (await nodesRes.json()) as { nodes?: Node[] }
        const fetchedNodes = payload.nodes ?? []
        setNodes(fetchedNodes)
        setFrameVersions((prev) => {
          const next = { ...prev }
          for (const node of fetchedNodes) {
            if (next[node.id] === undefined) {
              next[node.id] = 1
            }
          }
          return next
        })
      }
      if (settingsRes.ok) {
        const s = (await settingsRes.json()) as FleetSettings
        setSettings(s)
        setDraftControllerLocal(s.controller_local_enabled)
        setDraftAnsiblePath(s.ansible_bin_path)
        setDraftTimeoutSec(s.default_task_timeout_sec)
        setDraftPrefixesText(s.allowed_root_prefixes.join(', '))
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err))
    }
  }, [apiFetch])

  useEffect(() => {
    void rehydrate()
  }, [rehydrate])

  const toggleSelectNode = (nodeId: string) => {
    setSelectedIds((prev) =>
      prev.includes(nodeId) ? prev.filter((id) => id !== nodeId) : [...prev, nodeId],
    )
  }

  const refreshFramesFor = (nodeIds: string[]) => {
    setFrameVersions((prev) => {
      const next = { ...prev }
      for (const id of nodeIds) {
        next[id] = (next[id] ?? 0) + 1
      }
      return next
    })
  }

  const dispatchClickTask = async (
    targetNodeIds: string[],
    xNorm: number,
    yNorm: number,
    approved: boolean,
  ) => {
    try {
      setErrorBanner(null)
      const res = await apiFetch('/tasks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          node_ids: targetNodeIds,
          action: { type: 'click', x_norm: xNorm, y_norm: yNorm, button: 'left' },
          approved,
        }),
      })
      const payload = (await res.json()) as CreateTasksResponse & {
        error?: string
        message?: string
      }
      if (!res.ok) {
        setErrorBanner(payload.message ?? payload.error ?? `Dispatch failed (${res.status})`)
        return
      }
      setTasks((prev) => [...payload.tasks, ...prev].slice(0, 50))
      refreshFramesFor(targetNodeIds)
      setStatusMessage(
        `Dispatched click (${xNorm}, ${yNorm}) to ${targetNodeIds.length} node(s). Refreshed static WebP snapshots.`,
      )
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err))
    }
  }

  const handleStaticFrameClick = (node: Node, evt: MouseEvent<HTMLImageElement>) => {
    const rect = evt.currentTarget.getBoundingClientRect()
    const { xNorm, yNorm } = computeNormalizedCoords(evt.clientX, evt.clientY, rect)
    const targets = selectedIds.includes(node.id) ? selectedIds : [node.id]

    if (targets.length > 1) {
      setPendingBroadcast({ nodeIds: targets, xNorm, yNorm })
      return
    }
    void dispatchClickTask(targets, xNorm, yNorm, true)
  }

  const confirmPendingBroadcast = () => {
    if (!pendingBroadcast) return
    const { nodeIds, xNorm, yNorm } = pendingBroadcast
    setPendingBroadcast(null)
    void dispatchClickTask(nodeIds, xNorm, yNorm, true)
  }

  const openNodeEditor = (node: Node) => {
    setEditingNodeId(node.id)
    setDraftProfileDir(node.chrome_profile_dir)
    setDraftDownloadDir(node.chrome_download_dir)
    setDraftGroupName(node.group_name)
    setConfigOpen(true)
  }

  const saveNodeConfig = async () => {
    if (!editingNodeId) return
    try {
      setErrorBanner(null)
      const res = await apiFetch(`/nodes/${encodeURIComponent(editingNodeId)}/config`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chrome_profile_dir: draftProfileDir.trim(),
          chrome_download_dir: draftDownloadDir.trim(),
          group_name: draftGroupName.trim(),
        }),
      })
      const payload = (await res.json()) as Node & { error?: string; message?: string }
      if (!res.ok) {
        setErrorBanner(
          `Node ${editingNodeId} validation failed: ${payload.message ?? payload.error ?? res.status}`,
        )
        return
      }
      setNodes((prev) => prev.map((n) => (n.id === payload.id ? payload : n)))
      setStatusMessage(`Saved configuration for node ${payload.id} to Control Plane DB.`)
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err))
    }
  }

  const saveFleetSettings = async () => {
    try {
      setErrorBanner(null)
      const allowedRootPrefixes = draftPrefixesText
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0)
      const res = await apiFetch('/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          controller_local_enabled: draftControllerLocal,
          ansible_bin_path: draftAnsiblePath.trim(),
          default_task_timeout_sec: draftTimeoutSec,
          allowed_root_prefixes: allowedRootPrefixes,
        }),
      })
      const payload = (await res.json()) as FleetSettings & { error?: string; message?: string }
      if (!res.ok) {
        setErrorBanner(payload.message ?? payload.error ?? `Failed to save fleet settings`)
        return
      }
      setSettings(payload)
      setStatusMessage('Saved global fleet settings to Control Plane DB.')
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err))
    }
  }

  const refreshTaskDetail = async (taskId: string) => {
    try {
      const res = await apiFetch(`/tasks/${encodeURIComponent(taskId)}`)
      if (!res.ok) return
      const detail = (await res.json()) as { task: FleetTask; artifacts: TaskArtifact[] }
      setTasks((prev) => prev.map((t) => (t.id === detail.task.id ? detail.task : t)))
      setArtifactsByTask((prev) => ({ ...prev, [taskId]: detail.artifacts ?? [] }))
    } catch {
      // keep existing task snapshot on transient polling errors
    }
  }

  return (
    <div data-testid="cgc-group-control-wall" style={{ padding: 16, fontFamily: 'system-ui, sans-serif' }}>
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <div>
          <h2 style={{ margin: 0 }}>Chrome Group Control Wall</h2>
          <small>
            Stateless Thin Client · Protocol v{CGC_PROTOCOL_VERSION}
            {health?.control_plane_url ? ` · ${health.control_plane_url}` : ''}
          </small>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" onClick={() => void rehydrate()}>
            Refresh Fleet
          </button>
          <button type="button" onClick={() => setConfigOpen((v) => !v)}>
            {configOpen ? 'Hide Fleet Config' : 'Fleet & Node Config'}
          </button>
        </div>
      </header>

      {protocolWarning && (
        <div role="alert" style={{ padding: 12, marginBottom: 12, background: '#fff3cd', border: '1px solid #ffecb5' }}>
          <strong>Protocol Upgrade Required:</strong> {protocolWarning}
        </div>
      )}

      {errorBanner && (
        <div role="alert" style={{ padding: 12, marginBottom: 12, background: '#f8d7da', border: '1px solid #f5c2c7' }}>
          {errorBanner}
        </div>
      )}

      {statusMessage && (
        <div role="status" style={{ padding: 10, marginBottom: 12, background: '#d1e7dd', border: '1px solid #badbcc' }}>
          {statusMessage}
        </div>
      )}

      {pendingBroadcast && (
        <div
          role="dialog"
          aria-label="Confirm Multi-Node Broadcast"
          style={{ padding: 12, marginBottom: 12, background: '#e7f1ff', border: '1px solid #b6d4fe' }}
        >
          <p style={{ margin: '0 0 8px' }}>
            Confirm broadcast click at ({pendingBroadcast.xNorm}, {pendingBroadcast.yNorm}) across{' '}
            <strong>{pendingBroadcast.nodeIds.length}</strong> nodes ({pendingBroadcast.nodeIds.join(', ')})?
          </p>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" onClick={confirmPendingBroadcast}>
              Confirm Broadcast
            </button>
            <button type="button" onClick={() => setPendingBroadcast(null)}>
              Cancel
            </button>
          </div>
        </div>
      )}

      {configOpen && (
        <section
          aria-label="In-Wall Fleet and Node Configuration Panel"
          style={{ padding: 12, marginBottom: 16, border: '1px solid #d0d7de', borderRadius: 6 }}
        >
          <h3 style={{ marginTop: 0 }}>Fleet &amp; Node Configuration (Control Plane PostgreSQL)</h3>
          <div style={{ display: 'grid', gap: 12, gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))' }}>
            <div>
              <h4 style={{ margin: '0 0 8px' }}>Global Fleet Settings</h4>
              <label style={{ display: 'block', marginBottom: 6 }}>
                <input
                  type="checkbox"
                  checked={draftControllerLocal}
                  onChange={(e) => setDraftControllerLocal(e.target.checked)}
                />{' '}
                Enable controller-local execution
              </label>
              <label style={{ display: 'block', marginBottom: 6 }}>
                Optional ansible_bin_path:
                <input
                  type="text"
                  value={draftAnsiblePath}
                  onChange={(e) => setDraftAnsiblePath(e.target.value)}
                  style={{ width: '100%' }}
                />
              </label>
              <label style={{ display: 'block', marginBottom: 6 }}>
                Default task timeout (sec):
                <input
                  type="number"
                  value={draftTimeoutSec}
                  onChange={(e) => setDraftTimeoutSec(Number(e.target.value) || 120)}
                  style={{ width: '100%' }}
                />
              </label>
              <label style={{ display: 'block', marginBottom: 8 }}>
                Allowed root prefixes (comma-separated):
                <input
                  type="text"
                  value={draftPrefixesText}
                  onChange={(e) => setDraftPrefixesText(e.target.value)}
                  style={{ width: '100%' }}
                />
              </label>
              <button type="button" onClick={() => void saveFleetSettings()} disabled={!settings}>
                Save Global Settings
              </button>
            </div>

            <div>
              <h4 style={{ margin: '0 0 8px' }}>Per-Node Path Configuration</h4>
              <label style={{ display: 'block', marginBottom: 6 }}>
                Target Node:
                <select
                  value={editingNodeId ?? ''}
                  onChange={(e) => {
                    const target = nodes.find((n) => n.id === e.target.value)
                    if (target) openNodeEditor(target)
                  }}
                  style={{ width: '100%' }}
                >
                  <option value="">Select a node...</option>
                  {nodes.map((node) => (
                    <option key={node.id} value={node.id}>
                      {node.id} ({node.role} · {node.tailscale_tag})
                    </option>
                  ))}
                </select>
              </label>
              <label style={{ display: 'block', marginBottom: 6 }}>
                chrome_profile_dir:
                <input
                  type="text"
                  value={draftProfileDir}
                  onChange={(e) => setDraftProfileDir(e.target.value)}
                  style={{ width: '100%' }}
                />
              </label>
              <label style={{ display: 'block', marginBottom: 6 }}>
                chrome_download_dir:
                <input
                  type="text"
                  value={draftDownloadDir}
                  onChange={(e) => setDraftDownloadDir(e.target.value)}
                  style={{ width: '100%' }}
                />
              </label>
              <label style={{ display: 'block', marginBottom: 8 }}>
                group_name:
                <input
                  type="text"
                  value={draftGroupName}
                  onChange={(e) => setDraftGroupName(e.target.value)}
                  style={{ width: '100%' }}
                />
              </label>
              <button type="button" onClick={() => void saveNodeConfig()} disabled={!editingNodeId}>
                Save Node Paths
              </button>
            </div>
          </div>
        </section>
      )}

      <section aria-label="Static WebP Node Grid" style={{ display: 'grid', gap: 12, gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))' }}>
        {nodes.map((node) => {
          const isSelected = selectedIds.includes(node.id)
          const frameVer = frameVersions[node.id] ?? 1
          return (
            <article
              key={node.id}
              style={{
                border: isSelected ? '2px solid #0969da' : '1px solid #d0d7de',
                borderRadius: 6,
                padding: 8,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <label>
                  <input
                    type="checkbox"
                    checked={isSelected}
                    onChange={() => toggleSelectNode(node.id)}
                  />{' '}
                  <strong>{node.id}</strong> ({node.status})
                </label>
                <button type="button" onClick={() => openNodeEditor(node)}>
                  Configure
                </button>
              </div>
              <div style={{ fontSize: 12, color: '#57606a', marginBottom: 6 }}>
                {node.role} · {node.tailscale_tag} · {node.width}x{node.height}
              </div>
              <img
                src={buildStaticFrameUrl(node.id, frameVer)}
                alt={`Static WebP snapshot of ${node.id}`}
                onClick={(evt) => handleStaticFrameClick(node, evt)}
                style={{ width: '100%', height: 'auto', display: 'block', cursor: 'crosshair', background: '#111' }}
              />
            </article>
          )
        })}
      </section>

      {tasks.length > 0 && (
        <section aria-label="Background Tasks and Artifacts" style={{ marginTop: 16 }}>
          <h3>Recent Fleet Tasks</h3>
          <ul>
            {tasks.map((task) => {
              const artifacts = artifactsByTask[task.id] ?? []
              return (
                <li key={task.id} style={{ marginBottom: 6 }}>
                  <code>{task.id}</code> · node <strong>{task.node_id}</strong> · state{' '}
                  <strong>{task.state}</strong>{' '}
                  <button type="button" onClick={() => void refreshTaskDetail(task.id)}>
                    Refresh
                  </button>
                  {artifacts.length > 0 && (
                    <span>
                      {' '}
                      · Artifacts:{' '}
                      {artifacts.map((art) => (
                        <a
                          key={art.id}
                          href={`${API_BASE}/tasks/${encodeURIComponent(task.id)}/artifacts/${encodeURIComponent(art.filename)}`}
                          style={{ marginRight: 8 }}
                        >
                          {art.filename} ({art.size_bytes} B)
                        </a>
                      ))}
                    </span>
                  )}
                </li>
              )
            })}
          </ul>
        </section>
      )}
    </div>
  )
}
