/**
 * Shared protocol and UI contract types for @cycliclab/dsh-chrome-group-control.
 * Aligned strictly with services/control-plane/internal/model/types.go (v1) and
 * DeepSeek Harness (DSH 0.3.0-rc.5) / @deepseek-ai/cordis (~4.2.1).
 */
import type { Context as CordisContext, LoggerMethod } from '@deepseek-ai/cordis'

export type { CordisContext, LoggerMethod }

export const CGC_PROTOCOL_HEADER = 'X-CGC-Protocol-Version' as const
export const CGC_PROTOCOL_VERSION = '1' as const

export type NodeRole = 'worker' | 'controller-local'
export type NodeStatus = 'online' | 'offline' | 'draining'

export type TaskState =
  | 'queued'
  | 'dispatched'
  | 'running'
  | 'verifying'
  | 'completed'
  | 'failed'
  | 'expired'

export interface CompletionSpec {
  watch_dir: string
  glob: string
  exclude_suffix?: string[]
  stable_window_ms: number
  timeout_sec: number
}

export interface Node {
  id: string
  hostname: string
  tailscale_tag: string
  role: NodeRole
  status: NodeStatus
  fence_token: number
  chrome_profile_dir: string
  chrome_download_dir: string
  width: number
  height: number
  group_name: string
  updated_at: string
}

export interface NodeConfigUpdate {
  chrome_profile_dir?: string
  chrome_download_dir?: string
  group_name?: string
}

export interface FleetSettings {
  controller_local_enabled: boolean
  ansible_bin_path: string
  default_task_timeout_sec: number
  allowed_root_prefixes: string[]
  updated_at?: string
}

export interface FleetTask {
  id: string
  node_id: string
  batch_id?: string
  fence_token: number
  state: TaskState
  action: Record<string, unknown>
  completion_spec?: CompletionSpec
  result?: Record<string, unknown>
  error_message?: string
  created_by: string
  created_at: string
  updated_at: string
}

export interface TaskArtifact {
  id: string
  task_id: string
  node_id: string
  filename: string
  storage_key: string
  size_bytes: number
  sha256: string
  uploaded_at: string
}

export interface DispatchOutcome {
  node_id: string
  task_id?: string
  state?: TaskState
  dispatch_status: 'dispatched' | 'backpressure' | 'queued_offline' | 'rejected' | 'error'
  error?: string
  task?: FleetTask
}

export interface CreateTasksRequest {
  node_ids: string[]
  action: Record<string, unknown>
  completion_spec?: CompletionSpec
  approved: boolean
  batch_id?: string
}

export interface CreateTasksResponse {
  batch_id: string
  tasks: FleetTask[]
  dispatch_results: DispatchOutcome[]
}

export interface TaskDetailResponse {
  task: FleetTask
  artifacts: TaskArtifact[]
}

export interface AuditLog {
  id: number
  actor_role: string
  actor_id: string
  action: string
  target_id: string
  decision: string
  detail?: Record<string, unknown>
  created_at: string
}

export interface HealthResponse {
  status: string
  protocol_version: string
}

export interface NodeFrameResult {
  notModified: boolean
  contentType: string
  data?: Uint8Array
  etag?: string
  frameVersion?: string
  capturedAt?: string
}

/**
 * Layer 1 DSH Native Plugin Settings (stored in ~/.dsh/settings.yaml).
 * Strictly limited to Control Plane connection & client UX preferences —
 * zero fleet inventory, node paths, leases, or SSH/Tailscale secrets.
 */
export interface ThinClientPluginConfig {
  controlPlaneUrl: string
  apiToken: string
  requireBroadcastApproval: boolean
  requestTimeoutMs: number
  framePollIntervalMs: number
}

/**
 * Minimal Cordis host server & client slot interfaces so the thin plugin stays
 * decoupled from internal DSH implementation details while remaining strictly typed.
 */
export interface PluginHttpRequest {
  method: string
  path: string
  params: Record<string, string>
  query: Record<string, string | undefined>
  headers: Record<string, string | undefined>
  body?: unknown
}

export interface PluginHttpResponse {
  status: number
  headers?: Record<string, string>
  body?: unknown
  binaryBody?: Uint8Array
}

export type PluginRouteHandler = (req: PluginHttpRequest) => Promise<PluginHttpResponse>

export interface CordisServerService {
  route(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, handler: PluginRouteHandler): void
}

export interface CordisHostLogger {
  info: LoggerMethod
  warn: LoggerMethod
  error: LoggerMethod
  debug?: LoggerMethod
}

export interface CordisHostContext {
  server: CordisServerService
  logger?: CordisHostLogger
}

/**
 * Compile-time verification that a real `@deepseek-ai/cordis` Context augmented
 * with DSH's `server` service is structurally assignable to `CordisHostContext`,
 * and that DSH 0.3.0-rc.5 client UI peer/dev packages resolve cleanly.
 */
export type CordisRuntimeHostContext = CordisContext & { server: CordisServerService }
type _RequireTrue<T extends true> = T
type _AssertCordisHostCompat = _RequireTrue<
  CordisRuntimeHostContext extends CordisHostContext ? true : false
>
type _AssertDshLayoutEntry = typeof import('@deepseek-ai/dsh-client-ui-layout').apply
type _AssertDshSidebarEntry = typeof import('@deepseek-ai/dsh-client-ui-sidebar').apply
type _AssertAllDshTypeChecks = [
  _AssertCordisHostCompat,
  _AssertDshLayoutEntry,
  _AssertDshSidebarEntry,
]

export interface CordisSlotDescriptor {
  name: string
  id?: string
  key?: string
  label?: string
  order?: number
}

export interface CordisClientContext {
  slots: {
    register: (descriptor: CordisSlotDescriptor, component: unknown) => void
    inject?: (slotName: string, callback: () => void) => void
  }
}
