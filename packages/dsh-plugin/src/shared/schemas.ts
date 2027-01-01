import { z } from 'zod'
import type { ThinClientPluginConfig } from './types.js'

/**
 * Strict Zod schemas for Layer 1 DSH Plugin Settings and Operator REST inputs.
 * Note: Fleet inventory, per-node paths, and global fleet settings are NEVER
 * persisted in ~/.dsh/settings.yaml; they live in the Cloud Control Plane DB.
 */

export const ThinClientPluginConfigSchema = z.object({
  controlPlaneUrl: z
    .string()
    .url('controlPlaneUrl must be a valid HTTP(S) URL')
    .refine((val) => val.startsWith('https://') || val.startsWith('http://'), {
      message: 'controlPlaneUrl must use http:// or https://',
    })
    .transform((val) => val.replace(/\/+$/, '')),
  apiToken: z.string().min(1, 'apiToken is required'),
  requireBroadcastApproval: z.boolean().default(true),
  requestTimeoutMs: z.number().int().min(1000).max(120000).default(15000),
  framePollIntervalMs: z.number().int().min(500).max(60000).default(3000),
})

export const CompletionSpecSchema = z.object({
  watch_dir: z.string().min(1),
  glob: z.string().min(1),
  exclude_suffix: z.array(z.string()).optional(),
  stable_window_ms: z.number().int().min(100).max(60000),
  timeout_sec: z.number().int().min(1).max(3600),
})

export const NodeConfigUpdateSchema = z
  .object({
    chrome_profile_dir: z.string().min(1).optional(),
    chrome_download_dir: z.string().min(1).optional(),
    group_name: z.string().max(128).optional(),
  })
  .refine(
    (v) =>
      v.chrome_profile_dir !== undefined ||
      v.chrome_download_dir !== undefined ||
      v.group_name !== undefined,
    { message: 'At least one mutable node configuration field must be provided' },
  )

export const FleetSettingsSchema = z.object({
  controller_local_enabled: z.boolean(),
  ansible_bin_path: z.string(),
  default_task_timeout_sec: z.number().int().min(5).max(3600),
  allowed_root_prefixes: z.array(z.string().startsWith('/')).min(1),
})

export const CreateTasksRequestSchema = z.object({
  node_ids: z.array(z.string().min(1)).min(1),
  action: z.record(z.unknown()),
  completion_spec: CompletionSpecSchema.optional(),
  approved: z.boolean(),
  batch_id: z.string().min(1).optional(),
})

/**
 * Normalized click coordinates (0..1) on a static WebP node preview <img>.
 */
export const NormalizedClickActionSchema = z.object({
  type: z.literal('click'),
  x_norm: z.number().min(0).max(1),
  y_norm: z.number().min(0).max(1),
  button: z.enum(['left', 'right', 'middle']).default('left'),
})

export function parsePluginConfig(raw: unknown): ThinClientPluginConfig {
  return ThinClientPluginConfigSchema.parse(raw)
}

/**
 * Declarative field descriptors for DSH `Settings -> Plugins` (`@deepseek-ai/schemastery` compatible).
 * Marks `apiToken` as `secret: true` so DSH masks it and avoids plaintext exposure in UI cards.
 */
export interface PluginSettingDescriptor {
  key: keyof ThinClientPluginConfig
  type: 'string' | 'boolean' | 'number'
  label: string
  description: string
  required?: boolean
  secret?: boolean
  default?: string | boolean | number
}

export const PLUGIN_SETTINGS_SCHEMA: readonly PluginSettingDescriptor[] = [
  {
    key: 'controlPlaneUrl',
    type: 'string',
    label: 'Control Plane URL',
    description: 'HTTPS endpoint of the Cloud Control Plane over Tailnet (e.g. https://control-plane.tailnet.ts.net:8443).',
    required: true,
  },
  {
    key: 'apiToken',
    type: 'string',
    label: 'Operator API Token',
    description: 'Bearer token for Operator REST calls. Stored as a volatile secret; never shared with worker nodes.',
    required: true,
    secret: true,
  },
  {
    key: 'requireBroadcastApproval',
    type: 'boolean',
    label: 'Require Broadcast Approval',
    description: 'Prompt for explicit operator confirmation before broadcasting actions to more than 1 node.',
    default: true,
  },
  {
    key: 'requestTimeoutMs',
    type: 'number',
    label: 'Request Timeout (ms)',
    description: 'HTTP timeout in milliseconds for Control Plane REST calls.',
    default: 15000,
  },
  {
    key: 'framePollIntervalMs',
    type: 'number',
    label: 'Static Frame Refresh Interval (ms)',
    description: 'Polling interval in milliseconds for on-demand static WebP node snapshots.',
    default: 3000,
  },
] as const
