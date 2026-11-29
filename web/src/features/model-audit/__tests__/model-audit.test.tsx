/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/http-client'
import { ROLE } from '@/lib/roles'
import { useAuthStore } from '@/stores/auth-store'

import { ModelAuditPage } from '..'

vi.mock('@visactor/react-vchart', () => ({
  VChart: () => <div data-testid='mock-vchart' />,
}))

vi.mock('@/features/system-info/components/node-sync-indicator', () => ({
  NodeSyncIndicator: () => null,
}))

function renderModelAudit(userOverrides: Partial<{
  role: number
  permissions: {
    admin_permissions: Record<string, Record<string, boolean>>
  }
}>) {
  useAuthStore.getState().auth.setUser({
    id: 2,
    username: 'sec-admin',
    role: userOverrides.role ?? ROLE.ADMIN,
    permissions: userOverrides.permissions,
  })

  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  })

  return render(
    <QueryClientProvider client={queryClient}>
      <ModelAuditPage />
    </QueryClientProvider>
  )
}

function mockAuditAPIs() {
  return vi.spyOn(api, 'get').mockImplementation(async (url) => {
    if (url === '/api/model-audit/overview') {
      return {
        data: {
          success: true,
          data: {
            overview: {
              total_events: 12,
              blocked_count: 3,
              redacted_count: 2,
              open_alerts: 1,
              avg_latency_ms: 4.5,
            },
            breakdown: {
              by_decision: [{ name: 'allow', count: 7 }],
              by_risk: [{ name: 'high', count: 3 }],
              by_model: [{ name: 'gpt-4o', count: 12 }],
            },
            queue: {
              enqueued: 12,
              dropped: 0,
              written: 12,
              pending: 0,
              capacity: 2048,
            },
          },
        },
      }
    }
    if (url === '/api/model-audit/presets') {
      return {
        data: {
          success: true,
          data: [
            {
              key: 'china_genai_baseline',
              name: 'Generative AI Compliance Baseline',
              description: 'Baseline guardrails',
              capture_mode: 'rule_matched',
            },
          ],
        },
      }
    }
    if (url === '/api/model-audit/events') {
      return {
        data: {
          success: true,
          data: {
            items: [
              {
                id: 1,
                event_id: 'mae_001',
                request_id: 'req_001',
                created_at: 1700000000,
                user_id: 7,
                username: 'alice',
                token_id: 11,
                group_name: 'default',
                audit_department: '',
                model_name: 'gpt-4o',
                actual_model: 'gpt-4o',
                channel_id: 1,
                attempted_channels: '1',
                client_ip: '198.51.100.1',
                policy_id: 1,
                sync_decision: 'block',
                async_decision: 'none',
                risk_level: 'high',
                hit_categories: 'compliance',
                hit_rules_json: '[]',
                prompt_tokens: 10,
                completion_tokens: 0,
                quota: 0,
                latency_ms: 3,
                input_snippet: 'blocked snippet',
                output_snippet: '',
                key_version: 1,
              },
            ],
            total: 1,
          },
        },
      }
    }
    if (url === '/api/model-audit/events/mae_001/payload') {
      return {
        data: {
          success: true,
          data: {
            event: {
              id: 1,
              event_id: 'mae_001',
              model_name: 'gpt-4o',
            },
            payload: {
              request_sanitized: 'decrypted sanitized prompt',
              request_raw: 'decrypted raw prompt',
              response: '',
            },
            artifacts: [],
          },
        },
      }
    }
    return { data: { success: true, data: [] } }
  })
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  useAuthStore.getState().auth.reset()
})

describe('ModelAuditPage', () => {
  it('renders overview metrics and blocks raw payload inspection without payload_read permission', async () => {
    const getSpy = mockAuditAPIs()
    renderModelAudit({
      role: ROLE.ADMIN,
      permissions: {
        admin_permissions: {
          model_audit: {
            read: true,
            write: false,
            payload_read: false,
            alert_manage: false,
          },
        },
      },
    })

    await waitFor(() => {
      expect(screen.getByText('Total Audited Events')).toBeVisible()
      expect(screen.getAllByText('12').length).toBeGreaterThanOrEqual(1)
    })

    const user = userEvent.setup()
    await user.click(screen.getByRole('tab', { name: 'Audit Events' }))

    await waitFor(() => {
      expect(screen.getByText('alice')).toBeVisible()
    })

    const inspectBtn = screen.getByRole('button', { name: 'Inspect Payload' })
    expect(inspectBtn).toBeDisabled()
    expect(getSpy).not.toHaveBeenCalledWith(
      '/api/model-audit/events/mae_001/payload'
    )
  })

  it('allows super admin to decrypt and view event payload with watermark', async () => {
    const getSpy = mockAuditAPIs()
    renderModelAudit({ role: ROLE.SUPER_ADMIN })

    await waitFor(() => {
      expect(screen.getByText('Total Audited Events')).toBeVisible()
      expect(screen.getAllByText('12').length).toBeGreaterThanOrEqual(1)
    })

    const user = userEvent.setup()
    await user.click(screen.getByRole('tab', { name: 'Audit Events' }))

    await waitFor(() => {
      expect(screen.getByText('alice')).toBeVisible()
    })

    const inspectBtn = screen.getByRole('button', { name: 'Inspect Payload' })
    expect(inspectBtn).toBeEnabled()
    await user.click(inspectBtn)

    await waitFor(() => {
      expect(screen.getByText('decrypted sanitized prompt')).toBeVisible()
    })
    expect(getSpy).toHaveBeenCalledWith(
      '/api/model-audit/events/mae_001/payload'
    )
  })
})
