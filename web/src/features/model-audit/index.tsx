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
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { SectionPageLayout } from '@/components/layout'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import {
  ADMIN_PERMISSION_ACTIONS,
  ADMIN_PERMISSION_RESOURCES,
  hasPermission,
} from '@/lib/admin-permissions'
import { useAuthStore } from '@/stores/auth-store'

import { AlertsTab } from './components/alerts-tab'
import { DataLookupTab } from './components/data-lookup-tab'
import { EventsTab } from './components/events-tab'
import { GlobalSettingsTab } from './components/global-settings-tab'
import { OverviewTab } from './components/overview-tab'
import { PoliciesTab } from './components/policies-tab'
import { SandboxTab } from './components/sandbox-tab'

export function ModelAuditPage() {
  const { t } = useTranslation()
  const user = useAuthStore((s) => s.auth.user)
  const [tab, setTab] = useState('overview')
  const [drillUserId, setDrillUserId] = useState<number | undefined>(undefined)

  const canWrite = hasPermission(
    user,
    ADMIN_PERMISSION_RESOURCES.MODEL_AUDIT,
    ADMIN_PERMISSION_ACTIONS.WRITE
  )
  const canReadPayload = hasPermission(
    user,
    ADMIN_PERMISSION_RESOURCES.MODEL_AUDIT,
    ADMIN_PERMISSION_ACTIONS.PAYLOAD_READ
  )
  const canManageAlerts = hasPermission(
    user,
    ADMIN_PERMISSION_RESOURCES.MODEL_AUDIT,
    ADMIN_PERMISSION_ACTIONS.ALERT_MANAGE
  )

  return (
    <SectionPageLayout>
      <SectionPageLayout.Title>{t('Model Audit')}</SectionPageLayout.Title>
      <SectionPageLayout.Content>
        <Tabs value={tab} onValueChange={setTab} className='space-y-4'>
          <TabsList>
            <TabsTrigger value='overview'>{t('Overview')}</TabsTrigger>
            <TabsTrigger value='events'>{t('Audit Events')}</TabsTrigger>
            <TabsTrigger value='data-lookup'>
              {t('Data Reverse Lookup')}
            </TabsTrigger>
            <TabsTrigger value='policies'>
              {t('Policies & Rules')}
            </TabsTrigger>
            <TabsTrigger value='global-settings'>
              {t('Global Settings')}
            </TabsTrigger>
            <TabsTrigger value='alerts'>{t('Alerts')}</TabsTrigger>
            <TabsTrigger value='sandbox'>
              {t('Inspector & Sandbox')}
            </TabsTrigger>
          </TabsList>

          <TabsContent value='overview'>
            <OverviewTab
              canWrite={canWrite}
              canManageAlerts={canManageAlerts}
              onDrillDownUser={(uid) => {
                setDrillUserId(uid)
                setTab('events')
              }}
            />
          </TabsContent>
          <TabsContent value='events'>
            <EventsTab
              canReadPayload={canReadPayload}
              initialUserId={drillUserId}
              onClearUserFilter={() => setDrillUserId(undefined)}
            />
          </TabsContent>
          <TabsContent value='data-lookup'>
            <DataLookupTab
              canReadPayload={canReadPayload}
              onInspectEventUser={(uid) => {
                setDrillUserId(uid)
                setTab('events')
              }}
            />
          </TabsContent>
          <TabsContent value='policies'>
            <PoliciesTab canWrite={canWrite} />
          </TabsContent>
          <TabsContent value='global-settings'>
            <GlobalSettingsTab
              canWrite={canWrite}
              onGoToPolicies={() => setTab('policies')}
            />
          </TabsContent>
          <TabsContent value='alerts'>
            <AlertsTab canManage={canManageAlerts} />
          </TabsContent>
          <TabsContent value='sandbox'>
            <SandboxTab canWrite={canWrite} />
          </TabsContent>
        </Tabs>
      </SectionPageLayout.Content>
    </SectionPageLayout>
  )
}
