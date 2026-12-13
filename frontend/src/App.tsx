import { useCallback, useEffect, useState, type CSSProperties } from 'react'
import { motion } from 'framer-motion'
import {
  Activity, AlertTriangle, ArrowUpRight,
  Bell, Boxes, CheckCircle2, ChevronDown, Cloud,
  Command, Database, FileCheck2, Gauge, Globe2,
  LayoutDashboard, LockKeyhole, Network, RefreshCw,
  Search, Shield, ShieldAlert, ShieldCheck,
  Zap, CircleDot, Server, Clock3
} from 'lucide-react'
import {
  Cell, Pie,
  PieChart, ResponsiveContainer, Tooltip
} from 'recharts'
import './App.css'
import { apiFetch } from './api'
import type { AuthUser } from './AuthGate'

type Data = Record<string, unknown>

type DashboardData = {
  health: Data | null
  posture: Data | null
  assets: Data | null
  findings: Data | null
  risks: Data | null
  attackSurface: Data | null
  attackPath: Data | null
  compliance: Data | null
  remediation: Data | null
  approvals: Data | null
}

const emptyData: DashboardData = {
  health: null,
  posture: null,
  assets: null,
  findings: null,
  risks: null,
  attackSurface: null,
  attackPath: null,
  compliance: null,
  remediation: null,
  approvals: null,
}

const navigation = [
  { label: 'Overview', icon: LayoutDashboard },
  { label: 'Asset Inventory', icon: Boxes },
  { label: 'Security Findings', icon: ShieldAlert },
  { label: 'Risk Analytics', icon: Gauge },
  { label: 'Attack Surface', icon: Globe2 },
  { label: 'Attack Paths', icon: Network },
  { label: 'Compliance', icon: FileCheck2 },
  { label: 'Remediation', icon: Zap },
]

const endpoints: Record<keyof DashboardData, string> = {
  health: '/api/v1/health',
  posture: '/api/v1/posture/overview',
  assets: '/api/v1/assets/',
  findings: '/api/v1/findings/',
  risks: '/api/v1/risk/top-assets',
  attackSurface: '/api/v1/attack-surface/overview',
  attackPath: '/api/v1/attack-path/overview',
  compliance: '/api/v1/compliance/overview',
  remediation: '/api/v1/remediation/overview',
  approvals: '/api/v1/remediation/approvals/',
}

function objectValue(value: unknown): Data {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as Data
    : {}
}

function numberValue(value: unknown, fallback = 0): number {
  const result = Number(value)
  return Number.isFinite(result) ? result : fallback
}

function stringValue(value: unknown, fallback = 'â€”'): string {
  return typeof value === 'string' && value.length > 0 ? value : fallback
}

function arrayValue(value: unknown): Data[] {
  return Array.isArray(value) ? value.map(objectValue) : []
}

function firstArray(data: Data | null, keys: string[]): Data[] {
  if (!data) return []
  for (const key of keys) {
    const value = data[key]
    if (Array.isArray(value)) return arrayValue(value)
  }
  return []
}

const lifecycleInputStyle: CSSProperties = {
  width: '100%',
  boxSizing: 'border-box',
  color: '#e5f0fb',
  background: '#0b1726',
  border: '1px solid rgba(120, 160, 190, 0.28)',
  borderRadius: 8,
  padding: '11px 12px',
  font: 'inherit',
  fontSize: 13,
  outlineColor: '#36d6b0',
}

function App({ user, onLogout }: { user: AuthUser; onLogout: () => void }) {
  const [data, setData] = useState<DashboardData>(emptyData)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [activePage, setActivePage] = useState('Overview')
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const [selectedFinding, setSelectedFinding] = useState<Data | null>(null)
  const [findingDetail, setFindingDetail] = useState<Data | null>(null)
  const [findingLoading, setFindingLoading] = useState(false)
  const [findingError, setFindingError] = useState('')
  const [auditHistory, setAuditHistory] = useState<Data[]>([])
  const [auditLoading, setAuditLoading] = useState(false)
  const [auditError, setAuditError] = useState('')
  const [statusUpdating, setStatusUpdating] = useState(false)
  const [statusMessage, setStatusMessage] = useState('')
  const [nextFindingStatus, setNextFindingStatus] = useState('investigating')
  const [statusActor] = useState(user.email)
  const [statusReason, setStatusReason] = useState('')

  const loadDashboard = useCallback(async () => {

    const entries = Object.entries(endpoints) as [keyof DashboardData, string][]
    const results = await Promise.allSettled(
      entries.map(async ([key, endpoint]) => {
        const response = await apiFetch(endpoint)
        if (!response.ok) {
          throw new Error(`${endpoint} returned HTTP ${response.status}`)
        }
        const result: unknown = await response.json()
        return [key, objectValue(result)] as const
      })
    )

    const updated: DashboardData = { ...emptyData }
    let successCount = 0

    results.forEach((result) => {
      if (result.status === 'fulfilled') {
        const [key, value] = result.value
        updated[key] = value
        successCount += 1
      }
    })

    setData(updated)
    setLastUpdated(new Date())

    if (successCount === 0) {
      setError('Backend unavailable. Start the AEGISNEXUS API server and refresh.')
    } else if (successCount < entries.length) {
      setError(`${successCount} of ${entries.length} API services responded successfully.`)
    }

    setLoading(false)
  }, [])

  useEffect(() => {
    let cancelled = false

    void Promise.resolve().then(() => {
      if (!cancelled) {
        void loadDashboard()
      }
    })

    return () => {
      cancelled = true
    }
  }, [loadDashboard])

  const loadFindingAudit = async (findingId: number) => {
    setAuditLoading(true)
    setAuditError('')
    try {
      const response = await apiFetch(`/api/v1/findings/${findingId}/audit`)
      if (!response.ok) {
        throw new Error(`Audit API returned HTTP ${response.status}`)
      }
      const result: unknown = await response.json()
      const payload = objectValue(result)
      setAuditHistory(arrayValue(payload.audit_history))
    } catch (err) {
      setAuditHistory([])
      setAuditError(err instanceof Error ? err.message : 'Unable to load audit history.')
    } finally {
      setAuditLoading(false)
    }
  }

  const updateFindingStatus = async () => {
    const findingId = Number(findingDetail?.id ?? selectedFinding?.id)
    if (!Number.isInteger(findingId) || findingId <= 0) {
      setFindingError('This finding does not have a valid ID.')
      return
    }
    if (statusActor.trim().length < 2) {
      setFindingError('Actor must contain at least 2 characters.')
      return
    }

    setStatusUpdating(true)
    setStatusMessage('')
    setFindingError('')
    try {
      const response = await apiFetch(`/api/v1/findings/${findingId}/status`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          status: nextFindingStatus,
          actor: statusActor.trim(),
          reason: statusReason.trim() || null,
        }),
      })
      const result: unknown = await response.json().catch(() => ({}))
      const payload = objectValue(result)
      if (!response.ok) {
        const detail = payload.detail
        throw new Error(typeof detail === 'string' ? detail : `Status update returned HTTP ${response.status}`)
      }

      const successMessage = stringValue(payload.message, 'Finding status updated successfully.')
      setStatusReason('')
      await openFinding(selectedFinding ?? findingDetail ?? { id: findingId })
      await loadDashboard()
      setStatusMessage(successMessage)
    } catch (err) {
      setFindingError(err instanceof Error ? err.message : 'Unable to update finding status.')
    } finally {
      setStatusUpdating(false)
    }
  }

  const openFinding = async (item: Data) => {
    const findingId = Number(item.id)

    if (!Number.isInteger(findingId) || findingId <= 0) {
      setFindingError('This finding does not have a valid ID.')
      setSelectedFinding(item)
      setFindingDetail(null)
      return
    }

    setSelectedFinding(item)
    setFindingDetail(null)
    setNextFindingStatus(stringValue(item.status, 'open') === 'open' ? 'investigating' : 'open')
    setFindingError('')
    setStatusMessage('')
    setAuditHistory([])
    setAuditError('')
    setFindingLoading(true)
    void loadFindingAudit(findingId)

    try {
      const response = await apiFetch(`/api/v1/findings/${findingId}`)

      if (!response.ok) {
        throw new Error(`Finding API returned HTTP ${response.status}`)
      }

      const result: unknown = await response.json()
      const payload = objectValue(result)
      setFindingDetail(objectValue(payload.finding ?? payload))
    } catch (err) {
      setFindingError(
        err instanceof Error ? err.message : 'Unable to load finding details.'
      )
    } finally {
      setFindingLoading(false)
    }
  }

  const posture = objectValue(data.posture)
  const inventory = objectValue(posture.inventory)
  const security = objectValue(posture.security)
  const severity = objectValue(security.severity_breakdown)

  const assets = firstArray(data.assets, ['assets', 'items', 'results', 'data'])
  const findings = firstArray(data.findings, ['findings', 'items', 'results', 'data'])
  const riskAssets = firstArray(data.risks, ['assets', 'top_assets', 'items', 'results', 'data'])
  const approvals = firstArray(data.approvals, ['approvals', 'items', 'results', 'data'])

  const findingCount = numberValue(security.active_findings)
  const assetCount = numberValue(inventory.total_assets)
  const postureScore = numberValue(objectValue(posture.posture).score)

  const severityData = [
    { name: 'Critical', value: numberValue(objectValue(severity.CRITICAL).count), color: '#ff5378' },
    { name: 'High', value: numberValue(objectValue(severity.HIGH).count), color: '#ff9e57' },
    { name: 'Medium', value: numberValue(objectValue(severity.MEDIUM).count), color: '#f3d36a' },
    { name: 'Low', value: numberValue(objectValue(severity.LOW).count), color: '#36d6b0' },
  ]

  const pageDescriptions: Record<string, string> = {
    Overview: 'Your cloud security environment at a glance.',
    'Asset Inventory': 'Discover and monitor your cloud resources.',
    'Security Findings': 'Investigate vulnerabilities and security misconfigurations.',
    'Risk Analytics': 'Understand risk exposure across your assets.',
    'Attack Surface': 'Review exposed resources and security observations.',
    'Attack Paths': 'Explore correlated security findings.',
    Compliance: 'Review framework controls and evidence.',
    Remediation: 'Track recommendations and approval workflows.',
  }


  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Shield size={24} /></div>
          <div>
            <div className="brand-name">AEGIS<span>NEXUS</span></div>
            <div className="brand-caption">CLOUD SECURITY PLATFORM</div>
          </div>
        </div>

        <div className="workspace-label">WORKSPACE</div>
        <div className="workspace-card">
          <div className="workspace-icon"><Cloud size={18} /></div>
          <div className="workspace-copy">
            <strong>Cloud Environment</strong>
            <span>AWS Â· Development</span>
          </div>
          <ChevronDown size={15} />
        </div>

        <div className="nav-label">PLATFORM</div>
        <nav className="navigation">
          {navigation.map((item) => {
            const Icon = item.icon
            return (
              <button
                key={item.label}
                className={`nav-item ${activePage === item.label ? 'active' : ''}`}
                onClick={() => setActivePage(item.label)}
              >
                <Icon size={18} strokeWidth={1.8} />
                <span>{item.label}</span>
                {item.label === 'Security Findings' && findingCount > 0 && (
                  <span className="nav-count">{findingCount}</span>
                )}
              </button>
            )
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-card">
            <div className="system-card-head">
              <span className="status-dot" />
              SYSTEM STATUS
              <span className="system-online">MONITORING</span>
            </div>
            <div className="system-line">
              <span>API connection</span>
              <strong>{data.health ? 'Connected' : 'Checking'}</strong>
            </div>
            <div className="system-line">
              <span>Data storage</span>
              <strong>{data.posture ? 'PostgreSQL' : 'â€”'}</strong>
            </div>
            <div className="system-line">
              <span>Cloud mode</span>
              <strong>Mock</strong>
            </div>
          </div>
          <div className="sidebar-footer">
            <div className="footer-avatar">AN</div>
            <div><strong>Security Console</strong><span>Administrator workspace</span></div>
            <Command size={16} />
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">
            <span>Workspace</span>
            <span className="breadcrumb-slash">/</span>
            <strong>{activePage}</strong>
          </div>
          <div className="topbar-actions">
            <div className="environment-pill"><span /> DEVELOPMENT</div>
            <div className="mock-pill"><Database size={13} /> MOCK DATA</div>
            <button className="icon-button" aria-label="Search"><Search size={18} /></button>
            <button className="icon-button notification-button" aria-label="Notifications">
              <Bell size={18} /><i />
            </button>
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 3, maxWidth: 190 }}>
              <span style={{ color: '#e5f0fb', fontSize: 12, fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: 190 }}>{user.email}</span>
              <span style={{ color: '#36d6b0', fontSize: 9, textTransform: 'uppercase', letterSpacing: '0.1em' }}>{user.role.replaceAll('_', ' ')}</span>
            </div>
            <div className="profile-avatar">{user.email.slice(0, 2).toUpperCase()}</div>
            <button className="icon-button" type="button" onClick={onLogout} title="Sign out" aria-label="Sign out" style={{ color: '#fca5a5', fontSize: 11, width: 'auto', padding: '0 10px' }}>LOGOUT</button>
          </div>
        </header>

        <div className="page-content">
          <section className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS CENTER</div>
              <h1>{activePage === 'Overview' ? 'Security Overview' : activePage}</h1>
              <p>{pageDescriptions[activePage]}</p>
            </div>
            <div className="heading-actions">
              <div className="updated-label">
                <Clock3 size={14} />
                {lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString()}` : 'Waiting for API'}
              </div>
              <button className="refresh-button" onClick={() => void loadDashboard()} disabled={loading}>
                <RefreshCw size={15} className={loading ? 'spin' : ''} />
                Refresh
              </button>
            </div>
          </section>

          {error && (
            <div className="connection-banner">
              <AlertTriangle size={17} />
              <span>{error}</span>
            </div>
          )}

          {activePage === 'Overview' && (
            <>
              <section className="hero-strip">
                <div className="hero-orb orb-one" />
                <div className="hero-orb orb-two" />
                <div className="hero-content">
                  <div className="hero-tag"><Activity size={13} /> LIVE SECURITY INTELLIGENCE</div>
                  <h2>Defend your cloud.<br /><span>Stay ahead of risk.</span></h2>
                  <p>Unified visibility across cloud assets, security posture and exposure.</p>
                  <div className="hero-status"><span /> PLATFORM MONITORING ACTIVE</div>
                </div>
                <div className="hero-graphic">
                  <div className="radar-ring ring-one" />
                  <div className="radar-ring ring-two" />
                  <div className="radar-ring ring-three" />
                  <div className="radar-core"><ShieldCheck size={36} /></div>
                  <div className="radar-sweep" />
                  <span className="radar-point point-one" />
                  <span className="radar-point point-two" />
                  <span className="radar-point point-three" />
                </div>
                <div className="hero-version">AEGISNEXUS / CORE 01</div>
              </section>

              <section className="metric-grid">
                <MetricCard title="TOTAL ASSETS" value={loading && !data.posture ? 'â€”' : assetCount} detail={`${numberValue(inventory.active_assets)} active resources`} icon={Boxes} tone="cyan" />
                <MetricCard title="ACTIVE FINDINGS" value={loading && !data.posture ? 'â€”' : findingCount} detail="Across monitored assets" icon={ShieldAlert} tone="red" />
                <MetricCard title="SECURITY POSTURE" value={data.posture ? `${postureScore}%` : 'â€”'} detail="Calculated posture score" icon={Gauge} tone="purple" />
                <MetricCard title="CRITICAL EXPOSURES" value={numberValue(objectValue(severity.CRITICAL).count)} detail="Require priority attention" icon={AlertTriangle} tone="orange" />
              </section>

              <section className="dashboard-grid">
                <div className="panel posture-panel">
                  <PanelHeading title="Security Posture" subtitle="Overall cloud security health" icon={ShieldCheck} />
                  <div className="posture-content">
                    <div className="posture-gauge">
                      <div className="gauge-ring" style={{ '--score': `${postureScore * 3.6}deg` } as React.CSSProperties}>
                        <div className="gauge-inner">
                          <strong>{data.posture ? `${postureScore}` : 'â€”'}</strong>
                          <span>OUT OF 100</span>
                        </div>
                      </div>
                      <span className="gauge-caption">POSTURE SCORE</span>
                    </div>
                    <div className="posture-details">
                      <div className="posture-stat"><span>Risk points</span><strong>{numberValue(security.raw_risk_points)} <small>/ {numberValue(security.maximum_risk_points)}</small></strong></div>
                      <div className="posture-stat"><span>Assets with findings</span><strong>{numberValue(inventory.assets_with_findings)}</strong></div>
                      <div className="posture-stat"><span>Active assets</span><strong>{numberValue(inventory.active_assets)}</strong></div>
                      <div className="posture-note"><CircleDot size={13} /> Score calculated by backend risk model</div>
                    </div>
                  </div>
                </div>

                <div className="panel severity-panel">
                  <PanelHeading title="Finding Severity" subtitle="Active finding distribution" icon={ShieldAlert} />
                  <div className="severity-content">
                    <div className="severity-chart">
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie data={severityData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={79} paddingAngle={4} stroke="none">
                            {severityData.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
                          </Pie>
                          <Tooltip contentStyle={{ background: '#101b2b', border: '1px solid #25374d', borderRadius: 8, color: '#fff' }} />
                        </PieChart>
                      </ResponsiveContainer>
                      <div className="chart-center"><strong>{findingCount}</strong><span>FINDINGS</span></div>
                    </div>
                    <div className="severity-legend">
                      {severityData.map((item) => (
                        <div className="legend-row" key={item.name}>
                          <span className="legend-dot" style={{ background: item.color }} />
                          <span>{item.name}</span>
                          <strong>{item.value}</strong>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </section>

              <section className="dashboard-grid lower-grid">
                <div className="panel assets-panel">
                  <PanelHeading title="Cloud Asset Inventory" subtitle="Latest monitored resources" icon={Cloud} action="View inventory" onAction={() => setActivePage('Asset Inventory')} />
                  <AssetTable assets={assets.slice(0, 4)} />
                </div>
                <div className="panel providers-panel">
                  <PanelHeading title="Cloud Providers" subtitle="Resource distribution" icon={Globe2} />
                  <div className="provider-row">
                    <div className="provider-logo aws">A</div>
                    <div className="provider-info"><strong>Amazon Web Services</strong><span>AWS resources</span></div>
                    <strong>{numberValue(objectValue(posture.cloud_providers).AWS)}</strong>
                  </div>
                  <div className="provider-row muted-provider">
                    <div className="provider-logo azure">A</div>
                    <div className="provider-info"><strong>Microsoft Azure</strong><span>Not currently inventoried</span></div>
                    <strong>{numberValue(objectValue(posture.cloud_providers).AZURE)}</strong>
                  </div>
                  <div className="provider-row muted-provider">
                    <div className="provider-logo gcp">G</div>
                    <div className="provider-info"><strong>Google Cloud</strong><span>Not currently inventoried</span></div>
                    <strong>{numberValue(objectValue(posture.cloud_providers).GCP)}</strong>
                  </div>
                  <div className="provider-footnote">Provider counts from CSPM inventory API</div>
                </div>
              </section>

              <section className="dashboard-grid lower-grid">
                <div className="panel risk-panel">
                  <PanelHeading title="Top Risk Assets" subtitle="Backend-calculated asset risk" icon={Gauge} action="View analytics" onAction={() => setActivePage('Risk Analytics')} />
                  {riskAssets.length ? (
                    <div className="risk-list">
                      {riskAssets.slice(0, 4).map((item, index) => {
                        const asset = objectValue(item.asset)
                        const risk = objectValue(item.security_risk)
                        const score = numberValue(risk.risk_score)
                        return (
                          <div className="risk-row" key={String(asset.id ?? index)}>
                            <div className="risk-rank">{String(item.rank ?? index + 1).padStart(2, '0')}</div>
                            <div className="risk-info"><strong>{stringValue(asset.resource_name)}</strong><span>{stringValue(asset.resource_type)}</span></div>
                            <div className="risk-bar-wrap"><div className="risk-bar"><span style={{ width: `${Math.min(score, 100)}%` }} /></div><span>{stringValue(risk.risk_level)}</span></div>
                            <strong className="risk-score">{score}</strong>
                          </div>
                        )
                      })}
                    </div>
                  ) : <EmptyState loading={loading} text="No risk ranking data available." />}
                </div>

                <div className="panel operations-panel">
                  <PanelHeading title="Security Operations" subtitle="Platform module status" icon={Activity} />
                  <OperationRow icon={Globe2} label="Attack Surface" value={data.attackSurface ? 'Available' : 'Unavailable'} />
                  <OperationRow icon={Network} label="Attack Path Analysis" value={data.attackPath ? 'Available' : 'Unavailable'} />
                  <OperationRow icon={FileCheck2} label="Compliance Assessment" value={data.compliance ? 'Available' : 'Unavailable'} />
                  <OperationRow icon={LockKeyhole} label="Remediation Workflow" value={data.remediation ? 'Available' : 'Unavailable'} />
                  <div className="operation-foot"><CheckCircle2 size={14} /> Read-only monitoring Â· No cloud modifications</div>
                </div>
              </section>
            </>
          )}

          {activePage === 'Asset Inventory' && (
            <section className="panel full-panel">
              <PanelHeading title="Cloud Asset Inventory" subtitle={`${assets.length} resources returned by inventory API`} icon={Boxes} />
              <AssetTable assets={assets} />
            </section>
          )}

          {activePage === 'Security Findings' && (
            <section className="panel full-panel">
              <PanelHeading title="Security Findings" subtitle={`${findings.length} records returned by findings API`} icon={ShieldAlert} />
              <div className="table-scroll">
                <table>
                  <thead><tr><th>FINDING</th><th>ASSET</th><th>SEVERITY</th><th>STATUS</th><th>CATEGORY</th></tr></thead>
                  <tbody>
                    {findings.map((item, index) => (
                      <tr
                        key={String(item.id ?? index)}
                        onClick={() => void openFinding(item)}
                        title="Click to inspect finding details"
                        style={{ cursor: 'pointer' }}
                      >
                        <td><strong>{stringValue(item.title ?? item.finding_title)}</strong><small>{stringValue(item.finding_code)}</small></td>
                        <td>Asset #{numberValue(item.asset_id)}</td>
                        <td><SeverityBadge value={stringValue(item.severity, 'UNKNOWN')} /></td>
                        <td><span className="status-text">{stringValue(item.status)}</span></td>
                        <td>{stringValue(item.category ?? item.resource_type)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {!findings.length && <EmptyState loading={loading} text="No findings returned by the API." />}
              </div>

              {selectedFinding && (
                <motion.div
                  className="panel"
                  initial={{ opacity: 0, y: 12 }}
                  animate={{ opacity: 1, y: 0 }}
                  style={{ marginTop: 22, padding: 24, border: '1px solid rgba(77, 190, 220, 0.25)' }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
                    <div>
                      <div className="eyebrow"><span className="eyebrow-line" /> FINDING INTELLIGENCE</div>
                      <h2 style={{ margin: '10px 0 5px', fontSize: 21 }}>
                        {stringValue((findingDetail ?? selectedFinding).title)}
                      </h2>
                      <span style={{ color: '#8da5bd', fontSize: 12 }}>
                        {stringValue((findingDetail ?? selectedFinding).finding_code)}
                        {' Â· ID '}
                        {numberValue((findingDetail ?? selectedFinding).id)}
                      </span>
                    </div>
                    <button
                      className="refresh-button"
                      onClick={() => {
                        setSelectedFinding(null)
                        setFindingDetail(null)
                        setFindingError('')
                      }}
                    >
                      Close details
                    </button>
                  </div>

                  {findingLoading && (
                    <div className="empty-state">
                      <RefreshCw size={18} className="spin" />
                      <span>Loading finding details from API...</span>
                    </div>
                  )}

                  {findingError && (
                    <div className="connection-banner" style={{ marginTop: 18 }}>
                      <AlertTriangle size={17} />
                      <span>{findingError}</span>
                    </div>
                  )}

                  {findingDetail && !findingLoading && (
                    <>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 14, marginTop: 22 }}>
                        <div className="json-stat">
                          <span>SEVERITY</span>
                          <strong><SeverityBadge value={stringValue(findingDetail.severity, 'UNKNOWN')} /></strong>
                        </div>
                        <div className="json-stat">
                          <span>STATUS</span>
                          <strong>{stringValue(findingDetail.status)}</strong>
                        </div>
                        <div className="json-stat">
                          <span>ASSET ID</span>
                          <strong>#{numberValue(findingDetail.asset_id)}</strong>
                        </div>
                        <div className="json-stat">
                          <span>CATEGORY</span>
                          <strong>{stringValue(findingDetail.category)}</strong>
                        </div>
                      </div>

                      <div style={{ marginTop: 22 }}>
                        <div className="subsection-title">Affected Resource</div>
                        <div className="json-record">
                          <div>
                            <span>Resource name</span>
                            <strong>{stringValue(assets.find(asset => Number(asset.id) === numberValue(findingDetail.asset_id))?.resource_name, `Asset #${numberValue(findingDetail.asset_id)}`)}</strong>
                          </div>
                          <div>
                            <span>Resource type</span>
                            <strong>{stringValue(assets.find(asset => Number(asset.id) === numberValue(findingDetail.asset_id))?.resource_type)}</strong>
                          </div>
                          <div>
                            <span>Region</span>
                            <strong>{stringValue(assets.find(asset => Number(asset.id) === numberValue(findingDetail.asset_id))?.region)}</strong>
                          </div>
                        </div>
                      </div>

                      <div style={{ marginTop: 22 }}>
                        <div className="subsection-title">Finding Description</div>
                        <p style={{ color: '#b7c7d9', lineHeight: 1.8, marginTop: 10 }}>
                          {stringValue(findingDetail.description, 'No description provided by the API.')}
                        </p>
                      </div>

                      <div style={{ marginTop: 22 }}>
                        <div className="subsection-title">Recommended Remediation</div>
                        <div className="info-note" style={{ marginTop: 10 }}>
                          <ShieldCheck size={17} />
                          {stringValue(findingDetail.remediation, 'No remediation guidance provided by the API.')}
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 14, marginTop: 22 }}>
                        <div className="json-stat">
                          <span>DETECTED AT</span>
                          <strong>{stringValue(findingDetail.detected_at)}</strong>
                        </div>
                        <div className="json-stat">
                          <span>LAST UPDATED</span>
                          <strong>{stringValue(findingDetail.updated_at)}</strong>
                        </div>
                      </div>

                      {user.role !== 'viewer' && (
                      <div style={{ marginTop: 28, paddingTop: 22, borderTop: '1px solid rgba(120, 160, 190, 0.18)' }}>
                        <div className="subsection-title">Finding Lifecycle</div>
                        <p style={{ color: '#8da5bd', fontSize: 13, margin: '8px 0 16px' }}>
                          Update the workflow state. The backend validates allowed transitions and records every accepted change.
                        </p>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: 12 }}>
                          <label style={{ display: 'grid', gap: 7, color: '#9eb2c8', fontSize: 12 }}>
                            NEW STATUS
                            <select value={nextFindingStatus} onChange={(event) => setNextFindingStatus(event.target.value)} disabled={statusUpdating} style={lifecycleInputStyle}>
                              <option value="open">Open</option>
                              <option value="investigating">Investigating</option>
                              <option value="resolved">Resolved</option>
                              <option value="suppressed">Suppressed</option>
                            </select>
                          </label>
                          <label style={{ display: 'grid', gap: 7, color: '#9eb2c8', fontSize: 12 }}>
                            ACTOR
                            <input value={statusActor} maxLength={255} disabled style={lifecycleInputStyle} />
                          </label>
                        </div>
                        <label style={{ display: 'grid', gap: 7, color: '#9eb2c8', fontSize: 12, marginTop: 12 }}>
                          REASON (OPTIONAL)
                          <textarea value={statusReason} onChange={(event) => setStatusReason(event.target.value)} maxLength={2000} rows={3} disabled={statusUpdating} placeholder="Explain why this status is changing..." style={{ ...lifecycleInputStyle, resize: 'vertical' }} />
                        </label>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginTop: 14 }}>
                          <button className="refresh-button" onClick={() => void updateFindingStatus()} disabled={statusUpdating || findingLoading || !findingDetail}>
                            {statusUpdating ? <RefreshCw size={14} className="spin" /> : <CheckCircle2 size={14} />}
                            {statusUpdating ? 'Updating status...' : 'Update finding status'}
                          </button>
                          {statusMessage && <span style={{ color: '#36d6b0', fontSize: 13 }}>{statusMessage}</span>}
                        </div>
                      </div>
                      )}

                      <div style={{ marginTop: 28, paddingTop: 22, borderTop: '1px solid rgba(120, 160, 190, 0.18)' }}>
                        <div className="subsection-title">Audit History</div>
                        <p style={{ color: '#8da5bd', fontSize: 13, margin: '8px 0 16px' }}>
                          Chronological record of status changes returned by the audit API.
                        </p>
                        {auditLoading && <div className="empty-state"><RefreshCw size={17} className="spin" /><span>Loading audit history...</span></div>}
                        {auditError && <div className="connection-banner"><AlertTriangle size={16} /><span>{auditError}</span></div>}
                        {!auditLoading && !auditError && auditHistory.length === 0 && (
                          <div className="empty-state"><Clock3 size={17} /><span>No status changes have been recorded for this finding yet.</span></div>
                        )}
                        {!auditLoading && auditHistory.length > 0 && (
                          <div style={{ display: 'grid', gap: 12 }}>
                            {auditHistory.map((record, index) => (
                              <div key={String(record.id ?? index)} style={{ display: 'grid', gridTemplateColumns: '12px minmax(0, 1fr)', gap: 12, padding: '13px 15px', borderRadius: 10, background: 'rgba(10, 24, 40, 0.62)', border: '1px solid rgba(120, 160, 190, 0.14)' }}>
                                <span style={{ width: 9, height: 9, borderRadius: 99, background: '#36d6b0', marginTop: 5, boxShadow: '0 0 12px rgba(54, 214, 176, 0.45)' }} />
                                <div style={{ minWidth: 0 }}>
                                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                                    <strong style={{ color: '#e5f0fb', fontSize: 13 }}>{stringValue(record.previous_status, 'â€”')} <span style={{ color: '#36d6b0' }}>â†’</span> {stringValue(record.new_status, 'â€”')}</strong>
                                    <span style={{ color: '#8da5bd', fontSize: 11 }}>by {stringValue(record.actor)}</span>
                                  </div>
                                  {typeof record.reason === 'string' && record.reason && <p style={{ color: '#b7c7d9', fontSize: 12, lineHeight: 1.6, margin: '7px 0 0' }}>{record.reason}</p>}
                                  <span style={{ display: 'block', color: '#7189a3', fontSize: 11, marginTop: 7 }}>{stringValue(record.changed_at)}</span>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </>
                  )}
                </motion.div>
              )}
            </section>
          )}

          {activePage === 'Risk Analytics' && (
            <section className="panel full-panel">
              <PanelHeading title="Risk Analytics" subtitle="Risk ranking returned by backend" icon={Gauge} />
              {riskAssets.length ? (
                <div className="risk-list expanded">
                  {riskAssets.map((item, index) => {
                    const asset = objectValue(item.asset)
                    const risk = objectValue(item.security_risk)
                    const score = numberValue(risk.risk_score)
                    return (
                      <div className="risk-row" key={String(asset.id ?? index)}>
                        <div className="risk-rank">{String(item.rank ?? index + 1).padStart(2, '0')}</div>
                        <div className="risk-info"><strong>{stringValue(asset.resource_name)}</strong><span>{stringValue(asset.resource_type)} Â· {stringValue(asset.region)}</span></div>
                        <div className="risk-bar-wrap"><div className="risk-bar"><span style={{ width: `${Math.min(score, 100)}%` }} /></div><span>{stringValue(risk.risk_level)}</span></div>
                        <strong className="risk-score">{score}</strong>
                      </div>
                    )
                  })}
                </div>
              ) : <EmptyState loading={loading} text="No risk ranking data available." />}
            </section>
          )}

          {activePage === 'Attack Surface' && (
            <section className="panel full-panel">
              <PanelHeading title="Attack Surface Management" subtitle="Asset observations and exposure details" icon={Globe2} />
              <JsonOverview data={data.attackSurface} />
            </section>
          )}

          {activePage === 'Attack Paths' && (
            <section className="panel full-panel">
              <PanelHeading title="Attack Path Analysis" subtitle="Current analysis: single-asset correlation" icon={Network} />
              <JsonOverview data={data.attackPath} />
              <div className="info-note"><Network size={16} /> Current backend analysis correlates findings within individual assets. It does not represent a multi-resource attack graph.</div>
            </section>
          )}

          {activePage === 'Compliance' && (
            <section className="panel full-panel">
              <PanelHeading title="Compliance Assessment" subtitle="CIS AWS control results and supporting evidence" icon={FileCheck2} />
              <JsonOverview data={data.compliance} />
              <div className="info-note"><ShieldCheck size={16} /> Assessment results are evidence-based checks, not a compliance certification.</div>
            </section>
          )}

          {activePage === 'Remediation' && (
            <section className="panel full-panel">
              <PanelHeading title="Remediation Center" subtitle="Recommendations, dry-run and approval workflow" icon={Zap} />
              <JsonOverview data={data.remediation} />
              <div className="info-note"><LockKeyhole size={16} /> Dry-run only. Real cloud changes are disabled and require an approval workflow.</div>
              <div className="subsection-title">Approval Queue</div>
              {approvals.length ? approvals.map((item, index) => (
                <div className="approval-row" key={String(item.id ?? index)}>
                  <strong>{stringValue(item.title ?? item.action)}</strong>
                  <span>{stringValue(item.status)}</span>
                </div>
              )) : <EmptyState loading={loading} text="No approval requests currently available." />}
            </section>
          )}

          <footer className="page-footer">
            <div><span className="footer-live-dot" /> AEGISNEXUS CORE SYSTEM</div>
            <span>Cloud Security Â· CSPM Â· Risk Intelligence</span>
            <span>DEVELOPMENT BUILD</span>
          </footer>
        </div>
      </main>
    </div>
  )
}

function MetricCard({ title, value, detail, icon: Icon, tone }: {
  title: string
  value: string | number
  detail: string
  icon: typeof Boxes
  tone: string
}) {
  return (
    <motion.div className={`metric-card metric-${tone}`} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35 }}>
      <div className="metric-top"><span>{title}</span><div className="metric-icon"><Icon size={18} /></div></div>
      <div className="metric-value">{value}</div>
      <div className="metric-detail"><span className="metric-detail-dot" />{detail}</div>
      <div className="metric-decoration" />
    </motion.div>
  )
}

function PanelHeading({ title, subtitle, icon: Icon, action, onAction }: {
  title: string
  subtitle: string
  icon: typeof Shield
  action?: string
  onAction?: () => void
}) {
  return (
    <div className="panel-heading">
      <div className="panel-title-icon"><Icon size={17} /></div>
      <div className="panel-title-copy"><h3>{title}</h3><p>{subtitle}</p></div>
      {action && <button className="panel-action" onClick={onAction}>{action} <ArrowUpRight size={14} /></button>}
    </div>
  )
}

function AssetTable({ assets }: { assets: Data[] }) {
  return (
    <div className="table-scroll">
      <table>
        <thead><tr><th>RESOURCE</th><th>TYPE</th><th>REGION</th><th>STATUS</th></tr></thead>
        <tbody>
          {assets.map((asset, index) => (
            <tr key={String(asset.id ?? index)}>
              <td><div className="resource-cell"><span className="resource-icon"><Server size={15} /></span><div><strong>{stringValue(asset.resource_name)}</strong><small>#{numberValue(asset.id)}</small></div></div></td>
              <td>{stringValue(asset.resource_type)}</td>
              <td>{stringValue(asset.region)}</td>
              <td><span className="active-status"><i />{stringValue(asset.status)}</span></td>
            </tr>
          ))}
        </tbody>
      </table>
      {!assets.length && <EmptyState loading={false} text="No asset records available." />}
    </div>
  )
}

function SeverityBadge({ value }: { value: string }) {
  return <span className={`severity-badge severity-${value.toLowerCase()}`}>{value}</span>
}

function OperationRow({ icon: Icon, label, value }: { icon: typeof Shield; label: string; value: string }) {
  return (
    <div className="operation-row">
      <div className="operation-icon"><Icon size={16} /></div>
      <span>{label}</span>
      <strong className={value === 'Available' ? 'available' : 'unavailable'}>{value}</strong>
    </div>
  )
}

function EmptyState({ loading, text }: { loading: boolean; text: string }) {
  return <div className="empty-state">{loading ? <RefreshCw size={18} className="spin" /> : <Database size={18} />}<span>{loading ? 'Loading API data...' : text}</span></div>
}

function JsonOverview({ data }: { data: Data | null }) {
  if (!data) return <EmptyState loading={false} text="This API did not return data." />
  const arrays = Object.entries(data).filter(([, value]) => Array.isArray(value))
  const scalars = Object.entries(data).filter(([, value]) => !Array.isArray(value) && (typeof value !== 'object' || value === null))

  return (
    <div className="json-overview">
      <div className="json-stats">
        {scalars.slice(0, 8).map(([key, value]) => (
          <div className="json-stat" key={key}><span>{key.replaceAll('_', ' ')}</span><strong>{typeof value === 'object' ? JSON.stringify(value) : String(value ?? 'â€”')}</strong></div>
        ))}
      </div>
      {arrays.map(([key, value]) => (
        <div className="json-section" key={key}>
          <h4>{key.replaceAll('_', ' ')}</h4>
          {(value as unknown[]).slice(0, 12).map((item, index) => {
            const record = objectValue(item)
            return (
              <div className="json-record" key={index}>
                {Object.entries(record).filter(([, field]) => field === null || ['string', 'number', 'boolean'].includes(typeof field)).slice(0, 6).map(([field, fieldValue]) => (
                  <div key={field}><span>{field.replaceAll('_', ' ')}</span><strong>{String(fieldValue ?? 'â€”')}</strong></div>
                ))}
              </div>
            )
          })}
        </div>
      ))}
    </div>
  )
}

export default App
