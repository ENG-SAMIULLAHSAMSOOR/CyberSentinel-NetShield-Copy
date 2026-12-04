import { useEffect, useRef, useState } from 'react'
import type { ECharts, EChartsOption } from 'echarts'
import * as echarts from 'echarts/core'
import { BarChart, LineChart, PieChart } from 'echarts/charts'
import { DataZoomComponent, GridComponent, LegendComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import './App.css'

echarts.use([
  BarChart,
  LineChart,
  PieChart,
  DataZoomComponent,
  GridComponent,
  LegendComponent,
  TooltipComponent,
  CanvasRenderer,
])

type Summary = {
  generated_at: string
  events: number
  findings: number
  cursors: number
  runs: number
  sources: Array<{ channel: string; total: number }>
  severity: Array<{ severity: string; total: number }>
  event_types: Array<{ event_id: string; total: number }>
  recent_runs: Array<Record<string, number | string>>
  automatic_response: boolean
}

type Health = {
  timestamp?: string
  database?: Record<string, unknown>
  collection?: Record<string, unknown>
  processing?: Record<string, unknown>
}

type Finding = {
  rule_id: string
  title: string
  severity: string
  risk_score: number
  mitre: string
  status: string
  created_at: string
}

type EventItem = {
  event_key: string
  channel: string
  record_id: number
  event_id: number
  event_time: string | number
  host: string
  username: string
  destination: string
  port: number
  indicators: string
  group_sid: string
}

type SystemMetrics = {
  generated_at: string
  cpu: { overall_percent: number; per_core_percent: number[]; logical_count: number; physical_count: number | null }
  memory: { total_bytes: number; available_bytes: number; used_bytes: number; percent: number }
  disk: { total_bytes: number; used_bytes: number; free_bytes: number; percent: number }
  uptime_seconds: number
  running_processes: number
}

type NetworkInterface = {
  name: string
  bytes_sent: number
  bytes_recv: number
  packets_sent: number
  packets_recv: number
  errors_in: number
  errors_out: number
  drops_in: number
  drops_out: number
  is_up: boolean
  speed_mbps: number
  mtu: number
  addresses: string[]
}

type NetworkMetrics = {
  generated_at: string
  interfaces: NetworkInterface[]
  tcp_connection_states: Record<string, number>
  udp_socket_count: number
  listening_ports: number[]
}

type InterfaceRate = {
  receivedPerSecond: number
  sentPerSecond: number
  packetsReceivedPerSecond: number
  packetsSentPerSecond: number
}

type TelemetrySample = {
  at: number
  cpu: number
  memory: number
  receivedPerSecond: number
  sentPerSecond: number
  interfaces: Record<string, InterfaceRate>
}

type InfrastructureMetrics = {
  generated_at: string
  docker: { available: boolean; containers: Array<{ name: string; status: string; image: string }>; error: string | null }
}

const nav = [
  ['SOC Overview', true],
  ['Live Monitoring', false],
  ['Network Analytics', false],
  ['System Performance', false],
  ['Security Events', true],
  ['Threat Detection', true],
  ['Threat Intelligence', false],
  ['Alerts', true],
  ['Incident Response', false],
  ['MITRE ATT&CK', true],
  ['Endpoint Monitoring', false],
  ['Threat Hunting', false],
  ['API Security', false],
  ['Reports', true],
  ['Infrastructure Health', true],
  ['Settings', false],
] as const

function formatBytes(bytes: number) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  return `${(bytes / 1024 ** index).toFixed(index === 0 ? 0 : 1)} ${units[index]}`
}

function formatRate(bytesPerSecond: number) {
  return `${formatBytes(bytesPerSecond)}/s`
}

function formatEventTime(value: string | number) {
  const text = String(value)
  const numeric = Number(text)
  const date = Number.isFinite(numeric) && text.trim() !== ''
    ? new Date(numeric < 1_000_000_000_000 ? numeric * 1000 : numeric)
    : new Date(text)
  return Number.isNaN(date.getTime()) ? text : date.toLocaleString()
}

function Chart({ option, height = 280 }: { option: EChartsOption; height?: number }) {
  const ref = useRef<HTMLDivElement>(null)
  const instance = useRef<ECharts | null>(null)

  useEffect(() => {
    if (!ref.current) return
    const chart = echarts.init(ref.current, undefined, { renderer: 'canvas' })
    instance.current = chart
    const resize = () => chart.resize()
    window.addEventListener('resize', resize)
    return () => {
      window.removeEventListener('resize', resize)
      chart.dispose()
      instance.current = null
    }
  }, [])

  useEffect(() => {
    instance.current?.setOption(option, { notMerge: true })
  }, [option])

  return <div ref={ref} style={{ height }} className="chart" />
}

function App() {
  const [token, setToken] = useState('')
  const [summary, setSummary] = useState<Summary | null>(null)
  const [health, setHealth] = useState<Health | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [events, setEvents] = useState<EventItem[]>([])
  const [eventTotal, setEventTotal] = useState(0)
  const [eventQuery, setEventQuery] = useState('')
  const [system, setSystem] = useState<SystemMetrics | null>(null)
  const [network, setNetwork] = useState<NetworkMetrics | null>(null)
  const [infrastructure, setInfrastructure] = useState<InfrastructureMetrics | null>(null)
  const [error, setError] = useState('')
  const [collapsed, setCollapsed] = useState(false)
  const [active, setActive] = useState('SOC Overview')
  const [history, setHistory] = useState<TelemetrySample[]>([])
  const [refreshSeconds, setRefreshSeconds] = useState(30)
  const [historyWindow, setHistoryWindow] = useState(90)
  const [globalSearch, setGlobalSearch] = useState('')
  const [fullscreen, setFullscreen] = useState(false)
  const [loading, setLoading] = useState(false)
  const [theme, setTheme] = useState<'dark' | 'light'>(() =>
    localStorage.getItem('cybersentinel-theme') === 'light' ? 'light' : 'dark',
  )
  const previousNetwork = useRef<{
    at: number
    interfaces: Record<string, { received: number; sent: number; packetsReceived: number; packetsSent: number }>
  } | null>(null)

  const refresh = async (accessToken = token) => {
    if (!accessToken) return
    setLoading(true)
    try {
      const headers = { Authorization: `Bearer ${accessToken}`, 'Cache-Control': 'no-store' }
      const [summaryResponse, healthResponse, findingsResponse, systemResponse, networkResponse, infrastructureResponse, eventsResponse] = await Promise.all([
        fetch('/api/summary', { headers }),
        fetch('/api/health', { headers }),
        fetch('/api/findings?limit=100', { headers }),
        fetch('/api/system', { headers }),
        fetch('/api/network', { headers }),
        fetch('/api/infrastructure', { headers }),
        fetch(`/api/events?limit=100${eventQuery ? `&q=${encodeURIComponent(eventQuery)}` : ''}`, { headers }),
      ])
      if (!summaryResponse.ok || !healthResponse.ok || !findingsResponse.ok || !systemResponse.ok || !networkResponse.ok || !infrastructureResponse.ok || !eventsResponse.ok) {
        const responses = [
          summaryResponse,
          healthResponse,
          findingsResponse,
          systemResponse,
          networkResponse,
          infrastructureResponse,
          eventsResponse,
        ]
        if (responses.some((response) => response.status === 401 || response.status === 403)) {
          throw new Error('Authentication rejected. Retrieve the current token locally and paste only the token value.')
        }
        throw new Error('One or more SOC data services are unavailable. Check backend health and retry.')
      }
      const nextSummary: Summary = await summaryResponse.json()
      const nextSystem: SystemMetrics = await systemResponse.json()
      const nextNetwork: NetworkMetrics = await networkResponse.json()
      const currentCounters = Object.fromEntries(nextNetwork.interfaces.map((iface) => [
        iface.name,
        {
          received: iface.bytes_recv,
          sent: iface.bytes_sent,
          packetsReceived: iface.packets_recv,
          packetsSent: iface.packets_sent,
        },
      ]))
      const now = Date.now()
      const previous = previousNetwork.current
      const elapsedSeconds = previous ? (now - previous.at) / 1000 : 0
      const interfaceRates: Record<string, InterfaceRate> = {}
      let totalReceivedPerSecond = 0
      let totalSentPerSecond = 0
      for (const [name, counters] of Object.entries(currentCounters)) {
        const old = previous?.interfaces[name]
        const rate: InterfaceRate = {
          receivedPerSecond: old && elapsedSeconds > 0
            ? Math.max(0, counters.received - old.received) / elapsedSeconds
            : 0,
          sentPerSecond: old && elapsedSeconds > 0
            ? Math.max(0, counters.sent - old.sent) / elapsedSeconds
            : 0,
          packetsReceivedPerSecond: old && elapsedSeconds > 0
            ? Math.max(0, counters.packetsReceived - old.packetsReceived) / elapsedSeconds
            : 0,
          packetsSentPerSecond: old && elapsedSeconds > 0
            ? Math.max(0, counters.packetsSent - old.packetsSent) / elapsedSeconds
            : 0,
        }
        interfaceRates[name] = rate
        totalReceivedPerSecond += rate.receivedPerSecond
        totalSentPerSecond += rate.sentPerSecond
      }
      const sample: TelemetrySample = {
        at: now,
        cpu: nextSystem.cpu.overall_percent,
        memory: nextSystem.memory.percent,
        receivedPerSecond: totalReceivedPerSecond,
        sentPerSecond: totalSentPerSecond,
        interfaces: interfaceRates,
      }
      previousNetwork.current = { at: now, interfaces: currentCounters }
      setHistory((previousSamples) => [...previousSamples, sample].slice(-90))
      setSummary(nextSummary)
      setHealth(await healthResponse.json())
      setFindings(await findingsResponse.json())
      setSystem(nextSystem)
      setNetwork(nextNetwork)
      setInfrastructure(await infrastructureResponse.json())
      const eventResult = await eventsResponse.json()
      setEvents(eventResult.items ?? [])
      setEventTotal(eventResult.total ?? 0)
      setError('')
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to refresh SOC data.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (!token) return
    void refresh(token)
    const timer = window.setInterval(
      () => void refresh(token),
      refreshSeconds * 1000,
    )
    return () => window.clearInterval(timer)
  }, [token, refreshSeconds, eventQuery])

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('cybersentinel-theme', theme)
  }, [theme])

  if (!summary) {
    return (
      <main className="login-shell">
        <section className="login-card">
          <div className="brand-mark">CS</div>
          <p className="eyebrow">CYBERSENTINEL</p>
          <h1>Security Operations Center</h1>
          <p className="login-copy">Local evidence-based monitoring</p>
          {error && <p className="error">{error}</p>}
          <p className="token-help">Retrieve locally:</p>
          <code className="token-command">(Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA 'CyberSentinel\soc-dashboard.token') -Raw).Trim()</code>
          <form onSubmit={(event) => { event.preventDefault(); void refresh(token) }}>
            <label htmlFor="token">Local access token</label>
            <input id="token" type="password" value={token} onChange={(event) => setToken(event.target.value)} />
            <button type="submit" disabled={loading || !token.trim()}>{loading ? 'Connecting…' : 'Connect'}</button>
          </form>
        </section>
      </main>
    )
  }

  const isLight = theme === 'light'
  const axisColor = isLight ? '#64748b' : '#91a4ba'
  const gridColor = isLight ? '#e2e8f0' : '#202b3a'
  const tooltipStyle = {
    backgroundColor: isLight ? '#ffffff' : '#101722',
    borderColor: isLight ? '#cbd5e1' : '#2b394b',
    textStyle: { color: isLight ? '#0f172a' : '#dce7f4' },
  }

  const sourceOption: EChartsOption = {
    tooltip: { trigger: 'axis', ...tooltipStyle },
    grid: { left: 14, right: 32, top: 12, bottom: 18, containLabel: true },
    xAxis: {
      type: 'value',
      splitNumber: 3,
      axisLabel: {
        color: axisColor,
        formatter: (value: number) => value >= 1000
          ? `${(value / 1000).toFixed(value % 1000 === 0 ? 0 : 1)}k`
          : String(value),
      },
      splitLine: { lineStyle: { color: gridColor } },
    },
    yAxis: {
      type: 'category',
      data: summary.sources.map((row) => row.channel).reverse(),
      axisLabel: {
        color: axisColor,
        width: 154,
        overflow: 'truncate',
        formatter: (value: string) => value.length > 23
          ? `${value.slice(0, 20)}...`
          : value,
      },
    },
    series: [{ type: 'bar', data: summary.sources.map((row) => row.total).reverse(), itemStyle: { color: '#35a7d6' } }],
  }

  const severityOption: EChartsOption = {
    tooltip: { trigger: 'item', ...tooltipStyle },
    legend: { bottom: 0, textStyle: { color: axisColor } },
    series: [{
      type: 'pie',
      radius: ['42%', '68%'],
      avoidLabelOverlap: true,
      label: { color: isLight ? '#334155' : '#dce7f4' },
      color: ['#3b82f6', '#10b981', '#f59e0b', '#ef4444'],
      data: summary.severity.map((row) => ({ name: row.severity, value: row.total })),
      itemStyle: { borderColor: '#101722', borderWidth: 3 },
    }],
  }

  const runOption: EChartsOption = {
    tooltip: { trigger: 'axis', ...tooltipStyle },
    legend: { textStyle: { color: axisColor }, top: 0 },
    grid: { left: 20, right: 20, top: 45, bottom: 20, containLabel: true },
    xAxis: { type: 'category', data: [...summary.recent_runs].reverse().map((row) => String(row.executed_at ?? '')), axisLabel: { color: axisColor, rotate: 35 } },
    yAxis: { type: 'value', axisLabel: { color: axisColor }, splitLine: { lineStyle: { color: gridColor } } },
    series: [
      { name: 'Received', type: 'bar', stack: 'runs', data: [...summary.recent_runs].reverse().map((row) => Number(row.received ?? 0)), itemStyle: { color: '#35a7d6' } },
      { name: 'Duplicates', type: 'bar', stack: 'runs', data: [...summary.recent_runs].reverse().map((row) => Number(row.duplicates ?? 0)), itemStyle: { color: '#8391a5' } },
      { name: 'Findings', type: 'bar', stack: 'runs', data: [...summary.recent_runs].reverse().map((row) => Number(row.findings ?? 0)), itemStyle: { color: '#e1a64a' } },
    ],
  }

  const eventTypeOption: EChartsOption = {
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, ...tooltipStyle },
    grid: { left: 18, right: 18, top: 16, bottom: 32, containLabel: true },
    xAxis: {
      type: 'category',
      data: summary.event_types.slice(0, 12).map((row) => `ID ${row.event_id}`),
      axisLabel: { color: axisColor, fontSize: 10, interval: 0 },
      axisLine: { lineStyle: { color: '#344153' } },
    },
    yAxis: {
      type: 'value',
      axisLabel: { color: axisColor, fontSize: 9 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    series: [{
      type: 'bar',
      barMaxWidth: 26,
      data: summary.event_types.slice(0, 12).map((row) => row.total),
      itemStyle: {
        color: (params: { dataIndex: number }) =>
          ['#54b4d7', '#448db4', '#40719b', '#4b9d8b'][params.dataIndex % 4],
        borderRadius: [3, 3, 0, 0],
      },
    }],
  }

  const historyLabels = history.map((sample) =>
    new Date(sample.at).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }),
  )
  const visibleHistory = history.slice(-historyWindow)
  const visibleHistoryLabels = historyLabels.slice(-historyWindow)

  const hostHistoryOption: EChartsOption = {
    animation: false,
    tooltip: { trigger: 'axis', ...tooltipStyle },
    dataZoom: [{ type: 'inside', xAxisIndex: 0 }],
    legend: { top: 0, textStyle: { color: axisColor, fontSize: 10 } },
    grid: { left: 16, right: 18, top: 34, bottom: 18, containLabel: true },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: visibleHistoryLabels,
      axisLabel: { color: axisColor, fontSize: 9, hideOverlap: true },
      axisLine: { lineStyle: { color: gridColor } },
    },
    yAxis: {
      type: 'value',
      min: 0,
      max: 100,
      axisLabel: { color: axisColor, fontSize: 9, formatter: '{value}%' },
      splitLine: { lineStyle: { color: gridColor } },
    },
    series: [
      {
        name: 'CPU',
        type: 'line',
        smooth: true,
        showSymbol: false,
        data: visibleHistory.map((sample) => sample.cpu),
        lineStyle: { width: 2, color: '#49b4d6' },
        areaStyle: { color: 'rgba(73,180,214,.10)' },
      },
      {
        name: 'Memory',
        type: 'line',
        smooth: true,
        showSymbol: false,
        data: visibleHistory.map((sample) => sample.memory),
        lineStyle: { width: 2, color: '#d49b50' },
        areaStyle: { color: 'rgba(212,155,80,.08)' },
      },
    ],
  }

  const throughputOption: EChartsOption = {
    animation: false,
    dataZoom: [{ type: 'inside', xAxisIndex: 0 }],
    tooltip: {
      trigger: 'axis',
      valueFormatter: (value) => formatRate(Number(value)),
      ...tooltipStyle,
    },
    legend: { top: 0, textStyle: { color: axisColor, fontSize: 10 } },
    grid: { left: 16, right: 24, top: 34, bottom: 18, containLabel: true },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: visibleHistoryLabels,
      axisLabel: { color: axisColor, fontSize: 9, hideOverlap: true },
      axisLine: { lineStyle: { color: gridColor } },
    },
    yAxis: {
      type: 'value',
      axisLabel: { color: axisColor, fontSize: 9 },
      splitLine: { lineStyle: { color: gridColor } },
    },
    series: [
      {
        name: 'Inbound',
        type: 'line',
        smooth: true,
        showSymbol: false,
        data: visibleHistory.map((sample) => sample.receivedPerSecond),
        lineStyle: { width: 2, color: '#53b5d8' },
        areaStyle: { color: 'rgba(83,181,216,.16)' },
      },
      {
        name: 'Outbound',
        type: 'line',
        smooth: true,
        showSymbol: false,
        data: visibleHistory.map((sample) => sample.sentPerSecond),
        lineStyle: { width: 2, color: '#d8675d' },
        areaStyle: { color: 'rgba(216,103,93,.13)' },
      },
    ],
  }

  const db = (health?.database ?? {}) as Record<string, unknown>
  const totalTcpConnections = Object.values(network?.tcp_connection_states ?? {}).reduce(
    (total, count) => total + count,
    0,
  )
  const activeContainers = infrastructure?.docker.containers.filter(
    (container) => /^up\b/i.test(container.status),
  ).length ?? 0
  const activeInterfaces = (network?.interfaces ?? []).filter((iface) => iface.is_up)
  const interfaceRows = (activeInterfaces.length ? activeInterfaces : network?.interfaces ?? [])
    .slice(0, 4)

  return (
    <div className={`app-shell ${collapsed ? 'collapsed' : ''}`}>
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark">CS</div>{!collapsed && <div><strong>CYBERSENTINEL</strong><small>SOC PLATFORM</small></div>}</div>
        <button className="collapse" type="button" onClick={() => setCollapsed((value) => !value)} aria-label="Toggle navigation">{collapsed ? '»' : '«'}</button>
        <nav>
          {nav.map(([label, available]) => (
            <button
              key={label}
              type="button"
              aria-label={label}
              title={label}
              data-short={label.split(' ').map((word) => word.charAt(0)).join('')}
              className={active === label ? 'active' : ''}
              onClick={() => setActive(label)}
            >
              <span className="nav-dot" />
              {!collapsed && <span>{label}</span>}
              {!collapsed && !available && <small>DEV</small>}
            </button>
          ))}
        </nav>
      </aside>

      <main className="workspace">
        <header className="topbar">
          <div><p className="eyebrow">OPERATIONS / {active.toUpperCase()}</p><h1>{active}</h1></div>
          <form className="global-search" onSubmit={(event) => {
            event.preventDefault()
            setEventQuery(globalSearch.trim())
            setActive('Security Events')
          }}>
            <input
              type="search"
              aria-label="Search events"
              placeholder="Search events and evidence"
              value={globalSearch}
              onChange={(change) => setGlobalSearch(change.target.value)}
            />
            <button type="submit" aria-label="Run search" disabled={loading}>⌕</button>
          </form>
          <div className="status-group">
            <span className="live"><i /> LIVE</span>
            <span className="updated">Updated {summary.generated_at ? new Date(summary.generated_at).toLocaleTimeString() : 'unknown'}</span>
            <button className="theme-toggle" type="button" aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`} onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? 'Light' : 'Dark'}</button>
            <button type="button" disabled={loading} onClick={() => void refresh()}>{loading ? 'Updating…' : 'Refresh'}</button>
          </div>
        </header>

        {error && <p className="error banner">{error}</p>}

        {active === 'Live Monitoring' && system && network ? (
          <section className="metric-grid">
            <article><small>CPU Utilization</small><strong>{system.cpu.overall_percent.toFixed(1)}%</strong><span>{system.cpu.logical_count} logical processors</span></article>
            <article><small>RAM Utilization</small><strong>{system.memory.percent.toFixed(1)}%</strong><span>{formatBytes(system.memory.available_bytes)} available</span></article>
            <article><small>Disk Utilization</small><strong>{system.disk.percent.toFixed(1)}%</strong><span>{formatBytes(system.disk.free_bytes)} free</span></article>
            <article><small>Running Processes</small><strong>{system.running_processes}</strong><span>Host process count</span></article>
            <article><small>UDP Sockets</small><strong>{network.udp_socket_count}</strong><span>Current socket count</span></article>
            <article><small>Listening Ports</small><strong>{network.listening_ports.length}</strong><span>{network.listening_ports.slice(0, 8).join(', ') || 'None reported'}</span></article>
          </section>
        ) : active === 'Network Analytics' && network ? (
          <section className="panel"><header><div><p className="eyebrow">HOST NETWORK</p><h2>Interface counters</h2></div></header><div className="table-wrap"><table><thead><tr><th>Interface</th><th>Received</th><th>Sent</th><th>Packets RX</th><th>Packets TX</th><th>Errors RX/TX</th><th>Drops RX/TX</th></tr></thead><tbody>{network.interfaces.map((item) => <tr key={item.name}><td>{item.name}</td><td>{formatBytes(item.bytes_recv)}</td><td>{formatBytes(item.bytes_sent)}</td><td>{item.packets_recv.toLocaleString()}</td><td>{item.packets_sent.toLocaleString()}</td><td>{item.errors_in}/{item.errors_out}</td><td>{item.drops_in}/{item.drops_out}</td></tr>)}</tbody></table></div></section>
        ) : active === 'System Performance' && system ? (
          <section className="metric-grid">
            <article><small>CPU Overall</small><strong>{system.cpu.overall_percent.toFixed(1)}%</strong><span>{system.cpu.physical_count ?? 'Unknown'} physical cores</span></article>
            <article><small>CPU Core Range</small><strong>{Math.min(...system.cpu.per_core_percent).toFixed(0)}-{Math.max(...system.cpu.per_core_percent).toFixed(0)}%</strong><span>Per-core utilization</span></article>
            <article><small>Memory Used</small><strong>{formatBytes(system.memory.used_bytes)}</strong><span>{system.memory.percent.toFixed(1)}% utilized</span></article>
            <article><small>Memory Available</small><strong>{formatBytes(system.memory.available_bytes)}</strong><span>Host available memory</span></article>
            <article><small>Disk Used</small><strong>{formatBytes(system.disk.used_bytes)}</strong><span>{system.disk.percent.toFixed(1)}% utilized</span></article>
            <article><small>System Uptime</small><strong>{Math.floor(system.uptime_seconds / 3600)}h</strong><span>{system.running_processes} running processes</span></article>
          </section>
        ) : active === 'Infrastructure Health' && infrastructure ? (
          <section className="panel"><header><div><p className="eyebrow">DOCKER HOST</p><h2>Container status</h2></div><span>{infrastructure.docker.available ? 'Docker CLI available' : 'Docker status unavailable'}</span></header>{infrastructure.docker.containers.length ? <div className="table-wrap"><table><thead><tr><th>Container</th><th>Status</th><th>Image</th></tr></thead><tbody>{infrastructure.docker.containers.map((item) => <tr key={item.name}><td>{item.name}</td><td>{item.status}</td><td>{item.image}</td></tr>)}</tbody></table></div> : <div className="empty">{infrastructure.docker.error ?? 'No containers reported'}</div>}</section>
        ) : active === 'Security Events' ? (
          <section className="panel findings">
            <header>
              <div><p className="eyebrow">PERSISTED EVIDENCE</p><h2>Security event table</h2></div>
              <span>{eventTotal.toLocaleString()} total</span>
            </header>
            <div className="event-toolbar">
              <input
                type="search"
                value={eventQuery}
                onChange={(change) => setEventQuery(change.target.value)}
                placeholder="Search event ID, channel, host, user, destination, indicators..."
              />
              <button type="button" disabled={loading} onClick={() => void refresh()}>{loading ? 'Searching…' : 'Search'}</button>
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Timestamp</th><th>Host</th><th>Event ID</th><th>Channel</th><th>User</th><th>Destination</th><th>Port</th></tr></thead>
                <tbody>
                  {events.map((item) => (
                    <tr key={item.event_key}>
                      <td>{formatEventTime(item.event_time)}</td><td>{item.host}</td><td>{item.event_id}</td><td>{item.channel}</td><td>{item.username || '—'}</td><td>{item.destination || '—'}</td><td>{item.port || '—'}</td>
                    </tr>
                  ))}
                  {!events.length && <tr><td colSpan={7} className="empty-row">No events match the current search</td></tr>}
                </tbody>
              </table>
            </div>
          </section>
        ) : active !== 'SOC Overview' ? (
          <section className="module-state">
            <p className="eyebrow">MODULE STATUS</p>
            <h2>{active}</h2>
            <p>{nav.find(([label]) => label === active)?.[1] ? 'This module is available through the existing SOC data and reports.' : 'Under development. No demonstration or fabricated data is shown.'}</p>
          </section>
        ) : (
          <>
            <section className="overview-toolbar">
              <div className="sensor-title">
                <span className="sensor-icon">⌁</span>
                <div>
                  <p className="eyebrow">PRIMARY SENSOR</p>
                  <strong>Local host telemetry</strong>
                  <div className="sensor-meta">TCP {totalTcpConnections} <span>·</span> LISTEN {network?.listening_ports.length ?? 0} <span>·</span> DOCKER {activeContainers} <span>·</span> DB {String(db.integrity ?? 'UNKNOWN').toUpperCase()}</div>
                </div>
                <span className="sensor-state"><i /> COLLECTING</span>
              </div>
              <div className="view-controls">
                <label>History
                  <select value={historyWindow} onChange={(change) => setHistoryWindow(Number(change.target.value))}>
                    <option value={30}>Last 30 samples</option>
                    <option value={60}>Last 60 samples</option>
                    <option value={90}>Last 90 samples</option>
                  </select>
                </label>
                <label>Refresh
                  <select value={refreshSeconds} onChange={(change) => setRefreshSeconds(Number(change.target.value))}>
                    <option value={15}>15 sec</option>
                    <option value={30}>30 sec</option>
                    <option value={60}>60 sec</option>
                  </select>
                </label>
                <button className="tool-button" type="button" onClick={() => {
                  if (document.fullscreenElement) {
                    void document.exitFullscreen()
                    setFullscreen(false)
                  } else {
                    void document.documentElement.requestFullscreen()
                    setFullscreen(true)
                  }
                }}>{fullscreen ? 'Exit fullscreen' : 'Fullscreen'}</button>
              </div>
            </section>

            <section className="metric-grid">
              <article className="metric metric-events"><small>Security events</small><strong>{summary.events.toLocaleString()}</strong><span>Persisted records</span></article>
              <article className="metric metric-findings"><small>Findings</small><strong>{summary.findings.toLocaleString()}</strong><span>Detection engine</span></article>
              <article className="metric"><small>CPU load</small><strong>{system?.cpu.overall_percent.toFixed(1) ?? '—'}<em>%</em></strong><span>{system?.cpu.logical_count ?? '—'} logical cores</span></article>
              <article className="metric"><small>Memory used</small><strong>{system?.memory.percent.toFixed(1) ?? '—'}<em>%</em></strong><span>{system ? `${formatBytes(system.memory.used_bytes)} / ${formatBytes(system.memory.total_bytes)}` : 'Host memory'}</span></article>
              <article className="metric"><small>Inbound rate</small><strong>{history.length > 1 ? formatRate(history[history.length - 1].receivedPerSecond) : 'Baseline'}</strong><span>Interface counter delta</span></article>
              <article className="metric"><small>Outbound rate</small><strong>{history.length > 1 ? formatRate(history[history.length - 1].sentPerSecond) : 'Baseline'}</strong><span>Interface counter delta</span></article>
            </section>

            <section className="panel interface-panel">
              <header>
                <div><p className="eyebrow">LIVE INTERFACE COUNTERS</p><h2>Network interfaces</h2></div>
                <span className="panel-tag">{activeInterfaces.length} UP / {network?.interfaces.length ?? 0} TOTAL</span>
              </header>
              <div className="interface-grid">
                {interfaceRows.map((iface) => {
                  const rate = history[history.length - 1]?.interfaces[iface.name]
                  return (
                    <article className="interface-card" key={iface.name}>
                      <div className="interface-head">
                        <strong title={iface.name}>{iface.name}</strong>
                        <span className={iface.is_up ? 'interface-state up' : 'interface-state down'}>
                          <i />{iface.is_up ? 'UP' : 'DOWN'}
                        </span>
                      </div>
                      <div className="interface-detail">
                        <span>LINK</span><strong>{iface.speed_mbps > 0 ? `${iface.speed_mbps} Mbps` : 'Speed not reported'}</strong>
                        <span>MTU</span><strong>{iface.mtu || '—'}</strong>
                      </div>
                      <div className="interface-rates">
                        <div><small>RX</small><strong>{history.length > 1 && rate ? formatRate(rate.receivedPerSecond) : 'Sampling'}</strong><span>{history.length > 1 && rate ? `${rate.packetsReceivedPerSecond.toFixed(1)} pps` : 'counter baseline'}</span></div>
                        <div><small>TX</small><strong>{history.length > 1 && rate ? formatRate(rate.sentPerSecond) : 'Sampling'}</strong><span>{history.length > 1 && rate ? `${rate.packetsSentPerSecond.toFixed(1)} pps` : 'counter baseline'}</span></div>
                      </div>
                      <footer>Packets {iface.packets_recv.toLocaleString()} in / {iface.packets_sent.toLocaleString()} out <span>·</span> Errors {iface.errors_in + iface.errors_out} <span>·</span> Drops {iface.drops_in + iface.drops_out}</footer>
                    </article>
                  )
                })}
                {!interfaceRows.length && <div className="chart-empty">No network interfaces were reported by the host.</div>}
              </div>
            </section>

            <section className="chart-grid">
              <article className="panel chart-panel"><header><div><p className="eyebrow">EVENT TELEMETRY / ALL RETAINED</p><h2>Top event categories</h2></div><span className="panel-tag">EVENT ID</span></header>{summary.event_types.length ? <Chart option={eventTypeOption} height={220} /> : <div className="empty">No event category data</div>}</article>
              <article className="panel chart-panel"><header><div><p className="eyebrow">COLLECTOR FOOTPRINT</p><h2>Events by source</h2></div><span className="panel-tag">{summary.sources.length} SOURCES</span></header>{summary.sources.length ? <Chart option={sourceOption} height={220} /> : <div className="empty">No event source records</div>}</article>
              <article className="panel chart-panel"><header><div><p className="eyebrow">DETECTION ENGINE</p><h2>Severity distribution</h2></div><span className="panel-tag">FINDINGS</span></header>{summary.severity.length ? <Chart option={severityOption} height={220} /> : <div className="empty">No findings recorded</div>}</article>
              <article className="panel wide chart-panel"><header><div><p className="eyebrow">LIVE HOST METRICS</p><h2>CPU and memory utilization</h2></div><span className="panel-tag">{history.length} / 90 SAMPLES</span></header>{history.length > 0 ? <Chart option={hostHistoryOption} height={225} /> : <div className="empty">Waiting for first telemetry sample</div>}</article>
              <article className="panel wide chart-panel"><header><div><p className="eyebrow">NETWORK INTERFACE COUNTERS</p><h2>Inbound and outbound throughput</h2></div><span className="panel-tag">{history.length > 1 ? 'LIVE DELTA' : 'BASELINE PENDING'}</span></header>{history.length > 1 ? <Chart option={throughputOption} height={225} /> : <div className="chart-empty">Rate chart initializes after the next sample. Values are calculated from actual interface byte-counter deltas.</div>}</article>
              <article className="panel wide chart-panel"><header><div><p className="eyebrow">COLLECTION HEALTH</p><h2>Recent processing runs</h2></div><span className="panel-tag">{summary.runs} RUNS</span></header>{summary.recent_runs.length ? <Chart option={runOption} height={210} /> : <div className="empty">No processing runs recorded</div>}</article>
            </section>

            <section className="panel findings">
              <header><div><p className="eyebrow">INVESTIGATION QUEUE</p><h2>Security findings</h2></div><span>{findings.length} visible</span></header>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Finding</th><th>Rule</th><th>Severity</th><th>Risk</th><th>MITRE</th><th>Status</th></tr></thead>
                  <tbody>{findings.map((finding) => (
                    <tr key={`${finding.rule_id}-${finding.created_at}`}><td>{finding.title}</td><td>{finding.rule_id}</td><td><span className={`severity ${finding.severity}`}>{finding.severity}</span></td><td>{finding.risk_score}</td><td>{finding.mitre || '—'}</td><td>{finding.status}</td></tr>
                  ))}{!findings.length && <tr><td colSpan={6} className="empty-row">No security findings recorded</td></tr>}</tbody>
                </table>
              </div>
            </section>
          </>
        )}
      </main>
    </div>
  )
}

export default App
