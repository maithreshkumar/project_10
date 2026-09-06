'use client';

import {
  Activity, AlertTriangle, Box, Braces, ChevronDown, CircleHelp,
  Fingerprint, Gauge, KeyRound, LayoutDashboard, Network, Play,
  Radar, Search, Settings, ShieldCheck, Sparkles, TerminalSquare,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Progress } from '@/components/ui/progress';
import { api } from '@/lib/api';
import { SameTabLink } from '@/components/same-tab-link';
import { ProjectSwitcher } from '@/components/project-switcher';
import { useProject } from '@/components/project-context';

const nav = [
  { icon: LayoutDashboard, label: 'Overview', href: '/', active: true },
  { icon: Radar, label: 'Discovery', href: '/discovery' },
  { icon: Fingerprint, label: 'Crypto inventory', href: '/inventory' },
  { icon: AlertTriangle, label: 'Quantum risk', href: '/quantum-risk' },
  { icon: Gauge, label: 'Crypto agility', href: '/agility' },
  { icon: Network, label: 'Migration graph', href: '/migration' },
  { icon: Sparkles, label: 'PQC laboratory', href: '/pqc-lab' },
];

type Finding = { algorithm:string; purpose:string; asset:string; risk:string; score:number; evidence:string };
type Dashboard = {crypto_assets:number;quantum_vulnerable:number;latest_scan:null|{id:string;state:string;progress_current:number;progress_total:number;stage_detail?:string};knowledge_base_version:string};

function RiskPill({ risk }: { risk: string }) {
  const tone = risk === 'Critical' ? 'critical' : risk === 'Very high' ? 'very-high' : risk === 'High' ? 'high' : 'low';
  return <span className={`risk-pill ${tone}`}><i />{risk}</span>;
}

export default function Home() {
  const {selectedProject,selectedProjectId}=useProject();
  const [query, setQuery] = useState('');
  const [dashboard,setDashboard]=useState<Dashboard|null>(null);
  const [findings,setFindings]=useState<Finding[]>([]);
  const [loadError,setLoadError]=useState('');
  const [loadedProjectId,setLoadedProjectId]=useState<string|null>(null);
  const [mosca,setMosca]=useState({protection:12,migration:5,horizon:11});
  const scopedDashboard=loadedProjectId===selectedProjectId?dashboard:null;
  const scopedFindings=useMemo(()=>loadedProjectId===selectedProjectId?findings:[],[findings,loadedProjectId,selectedProjectId]);
  const scopedError=loadedProjectId===selectedProjectId?loadError:'';
  const rows = useMemo(() => scopedFindings.filter((item) => `${item.algorithm} ${item.purpose} ${item.asset}`.toLowerCase().includes(query.toLowerCase())), [query,scopedFindings]);
  const priority = scopedFindings.length ? Math.max(...scopedFindings.map(item=>item.score)) : 0;
  const purposeData = useMemo(() => [
    ['Signatures','signature'],
    ['Key exchange','key establishment'],
    ['Encryption','encryption'],
    ['Integrity','integrity'],
    ['Certificates','certificate'],
  ].map(([label,needle])=>{
    const matches=scopedFindings.filter(item=>item.purpose.toLowerCase().includes(needle));
    return {label,value:matches.length?Math.round(matches.reduce((sum,item)=>sum+item.score,0)/matches.length):0,count:matches.length};
  }),[scopedFindings]);
  const exposureMargin=mosca.protection+mosca.migration-mosca.horizon;

  useEffect(()=>{
    if(!selectedProjectId)return;
    const controller=new AbortController();
    const scope=encodeURIComponent(selectedProjectId);
    void Promise.all([
      api<Dashboard>(`/dashboard?project_id=${scope}`,{signal:controller.signal}),
      api<{findings:Array<{algorithm:string;purpose:string;source_file:string;priority:number;severity:string;confidence:number}>}>(`/risk?project_id=${scope}`,{signal:controller.signal}),
    ]).then(([summary,risk])=>{if(controller.signal.aborted)return;setDashboard(summary);setFindings(risk.findings.map(item=>({algorithm:item.algorithm,purpose:item.purpose.replaceAll('_',' '),asset:item.source_file,risk:item.severity.replaceAll('_',' ').toLowerCase().replace(/^./,c=>c.toUpperCase()),score:item.priority,evidence:`${item.confidence}%`})));setLoadError('');setLoadedProjectId(selectedProjectId)}).catch(error=>{if(!controller.signal.aborted){setDashboard(null);setFindings([]);setLoadError(error instanceof Error?error.message:'API unavailable');setLoadedProjectId(selectedProjectId)}});
    return()=>controller.abort();
  },[selectedProjectId]);

  useEffect(() => {
    type ToolContext = { registerTool: (tool: object, options?: { signal?: AbortSignal }) => void | Promise<void> };
    const context = (document as Document & { modelContext?: ToolContext }).modelContext;
    if (!context?.registerTool) return;
    const lifecycle = new AbortController();
    void Promise.resolve(context.registerTool({
      name: 'start_scan_configuration',
      title: 'Start scan configuration',
      description: 'Open the same scan configuration flow available from the New scan button.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: false, untrustedContentHint: false },
      execute: () => {
        window.location.assign('/discovery');
        return { status: 'configuration_started' };
      },
    }, { signal: lifecycle.signal })).catch(() => undefined);
    return () => lifecycle.abort();
  }, []);

  return (
    <main className="app-shell">
      <aside className="side-rail">
        <div className="brand-mark" aria-label="Qrypta home"><ShieldCheck size={23} /><span>QRYPTA</span></div>
        <ProjectSwitcher/>
        <nav aria-label="Primary navigation">
          <p className="nav-heading">Workspace</p>
          {nav.map((item) => <SameTabLink className={`nav-item ${item.active ? 'active' : ''}`} href={item.href} key={item.label}><item.icon size={17} /><span>{item.label}</span></SameTabLink>)}
          <p className="nav-heading lower">Governance</p>
          <SameTabLink className="nav-item" href="/policies"><Braces size={17} /><span>Policies</span></SameTabLink>
          <SameTabLink className="nav-item" href="/reports"><Box size={17} /><span>CBOM & reports</span></SameTabLink>
          <SameTabLink className="nav-item" href="/audit"><Activity size={17} /><span>Audit log</span></SameTabLink>
        </nav>
        <div className="rail-footer"><SameTabLink className="nav-item" href="/settings"><Settings size={17} /><span>Settings</span></SameTabLink><div className="user-card"><span>MV</span><p><strong>Maya Verma</strong><small>Security architect</small></p><ChevronDown size={14} /></div></div>
      </aside>

      <section className="workspace">
        <header className="topbar">
          <div><p>Security posture</p><h1>Cryptographic exposure</h1></div>
          <div className="top-actions"><div className="mobile-project-context"><ProjectSwitcher/></div><div className="search-box"><Search size={16} /><Input aria-label="Search inventory" placeholder="Search assets, algorithms…" value={query} onChange={(e) => setQuery(e.target.value)} /></div><Button variant="ghost" size="icon" aria-label="Help"><CircleHelp size={18} /></Button>
            <SameTabLink className="run-scan" href="/discovery"><Play size={15} fill="currentColor" /> New scan</SameTabLink>
          </div>
        </header>

        <div className="content">
          <section className="status-strip" aria-label="Latest scan status">
            <div className="pulse-dot"><span /></div><div><strong>{selectedProject?.name||'No project selected'}</strong><small>{scopedDashboard?.latest_scan?.stage_detail||'No scans have been run for this project'}</small></div><div className="scan-progress"><span><b>{scopedDashboard?.latest_scan?.progress_current||0}</b> of {scopedDashboard?.latest_scan?.progress_total||0} files</span><Progress value={scopedDashboard?.latest_scan?.progress_total?(scopedDashboard.latest_scan.progress_current/scopedDashboard.latest_scan.progress_total)*100:0} /></div><Badge className="complete-badge"><ShieldCheck size={13}/> {scopedDashboard?.latest_scan?.state||'READY'}</Badge><SameTabLink href="/discovery" className="view-scan">View scans</SameTabLink>
          </section>

          <section className="metric-grid">
            <article className="metric-card"><header><span>Crypto assets</span><Fingerprint size={18}/></header><strong>{scopedDashboard?.crypto_assets??'—'}</strong><p>{scopedError||'Persisted occurrences in MySQL'}</p></article>
            <article className="metric-card"><header><span>Quantum-vulnerable</span><AlertTriangle size={18}/></header><strong>{scopedDashboard?.quantum_vulnerable??'—'}</strong><p><b className="warn">{scopedDashboard?.crypto_assets?((scopedDashboard.quantum_vulnerable/scopedDashboard.crypto_assets)*100).toFixed(1):'0'}%</b> of discovered assets</p></article>
            <article className="metric-card"><header><span>Migration priority</span><Radar size={18}/></header><strong>{priority}<span>/100</span></strong><p><b className="warn">Highest current finding</b></p><div className="priority-line"><i /><i /><i /><i /><i /></div></article>
            <article className="metric-card"><header><span>Crypto agility</span><Gauge size={18}/></header><strong>—</strong><p>Run an assessment to calculate</p><SameTabLink className="external-button" href="/agility">Assess agility</SameTabLink></article>
          </section>

          <section className="dashboard-grid">
            <article className="panel exposure-panel"><header><div><h2>Exposure by security purpose</h2><p>Average migration priority calculated from current findings</p></div><span className="scenario">Live inventory</span></header><div className="live-bars" aria-label="Average migration priority by security purpose">{purposeData.map(item=><div className="live-bar-column" key={item.label}><div className="live-bar-track"><div className="live-bar-fill" style={{height:`${item.value}%`}}><span>{item.value}</span></div></div><strong>{item.label}</strong><small>{item.count} findings</small></div>)}</div></article>
            <article className="panel mosca-panel"><header><div><h2>Mosca XYZ</h2><p>Interactive harvest-now-decrypt-later assessment</p></div><span className="scenario">Your inputs</span></header><div className="mosca-equation">{([['X','protection','Protection years'],['Y','migration','Migration years'],['Z','horizon','Threat horizon']] as const).map(([symbol,key,label],index)=><div className="mosca-field" key={key}><span>{symbol}</span><Input aria-label={label} type="number" min="0" max="100" value={mosca[key]} onChange={event=>setMosca(current=>({...current,[key]:Math.max(0,Number(event.target.value)||0)}))}/><small>{label}</small>{index<2&&<b>{index===0?'+':'›'}</b>}</div>)}</div><div className={`threshold-alert ${exposureMargin<=0?'safe-threshold':''}`}><AlertTriangle size={17}/><p><strong>{exposureMargin>0?`Threshold crossed by ${exposureMargin} years`:'Threshold not crossed'}</strong><small>{exposureMargin>0?'Protection plus migration time exceeds the threat horizon.':'The configured migration can finish before the threat horizon.'}</small></p></div><SameTabLink href="/quantum-risk" className="scenario-button">Review API risk assessment <ChevronDown size={15}/></SameTabLink></article>
          </section>

          <section className="panel findings-panel"><header><div><h2>Priority findings</h2><p>Highest migration priority, confidence shown separately</p></div><div className="legend"><span><i className="critical-dot"/> Critical</span><span><i className="high-dot"/> High</span></div></header><div className="table-wrap"><table><thead><tr><th>Algorithm</th><th>Security purpose</th><th>Affected asset</th><th>Quantum risk</th><th>Priority</th><th>Evidence</th><th aria-label="Actions"/></tr></thead><tbody>{rows.map((row)=><tr key={row.asset}><td><span className="algo-icon"><KeyRound size={14}/></span><strong>{row.algorithm}</strong></td><td>{row.purpose}</td><td><code>{row.asset}</code></td><td><RiskPill risk={row.risk}/></td><td><b className="score">{row.score}</b></td><td><span className="confidence">{row.evidence}</span></td><td><button aria-label={`Open ${row.algorithm} finding`}>›</button></td></tr>)}</tbody></table>{rows.length === 0 && <div className="empty-state">No cryptographic assets match this search.</div>}</div></section>

          <footer className="data-footer"><span><TerminalSquare size={14}/> Knowledge base {scopedDashboard?.knowledge_base_version||'unavailable'}</span><span>API-backed inventory</span><span>Detection confidence is never included in impact scoring</span></footer>
        </div>
      </section>
    </main>
  );
}
