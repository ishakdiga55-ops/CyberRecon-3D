import React from 'react';

export default function Sidebar({ meta, nodeCount, linkCount }) {
  const techs = meta?.technologies || [];
  const findings = meta?.findings || [];
  const headers = meta?.security_headers || {};
  const missingHeaders = Object.entries(headers)
    .filter(([, ok]) => !ok)
    .map(([k]) => k);

  return (
    <aside className="right-panel">
      <div className="panel-title">
        <span>AI BRAIN // RECON REPORT</span>
        <span style={{ color: '#34d399' }}>ONLINE</span>
      </div>

      <div className="metric-row">
        <span>TARGET</span>
        <span className="metric-val">{meta?.host || 'N/A'}</span>
      </div>
      <div className="metric-row">
        <span>NODES</span>
        <span className="metric-val">{nodeCount}</span>
      </div>
      <div className="metric-row">
        <span>LINKS</span>
        <span className="metric-val">{linkCount}</span>
      </div>
      <div className="metric-row">
        <span>FINDINGS</span>
        <span className="metric-val">{findings.length}</span>
      </div>
      <div className="metric-row">
        <span>MISSING HEADERS</span>
        <span className="metric-val">{missingHeaders.length}</span>
      </div>

      <div className="section-label">TECHNOLOGIES</div>
      <div className="chip-list">
        {techs.length ? (
          techs.map((t) => (
            <span className="chip" key={t}>
              {t}
            </span>
          ))
        ) : (
          <span className="chip">None detected</span>
        )}
      </div>

      <div className="section-label">FINDINGS / RISKS</div>
      <div className="chip-list">
        {findings.length ? (
          findings.map((f, idx) => (
            <span className="chip risk" key={idx}>
              [{f.severity}] {f.title}
            </span>
          ))
        ) : (
          <span className="chip">No critical findings</span>
        )}
      </div>

      <div className="section-label">AI ANALYSIS</div>
      <div className="ai-box">
        {meta?.ai_report || 'Run backend with --ollama for local AI report...'}
      </div>
    </aside>
  );
}