import React, { useEffect, useState } from 'react';

const TABS = ['BACK', 'HOME', 'CRAWLER', 'BRAIN', 'MASTERING', 'DESK'];

export default function TopBar({ activeTab = 'CRAWLER', onTab }) {
  const [clock, setClock] = useState('');

  useEffect(() => {
    const tick = () => {
      const d = new Date();
      const hh = String(d.getHours()).padStart(2, '0');
      const mm = String(d.getMinutes()).padStart(2, '0');
      const ss = String(d.getSeconds()).padStart(2, '0');
      setClock(`${hh}:${mm}:${ss}`);
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);

  return (
    <header className="topbar">
      <div className="topbar-left">
        {TABS.map((t) => (
          <span
            key={t}
            className={`nav-btn ${activeTab === t ? 'active' : ''}`}
            onClick={() => onTab && onTab(t)}
          >
            {t}
          </span>
        ))}
      </div>
      <div className="status-pill">
        <span className="dot" />
        LIVE &nbsp;|&nbsp; {clock}
      </div>
    </header>
  );
}