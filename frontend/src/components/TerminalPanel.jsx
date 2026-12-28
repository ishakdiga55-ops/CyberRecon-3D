import React from 'react';

export default function TerminalPanel({ logs = [] }) {
  return (
    <aside className="left-terminal">
      <h4>ENDPOINTS READ // LOG STREAM</h4>
      {logs.map((line, i) => {
        const parts = line.match(/^(\[[^\]]+\])\s+(\S+)\s+(.*)$/);
        if (!parts) {
          return (
            <div className="log-line" key={i}>
              {line}
            </div>
          );
        }
        const [, ts, tag, msg] = parts;
        return (
          <div className="log-line" key={i}>
            <span>{ts} </span>
            <span className="tag">{tag} </span>
            <span>{msg}</span>
          </div>
        );
      })}
    </aside>
  );
}