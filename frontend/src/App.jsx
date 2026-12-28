import React, { useEffect, useRef, useState } from 'react';
import ForceGraph3D from 'react-force-graph-3d';
import * as THREE from 'three';
import SpriteText from 'three-spritetext';
import TopBar from './components/TopBar.jsx';
import TerminalPanel from './components/TerminalPanel.jsx';
import Sidebar from './components/Sidebar.jsx';

const GROUP_COLORS = {
  Target: '#fbbf24',
  Host: '#34d399',
  IP: '#818cf8',
  WebPage: '#38bdf8',
  SecurityHeader: '#22d3ee',
  Technology: '#fb923c',
  External: '#a78bfa',
  Endpoint: '#f472b6',
  Asset: '#93c5fd',
  Meta: '#e879f9',
  Finding: '#f43f5e',
};

function makeNodeObject(node) {
  const color = GROUP_COLORS[node.group] || '#38bdf8';
  const group = new THREE.Group();

  // Glowing halo
  const geometry = new THREE.SphereGeometry(Math.max(1.2, (node.size || 6) * 0.28), 16, 16);
  const material = new THREE.MeshBasicMaterial({
    color,
    transparent: true,
    opacity: 0.92,
  });
  const sphere = new THREE.Mesh(geometry, material);
  group.add(sphere);

  const glowGeo = new THREE.SphereGeometry(Math.max(2, (node.size || 6) * 0.55), 16, 16);
  const glowMat = new THREE.MeshBasicMaterial({
    color,
    transparent: true,
    opacity: 0.18,
    blending: THREE.AdditiveBlending,
  });
  group.add(new THREE.Mesh(glowGeo, glowMat));

  // Label
  const sprite = new SpriteText(node.label || node.id);
  sprite.color = '#e0f2fe';
  sprite.textHeight = node.group === 'Target' ? 4.2 : 2.6;
  sprite.backgroundColor = 'rgba(2, 12, 18, 0.72)';
  sprite.padding = 1.5;
  sprite.borderRadius = 2;
  sprite.position.y = -Math.max(3.2, (node.size || 6) * 0.45);
  group.add(sprite);

  return group;
}

export default function App() {
  const fgRef = useRef(null);
  const [graphData, setGraphData] = useState({ nodes: [], links: [], meta: {} });
  const [activeTab, setActiveTab] = useState('CRAWLER');

  useEffect(() => {
    fetch('/graph.json')
      .then((r) => r.json())
      .then((data) => {
        setGraphData(data);
      })
      .catch((err) => {
        console.error('Failed to load /graph.json', err);
      });
  }, []);

  useEffect(() => {
    const fg = fgRef.current;
    if (!fg) return;
    const timer = setTimeout(() => {
      fg.d3Force('charge').strength(-140);
      if (fg.cameraPosition) {
        fg.cameraPosition({ x: 0, y: 40, z: 260 }, { x: 0, y: 0, z: 0 }, 1800);
      }
      const controls = fg.controls();
      if (controls) {
        controls.autoRotate = true;
        controls.autoRotateSpeed = 0.6;
      }
    }, 600);
    return () => clearTimeout(timer);
  }, [graphData]);

  const focusTarget = () => {
    const fg = fgRef.current;
    if (!fg) return;
    const targetNode = graphData.nodes.find((n) => n.group === 'Target') || graphData.nodes[0];
    if (targetNode) {
      const dist = 180;
      const distRatio = 1 + dist / Math.hypot(targetNode.x || 1, targetNode.y || 1, targetNode.z || 1);
      fg.cameraPosition(
        {
          x: (targetNode.x || 0) * distRatio,
          y: (targetNode.y || 0) * distRatio,
          z: (targetNode.z || 0) * distRatio,
        },
        targetNode,
        1200
      );
    }
  };

  const meta = graphData.meta || {};

  return (
    <div className="app-shell">
      <TopBar activeTab={activeTab} onTab={setActiveTab} />

      <div className="main-area">
        <div className="graph-layer">
          <ForceGraph3D
            ref={fgRef}
            graphData={graphData}
            backgroundColor="#03070b"
            nodeThreeObject={makeNodeObject}
            nodeLabel={(n) => `${n.group}: ${n.label}`}
            linkColor={(l) => {
              const src = typeof l.source === 'object' ? l.source.group : '';
              return GROUP_COLORS[src] || '#38bdf8';
            }}
            linkOpacity={0.35}
            linkWidth={1.1}
            linkDirectionalParticles={2}
            linkDirectionalParticleSpeed={0.006}
            linkDirectionalParticleColor={() => '#67e8f9'}
            d3AlphaDecay={0.02}
            d3VelocityDecay={0.28}
            onEngineStop={() => {
              const controls = fgRef.current?.controls();
              if (controls) {
                controls.autoRotate = true;
                controls.autoRotateSpeed = 0.55;
              }
            }}
          />
        </div>

        <TerminalPanel logs={meta.logs || []} />

        <Sidebar
          meta={meta}
          nodeCount={graphData.nodes?.length || 0}
          linkCount={graphData.links?.length || 0}
        />

        <div className="center-badge">
          TARGET: {meta.host || 'loading...'} &nbsp;|&nbsp;
          <span
            style={{ cursor: 'pointer', textDecoration: 'underline', marginLeft: 8 }}
            onClick={focusTarget}
          >
            FOCUS CORE
          </span>
        </div>
      </div>

      <footer className="bottom-bar">
        <span>REPLAY OF THE LAST 3D SCANS</span>
        <div className="scan-line" />
        <span>NODES {graphData.nodes?.length || 0} // LINKS {graphData.links?.length || 0}</span>
      </footer>
    </div>
  );
}