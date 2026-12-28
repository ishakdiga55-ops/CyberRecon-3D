#!/usr/bin/env python3
"""
Cyber-Recon-3D-Graph - Passive/Auth Recon Engine
⚠️ للاستخدام القانوني فقط على النطاقات التي تملكها أو المصرح بها.
"""

import argparse
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
]

TECH_SIGNATURES = {
    "React": [r"react", r"__REACT_DEVTOOLS"],
    "Next.js": [r"__NEXT_DATA__", r"_next/static"],
    "Vue.js": [r"vue(?:\.min)?\.js", r"__VUE__"],
    "Angular": [r"ng-version", r"angular"],
    "Tailwind CSS": [r"tailwind"],
    "Bootstrap": [r"bootstrap(?:\.min)?\.(?:css|js)"],
    "jQuery": [r"jquery"],
    "Cloudflare": [r"cloudflare"],
    "GitHub Pages": [r"github\.io", r"github\.com"],
    "Vite": [r"/assets/index-.*\.js", r"vite"],
    "Three.js": [r"three(?:\.min)?\.js", r"THREE\."],
    "OpenCV/YOLO (ref)": [r"yolo", r"opencv"],
}


class ReconEngine:
    def __init__(self, target: str):
        self.target = target if target.startswith("http") else "https://" + target
        self.parsed = urlparse(self.target)
        self.host = self.parsed.hostname or self.target
        self.nodes = {}
        self.links = []
        self.logs = []
        self.findings = []
        self.technologies = set()
        self.security_status = {}

    def log(self, msg: str, code: str = "INFO"):
        ts = datetime.now().strftime("%H:%M:%S")
        self.logs.append(f"[{ts}] {code:<6} {msg}")

    def add_node(self, node_id: str, label: str, group: str, extra=None):
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                "id": node_id,
                "label": label,
                "group": group,
                **(extra or {}),
            }
        return node_id

    def add_link(self, source: str, target: str, rel: str = "linked"):
        key = (source, target, rel)
        for l in self.links:
            if (l["source"], l["target"], l["rel"]) == key:
                return
        self.links.append({"source": source, "target": target, "rel": rel})

    def run(self):
        self.log(f"Starting recon on {self.target}", "INIT")
        root_id = self.add_node(
            "TARGET",
            self.host,
            "Target",
            {"url": self.target, "size": 18},
        )

        self._dns_and_ip(root_id)
        html = self._fetch_http(root_id)
        if html:
            self._parse_html(root_id, html)
            self._check_robots(root_id)
        self._generate_findings()
        return self._build_payload()

    def _dns_and_ip(self, root_id):
        try:
            infos = socket.gethostbyname_ex(self.host)
            canonical = infos[0]
            ips = infos[2]
            host_node = self.add_node(f"host:{canonical}", canonical, "Host", {"size": 10})
            self.add_link(root_id, host_node, "resolves_to_host")
            self.log(f"DNS A record: {canonical}", "DNS")
            for ip in ips:
                ip_node = self.add_node(f"ip:{ip}", ip, "IP", {"size": 9})
                self.add_link(host_node, ip_node, "has_ip")
                self.log(f"IP found: {ip}", "DNS")
        except Exception as e:
            self.log(f"DNS lookup skipped/failed: {e}", "WARN")

    def _fetch_http(self, root_id):
        headers = {"User-Agent": "CyberRecon3D/1.0 (Authorized-Self-Audit)"}
        try:
            resp = requests.get(self.target, headers=headers, timeout=12, verify=False)
        except Exception as e:
            self.log(f"HTTP fetch failed: {e}", "WARN")
            return None

        self.log(f"HTTP {resp.status_code} {resp.url}", "HTTP")
        page_node = self.add_node(
            f"page:{resp.url}",
            f"{self.parsed.path or '/'} [{resp.status_code}]",
            "WebPage",
            {"size": 11, "status": resp.status_code},
        )
        self.add_link(root_id, page_node, "serves")

        # Headers
        server = resp.headers.get("Server", "Unknown")
        if server:
            self.technologies.add(server.split("/")[0].strip())

        for h in SECURITY_HEADERS:
            val = resp.headers.get(h)
            present = bool(val)
            self.security_status[h] = present
            if present:
                h_node = self.add_node(f"sec:{h}", h, "SecurityHeader", {"size": 7})
                self.add_link(page_node, h_node, "has_header")
                self.log(f"Header OK: {h}", "SEC")
            else:
                self.findings.append(
                    {"title": f"Missing header: {h}", "severity": "Medium", "node": page_node}
                )
                self.log(f"Header MISSING: {h}", "FIND")

        # Title & Meta
        soup = BeautifulSoup(resp.text, "html.parser")
        title = soup.title.string.strip() if soup.title and soup.title.string else "Untitled"
        self.add_node(f"meta:title:{title[:30]}", f"Title: {title[:28]}", "Meta", {"size": 8})
        self.add_link(page_node, f"meta:title:{title[:30]}", "has_title")
        return resp.text

    def _parse_html(self, root_id, html):
        soup = BeautifulSoup(html, "html.parser")
        base = self.target

        # Technologies from HTML + headers
        blob = html[:20000]
        for tech, patterns in TECH_SIGNATURES.items():
            for pat in patterns:
                if re.search(pat, blob, re.IGNORECASE):
                    self.technologies.add(tech)
                    break

        for tech in sorted(self.technologies):
            t_id = f"tech:{tech}"
            self.add_node(t_id, tech, "Technology", {"size": 9})
            self.add_link(root_id, t_id, "uses_tech")
            self.log(f"Tech detected: {tech}", "TECH")

        # Scripts & Stylesheets
        assets = set()
        for tag, attr in [("script", "src"), ("link", "href")]:
            for el in soup.find_all(tag):
                val = el.get(attr)
                if val:
                    assets.add(urljoin(base, val))

        shown = 0
        for asset in assets:
            if shown >= 18:
                break
            p = urlparse(asset)
            name = os.path.basename(p.path) or p.netloc
            a_id = f"asset:{asset}"
            self.add_node(a_id, name[:28], "Asset", {"size": 6, "url": asset})
            self.add_link(root_id, a_id, "loads_asset")
            shown += 1

        # Links
        links_found = set()
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith(("#", "javascript:", "mailto:")):
                continue
            full = urljoin(base, href)
            p = urlparse(full)
            if p.netloc and self.host not in p.netloc:
                links_found.add(("External", full))
            else:
                links_found.add(("Internal", full))

        for kind, url in list(links_found)[:25]:
            label = urlparse(url).path or "/"
            if kind == "External":
                nid = f"ext:{urlparse(url).netloc}"
                self.add_node(nid, f"EXT: {urlparse(url).netloc}", "External", {"size": 7})
                self.add_link(root_id, nid, "external_link")
            else:
                nid = f"endpoint:{url}"
                self.add_node(nid, label[:26] or "/", "WebPage", {"size": 7, "url": url})
                self.add_link(root_id, nid, "internal_link")
        self.log(f"Discovered {len(assets)} assets, {len(links_found)} links", "CRAWL")

        # Forms
        for form in soup.find_all("form"):
            action = urljoin(base, form.get("action", ""))
            method = (form.get("method") or "GET").upper()
            f_id = f"form:{action}:{method}"
            self.add_node(f_id, f"Form {method}", "Endpoint", {"size": 8})
            self.add_link(root_id, f_id, "has_form")
            self.log(f"Form discovered: {method} {action}", "FORM")

    def _check_robots(self, root_id):
        robots_url = urljoin(self.target, "/robots.txt")
        try:
            r = requests.get(robots_url, timeout=8, verify=False)
            if r.status_code == 200 and "Disallow" in r.text:
                self.add_node("file:robots.txt", "robots.txt", "Meta", {"size": 7})
                self.add_link(root_id, "file:robots.txt", "has_file")
                self.log("robots.txt present", "FILE")
        except Exception:
            pass

    def _generate_findings(self):
        missing = [k for k, v in self.security_status.items() if not v]
        if len(missing) >= 4:
            self.findings.append(
                {
                    "title": f"{len(missing)} security headers missing",
                    "severity": "High",
                    "node": "TARGET",
                }
            )
        if not self.target.startswith("https://"):
            self.findings.append(
                {"title": "HTTPS not enforced in target URL", "severity": "High", "node": "TARGET"}
            )

    def _build_payload(self):
        return {
            "nodes": list(self.nodes.values()),
            "links": self.links,
            "meta": {
                "target": self.target,
                "host": self.host,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "technologies": sorted(self.technologies),
                "security_headers": self.security_status,
                "findings": self.findings,
                "logs": self.logs[-60:],
                "ai_report": self._local_summary(),
            },
        }

    def _local_summary(self):
        techs = ", ".join(sorted(self.technologies)) or "N/A"
        missing = [k for k, v in self.security_status.items() if not v]
        return (
            f"TARGET: {self.target}\n"
            f"TECHNOLOGIES: {techs}\n"
            f"NODES: {len(self.nodes)} | LINKS: {len(self.links)}\n"
            f"MISSING HEADERS ({len(missing)}): {', '.join(missing) if missing else 'None'}\n"
            f"FINDINGS: {len(self.findings)}\n"
            "STATUS: Authorized OSINT Recon complete.\n"
        )


def ask_ollama(payload, model="qwen2.5-coder:7b"):
    """Optional local AI analysis via Ollama."""
    try:
        prompt = (
            "أنت محلل أمن سيبراني خبير. حلل ملخص الفحص التالي لنطاق مصرح بفحصه "
            "واكتب تقريراً مختصراً بالعربية يتضمن: مستوى المخاطر، أهم التوصيات، وخطوات فحص تالية.\n\n"
            + json.dumps(
                {
                    "target": payload["meta"]["target"],
                    "technologies": payload["meta"]["technologies"],
                    "security_headers": payload["meta"]["security_headers"],
                    "findings": payload["meta"]["findings"],
                    "nodes_count": len(payload["nodes"]),
                },
                ensure_ascii=False,
            )
        )
        r = requests.post(
            "http://127.0.0.1:11434/api/generate",
            json={"model": model, "prompt": prompt, "stream": False},
            timeout=45,
        )
        if r.status_code == 200:
            return r.json().get("response", "").strip()
    except Exception:
        pass
    return None


def build_demo_payload():
    """Rich demo graph matching the video aesthetic (safe/offline)."""
    groups = [
        ("TARGET", "CRAWLER CORE", "Target", 20),
        ("web", "Web Endpoints", "WebPage", 10),
        ("dns", "DNS & Hosts", "Host", 9),
        ("ip", "IP / Network", "IP", 8),
        ("sec", "Security Headers", "SecurityHeader", 7),
        ("tech", "Technologies", "Technology", 9),
        ("find", "Findings / Risks", "Finding", 9),
        ("ext", "External Surface", "External", 7),
    ]
    nodes = []
    for nid, label, grp, size in groups:
        nodes.append({"id": nid, "label": label, "group": grp, "size": size})

    sub_items = [
        ("dns", ["ishakdiga55-ops.github.io", "github.map.fastly.net", "185.199.108.153", "185.199.109.153"]),
        ("web", ["/Product-Showcase/", "/#projects", "/Diga-Scanner/", "/AI-Employee-Monitor/", "/Bipli-Cashier/"]),
        ("sec", ["Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options"]),
        ("tech", ["React", "Vite", "Tailwind CSS", "Three.js", "GitHub Pages", "Node.js", "Python/YOLOv8", "Socket.io"]),
        ("find", ["CSP missing on subpath", "Permissions-Policy absent", "Check CORS on API", "Review Socket.io auth"]),
        ("ext", ["fonts.googleapis.com", "cdn.jsdelivr.net", "api.github.com"]),
    ]
    links = []
    for parent, items in sub_items:
        for i, item in enumerate(items):
            nid = f"{parent}:{i}"
            grp = {
                "dns": "Host",
                "web": "WebPage",
                "sec": "SecurityHeader",
                "tech": "Technology",
                "find": "Finding",
                "ext": "External",
            }[parent]
            nodes.append({"id": nid, "label": item, "group": grp, "size": 7 + (i % 3)})
            links.append({"source": parent, "target": nid, "rel": parent})
        links.append({"source": "TARGET", "target": parent, "rel": "category"})

    logs = [
        "[10:34:01] INIT   Demo Recon Session started",
        "[10:34:02] DNS    Resolved ishakdiga55-ops.github.io -> 185.199.108.153",
        "[10:34:03] HTTP   200 OK /Product-Showcase/",
        "[10:34:04] TECH   Detected React, Vite, Tailwind CSS",
        "[10:34:05] SEC    Checking 7 security headers...",
        "[10:34:06] FIND   2 missing headers flagged",
        "[10:34:07] CRAWL  Parsed 5 internal endpoints, 3 external",
        "[10:34:08] GRAPH  37 nodes | 34 links built",
        "[10:34:09] BRAIN  Local AI analysis ready",
    ]
    return {
        "nodes": nodes,
        "links": links,
        "meta": {
            "target": "https://ishakdiga55-ops.github.io/Product-Showcase/",
            "host": "ishakdiga55-ops.github.io",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "technologies": ["React", "Vite", "Tailwind CSS", "Three.js", "GitHub Pages"],
            "security_headers": {
                "content-security-policy": False,
                "strict-transport-security": True,
                "x-frame-options": True,
                "x-content-type-options": True,
                "referrer-policy": False,
                "permissions-policy": False,
                "cross-origin-opener-policy": True,
            },
            "findings": [
                {"title": "CSP header missing", "severity": "High", "node": "find:0"},
                {"title": "Permissions-Policy absent", "severity": "Medium", "node": "find:1"},
            ],
            "logs": logs,
            "ai_report": (
                "AI SECURITY ANALYST // DEMO REPORT\n"
                "----------------------------------------\n"
                "Target: ishakdiga55-ops.github.io (Portfolio)\n"
                "Risk Level: MEDIUM\n\n"
                "1. سطح الهجوم (Attack Surface):\n"
                "   - 5 نقاط نهاية داخلية، 3 مصادر خارجية.\n"
                "   - تقنيات: React + Vite + GitHub Pages.\n\n"
                "2. أبرز الملاحظات:\n"
                "   - غياب Content-Security-Policy و Permissions-Policy.\n"
                "   - يُنصح بمراجعة إعدادات CORS و WebSockets في المشاريع اللحظية.\n\n"
                "3. الخطوات التالية:\n"
                "   - تطبيق CSP صارمة.\n"
                "   - أتمتة الفحص عبر GitHub Actions + CodeQL.\n"
                "   - فحص المصادقة في أنظمة الكاشير (Bipli).\n"
            ),
        },
    }


def main():
    parser = argparse.ArgumentParser(description="Cyber Recon 3D Graph Engine")
    parser.add_argument("--target", default="https://ishakdiga55-ops.github.io/Product-Showcase/")
    parser.add_argument("--demo", action="store_true", help="Generate offline demo graph")
    parser.add_argument("--ollama", action="store_true", help="Use local Ollama AI analysis")
    parser.add_argument("--out", default="../frontend/public/graph.json")
    args = parser.parse_args()

    if args.demo:
        payload = build_demo_payload()
    else:
        engine = ReconEngine(args.target)
        payload = engine.run()
        if args.ollama:
            ai = ask_ollama(payload)
            if ai:
                payload["meta"]["ai_report"] = ai

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print(f"[+] Saved graph to {args.out} ({len(payload['nodes'])} nodes, {len(payload['links'])} links)")


if __name__ == "__main__":
    main()