// script.js
// Network Traffic Visualizer (Front-end simulation)
// Requires Chart.js and Cytoscape.js loaded in HTML.

// -------------------- Config --------------------
const TICK_MS = 1000;               // simulation tick (ms)
const PACKETS_PER_TICK = [5, 12];   // random range packets produced each tick
const MAX_LOG_ROWS = 200;           // max table rows to keep
const TRAFFIC_HISTORY = 60;         // seconds shown in traffic over time chart
const DOS_THRESHOLD = 80;           // packets/sec from single IP to trigger DoS (simulated)
const PORTSCAN_THRESHOLD = 20;      // distinct dst ports from single IP in WINDOW_PORTSCAN seconds
const WINDOW_PORTSCAN = 10;         // seconds sliding window for port scan detection

// sample pools
const PROTOCOLS = ["TCP", "UDP", "ICMP", "HTTP", "DNS"];
const IP_POOL = generateIPPool(18); // generate a pool of 18 IPs (clients + servers)
const PORT_RANGE = [20, 1024];

// -------------------- State --------------------
let packetsHistory = []; // recent packet objects (most recent first)
let trafficSeries = Array.from({length: TRAFFIC_HISTORY}, () => 0); // packets per second history
let trafficTimestamps = Array.from({length: TRAFFIC_HISTORY}, (_, i) => i - TRAFFIC_HISTORY + 1);
let protocolCounts = {}; // counts of protocols in visible window
let talkerCounts = {}; // counts by IP
let allNodes = new Map(); // ip -> node stats
let recentBySrc = {}; // src -> array of recent packets timestamps
let recentPortsBySrc = {}; // src -> map port->timestamp for portscan detection

// DOM refs
const packetTable = document.getElementById("packetTable");
const alertList = document.getElementById("alertList");

// -------------------- Utilities --------------------
function randInt(min, max) { return Math.floor(Math.random() * (max - min + 1)) + min; }
function randChoice(arr) { return arr[Math.floor(Math.random() * arr.length)]; }
function nowSec() { return Math.floor(Date.now() / 1000); }
function ip() { return randChoice(IP_POOL); }
function randomPort() { return randInt(PORT_RANGE[0], PORT_RANGE[1]); }
function generateIPPool(n) {
  // create n private-ish IPs 10.0.x.y for demo
  const ips = [];
  for (let i = 1; i <= n; i++) {
    const a = Math.floor(i / 256);
    const b = i % 256;
    ips.push(`10.0.${a}.${b || i}`);
  }
  return ips;
}

// -------------------- Charts Setup (Chart.js) --------------------
// Protocol doughnut
const protocolCtx = document.getElementById("protocolChart").getContext("2d");
const protocolChart = new Chart(protocolCtx, {
  type: "doughnut",
  data: { labels: PROTOCOLS, datasets: [{ data: PROTOCOLS.map(() => 1), backgroundColor: [] }] },
  options: { responsive: true, plugins: { legend: { position: "bottom" } } }
});

// Traffic over time (line)
const trafficCtx = document.getElementById("trafficChart").getContext("2d");
const trafficChart = new Chart(trafficCtx, {
  type: "line",
  data: { labels: trafficTimestamps.map(t => ""), datasets: [{ label: "Packets / sec", data: trafficSeries, fill: true, tension: 0.3 }] },
  options: { responsive: true, scales: { x: { display: false }, y: { beginAtZero: true } } }
});

// Top Talkers (bar)
const topCtx = document.getElementById("topTalkersChart").getContext("2d");
const topTalkersChart = new Chart(topCtx, {
  type: "bar",
  data: { labels: [], datasets: [{ label: "Packets", data: [] }] },
  options: { responsive: true, indexAxis: 'y', scales: { x: { beginAtZero: true } } }
});

// Fill protocol chart colors automatically (Chart.js picks defaults; we keep palette neutral)
protocolChart.data.datasets[0].backgroundColor = ["#00c3ff", "#66e0ff", "#4dd0e1", "#0097a7", "#b2ebf2"];

// -------------------- Cytoscape Setup --------------------
const cy = cytoscape({
  container: document.getElementById('cy'),
  elements: [],
  style: [
    { selector: 'node', style: { 'background-color': '#00c3ff', label: 'data(id)', 'text-valign': 'center', color: '#000', 'text-outline-color': '#00c3ff', 'text-outline-width': 4, 'width': 40, 'height': 40 } },
    { selector: 'edge', style: { 'width': 3, 'line-color': '#66e0ff', 'target-arrow-shape': 'triangle', 'target-arrow-color': '#66e0ff', 'curve-style': 'bezier' } },
    { selector: '.highlight', style: { 'background-color': '#ffcc00', 'line-color': '#ffcc00', 'target-arrow-color': '#ffcc00' } }
  ],
  layout: { name: 'cose', fit: true, padding: 20 }
});

// Handle node click to highlight connections and show stats
cy.on('tap', 'node', (evt) => {
  const node = evt.target;
  const ipAddr = node.id();
  highlightNode(ipAddr);
  showNodeStats(ipAddr);
});

function highlightNode(ipAddr) {
  cy.elements().removeClass('highlight');
  const node = cy.$(`#${cssEscape(ipAddr)}`);
  node.addClass('highlight');
  node.connectedEdges().addClass('highlight');
  node.connectedEdges().targets().addClass('highlight');
}

function cssEscape(s) {
  // Cytoscape requires escaping some chars in selectors
  return s.replace(/\./g, '\\.');
}

function showNodeStats(ipAddr) {
  const stats = allNodes.get(ipAddr) || { sent: 0, received: 0 };
  // quick alert-style bubble in alert list
  addAlert(`Node ${ipAddr} — Sent: ${stats.sent}, Received: ${stats.received}`, 'info', 4000);
}

// -------------------- Simulation --------------------
function simulateTick() {
  const now = nowSec();
  let packetsThisTick = randInt(PACKETS_PER_TICK[0], PACKETS_PER_TICK[1]);
  let created = [];
  for (let i = 0; i < packetsThisTick; i++) {
    // pick src != dst
    let src = ip();
    let dst = ip();
    while (dst === src) dst = ip();
    const protocol = weightedProtocol();
    const size = randInt(40, 1500);
    const sport = randomPort();
    const dport = (protocol === "HTTP") ? 80 : (protocol === "DNS") ? 53 : randomPort();
    const packet = { ts: Date.now(), sec: now, src, dst, protocol, size, sport, dport };
    created.push(packet);
    ingestPacket(packet);
  }

  // After generating, update "packets/sec" metric
  shiftTrafficHistory(created.length);
  updateProtocolChart();
  updateTopTalkers();
  updateTrafficChart();
  pruneOldData(now);
  updatePacketTable(created);
  runDetectors(now, created);
  updateCytoscape(created);
}

// Create weighted selection to make TCP & UDP more frequent
function weightedProtocol() {
  const weights = { TCP: 40, UDP: 30, ICMP: 8, HTTP: 15, DNS: 7 };
  const sum = Object.values(weights).reduce((a,b)=>a+b,0);
  let r = Math.random() * sum;
  for (const p in weights) {
    r -= weights[p];
    if (r <= 0) return p;
  }
  return "TCP";
}

function ingestPacket(p) {
  // store in history (most recent first)
  packetsHistory.unshift(p);
  if (packetsHistory.length > 2000) packetsHistory.pop();

  // protocol counts
  protocolCounts[p.protocol] = (protocolCounts[p.protocol] || 0) + 1;

  // talker counts
  talkerCounts[p.src] = (talkerCounts[p.src] || 0) + 1;
  // track node stats
  if (!allNodes.has(p.src)) allNodes.set(p.src, { sent: 0, received: 0 });
  if (!allNodes.has(p.dst)) allNodes.set(p.dst, { sent: 0, received: 0 });
  allNodes.get(p.src).sent += 1;
  allNodes.get(p.dst).received += 1;

  // track recent activity for detectors
  if (!recentBySrc[p.src]) recentBySrc[p.src] = [];
  recentBySrc[p.src].push({ t: p.sec });
  // trim to keep light
  recentBySrc[p.src] = recentBySrc[p.src].filter(x => x.t >= p.sec - 10);

  if (!recentPortsBySrc[p.src]) recentPortsBySrc[p.src] = {};
  recentPortsBySrc[p.src][p.dport] = p.sec;
}

// -------------------- Charts Updates --------------------
function updateProtocolChart() {
  const data = PROTOCOLS.map(p => protocolCounts[p] || 0);
  protocolChart.data.datasets[0].data = data;
  protocolChart.update();
}

function shiftTrafficHistory(newVal) {
  trafficSeries.push(newVal);
  if (trafficSeries.length > TRAFFIC_HISTORY) trafficSeries.shift();
}

function updateTrafficChart() {
  // label as relative seconds ago or simple index
  trafficChart.data.labels = trafficSeries.map((_, i) => "");
  trafficChart.data.datasets[0].data = trafficSeries;
  trafficChart.update();
}

function updateTopTalkers() {
  // get top 6 talkers
  const entries = Object.entries(talkerCounts);
  entries.sort((a,b) => b[1] - a[1]);
  const top = entries.slice(0, 6);
  topTalkersChart.data.labels = top.map(e => e[0]);
  topTalkersChart.data.datasets[0].data = top.map(e => e[1]);
  topTalkersChart.update();
}

// -------------------- Packet Table --------------------
function updatePacketTable(createdPackets) {
  // add newest rows at top
  for (const p of createdPackets) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${new Date(p.ts).toLocaleTimeString()}</td>
                    <td>${p.src}</td>
                    <td>${p.dst}</td>
                    <td>${p.protocol}</td>
                    <td>${p.size}</td>`;
    packetTable.prepend(tr);
  }

  // trim rows
  while (packetTable.children.length > MAX_LOG_ROWS) {
    packetTable.removeChild(packetTable.lastChild);
  }
}

// -------------------- Alerts --------------------
function addAlert(message, type='warn', ttl=6000) {
  const li = document.createElement('li');
  li.textContent = message;
  if (type === 'info') { li.style.background = '#3399ff'; }
  else if (type === 'warn') { li.style.background = '#ff5555'; }
  alertList.prepend(li);
  // keep at most 6 alerts
  while (alertList.children.length > 6) alertList.removeChild(alertList.lastChild);
  if (ttl) setTimeout(() => { if (li.parentNode) li.remove(); }, ttl);
}

// -------------------- Detectors (DoS, Port-scan) --------------------
function runDetectors(now, createdPackets) {
  // DoS: check recentBySrc counts
  for (const [src, arr] of Object.entries(recentBySrc)) {
    // count in last 1 second (approx)
    const lastSecondCount = arr.filter(x => x.t >= now - 1).length;
    if (lastSecondCount > DOS_THRESHOLD / 10 && lastSecondCount > 30) {
      // To avoid spamming, thresholding small demo numbers
      addAlert(`Potential DoS: ${src} sending ${lastSecondCount} pkts/sec`, 'warn', 10000);
    }
    // Also check aggregated last 5 seconds
    const last5 = arr.filter(x => x.t >= now - 5).length;
    if (last5 > DOS_THRESHOLD) {
      addAlert(`High traffic from ${src}: ${last5} pkts in 5s (possible DoS)`, 'warn', 10000);
    }
  }

  // Port scanning: look for many distinct dst ports within a short window
  for (const [src, portMap] of Object.entries(recentPortsBySrc)) {
    // count distinct ports in WINDOW_PORTSCAN seconds
    const distinct = Object.entries(portMap).filter(([port, ts]) => ts >= now - WINDOW_PORTSCAN);
    if (distinct.length >= PORTSCAN_THRESHOLD) {
      addAlert(`Port scan suspected from ${src} (distinct ports ${distinct.length} in ${WINDOW_PORTSCAN}s)`, 'warn', 12000);
      // reset that src's port records to avoid repeat spam
      recentPortsBySrc[src] = {};
    }
  }

  // Suspicious protocol: e.g., ICMP flood simulation (if many ICMP created in the tick)
  const icmpCount = createdPackets.filter(p => p.protocol === 'ICMP').length;
  if (icmpCount > 10) {
    addAlert(`ICMP spike detected (${icmpCount} packets this tick)`, 'warn', 7000);
  }
}

// -------------------- Cytoscape Graph Update --------------------
function updateCytoscape(createdPackets) {
  const newNodes = new Set();
  const edgeCounts = {}; // edgeId -> weight

  for (const p of createdPackets) {
    newNodes.add(p.src);
    newNodes.add(p.dst);
    const edgeId = `${p.src}_${p.dst}`;
    edgeCounts[edgeId] = (edgeCounts[edgeId] || 0) + 1;
  }

  // Add missing nodes to cy
  newNodes.forEach(ipAddr => {
    if (cy.$(`#${cssEscape(ipAddr)}`).length === 0) {
      cy.add({ group: 'nodes', data: { id: ipAddr } });
    }
  });

  // Add / update edges
  for (const [edgeId, count] of Object.entries(edgeCounts)) {
    const [src, dst] = edgeId.split('_');
    const selector = `edge[id="${edgeId}"]`;
    if (cy.$(selector).length === 0) {
      cy.add({ group: 'edges', data: { id: edgeId, source: src, target: dst, weight: count } });
    } else {
      const ed = cy.$(selector);
      const prev = ed.data('weight') || 0;
      ed.data('weight', prev + count);
    }
  }

  // optionally change edge width by weight for visibility
  cy.edges().forEach(e => {
    const w = Math.min(12, 1 + (e.data('weight') || 0) / 3);
    e.style('width', w);
  });

  // run a light layout when many nodes added (keeps positions readable)
  try {
    cy.layout({ name: 'cose', animate: false, fit: false }).run();
  } catch (err) {
    // ignore layout errors
  }
}

// -------------------- Cleanup / Prune --------------------
function pruneOldData(now) {
  // prune recentBySrc entries older than 30s
  for (const src of Object.keys(recentBySrc)) {
    recentBySrc[src] = recentBySrc[src].filter(x => x.t >= now - 30);
    if (recentBySrc[src].length === 0) delete recentBySrc[src];
  }
  // prune recentPortsBySrc entries older than WINDOW_PORTSCAN*2
  for (const src of Object.keys(recentPortsBySrc)) {
    const portMap = recentPortsBySrc[src];
    for (const [port, ts] of Object.entries(portMap)) {
      if (ts < now - WINDOW_PORTSCAN * 2) delete portMap[port];
    }
    if (Object.keys(portMap).length === 0) delete recentPortsBySrc[src];
  }
  // keep protocolCounts and talkerCounts moderate in size (no automatic prune here; it's for demo)
}

// -------------------- Init --------------------
function init() {
  // seed small initial traffic for charts
  for (let i = 0; i < 6; i++) simulateTick();
  // start periodic simulation
  setInterval(simulateTick, TICK_MS);

  addAlert("Simulation started — frontend-only demo", 'info', 5000);
}

init();
