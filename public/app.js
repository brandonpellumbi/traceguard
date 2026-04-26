const els = {
  logInput: document.querySelector("#logInput"),
  loadSample: document.querySelector("#loadSample"),
  analyze: document.querySelector("#analyze"),
  metrics: document.querySelector("#metrics"),
  findings: document.querySelector("#findings"),
  findingCount: document.querySelector("#findingCount"),
  timelineCount: document.querySelector("#timelineCount"),
  timeline: document.querySelector("#timeline"),
  riskChart: document.querySelector("#riskChart"),
  statusChart: document.querySelector("#statusChart")
};

let currentReport = null;

function metric(label, value) {
  return `
    <div class="metric">
      <span>${label}</span>
      <strong>${value}</strong>
    </div>
  `;
}

function renderMetrics(report) {
  const summary = report.summary;
  els.metrics.innerHTML = [
    metric("Events", summary.events),
    metric("Unique IPs", summary.uniqueIps),
    metric("Findings", summary.findings),
    metric("Risk", `${summary.overallRisk}/100`)
  ].join("");
}

function renderFindings(report) {
  els.findingCount.textContent = `${report.findings.length} alerts`;
  if (!report.findings.length) {
    els.findings.innerHTML = `<p>No suspicious patterns found.</p>`;
    return;
  }

  els.findings.innerHTML = report.findings.map((finding) => {
    const first = finding.evidence[0] || {};
    return `
      <article class="finding ${finding.severity}">
        <div>
          <h3>${finding.title}</h3>
          <p>${finding.ip} | ${finding.count} events | ${first.method || ""} ${first.path || ""}</p>
        </div>
        <span class="risk-pill">${finding.severity}</span>
      </article>
    `;
  }).join("");
}

function renderTimeline(report) {
  els.timelineCount.textContent = `${report.timeline.length} events`;
  els.timeline.innerHTML = report.timeline.map((event) => `
    <tr>
      <td>${String(event.time).replace("T", " ")}</td>
      <td>${event.ip}</td>
      <td>${event.method}</td>
      <td>${event.path}</td>
      <td>${event.status}</td>
      <td>${event.user_agent || ""}</td>
    </tr>
  `).join("");
}

function drawRiskChart(report) {
  const canvas = els.riskChart;
  const ctx = canvas.getContext("2d");
  const width = canvas.width;
  const height = canvas.height;
  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, width, height);

  const rows = report.topIps.slice(0, 6);
  if (!rows.length) {
    ctx.fillStyle = "#66727c";
    ctx.font = "18px system-ui";
    ctx.fillText("No IP activity yet.", 24, 48);
    return;
  }

  const left = 118;
  const top = 24;
  const rowHeight = 32;
  const maxRisk = Math.max(100, ...rows.map((row) => row.risk));
  rows.forEach((row, index) => {
    const y = top + index * rowHeight;
    const barWidth = ((width - left - 40) * row.risk) / maxRisk;
    ctx.fillStyle = "#66727c";
    ctx.font = "12px system-ui";
    ctx.fillText(row.ip, 14, y + 18);
    ctx.fillStyle = row.risk >= 70 ? "#c93f32" : row.risk >= 35 ? "#aa7615" : "#007a76";
    ctx.fillRect(left, y, barWidth, 20);
    ctx.fillStyle = "#15191c";
    ctx.font = "700 12px system-ui";
    ctx.fillText(String(row.risk), left + barWidth + 8, y + 15);
  });
}

function drawStatusChart(report) {
  const canvas = els.statusChart;
  const ctx = canvas.getContext("2d");
  const width = canvas.width;
  const height = canvas.height;
  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, width, height);

  const entries = Object.entries(report.summary.statusCounts);
  if (!entries.length) {
    ctx.fillStyle = "#66727c";
    ctx.font = "18px system-ui";
    ctx.fillText("No status data yet.", 24, 48);
    return;
  }

  const total = entries.reduce((sum, [, count]) => sum + count, 0);
  let start = -Math.PI / 2;
  const colors = ["#007a76", "#aa7615", "#c93f32", "#4361a7", "#2f855a"];
  entries.forEach(([status, count], index) => {
    const angle = (count / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(width / 2 - 80, height / 2);
    ctx.arc(width / 2 - 80, height / 2, 84, start, start + angle);
    ctx.closePath();
    ctx.fillStyle = colors[index % colors.length];
    ctx.fill();
    start += angle;

    ctx.fillStyle = colors[index % colors.length];
    ctx.fillRect(width - 190, 42 + index * 28, 14, 14);
    ctx.fillStyle = "#15191c";
    ctx.font = "13px system-ui";
    ctx.fillText(`${status}: ${count}`, width - 168, 54 + index * 28);
  });
}

function renderReport(report) {
  currentReport = report;
  renderMetrics(report);
  renderFindings(report);
  renderTimeline(report);
  drawRiskChart(report);
  drawStatusChart(report);
}

async function loadSample() {
  const response = await fetch("/api/sample");
  const data = await response.json();
  els.logInput.value = data.logText;
}

async function analyze() {
  const response = await fetch("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ logText: els.logInput.value })
  });
  renderReport(await response.json());
}

els.loadSample.addEventListener("click", async () => {
  await loadSample();
  await analyze();
});

els.analyze.addEventListener("click", analyze);

renderReport({
  summary: {
    events: 0,
    uniqueIps: 0,
    findings: 0,
    overallRisk: 0,
    statusCounts: {}
  },
  findings: [],
  topIps: [],
  timeline: []
});

loadSample().then(analyze);
