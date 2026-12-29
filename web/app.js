const STRATEGIES = [
  {
    id: "full_tunnel",
    name: "Full Tunnel (Tam Tünel)",
    security: 95,
    visibility: 96,
    bandwidth: 35,
    dnsRisk: "Çok Düşük (%0 kill-switch ile)",
    reason: "Tüm internet ve iç ağ trafiği merkezi NGFW/IDS/DLP üzerinden geçer; DNS sızıntısı engellenir."
  },
  {
    id: "split_include",
    name: "Split Tunnel — Split-Include",
    security: 55,
    visibility: 42,
    bandwidth: 95,
    dnsRisk: "Yüksek (%65+ NRPT yoksa)",
    reason: "Yalnızca kurumsal alt ağlar VPN'den geçer; SaaS/video trafiğinde en düşük gecikme ve en yüksek bant genişliği sağlanır."
  },
  {
    id: "split_exclude",
    name: "Split Tunnel — Split-Exclude",
    security: 78,
    visibility: 74,
    bandwidth: 76,
    dnsRisk: "Düşük-Orta (%12 Split-DNS ile)",
    reason: "Güvenilir SaaS trafiği doğrudan çıkarılarak darboğaz çözülür, bilinmeyen internet trafiği merkezde denetlenir."
  },
  {
    id: "hybrid_ztna",
    name: "Hibrit Dinamik Tünel (ZTNA / SASE)",
    security: 90,
    visibility: 88,
    bandwidth: 86,
    dnsRisk: "Çok Düşük (%2 DoH/DoT + NRPT)",
    reason: "En yakın bulut PoP üzerinden Zero Trust denetimi ve şifreli DNS ile hem yüksek güvenlik hem düşük gecikme sunar."
  }
];

const DNS_QUERIES = [
  { domain: "erp.corp.example", category: "internal" },
  { domain: "git.internal.local", category: "internal" },
  { domain: "teams.microsoft.com", category: "saas" },
  { domain: "zoom.us", category: "saas" },
  { domain: "github.com", category: "public" },
  { domain: "suspicious-c2.bad-domain.example", category: "malicious" }
];

const ACCESS_ROWS = [
  ["Kurumsal ERP (10.10.5.20)", "ok:VPN + NGFW", "ok:VPN + NGFW", "ok:VPN + NGFW", "ok:ZTNA (Kimlik + Cihaz)"],
  ["Microsoft 365 / Zoom", "warn:VPN (Yüksek Gecikme)", "ok:Doğrudan ISP (Hızlı)", "ok:Doğrudan ISP (İstisna)", "ok:Bulut PoP (Hızlı + Denetimli)"],
  ["Zararlı C2 Sunucusu", "ok:Engellendi (NGFW/IPS)", "danger:Baypas Edildi (Görünmez)", "ok:Engellendi (NGFW/IPS)", "ok:Engellendi (Bulut SWG)"],
  ["Shadow IT / Veri Sızıntısı", "ok:DLP ile Engellendi", "danger:Baypas Edildi", "ok:Merkezde Denetlendi", "ok:CASB / SWG Denetimi"],
  ["Yerel Ağ Yazıcısı (LAN)", "warn:İzole / Engelli", "warn:Açık (Pivot Riski)", "warn:Kısmi Erişim", "ok:Politika Kontrollü"]
];

let activeScenario = "Özel Kurumsal Profil";

function updateMatrix() {
  const sec = Number(document.getElementById("secSlider").value);
  const vis = Number(document.getElementById("visSlider").value);
  const bw = Number(document.getElementById("bwSlider").value);
  const traditionalOnly = document.getElementById("traditionalOnly").checked;

  const total = sec + vis + bw || 1;
  const wSec = sec / total;
  const wVis = vis / total;
  const wBw = bw / total;

  document.getElementById("secVal").textContent = `${Math.round(wSec * 100)}%`;
  document.getElementById("visVal").textContent = `${Math.round(wVis * 100)}%`;
  document.getElementById("bwVal").textContent = `${Math.round(wBw * 100)}%`;

  const candidates = traditionalOnly
    ? STRATEGIES.filter((s) => s.id !== "hybrid_ztna")
    : STRATEGIES;

  const ranked = candidates
    .map((s) => ({
      ...s,
      score: Number((wSec * s.security + wVis * s.visibility + wBw * s.bandwidth).toFixed(2))
    }))
    .sort((a, b) => b.score - a.score);

  const winner = ranked[0];
  const runnerUp = ranked[1];
  const diff = runnerUp ? (winner.score - runnerUp.score).toFixed(2) : "0";

  document.getElementById("recommendationBanner").innerHTML = `
    <strong>Önerilen Strateji (${activeScenario}):</strong>
    <span style="color:#4ade80;font-weight:700">${winner.name}</span>
    (${winner.score}/100 puan — en yakın rakibe +${diff} puan fark)<br />
    <span style="color:#cbd5e1"><strong>Gerekçe:</strong> ${winner.reason} <em>(DNS Riski: ${winner.dnsRisk})</em></span>
  `;

  const tbody = document.querySelector("#matrixTable tbody");
  tbody.innerHTML = ranked
    .map(
      (s, i) => `
      <tr class="${i === 0 ? "winner-row" : ""}">
        <td><strong>#${i + 1}</strong></td>
        <td><strong>${s.name}</strong></td>
        <td>${s.security}</td>
        <td>${s.visibility}</td>
        <td>${s.bandwidth}</td>
        <td>
          <div class="score-bar">
            <div class="bar-track"><div class="bar-fill" style="width:${s.score}%"></div></div>
            <strong>${s.score}</strong>
          </div>
        </td>
      </tr>
    `
    )
    .join("");
}

function updateDnsSim() {
  const strat = document.getElementById("dnsStrategy").value;
  const mitigation = document.getElementById("dnsMitigation").checked;

  let leaks = 0;
  let internalLeaks = 0;

  const rows = DNS_QUERIES.map((q) => {
    let resolver = "Kurumsal VPN DNS";
    let viaTunnel = true;
    let isLeak = false;
    let badge = '<span class="pill pill-ok">Güvenli</span>';

    if (strat === "full_tunnel") {
      if (!mitigation && (q.category === "public" || q.category === "malicious")) {
        resolver = "Yerel ISP DNS (SMHNR)";
        viaTunnel = false;
        isLeak = true;
        badge = '<span class="pill pill-warn">Sızıntı (Kill-Switch Kapalı)</span>';
      }
    } else if (strat === "split_include") {
      if (q.category === "internal" && mitigation) {
        resolver = "Kurumsal VPN DNS (NRPT)";
        viaTunnel = true;
      } else if (q.category === "internal" && !mitigation) {
        resolver = "Yerel ISP DNS";
        viaTunnel = false;
        isLeak = true;
        internalLeaks++;
        badge = '<span class="pill pill-danger">KRİTİK İÇ ALAN ADI SIZINTISI</span>';
      } else {
        resolver = "Yerel ISP DNS";
        viaTunnel = false;
        isLeak = true;
        badge = q.category === "malicious"
          ? '<span class="pill pill-danger">Filtre Baypas / Sızıntı</span>'
          : '<span class="pill pill-warn">ISP DNS Sızıntısı</span>';
      }
    } else if (strat === "split_exclude") {
      if (q.category === "saas") {
        resolver = "Yerel ISP DNS (SaaS İstisnası)";
        viaTunnel = false;
        badge = '<span class="pill pill-warn">Bilinçli SaaS İstisnası</span>';
      }
    } else if (strat === "hybrid_ztna") {
      if (q.category !== "internal") {
        resolver = "Kurumsal Bulut DoH/DoT";
        viaTunnel = false;
        badge = '<span class="pill pill-ok">Şifreli Bulut DNS</span>';
      }
    }

    if (isLeak) leaks++;

    return `
      <tr>
        <td><code>${q.domain}</code></td>
        <td>${q.category}</td>
        <td>${resolver}</td>
        <td>${viaTunnel ? "Evet" : "Hayır"}</td>
        <td>${badge}</td>
      </tr>
    `;
  }).join("");

  const rate = Math.round((leaks / DNS_QUERIES.length) * 100);
  document.getElementById("dnsSummary").innerHTML = `
    <div class="kpi-card"><small>DNS Sızıntı Oranı</small><strong style="color:${rate === 0 ? "#4ade80" : "#f87171"}">%${rate}</strong></div>
    <div class="kpi-card"><small>Sızan Sorgu Sayısı</small><strong>${leaks} / ${DNS_QUERIES.length}</strong></div>
    <div class="kpi-card"><small>İç Kurumsal Alan Adı Sızıntısı</small><strong style="color:${internalLeaks === 0 ? "#4ade80" : "#f87171"}">${internalLeaks}</strong></div>
  `;
  document.querySelector("#dnsTable tbody").innerHTML = rows;
}

function updateLatencySim() {
  const users = Number(document.getElementById("usersSlider").value);
  const proto = document.getElementById("protocolSelect").value;
  document.getElementById("usersVal").textContent = String(users);

  const protoMap = {
    wireguard: { encap: 2.5, factor: 0.92 },
    ipsec: { encap: 5.5, factor: 0.84 },
    openvpn: { encap: 9.0, factor: 0.72 }
  };
  const { encap, factor } = protoMap[proto];
  const capacity = 1000 * factor;

  const configs = [
    { id: "full_tunnel", name: "Full Tunnel", ratio: 1.0, baseInt: 28 + encap, baseSaas: 78 + encap * 1.4 },
    { id: "split_include", name: "Split-Include", ratio: 0.25, baseInt: 26 + encap, baseSaas: 19 },
    { id: "split_exclude", name: "Split-Exclude", ratio: 0.50, baseInt: 27 + encap, baseSaas: 21 },
    { id: "hybrid_ztna", name: "Hibrit ZTNA", ratio: 0.35, baseInt: 27 + encap * 0.9, baseSaas: 24 }
  ];

  const html = configs.map((c) => {
    const demand = users * 2.2 * c.ratio;
    const util = Math.min(100, Number(((demand / capacity) * 100).toFixed(1)));
    const qPen = util < 60 ? util * 0.08 : util < 85 ? 4.8 + (util - 60) * 0.55 : 18.5 + (util - 85) * 2.4;
    const intRtt = (c.baseInt + qPen).toFixed(1);
    const saasRtt = (c.baseSaas + (c.id === "full_tunnel" ? qPen : 0)).toFixed(1);
    const statusPill = util >= 80
      ? '<span class="pill pill-danger">Gateway Darboğazı</span>'
      : Number(saasRtt) <= 30
        ? '<span class="pill pill-ok">Düşük Gecikme</span>'
        : '<span class="pill pill-warn">Orta Yük</span>';

    return `
      <div class="lat-card">
        <div class="lat-header">
          <strong>${c.name}</strong>
          ${statusPill}
        </div>
        <div class="lat-metrics">
          <div>İç Ağ RTT: <strong>${intRtt} ms</strong></div>
          <div>SaaS / Video RTT: <strong>${saasRtt} ms</strong></div>
          <div>VPN Gateway Yükü: <strong>%${util}</strong></div>
        </div>
        <div class="bar-track" style="margin-top:8px">
          <div class="bar-fill" style="width:${util}%;background:${util >= 80 ? "#ef4444" : util >= 55 ? "#f59e0b" : "#22c55e"}"></div>
        </div>
      </div>
    `;
  }).join("");

  document.getElementById("latencyBars").innerHTML = html;
}

function renderAccessTable() {
  const pillify = (val) => {
    const [kind, text] = val.split(":");
    return `<span class="pill pill-${kind}">${text}</span>`;
  };
  document.getElementById("accessTableBody").innerHTML = ACCESS_ROWS.map(
    (row) => `
      <tr>
        <td><strong>${row[0]}</strong></td>
        <td>${pillify(row[1])}</td>
        <td>${pillify(row[2])}</td>
        <td>${pillify(row[3])}</td>
        <td>${pillify(row[4])}</td>
      </tr>
    `
  ).join("");
}

document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("secSlider").value = btn.dataset.sec;
    document.getElementById("visSlider").value = btn.dataset.vis;
    document.getElementById("bwSlider").value = btn.dataset.bw;
    activeScenario = btn.dataset.name;
    updateMatrix();
  });
});

["secSlider", "visSlider", "bwSlider", "traditionalOnly"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => {
    if (id !== "traditionalOnly") activeScenario = "Özel Kurumsal Profil";
    updateMatrix();
  });
});

document.getElementById("dnsStrategy").addEventListener("change", updateDnsSim);
document.getElementById("dnsMitigation").addEventListener("change", updateDnsSim);
document.getElementById("usersSlider").addEventListener("input", updateLatencySim);
document.getElementById("protocolSelect").addEventListener("change", updateLatencySim);

updateMatrix();
updateDnsSim();
updateLatencySim();
renderAccessTable();
