/* ============================================================
   PHISHGUARD — App Logic
   ============================================================ */

const API_URL = 'https://phishing-detector-production-5d02.up.railway.app/api/v1/scan';

// ── State ──────────────────────────────────────────────────
let stats = { total: 0, threats: 0 };
let history = [];

// Load from localStorage
try {
    const saved = localStorage.getItem('phishguard_data');
    if (saved) {
        const data = JSON.parse(saved);
        stats   = data.stats   || { total: 0, threats: 0 };
        history = data.history || [];
    }
} catch (_) {}

// ── DOM refs ───────────────────────────────────────────────
const urlInput       = document.getElementById('urlInput');
const scanBtn        = document.getElementById('scanBtn');
const charCounter    = document.getElementById('charCounter');
const loader         = document.getElementById('loader');
const loaderMsg      = document.getElementById('loaderMsg');
const resultCard     = document.getElementById('resultCard');
const errorCard      = document.getElementById('errorCard');
const errorMsg       = document.getElementById('errorMsg');
const resultVerdict  = document.getElementById('resultVerdict');
const verdictIcon    = document.getElementById('verdictIcon');
const verdictValue   = document.getElementById('verdictValue');
const scoreNum       = document.getElementById('scoreNum');
const scoreCircle    = document.getElementById('scoreCircle');
const scannedUrl     = document.getElementById('scannedUrl');
const reasoningText  = document.getElementById('reasoningText');
const threatInds     = document.getElementById('threatIndicators');
const historySection = document.getElementById('historySection');
const historyList    = document.getElementById('historyList');
const totalScansEl   = document.getElementById('totalScans');
const threatsFoundEl = document.getElementById('threatsFound');

// ── Init ───────────────────────────────────────────────────
updateStats();
renderHistory();

// ── URL input counter ──────────────────────────────────────
urlInput.addEventListener('input', () => {
    const len = urlInput.value.length;
    charCounter.textContent = `${len} / 2048`;
    charCounter.style.color = len > 1800 ? 'var(--red)' : 'var(--text-faint)';
});

urlInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') scanUrl();
});

// ── Fill example URL ───────────────────────────────────────
function fillExample(url) {
    // Strip protocol prefix since input-prefix shows "https://"
    urlInput.value = url.replace(/^https?:\/\//, '');
    urlInput.dispatchEvent(new Event('input'));
    urlInput.focus();
}

// ── Main scan function ─────────────────────────────────────
async function scanUrl() {
    const raw = urlInput.value.trim();
    if (!raw) {
        shakeInput();
        return;
    }

    // Construct full URL
    const url = raw.startsWith('http://') || raw.startsWith('https://')
        ? raw
        : 'https://' + raw;

    showLoader();

    const messages = [
        'INITIALIZING SCAN...',
        'RESOLVING DOMAIN...',
        'ANALYZING PATTERNS...',
        'RUNNING AI MODEL...',
        'COMPILING RESULTS...'
    ];
    let msgIdx = 0;
    const msgTimer = setInterval(() => {
        msgIdx = (msgIdx + 1) % messages.length;
        loaderMsg.textContent = messages[msgIdx];
    }, 900);

    try {
        const response = await fetch(API_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });

        clearInterval(msgTimer);

        if (!response.ok) {
            const errData = await response.json().catch(() => ({}));
            throw new Error(errData.message || `Server error: ${response.status}`);
        }

        const data = await response.json();
        showResult(data, url);
        saveToHistory(data, url);
        updateStats(data.label);

    } catch (err) {
        clearInterval(msgTimer);
        showError(err.message || 'Failed to reach the scanner API. Is the backend running?');
    }
}

// ── UI State: Loader ───────────────────────────────────────
function showLoader() {
    hideAll();
    loader.classList.add('active');
    scanBtn.disabled = true;
    loaderMsg.textContent = 'INITIALIZING SCAN...';
}

// ── UI State: Result ───────────────────────────────────────
function showResult(data, url) {
    hideAll();

    const label = (data.label || 'UNKNOWN').toUpperCase();
    const score = Math.round((data.score || 0) * 100);
    const reasoning = data.reasoning || 'No analysis available.';

    // Verdict class
    resultCard.className = 'result-card active';
    if (label === 'PHISHING')   resultCard.classList.add('is-phishing');
    if (label === 'SUSPICIOUS') resultCard.classList.add('is-suspicious');
    if (label === 'SAFE')       resultCard.classList.add('is-safe');

    // Icon
    verdictIcon.textContent =
        label === 'PHISHING'   ? '☠' :
            label === 'SUSPICIOUS' ? '⚠' : '✓';

    verdictValue.textContent = label;
    scannedUrl.textContent   = url;
    reasoningText.textContent = reasoning;

    // Animate score ring
    scoreNum.textContent = '0';
    scoreCircle.style.strokeDashoffset = '201';

    setTimeout(() => {
        const circumference = 201;
        const offset = circumference - (score / 100) * circumference;
        scoreCircle.style.strokeDashoffset = offset;

        // Count up number
        let current = 0;
        const step = Math.ceil(score / 40);
        const counter = setInterval(() => {
            current = Math.min(current + step, score);
            scoreNum.textContent = current;
            if (current >= score) clearInterval(counter);
        }, 25);
    }, 100);

    // Threat tags
    threatInds.innerHTML = '';
    const tags = extractThreatTags(label, reasoning, score);
    tags.forEach(tag => {
        const el = document.createElement('span');
        el.className = `threat-tag ${tag.cls}`;
        el.textContent = tag.text;
        threatInds.appendChild(el);
    });

    resultCard.style.display = 'block';
}

// ── UI State: Error ────────────────────────────────────────
function showError(msg) {
    hideAll();
    errorMsg.textContent = msg;
    errorCard.classList.add('active');
}

// ── Reset ──────────────────────────────────────────────────
function resetScanner() {
    hideAll();
    urlInput.value = '';
    charCounter.textContent = '0 / 2048';
    scanBtn.disabled = false;
    urlInput.focus();
}

function hideAll() {
    loader.classList.remove('active');
    resultCard.classList.remove('active');
    resultCard.style.display = 'none';
    errorCard.classList.remove('active');
    scanBtn.disabled = false;
}

// ── Shake input animation ──────────────────────────────────
function shakeInput() {
    urlInput.style.animation = 'none';
    urlInput.offsetHeight; // reflow
    urlInput.style.animation = 'shake 0.4s ease';
    urlInput.style.borderColor = 'var(--red)';
    setTimeout(() => { urlInput.style.borderColor = ''; }, 1000);
}

// Inject shake keyframe
const style = document.createElement('style');
style.textContent = `
  @keyframes shake {
    0%,100% { transform: translateX(0); }
    20%     { transform: translateX(-6px); }
    40%     { transform: translateX(6px); }
    60%     { transform: translateX(-4px); }
    80%     { transform: translateX(4px); }
  }
`;
document.head.appendChild(style);

// ── Threat tag extraction ──────────────────────────────────
function extractThreatTags(label, reasoning, score) {
    const tags = [];
    const r = reasoning.toLowerCase();

    if (label === 'PHISHING') {
        tags.push({ text: 'PHISHING DETECTED', cls: 'threat-tag tag-danger' });
        if (r.includes('typosquat') || r.includes('typo'))   tags.push({ text: 'TYPOSQUATTING', cls: 'threat-tag tag-danger' });
        if (r.includes('spoof'))                              tags.push({ text: 'DOMAIN SPOOF', cls: 'threat-tag tag-danger' });
        if (r.includes('credential') || r.includes('login')) tags.push({ text: 'CREDENTIAL HARVEST', cls: 'threat-tag tag-danger' });
        if (r.includes('redirect'))                           tags.push({ text: 'SUSPICIOUS REDIRECT', cls: 'threat-tag tag-warning' });
        if (r.includes('ip address') || r.includes('ip-'))   tags.push({ text: 'RAW IP ADDRESS', cls: 'threat-tag tag-danger' });
        if (r.includes('encoded') || r.includes('obfuscat')) tags.push({ text: 'OBFUSCATED URL', cls: 'threat-tag tag-danger' });
    } else if (label === 'SUSPICIOUS') {
        tags.push({ text: 'SUSPICIOUS', cls: 'threat-tag tag-warning' });
        if (r.includes('subdomain'))   tags.push({ text: 'EXCESSIVE SUBDOMAINS', cls: 'threat-tag tag-warning' });
        if (r.includes('tld') || r.includes('.xyz') || r.includes('.top')) tags.push({ text: 'SUSPICIOUS TLD', cls: 'threat-tag tag-warning' });
        if (r.includes('short'))       tags.push({ text: 'URL SHORTENER', cls: 'threat-tag tag-warning' });
    } else {
        tags.push({ text: 'NO THREATS FOUND', cls: 'threat-tag tag-safe' });
        tags.push({ text: 'DOMAIN VERIFIED', cls: 'threat-tag tag-safe' });
        if (score < 10) tags.push({ text: 'LOW RISK', cls: 'threat-tag tag-safe' });
    }

    return tags;
}

// ── Stats ──────────────────────────────────────────────────
function updateStats(newLabel) {
    if (newLabel) {
        stats.total++;
        if (newLabel.toUpperCase() === 'PHISHING' || newLabel.toUpperCase() === 'SUSPICIOUS') {
            stats.threats++;
        }
        saveData();
    }

    // Animate count
    animateCount(totalScansEl,   stats.total);
    animateCount(threatsFoundEl, stats.threats);
}

function animateCount(el, target) {
    const current = parseInt(el.textContent) || 0;
    if (current === target) return;
    let val = current;
    const step = Math.max(1, Math.ceil((target - current) / 20));
    const timer = setInterval(() => {
        val = Math.min(val + step, target);
        el.textContent = val;
        if (val >= target) clearInterval(timer);
    }, 30);
}

// ── History ────────────────────────────────────────────────
function saveToHistory(data, url) {
    history.unshift({
        url,
        label: data.label,
        score: Math.round((data.score || 0) * 100),
        time: new Date().toISOString()
    });
    if (history.length > 20) history.pop();
    saveData();
    renderHistory();
}

function renderHistory() {
    if (history.length === 0) {
        historySection.classList.remove('visible');
        return;
    }

    historySection.classList.add('visible');
    historyList.innerHTML = '';

    history.forEach((item) => {
        const div = document.createElement('div');
        div.className = 'history-item';
        div.onclick = () => fillExample(item.url);

        const badgeCls =
            item.label === 'PHISHING'   ? 'badge-phishing' :
                item.label === 'SUSPICIOUS' ? 'badge-suspicious' : 'badge-safe';

        div.innerHTML = `
      <span class="history-badge ${badgeCls}">${item.label}</span>
      <span class="history-url">${item.url}</span>
      <span class="history-score">${item.score}%</span>
    `;
        historyList.appendChild(div);
    });
}

function clearHistory() {
    history = [];
    saveData();
    renderHistory();
}

// ── Persist ────────────────────────────────────────────────
function saveData() {
    try {
        localStorage.setItem('phishguard_data', JSON.stringify({ stats, history }));
    } catch (_) {}
}