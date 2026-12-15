/* ═══════════════════════════════════════════════════════════
   SOC Academy — App logic
   Router · Renderers · Filters · Search · Animations · Progress
   ═══════════════════════════════════════════════════════════ */
(() => {
'use strict';

/* ── Helpers ─────────────────────────────────────────────── */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

const store = {
  get(k, f) { try { const v = localStorage.getItem('socA-' + k); return v === null ? f : JSON.parse(v); } catch { return f; } },
  set(k, v) { try { localStorage.setItem('socA-' + k, JSON.stringify(v)); } catch {} }
};

const EVENTS = window.EVENTS || [];
const CORE_KEYS = new Set([
  ...['4624','4625','4634','4648','4672','4688','4720','4722','4723','4724','4725','4726','4732','4740','4768','4769','4771','4776','4697','4698','4702','1102','4719','5140','5145'].map(id => `Security:${id}`),
  ...['41','1074','6005','6006','6008','7040','7045'].map(id => `System:${id}`),
  ...['4103','4104'].map(id => `PowerShell:${id}`),
  ...['1','3','7','10','11','12','13','14','22'].map(id => `Sysmon:${id}`),
  ...['1116','1117','5001','5007','5013'].map(id => `Defender:${id}`)
]);
const isCore = e => CORE_KEYS.has(`${e.source}:${e.id}`);

const pageNames = { home:'الرئيسية', roadmap:'المسار الأكاديمي', events:'موسوعة الأحداث', logontypes:'أنواع تسجيل الدخول', customviews:'الفلاتر وCustom Views', socworkflow:'إجراءات SOC', soctoolkit:'الأوامر وPlaybooks', labs:'المختبرات العملية', scenarios:'سيناريوهات التحقيق', gallery:'المعرض المصور', quiz:'اختبر فهمك', glossary:'قاموس المصطلحات' };
const sourceNames = { Security:'Windows Security', System:'Windows System', Sysmon:'Sysmon', PowerShell:'PowerShell', Defender:'Microsoft Defender' };
const srcClass = { Security:'security', System:'system', Sysmon:'sysmon', PowerShell:'powershell', Defender:'defender' };
const srcColor = { Security:'var(--sec-c)', Sysmon:'var(--sysmon-c)', PowerShell:'var(--ps-c)', Defender:'var(--def-c)', System:'var(--sys-c)' };
const priClass = { 'أساسي جدًا':'critical', 'أساسي':'high', 'مهم':'medium', 'مكمل':'low' };

const shot = e => `assets/screenshots/${e.source.toLowerCase()}-${e.id}.svg`;
const srcBadge = s => `<span class="source-badge ${srcClass[s]||''}">${esc(sourceNames[s]||s)}</span>`;
const priBadge = p => `<span class="priority-badge ${priClass[p]||'low'}">${esc(p)}</span>`;
const useBadge = e => isCore(e) ? '<span class="usage-badge core">★ L1</span>' : '<span class="usage-badge reference">مرجع</span>';

function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toast.timer); toast.timer = setTimeout(() => t.classList.remove('show'), 2600);
}
function copyText(txt, note = 'تم النسخ ✓') {
  navigator.clipboard?.writeText(txt).then(() => toast(note)).catch(() => {
    const ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta);
    ta.select(); document.execCommand('copy'); ta.remove(); toast(note);
  });
}

/* ── Theme ───────────────────────────────────────────────── */
const themeBtn = $('#themeToggle');
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  store.set('theme', t);
  themeBtn.title = t === 'dark' ? 'التبديل إلى الوضع النهاري' : 'التبديل إلى الوضع الليلي';
  themeBtn.setAttribute('aria-label', themeBtn.title);
}
applyTheme(document.documentElement.dataset.theme || 'light');
themeBtn.addEventListener('click', () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

/* ── Router ──────────────────────────────────────────────── */
let activePage = 'home';
function go(page) {
  if (!pageNames[page]) return;
  activePage = page;
  $$('.page').forEach(p => p.classList.toggle('active', p.id === `page-${page}`));
  $$('.nav-link').forEach(b => b.classList.toggle('active', b.dataset.page === page));
  $('#topnav').classList.remove('open');
  history.replaceState(null, '', '#' + page);
  window.scrollTo({ top: 0, behavior: 'smooth' });
  requestAnimationFrame(observeReveals);
}
document.addEventListener('click', ev => {
  const nav = ev.target.closest('[data-page]');
  if (nav && !nav.classList.contains('nav-link')) go(nav.dataset.page);
});
$$('.nav-link').forEach(b => b.addEventListener('click', () => go(b.dataset.page)));
$('#menuBtn').addEventListener('click', () => $('#topnav').classList.toggle('open'));
const hashPage = location.hash.slice(1);
if (pageNames[hashPage]) go(hashPage);

/* ── Scroll progress + to-top ────────────────────────────── */
window.addEventListener('scroll', () => {
  const h = document.documentElement;
  const pct = h.scrollTop / (h.scrollHeight - h.clientHeight) * 100;
  $('#scrollProgress').style.width = pct + '%';
  $('#toTop').classList.toggle('show', h.scrollTop > 500);
}, { passive: true });
$('#toTop').addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));

/* ── Reveal on scroll ────────────────────────────────────── */
const io = new IntersectionObserver(entries => {
  entries.forEach(en => { if (en.isIntersecting) { en.target.classList.add('in'); io.unobserve(en.target); } });
}, { threshold: .08, rootMargin: '0px 0px -30px' });
function observeReveals() { $$('.page.active .reveal:not(.in)').forEach(el => io.observe(el)); }

/* ── Counters ────────────────────────────────────────────── */
function animateCounters() {
  $$('.page.active [data-count]').forEach(el => {
    if (el.dataset.done) return;
    el.dataset.done = '1';
    const target = +el.dataset.count, t0 = performance.now();
    const tick = now => {
      const p = Math.min((now - t0) / 1300, 1);
      el.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });
}

/* ═══════════ HOME ═══════════ */
function initHome() {
  // track cards
  const LVL = s => /L1 Core/.test(s) ? ['l1','L1 Core'] : /L2 Foundation/.test(s) ? ['l2','L2'] : /اختياري/.test(s) ? ['optional','اختياري'] : ['bridge','L1→L2'];
  $('#homeTrack').innerHTML = (window.ROADMAP || []).map(r => {
    const [cls, label] = LVL(r.level);
    return `<button class="track-card" data-goto-stage="${r.stage}" style="--tc-accent: var(--${cls === 'l1' ? 'l1' : cls === 'l2' ? 'l2' : cls === 'optional' ? 'text-3, #6b7f96' : 'bridge'})">
      <span class="tc-stage">STAGE ${esc(r.stage)}</span>
      <h3>${esc(r.title)}</h3>
      <p>${esc(r.goal)}</p>
      <div class="tc-meta"><i class="lvl ${cls}">${label}</i><span class="tc-dur">⏱ ${esc(r.duration)}</span></div>
    </button>`;
  }).join('');
  $('#homeTrack').addEventListener('click', e => {
    const c = e.target.closest('[data-goto-stage]');
    if (c) { go('roadmap'); setTimeout(() => $(`#rm-${CSS.escape(c.dataset.gotoStage)}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 350); }
  });

  // quick events
  const quick = [['4624','Security'],['4625','Security'],['4688','Security'],['4104','PowerShell'],['1116','Defender'],['1','Sysmon'],['3','Sysmon'],['22','Sysmon']];
  $('#quickEvents').innerHTML = quick.map(([id, src]) => {
    const e = EVENTS.find(x => x.id === id && x.source === src);
    if (!e) return '';
    return `<button class="qe-card" data-open-event="${e.id}" data-source="${e.source}">
      <span class="qe-id" style="background:${srcColor[e.source]}">${e.source === 'Sysmon' ? 'Sysmon ' : ''}${e.id}</span>
      <h4>${esc(e.title)}</h4>
      <small>${esc(e.summary)}</small>
    </button>`;
  }).join('');

  // featured visuals
  $('#featuredVisuals').innerHTML = ['4624','4625','4688','4104'].map(id => {
    const e = EVENTS.find(x => x.id === id && x.source === 'Security') || EVENTS.find(x => x.id === id);
    return e ? `<button class="visual-teaser" data-open-event="${e.id}" data-source="${e.source}">
      <img src="${shot(e)}" alt="محاكاة سجل ${e.id}" loading="lazy">
      <span><b>Event ${e.id}</b><small>${esc(e.summary)}</small></span>
    </button>` : '';
  }).join('');

  $('#heroProgress').textContent = overallProgress() + '%';
}

/* ═══════════ ROADMAP ═══════════ */
const stageKey = s => 'rm-' + String(s).replace(/\D/g, '');
function initRoadmap() {
  const done = store.get('roadmapDone', {});
  const LVL = s => /L1 Core/.test(s) ? ['l1','lvl1','L1 Core · نواة المستوى الأول'] : /L2 Foundation/.test(s) ? ['l2','lvl2','L2 · تأسيس المستوى الثاني'] : /اختياري/.test(s) ? ['optional','optional','اختياري · إثرائي'] : ['bridge','lvlbridge','L1 → L2 · جسر الانتقال'];

  $('#roadmapTrack').innerHTML = (window.ROADMAP || []).map(r => {
    const [cls, lvlCls, lvlText] = LVL(r.level);
    const isDone = done[stageKey(r.stage)];
    return `<article class="rm-stage reveal" data-lvl="${cls}" id="rm-${esc(r.stage)}">
      <div class="rm-node">${esc(r.stage)}</div>
      <div class="rm-card ${isDone ? 'done' : ''}">
        <div class="rm-head">
          <div><h3>${esc(r.title)}</h3><span class="rm-en">${esc(r.level)}</span></div>
          <div class="rm-meta"><i class="lvl ${lvlCls}">${lvlText}</i><span class="tc-dur">⏱ ${esc(r.duration)}</span></div>
        </div>
        <p class="rm-goal">${esc(r.goal)}</p>
        <div class="rm-body">
          <div class="rm-topics"><h4>الموضوعات</h4><ul>${r.topics.map(t => `<li>${esc(t)}</li>`).join('')}</ul></div>
          <div class="rm-practice"><h4>تطبيق عملي</h4><p>${esc(r.practice)}</p></div>
        </div>
        <div class="rm-check"><h4>معيار إتمام المرحلة</h4><p>✓ ${esc(r.checkpoint)}</p></div>
        <div class="rm-toggle">
          <label><input type="checkbox" data-stage="${esc(r.stage)}" ${isDone ? 'checked' : ''}> <span>${isDone ? 'أُنجزت — أحسنت!' : 'علّم كمنجزة بعد تحقق معيار الإتمام'}</span></label>
        </div>
      </div>
    </article>`;
  }).join('');

  $('#roadmapTrack').addEventListener('change', ev => {
    const cb = ev.target.closest('[data-stage]');
    if (!cb) return;
    const done = store.get('roadmapDone', {});
    done[stageKey(cb.dataset.stage)] = cb.checked;
    store.set('roadmapDone', done);
    cb.closest('.rm-card').classList.toggle('done', cb.checked);
    updateRoadmapDonut();
    $('#heroProgress').textContent = overallProgress() + '%';
    if (cb.checked) toast('أُنجزت المرحلة ' + cb.dataset.stage + ' ✓');
  });

  updateRoadmapDonut();
}
function updateRoadmapDonut() {
  const total = (window.ROADMAP || []).length;
  const done = Object.values(store.get('roadmapDone', {})).filter(Boolean).length;
  const pct = Math.round(done / total * 100);
  const d = $('#roadmapDonut');
  d.style.setProperty('--pct', pct);
  d.querySelector('b').textContent = pct + '%';
}

/* ═══════════ EVENTS ═══════════ */
let evCat = 'all';
function initEvents() {
  $('#eventCount').textContent = EVENTS.length;
  $('#coreEventCount').textContent = EVENTS.filter(isCore).length;
  $('#referenceEventCount').textContent = EVENTS.filter(e => !isCore(e)).length;

  const cats = [...new Set(EVENTS.map(e => e.category))].sort((a, b) => a.localeCompare(b, 'ar'));
  $('#categoryChips').innerHTML = `<button class="chip active" data-category="all">الكل <small>${EVENTS.length}</small></button>` +
    cats.map(c => `<button class="chip" data-category="${esc(c)}">${esc(c)} <small>${EVENTS.filter(e => e.category === c).length}</small></button>`).join('');

  $('#categoryChips').addEventListener('click', e => {
    const c = e.target.closest('[data-category]'); if (!c) return;
    evCat = c.dataset.category;
    $$('#categoryChips .chip').forEach(x => x.classList.toggle('active', x === c));
    renderEvents();
  });

  ['#eventSearch','#sourceFilter','#usageFilter','#priorityFilter'].forEach(s =>
    $(s).addEventListener('input', renderEvents));
  $('#resetFilters').addEventListener('click', () => {
    $('#eventSearch').value = ''; $('#sourceFilter').value = 'all';
    $('#usageFilter').value = 'all'; $('#priorityFilter').value = 'all';
    evCat = 'all'; $$('#categoryChips .chip').forEach((x, i) => x.classList.toggle('active', i === 0));
    renderEvents();
  });
  renderEvents();
}

function renderEvents() {
  const q = ($('#eventSearch').value || '').trim().toLowerCase();
  const src = $('#sourceFilter').value, use = $('#usageFilter').value, pri = $('#priorityFilter').value;
  const list = EVENTS.filter(e => {
    if (evCat !== 'all' && e.category !== evCat) return false;
    if (src !== 'all' && e.source !== src) return false;
    if (use !== 'all' && (use === 'core') !== isCore(e)) return false;
    if (pri !== 'all' && e.priority !== pri) return false;
    if (q) {
      const blob = [e.id, e.source, e.category, e.title, e.summary, e.meaning, e.priority, e.channel, ...e.fields.flat()].join(' ').toLowerCase();
      if (!blob.includes(q)) return false;
    }
    return true;
  });

  $('#resultsLabel').textContent = list.length === EVENTS.length ? 'كل الأحداث' : `${list.length} نتيجة`;
  $('#emptyState').hidden = list.length > 0;

  $('#eventGrid').innerHTML = list.map(e => `
    <button class="event-card" data-open-event="${e.id}" data-source="${e.source}" style="--ec-accent:${srcColor[e.source]||'var(--cyan-500)'}">
      <div class="ec-head">
        <span class="ec-id" style="background:${srcColor[e.source]||'var(--navy-700)'}">${e.source === 'Sysmon' ? 'S' + e.id : e.id}</span>
        <div><div class="ec-title">${esc(e.title)}</div></div>
      </div>
      <p>${esc(e.summary)}</p>
      <div class="ec-badges">${srcBadge(e.source)}${priBadge(e.priority)}${useBadge(e)}</div>
      <span class="open-hint">افتح التحليل التفصيلي ←</span>
    </button>`).join('');
}

/* ── Event modal ─────────────────────────────────────────── */
function openEvent(id, source) {
  const e = EVENTS.find(x => x.id === id && (!source || x.source === source));
  if (!e) return;
  const steps = window.buildEventSOCSteps ? window.buildEventSOCSteps(e) : [];

  $('#modalBody').innerHTML = `
    <div class="md-head">
      <span class="ec-id" style="background:${srcColor[e.source]||'var(--navy-700)'};font-size:22px">${e.source === 'Sysmon' ? 'Sysmon ' + e.id : e.id}</span>
      <div class="md-title">${esc(e.title)}</div>
    </div>
    <div class="ec-badges" style="margin:8px 0 4px">${srcBadge(e.source)}${priBadge(e.priority)}${useBadge(e)}<span class="priority-badge medium">${esc(e.category)}</span></div>
    <p class="md-meaning">${esc(e.meaning)}</p>

    <div class="md-section"><h4>أهم الحقول</h4>
      <div class="table-wrap"><table class="field-table"><thead><tr><th>الحقل</th><th>المعنى</th><th>سؤال التحقيق</th></tr></thead><tbody>
      ${e.fields.map(f => `<tr><td><code>${esc(f[0])}</code></td><td>${esc(f[1])}</td><td>${esc(f[2])}</td></tr>`).join('')}
      </tbody></table></div>
    </div>

    <div class="dual-note md-section">
      <div class="note good"><b>سياق طبيعي</b><p>${esc(e.benign)}</p></div>
      <div class="note warn"><b>مؤشرات تستحق التحقيق</b><p>${esc(e.suspicious)}</p></div>
    </div>

    <div class="md-section"><h4>خطوات التحقيق داخل SOC</h4>
      <ol class="soc-steps-list">${steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol>
    </div>

    <div class="md-section"><h4>مثال على الحقول (قيم اختبارية)</h4>
      <div class="example-grid">${Object.entries(e.example || {}).map(([k, v]) =>
        `<div class="example-item"><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>
    </div>

    ${(e.splunk || e.kql) ? `<div class="md-section"><h4>استعلامات SIEM جاهزة</h4>
      ${e.splunk ? `<div class="code-block"><div class="code-head"><b>Splunk SPL</b><button class="btn btn-ghost" data-copy="ev-splunk">نسخ</button></div><pre><code id="ev-splunk">${esc(e.splunk)}</code></pre></div>` : ''}
      ${e.kql ? `<div class="code-block"><div class="code-head"><b>Microsoft Sentinel KQL</b><button class="btn btn-ghost" data-copy="ev-kql">نسخ</button></div><pre><code id="ev-kql">${esc(e.kql)}</code></pre></div>` : ''}
    </div>` : ''}

    <div class="dual-note md-section">
      <div class="note info"><b>متطلب التسجيل</b><p>${esc(e.prereq || 'راجع Audit Policy المناسبة للحدث.')}</p></div>
      <div class="note warn" style="grid-column:1/-1"><b>ملاحظة MITRE ATT&CK</b><p>${esc(e.mitre || 'اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا.')}</p></div>
    </div>

    <div class="md-section"><h4>أحداث مرتبطة</h4>
      <div class="related-chips">${String(e.related || '').split(',').map(r =>
        `<code>${esc(r.trim())}</code>`).join('')}</div>
    </div>

    <div class="md-section"><h4>محاكاة واجهة السجل</h4>
      <img src="${shot(e)}" alt="محاكاة السجل ${e.id}" style="border-radius:12px;border:1px solid var(--border);background:#fff">
    </div>`;

  $('#eventModal').hidden = false;
  document.body.style.overflow = 'hidden';
}
document.addEventListener('click', ev => {
  const card = ev.target.closest('[data-open-event]');
  if (card) openEvent(card.dataset.openEvent, card.dataset.source);
});
function closeModal() { $('#eventModal').hidden = true; document.body.style.overflow = ''; }
$('#modalClose').addEventListener('click', closeModal);
$('#eventModal').addEventListener('click', ev => { if (ev.target.id === 'eventModal') closeModal(); });
document.addEventListener('keydown', ev => { if (ev.key === 'Escape') { closeModal(); closeSearch(); } });

/* ═══════════ LOGON TYPES ═══════════ */
function initLogonTypes() {
  const T = window.LOGON_TYPES || [];
  const riskCls = r => /مرتفع|عالي/.test(r) ? 'hi' : /منخفض/.test(r) ? 'lo' : '';
  $('#logonGrid').innerHTML = T.map(t => `
    <article class="logon-card reveal">
      <div class="logon-head">
        <div style="display:flex;align-items:center;gap:11px"><span class="logon-num">${t.id}</span>
        <div><h3>${esc(t.name)}</h3><span class="logon-ar">${esc(t.ar)}</span></div></div>
        <span class="risk-pill ${riskCls(t.risk)}">${esc(t.risk)}</span>
      </div>
      <p class="logon-desc">${esc(t.description)}</p>
      <div class="logon-where"><b>أين يظهر؟</b>${esc(t.where)}</div>
      <div class="dual-note">
        <div class="note good"><b>سياق طبيعي</b><p>${esc(t.normal)}</p></div>
        <div class="note warn"><b>مؤشرات تحقيق</b><p>${esc(t.suspicious)}</p></div>
      </div>
      <details><summary>الحقول · الربط · خطوات SOC</summary>
        <div class="logon-detail-body">
          <div><b>الحقول</b><ul>${t.fields.map(f => `<li><code>${esc(f)}</code></li>`).join('')}</ul></div>
          <div><b>أحداث مرتبطة</b><ul>${t.correlate.map(c => `<li>${esc(c)}</li>`).join('')}</ul></div>
          <div><b>ما الذي يفعله محلل SOC؟</b><ol>${t.soc.map(s => `<li>${esc(s)}</li>`).join('')}</ol></div>
          <div class="note warn"><b>تنبيه تحليلي</b><p>${esc(t.caution)}</p></div>
        </div>
      </details>
    </article>`).join('');
}

/* ═══════════ CUSTOM VIEWS ═══════════ */
function initCustomViews() {
  const P = window.CV_PRESETS || [];
  $('#cvPresets').innerHTML = P.map((p, i) => `
    <article class="preset-card ${i === 0 ? 'selected' : ''}" data-preset="${p.id}">
      <span class="pc-tag">${esc(p.tag)}</span>
      <h3>${esc(p.title)}</h3>
      <span class="pc-ids">${esc(p.ids)}</span>
      <p>${esc(p.why)}</p>
      <div style="margin-top:12px;display:grid;gap:8px">
        <button class="btn btn-ghost" data-view-xml="${p.id}" style="justify-content:center">عرض XML</button>
      </div>
      <div class="code-block" data-preset-detail="${p.id}" ${i === 0 ? '' : 'hidden'}>
        <div class="code-head"><b>XML Query</b><button class="btn btn-ghost" data-copy-xml="${p.id}">نسخ</button></div>
        <pre><code>${esc(p.xml)}</code></pre>
        <div class="code-head" style="border-top:1px solid rgba(255,255,255,.08)"><b>PowerShell</b><button class="btn btn-ghost" data-copy-ps="${p.id}">نسخ</button></div>
        <pre><code>${esc(p.ps)}</code></pre>
      </div>
      <div class="note warn" style="margin-top:10px"><b>تنبيه</b><p>${esc(p.caution)}</p></div>
    </article>`).join('');

  $('#cvPresets').addEventListener('click', ev => {
    const btn = ev.target.closest('[data-view-xml]');
    if (!btn) return;
    const id = btn.dataset.viewXml;
    const card = btn.closest('.preset-card');
    const detail = card.querySelector('[data-preset-detail]');
    const show = detail.hidden;
    $$('#cvPresets [data-preset-detail]').forEach(d => d.hidden = true);
    $$('#cvPresets .preset-card').forEach(c => c.classList.remove('selected'));
    detail.hidden = !show;
    card.classList.toggle('selected', show);
  });
  $('#cvPresets').addEventListener('click', ev => {
    const cx = ev.target.closest('[data-copy-xml]');
    const cp = ev.target.closest('[data-copy-ps]');
    if (cx) { const p = P.find(x => x.id === cx.dataset.copyXml); if (p) copyText(p.xml, 'تم نسخ XML ✓'); }
    if (cp) { const p = P.find(x => x.id === cp.dataset.copyPs); if (p) copyText(p.ps, 'تم نسخ PowerShell ✓'); }
  });

  // logonType XPath sample
  $('#logonTypeXml').textContent = `<QueryList>\n  <Query Id="0" Path="Security">\n    <Select Path="Security">\n      *[System[EventID=4624] and EventData[Data[@Name='LogonType']='10']]\n    </Select>\n  </Query>\n</QueryList>`;

  // builder
  const runBuilder = () => {
    const log = $('#cvBuilderLog').value;
    const ids = $('#cvBuilderIds').value.split(',').map(x => x.trim()).filter(x => /^\d+$/.test(x));
    const msg = $('#cvBuilderMessage');
    if (!ids.length) {
      $('#cvBuilderXml').textContent = 'أدخل أرقام Event IDs مفصولة بفواصل، مثل: 4624,4625,4672';
      $('#cvBuilderPs').textContent = 'سيظهر أمر PowerShell بعد تصحيح قائمة Event IDs.';
      msg.textContent = 'صيغة غير صحيحة. استخدم أرقامًا فقط مفصولة بفواصل.';
      msg.classList.add('is-error');
      return;
    }
    const uniq = [...new Set(ids.map(Number))].sort((a, b) => a - b);
    const sel = `*[System[(${uniq.map(x => 'EventID=' + x).join(' or ')})]]`;
    $('#cvBuilderXml').textContent = `<QueryList>\n  <Query Id="0" Path="${log}">\n    <Select Path="${log}">${sel}</Select>\n  </Query>\n</QueryList>`;
    $('#cvBuilderPs').textContent = `Get-WinEvent -FilterHashtable @{\n  LogName = '${log}'\n  Id = ${uniq.join(',')}\n  StartTime = (Get-Date).AddHours(-24)\n} | Select-Object TimeCreated, Id, MachineName, Message | Format-List`;
    msg.textContent = `تم إنشاء الاستعلام لـ ${uniq.length} Event ID داخل القناة ${log}. تأكد أن الأحداث تخص هذه القناة.`;
    msg.classList.remove('is-error');
  };
  $('#cvBuilderRun').addEventListener('click', runBuilder);
  runBuilder();
}

/* ═══════════ SOC WORKFLOW ═══════════ */
function initWorkflow() {
  const W = window.SOC_WORKFLOW || [];
  $('#workflowStages').innerHTML = W.map((s, i) => `
    <article class="wf-stage ${i === 0 ? 'open' : ''} reveal">
      <div class="wf-head" data-wf="${s.n}">
        <span class="wf-num">${s.n}</span>
        <div class="wf-title"><h3>${esc(s.title)}</h3><small>${esc(s.en)}</small></div>
        <span class="wf-chevron">▼</span>
      </div>
      <div class="wf-body"><div class="wf-body-inner">
        <div>
          <h4>الهدف من المرحلة</h4>
          <p style="color:var(--text-2);font-size:13.5px;margin-bottom:12px">${esc(s.purpose)}</p>
          <h4>مهام المرحلة</h4>
          <ul class="wf-tasks">${s.tasks.map(t => `<li>${esc(t)}</li>`).join('')}</ul>
        </div>
        <div>
          <h4>أسئلة تحقق</h4>
          <ul class="wf-questions">${s.questions.map(q => `<li>${esc(q)}</li>`).join('')}</ul>
          <div class="wf-evidence"><b>الأدلة المطلوبة</b>${esc(s.evidence)}</div>
          <div class="wf-exit"><b>معيار الخروج من المرحلة</b>${esc(s.exit)}</div>
        </div>
      </div></div>
    </article>`).join('');

  $('#workflowStages').addEventListener('click', ev => {
    const h = ev.target.closest('.wf-head');
    if (h) h.closest('.wf-stage').classList.toggle('open');
  });

  const SEV = window.SOC_SEVERITY_GUIDE || [];
  const sevCls = s => /حرج/.test(s) ? 'sev-crit' : /عالٍ/.test(s) ? 'sev-high' : /متوسط/.test(s) ? 'sev-med' : 'sev-low';
  $('#severityTable').innerHTML = SEV.map(r =>
    `<tr><td class="${sevCls(r[0])}">${esc(r[0])}</td><td>${esc(r[1])}</td><td>${esc(r[2])}</td></tr>`).join('');

  $('#copyHandover').addEventListener('click', () =>
    copyText($('#handoverTemplate').textContent, 'تم نسخ نموذج التسليم ✓'));
}

/* ═══════════ TOOLKIT ═══════════ */
let tkLevel = 'all';
function initToolkit() {
  const items = window.TOOLKIT || [];
  const labels = { memorize:'احفظ الأساسيات', understand:'افهم واستخدم', reference:'متقدم / مرجعي' };

  function render() {
    const q = ($('#toolkitSearch').value || '').trim().toLowerCase();
    const rows = items.filter(x =>
      (tkLevel === 'all' || x.level === tkLevel) &&
      (!q || [x.title, x.summary, x.command, x.when, x.interpret, x.tags.join(' ')].join(' ').toLowerCase().includes(q)));
    $('#toolkitGrid').innerHTML = rows.map(x => `
      <article class="tool-card ${x.level}">
        <div class="tool-head"><span class="tool-group">${esc(x.group.toUpperCase())}</span>
        <span class="tool-level ${x.level}">${labels[x.level]}${x.level === 'reference' ? ' · L2' : ' · L1'}</span></div>
        <h3>${esc(x.title)}</h3>
        <p>${esc(x.summary)}</p>
        <div class="code-block"><div class="code-head"><b>Command</b>${x.id === 'w-cl'
          ? '<span class="tool-copy-disabled">نسخ معطل — أمر تدميري</span>'
          : `<button class="btn btn-ghost" data-copy-cmd="${x.id}">نسخ</button>`}</div>
        <pre><code>${esc(x.command)}</code></pre></div>
        <div class="tool-meta">
          <div><b>متى تستخدمه؟</b><p>${esc(x.when)}</p></div>
          <div><b>كيف تفسر النتيجة؟</b><p>${esc(x.interpret)}</p></div>
          <div class="tool-caution"><b>تنبيه</b>${esc(x.caution)}</div>
        </div>
      </article>`).join('') || '<div class="empty-state"><span>⌕</span><strong>لا توجد أوامر مطابقة</strong><p>جرّب كلمة أخرى أو غيّر المستوى.</p></div>';
  }

  $('#toolkitSearch').addEventListener('input', render);
  $$('[data-toolkit-level]').forEach(b => b.addEventListener('click', () => {
    tkLevel = b.dataset.toolkitLevel;
    $$('[data-toolkit-level]').forEach(x => x.classList.toggle('active', x === b));
    render();
  }));
  $('#toolkitGrid').addEventListener('click', ev => {
    const c = ev.target.closest('[data-copy-cmd]');
    if (c) { const x = items.find(i => i.id === c.dataset.copyCmd); if (x) copyText(x.command, 'تم نسخ الأمر ✓'); }
  });
  render();

  // checklist
  const saved = store.get('toolkitChecks', {});
  $$('#toolkitChecklist [data-check]').forEach(cb => cb.checked = !!saved[cb.dataset.check]);
  const updateTk = () => {
    const cbs = $$('#toolkitChecklist [data-check]');
    const c = cbs.filter(x => x.checked).length;
    $('#toolkitProgressText').textContent = `${c} / ${cbs.length}`;
    $('#toolkitProgressBar').style.width = (c / cbs.length * 100) + '%';
  };
  $('#toolkitChecklist').addEventListener('change', ev => {
    const cb = ev.target.closest('[data-check]'); if (!cb) return;
    const s = store.get('toolkitChecks', {});
    s[cb.dataset.check] = cb.checked; store.set('toolkitChecks', s);
    updateTk();
  });
  updateTk();
}

/* ═══════════ LABS ═══════════ */
function initLabs() {
  const L = window.LABS || [];
  const saved = store.get('labsDone', {});
  const diffCls = { 'أساسي جدًا':'critical', 'أساسي':'high', 'مهم':'medium', 'متقدم':'low' };

  const render = () => {
    $('#labsGrid').innerHTML = L.map(lab => {
      const [num, title, diff, desc, cmd, ids, note] = lab;
      const done = !!saved[num];
      return `<article class="lab-card ${done ? 'done' : ''}">
        <div class="lab-head"><span class="lab-num">${num}</span><h3>${esc(title)}</h3><span class="lab-diff ${diffCls[diff]||'medium'}">${esc(diff)}</span></div>
        <p>${esc(desc)}</p>
        <pre class="lab-cmd">${esc(cmd)}</pre>
        <span class="lab-ids">Events: ${esc(ids)}</span>
        <div class="lab-note"><b>⚠ ملاحظة:</b> ${esc(note)}</div>
        <label class="lab-done-btn"><input type="checkbox" data-lab="${num}" ${done ? 'checked' : ''}> ${done ? '✔ مكتمل' : 'أكملت هذا المختبر'}</label>
      </article>`;
    }).join('');
    const c = Object.values(saved).filter(Boolean).length;
    $('#labsDonut').style.setProperty('--pct', Math.round(c / L.length * 100));
    $('#labsDonut').querySelector('b').textContent = `${c}/${L.length}`;
    $('#heroProgress').textContent = overallProgress() + '%';
  };

  $('#labsGrid').addEventListener('change', ev => {
    const cb = ev.target.closest('[data-lab]'); if (!cb) return;
    saved[cb.dataset.lab] = cb.checked;
    store.set('labsDone', saved);
    if (cb.checked) toast('مختبر ' + cb.dataset.lab + ' اكتمل ✓');
    render();
  });
  render();
}

/* ═══════════ SCENARIOS ═══════════ */
function initScenarios() {
  const S = window.SCENARIOS || [];
  $('#scenarioGrid').innerHTML = S.map(sc => {
    const [id, title, cat, chain, hypothesis, investigate, verdict] = sc;
    return `<article class="scn-card reveal">
      <div class="scn-head"><span class="scn-id">${esc(id)}</span><h3>${esc(title)}</h3><span class="scn-cat">${esc(cat)}</span></div>
      <div class="scn-chain">${chain.split('→').map((c, i, arr) => `<code>${esc(c.trim())}</code>${i < arr.length - 1 ? '<i>→</i>' : ''}`).join('')}</div>
      <p class="scn-q">${esc(hypothesis)}</p>
      <div class="scn-grid">
        <div class="scn-block"><b>كيف تحقق؟</b><p>${esc(investigate)}</p></div>
        <div class="scn-block verdict"><b>الخلاصة التحليلية</b><p>${esc(verdict)}</p></div>
      </div>
    </article>`;
  }).join('');
}

/* ═══════════ GALLERY ═══════════ */
function initGallery() {
  const render = () => {
    const q = ($('#gallerySearch').value || '').trim().toLowerCase();
    const src = $('#gallerySource').value, use = $('#galleryUsage').value;
    const list = EVENTS.filter(e =>
      (src === 'all' || e.source === src) &&
      (use === 'all' || (use === 'core') === isCore(e)) &&
      (!q || (e.id + ' ' + e.title + ' ' + e.source).toLowerCase().includes(q)));
    $('#galleryEmpty').hidden = list.length > 0;
    $('#galleryGrid').innerHTML = list.map(e => `
      <button class="gal-card" data-open-event="${e.id}" data-source="${e.source}">
        <img src="${shot(e)}" alt="محاكاة ${esc(e.title)}" loading="lazy">
        <div class="gal-info"><b>${e.source === 'Sysmon' ? 'Sysmon ' + e.id : e.id}</b><span class="gal-band ${isCore(e) ? 'core' : 'reference'}">${isCore(e) ? '★ L1' : 'مرجع'}</span></div>
      </button>`).join('');
  };
  ['#gallerySearch','#gallerySource','#galleryUsage'].forEach(s => $(s).addEventListener('input', render));
  render();
}

/* ═══════════ QUIZ ═══════════ */
function initQuiz() {
  const Q = window.QUIZ || [];
  const answers = store.get('quizAnswers', {});
  const letters = ['أ', 'ب', 'ج', 'د'];

  $('#quizGrid').innerHTML = Q.map((q, qi) => {
    const [text, opts, correct, explain] = q;
    const answered = answers[qi] !== undefined;
    return `<article class="quiz-card ${answered ? 'answered' : ''}" data-quiz="${qi}">
      <div class="quiz-q"><span>س${qi + 1}</span>${esc(text)}</div>
      <div class="quiz-opts">${opts.map((o, oi) => {
        let cls = '';
        if (answered) {
          if (oi === correct) cls = 'correct';
          else if (oi === answers[qi]) cls = 'wrong';
        }
        return `<button class="quiz-opt ${cls}" data-q="${qi}" data-o="${oi}" ${answered ? 'disabled' : ''}>
          <span class="opt-mark">✓</span>${esc(o)}</button>`;
      }).join('')}</div>
      <div class="quiz-explain"><b>التفسير:</b> ${esc(explain)}</div>
    </article>`;
  }).join('');

  $('#quizGrid').addEventListener('click', ev => {
    const b = ev.target.closest('[data-q]'); if (!b) return;
    const qi = +b.dataset.q, oi = +b.dataset.o;
    answers[qi] = oi;
    store.set('quizAnswers', answers);
    const card = b.closest('.quiz-card');
    card.classList.add('answered');
    card.querySelectorAll('.quiz-opt').forEach((o, idx) => {
      o.disabled = true;
      if (idx === Q[qi][2]) o.classList.add('correct');
      else if (idx === oi) o.classList.add('wrong');
    });
    updateQuizScore();
  });

  function updateQuizScore() {
    const answered = Object.keys(answers).length;
    const correct = Object.entries(answers).filter(([qi, oi]) => Q[qi][2] === oi).length;
    $('#quizDonut').style.setProperty('--pct', Math.round(answered / Q.length * 100));
    $('#quizDonut').querySelector('b').textContent = `${answered}/${Q.length}`;
    const score = $('#quizScore');
    if (answered > 0) {
      score.classList.remove('card-hidden');
      score.innerHTML = `<div><b>${correct} / ${answered}</b> إجابة صحيحة من ${answered} سؤالًا مجابًا</div>
        <div style="display:flex;gap:10px">
          <button class="btn btn-ghost-light" id="quizReset">إعادة الاختبار</button></div>`;
      $('#quizReset').addEventListener('click', () => {
        store.set('quizAnswers', {});
        initQuiz();
        $('#quizScore').classList.add('card-hidden');
      });
    }
  }
  updateQuizScore();
}

/* ═══════════ GLOSSARY ═══════════ */
function initGlossary() {
  const G = window.GLOSSARY || [];
  $('#glossaryGrid').innerHTML = G.map(([en, ar, def]) => `
    <article class="glos-card reveal">
      <span class="glos-en">${esc(en)}</span>
      <span class="glos-ar">${esc(ar)}</span>
      <p>${esc(def)}</p>
    </article>`).join('');
}

/* ═══════════ GLOBAL SEARCH ═══════════ */
const PAGE_KEYS = Object.entries(pageNames);
function searchAll(q) {
  q = q.trim().toLowerCase();
  if (q.length < 2) return [];
  const out = [];
  EVENTS.forEach(e => {
    if ((e.id + ' ' + e.title + ' ' + e.summary + ' ' + e.category).toLowerCase().includes(q))
      out.push({ type: 'event', id: e.id, source: e.source, title: e.title, sub: e.summary });
  });
  (window.GLOSSARY || []).forEach(([en, ar, def]) => {
    if ((en + ' ' + ar + ' ' + def).toLowerCase().includes(q))
      out.push({ type: 'glossary', title: en, sub: ar });
  });
  (window.TOOLKIT || []).forEach(t => {
    if ((t.title + ' ' + t.summary + ' ' + t.command + ' ' + t.group).toLowerCase().includes(q))
      out.push({ type: 'toolkit', title: t.title, sub: t.group.toUpperCase() + ' · ' + t.summary });
  });
  (window.SCENARIOS || []).forEach(s => {
    if (s.join(' ').toLowerCase().includes(q))
      out.push({ type: 'page', page: 'scenarios', title: s[0] + ' — ' + s[1], sub: 'سيناريو تحقيق · ' + s[2] });
  });
  (window.LOGON_TYPES || []).forEach(t => {
    if ((t.id + ' ' + t.name + ' ' + t.ar).toLowerCase().includes(q))
      out.push({ type: 'page', page: 'logontypes', title: 'Logon Type ' + t.id + ' — ' + t.name, sub: t.ar });
  });
  PAGE_KEYS.forEach(([pg, name]) => {
    if (name.includes(q) || pg.includes(q)) out.push({ type: 'page', page: pg, title: name, sub: 'انتقل إلى القسم' });
  });
  return out.slice(0, 14);
}
function openSearch() { $('#searchOverlay').hidden = false; $('#globalSearchInput').focus(); document.body.style.overflow = 'hidden'; }
function closeSearch() { $('#searchOverlay').hidden = true; document.body.style.overflow = ''; }
$('#openSearch').addEventListener('click', openSearch);
$('#searchOverlay').addEventListener('click', ev => { if (ev.target.id === 'searchOverlay') closeSearch(); });
$('#globalSearchInput').addEventListener('input', ev => {
  const res = searchAll(ev.target.value);
  $('#globalSearchResults').innerHTML = res.length ? res.map(r => {
    if (r.type === 'event')
      return `<button class="sr-item" data-open-event="${r.id}" data-source="${r.source}">
        <span class="sr-id" style="background:${srcColor[r.source] || 'var(--navy-700)'}">${r.source === 'Sysmon' ? 'S' + r.id : r.id}</span>
        <div><div class="sr-title">${esc(r.title)}</div><div class="sr-sub">${esc(r.sub)}</div></div></button>`;
    if (r.type === 'glossary')
      return `<button class="sr-item" data-sr-page="glossary"><span class="sr-id" style="background:var(--l2)">مصطلح</span>
        <div><div class="sr-title" dir="ltr">${esc(r.title)}</div><div class="sr-sub">${esc(r.sub)}</div></div></button>`;
    if (r.type === 'toolkit')
      return `<button class="sr-item" data-sr-page="soctoolkit"><span class="sr-id" style="background:var(--bridge)">أمر</span>
        <div><div class="sr-title">${esc(r.title)}</div><div class="sr-sub">${esc(r.sub)}</div></div></button>`;
    return `<button class="sr-item" data-sr-page="${r.page}"><span class="sr-id" style="background:var(--bridge)">قسم</span>
      <div><div class="sr-title">${esc(r.title)}</div><div class="sr-sub">${esc(r.sub)}</div></div></button>`;
  }).join('') : (ev.target.value.trim().length < 2 ? '' : '<div class="sr-empty">لا نتائج — جرّب رقم حدث أو مصطلحًا</div>');
});
$('#globalSearchResults').addEventListener('click', ev => {
  const pg = ev.target.closest('[data-sr-page]');
  if (pg) { closeSearch(); go(pg.dataset.srPage); return; }
  const evCard = ev.target.closest('[data-open-event]');
  if (evCard) { closeSearch(); openEvent(evCard.dataset.openEvent, evCard.dataset.source); }
});
document.addEventListener('keydown', ev => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') { ev.preventDefault(); openSearch(); }
});

/* ── Copy delegation ─────────────────────────────────────── */
document.addEventListener('click', ev => {
  const c = ev.target.closest('[data-copy]');
  if (c) { const el = document.getElementById(c.dataset.copy); if (el) copyText(el.textContent, 'تم النسخ ✓'); }
});

/* ── Overall progress ───────────────────────────────────── */
function overallProgress() {
  const rm = Object.values(store.get('roadmapDone', {})).filter(Boolean).length / ((window.ROADMAP || []).length || 1);
  const lb = Object.values(store.get('labsDone', {})).filter(Boolean).length / ((window.LABS || []).length || 1);
  const tk = Object.values(store.get('toolkitChecks', {})).filter(Boolean).length / 7;
  const qz = Object.keys(store.get('quizAnswers', {})).length / ((window.QUIZ || []).length || 1);
  return Math.round((rm + lb + tk + qz) / 4 * 100);
}

/* ── Init all ────────────────────────────────────────────── */
function boot() {
  initHome();
  initRoadmap();
  initEvents();
  initLogonTypes();
  initCustomViews();
  initWorkflow();
  initToolkit();
  initLabs();
  initScenarios();
  initGallery();
  initQuiz();
  initGlossary();
  observeReveals();
  animateCounters();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();

// re-run counters when switching to home
const _go = go;
go = function(p) { _go(p); if (p === 'home') { animateCounters(); $('#heroProgress').textContent = overallProgress() + '%'; } };

})();
