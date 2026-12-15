/* bridge.js — يحوّل ملفات JSON المستخرجة إلى متغيرات عامة */
window.LOGON_TYPES = /*@__PURE__*/ JSON.parse(document.getElementById('json-logon-types').textContent);
window.SOC_WORKFLOW = JSON.parse(document.getElementById('json-soc-workflow').textContent);
window.SOC_SEVERITY_GUIDE = JSON.parse(document.getElementById('json-severity').textContent);
window.TOOLKIT = JSON.parse(document.getElementById('json-toolkit').textContent);
window.CV_PRESETS = JSON.parse(document.getElementById('json-custom-views').textContent);
