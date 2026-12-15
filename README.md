# SOC Academy — أكاديمية تحليل سجلات Windows

> منهج تدريبي عربي احترافي متسلسل لبناء مهارات محلل مركز العمليات الأمنية (SOC) — من الصفر إلى **SOC L1** ثم تأسيس **L2**، بتصميم مستوحى من منصات التعلم المؤسسية مثل Cisco Networking Academy وMicrosoft Learn.

![SOC Academy](assets/og-cover.svg)

## 🎯 ما هذا المشروع؟

أكاديمية تفاعلية كاملة لتعلم تحليل سجلات Windows وSysmon وMicrosoft Defender بعقلية المحقق: **لا تحفظ رقم الحدث فقط — اربط السياق والحقول والتوقيت والأحداث المجاورة.**

- **98 حدثًا موثقًا** (Windows Security · Sysmon · PowerShell · Defender · System) مع الحقول والسياق الطبيعي/المشبوه واستعلامات Splunk SPL وSentinel KQL
- **مسار أكاديمي من 10 مراحل** مرتبة بترتيب منطقي، موسومة بمستواها: `L1 Core` (نواة المحلل الأول) / `L1→L2` (جسر) / `L2` (تأسيس المستوى الثاني)
- **12 نوع تسجيل دخول** (Logon Types) موثقة بالتفصيل
- **11 مختبرًا عمليًا** مع أوامر جاهزة وتنبيهات سلامة
- **8 مراحل إجراءات SOC** تشغيلية (من استلام التنبيه إلى الإغلاق)
- **مكتبة أوامر** (wevtutil · Get-WinEvent · SIEM) بثلاثة مستويات إتقان — والنسخ معطّل للأوامر التدميرية
- **8 قوالب Custom View** جاهزة بـ XML وPowerShell + مولّد استعلامات تفاعلي
- **سيناريوهات تحقيق** قائمة على حالات واقعية + **اختبار تفاعلي** (18 سؤالًا بتفسيرات) + **قاموس 25 مصطلحًا**
- **معرض 98 محاكاة** لواجهة Event Viewer بقيم اختبارية

## ✨ المزايا التقنية

- **بدون أي build أو dependencies** — HTML/CSS/JS نقي يشتغل فورًا على GitHub Pages أو Vercel
- خط **Cairo** للعربية و**JetBrains Mono** للأكواد — وضوح قراءة عالٍ
- **وضع ليلي/نهاري** محفوظ على جهاز المستخدم
- **بحث شامل** (Ctrl+K) عبر الأحداث والمصطلحات والأوامر والسيناريوهات
- **تتبع تقدم شخصي** محفوظ محليًا (مراحل المسار · المختبرات · قائمة المهارات · الاختبار)
- **RTL كامل** ومتجاوب من 375px حتى الشاشات الكبيرة
- أنيميشن scroll-reveal وعدادات وخط زمني تفاعلي — مع دعم `prefers-reduced-motion`

## 🚀 التشغيل محليًا

```bash
# أي خادم ملفات ثابت يكفي:
python3 -m http.server 8080
# ثم افتح http://localhost:8080
```

لا حاجة لتثبيت أي شيء. الفتح المباشر لـ `index.html` يعمل أيضًا.

## 📦 النشر على Vercel

1. ارفع المشروع إلى مستودع GitHub
2. من Vercel: **Add New Project → Import** المستودع
3. Framework Preset: **Other** — لا يحتاج أي إعدادات بناء
4. Deploy ✅

أو عبر CLI:
```bash
npx vercel --prod
```

## 📁 هيكل المشروع

```
├── index.html              # الصفحة الرئيسية (مبنية — جاهزة للنشر)
├── index.template.html     # القالب المصدر (placeholders للبيانات)
├── css/main.css            # نظام التصميم الكامل
├── js/
│   ├── app.js              # منطق التطبيق (راوتر، فلاتر، بحث، تقدم)
│   ├── bridge.js           # رابط JSON → متغيرات
│   ├── data.js             # موسوعة الأحداث (98 حدثًا)
│   ├── roadmap.js          # المسار الأكاديمي (10 مراحل)
│   ├── labs.js             # المختبرات (11)
│   ├── glossary.js         # القاموس (25 مصطلحًا)
│   ├── quiz.js             # الاختبار (18 سؤالًا)
│   ├── scenarios.js        # سيناريوهات التحقيق (5)
│   ├── learning.js         # مولّد خطوات SOC لكل حدث
│   ├── logon-types.json    # أنواع الدخول (12)
│   ├── soc-workflow.json   # مراحل SOC (8)
│   ├── severity.json       # دليل الشدة والتصعيد
│   ├── toolkit.json        # مكتبة الأوامر (16)
│   └── custom-views.json   # قوالب Custom Views (8)
└── assets/screenshots/     # 98 محاكاة Event Viewer (SVG)
```

### إعادة البناء بعد تعديل البيانات

عدّل ملفات JSON في `js/` أو القالب `index.template.html` ثم:

```bash
node scripts/build.js   # يدمج JSON في index.html النهائي
```

## 🗺️ خريطة المسار

| # | المرحلة | المستوى | المدة |
|---|---------|---------|-------|
| 01 | أساسيات Windows Event Logging | Foundations | 3–4 ساعات |
| 02 | Authentication & Account Investigation | **L1 Core** | 5–7 ساعات |
| 03 | Process Creation & Execution | **L1 Core** | 4–6 ساعات |
| 04 | PowerShell & Script Telemetry | **L1 Core** | 3–5 ساعات |
| 05 | Sysmon Deep Visibility | L1 → L2 | 5–7 ساعات |
| 06 | Persistence & Defense Evasion | L2 Foundation | 4–6 ساعات |
| 07 | Microsoft Defender & Endpoint Response | L1 → L2 | 3–5 ساعات |
| 08 | SIEM Detection & Incident Investigation | L1 / L2 | 5–7 ساعات |
| 09 | Advanced Filtering & Event View Engineering | اختياري | 2–3 ساعات |
| 10 | SOC Command Fluency, Playbooks & Runbooks | اختياري | 3–4 ساعات |

## ⚠️ إخلاء مسؤولية

هذا محتوى **تدريبي تعليمي** — ليس ضمانًا وظيفيًا ولا بديلًا عن التدريب المؤسسي أو سياسات الشركة التي ستعمل بها. المحاكيات في المعرض قيم اختبارية وليست لقطات أنظمة حقيقية. **طبّق كل مختبر داخل جهاز افتراضي تملكه فقط**، ولا تجرب تعطيل الحماية أو مسح السجلات على أي بيئة إنتاجية.

## 📄 الترخيص

محتوى تعليمي — استخدمه وشاركه بحرية للتعلم. المحاكات والأمثلة قيم اختبارية من إعداد المشروع.
