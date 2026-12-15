(() => {
  const esc = v => String(v ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

  window.buildEventSOCSteps = function(e) {
    const cat = `${e.category||''} ${e.source||''} ${e.title||''}`.toLowerCase();
    let specific = [];
    if (/مصادقة|دخول|logon|kerberos|ntlm|حساب مقفل/.test(cat)) {
      specific = [
        'حدد الحساب المستهدف والجهاز الذي سجّل الحدث؛ في 4624/4625 يكون الحدث على الجهاز الذي استقبل محاولة الدخول.',
        'حلّل Logon Type وSource IP وWorkstationName وAuthenticationPackageName وStatus/SubStatus إن وجدت.',
        'ابحث عن 4625 و4771 و4776 قبل/بعد الحدث، ثم عن 4624 ناجح لاحقًا، مع تجميع حسب الحساب والمصدر والنافذة الزمنية.',
        'اربط Logon ID مع 4672 وأحداث 4688/Sysmon 1، وافحص جلسات RDP أو سجلات VPN/Gateway عند الحاجة.',
        'قارن الجهاز والمصدر والتوقيت ونوع الحساب مع Baseline وسياسة الوصول، ثم حدّد إن كان هناك دليل على وصول ناجح أو مجرد محاولة.',
        'صعّد أو اطلب احتواء الحساب/الجهاز وفق Runbook المؤسسة إذا ثبت الوصول غير المصرح؛ احتفظ بالـ XML والـ Timeline.'
      ];
    } else if (/حساب|مجموعة|account|group|directory/.test(cat)) {
      specific = [
        'افصل بين Subject الذي نفّذ التغيير وTarget/Member الذي وقع عليه التغيير.',
        'حدد نوع التغيير بدقة: إنشاء، تفعيل، تعطيل، حذف، تغيير كلمة مرور أو عضوية مجموعة.',
        'راجع عضوية المجموعة قبل/بعد التغيير، خصوصًا Administrators وDomain Admins وEnterprise Admins وBackup Operators.',
        'تحقق من تذكرة التغيير وموافقة مالك الحساب وامتيازات المنفذ، واربط الحدث بجلسة 4624 و4672.',
        'ابحث عن استخدام الحساب بعد التعديل، وأحداث 5136/4688 وما يرتبط بها على الـ Domain Controller أو الجهاز.',
        'عند تغيير غير مصرح، صعّد لفريق Identity/AD وL2، ولا تحذف الحساب أو تعكس التغيير دون اعتماد.'
      ];
    } else if (/process|عملية|execution|تشغيل/.test(cat)) {
      specific = [
        'حدد Image وCommandLine وParent Process وUser وPID/ProcessGuid، وتحقق من المسار والتوقيع والـ Hash.',
        'افحص شجرة العمليات كاملة، ولا تعتمد على PID وحده إذا توفر ProcessGuid بسبب احتمال إعادة استخدام PID.',
        'قارن الأمر بسياق العمل، والبرنامج الأب، وهوية المستخدم، وتوقيت التنفيذ.',
        'اربط التنفيذ مع DNS/Network وFile Create وRegistry وPowerShell/Defender في نفس النافذة الزمنية.',
        'تحقق من السمعة والتوقيع ومصدر الملف، واجمع أدلة EDR قبل أي حذف أو عزل.',
        'صعّد التنفيذ غير المصرح أو المؤثر، ووثّق الـ CommandLine والـ Parent/Child وعلاقات الأحداث.'
      ];
    } else if (/powershell|script|سكريبت/.test(cat)) {
      specific = [
        'حدد ScriptBlockId وMessageNumber/MessageTotal وHostApplication وUser ووقت التنفيذ.',
        'أعد تجميع أجزاء 4104 عند تقسيم السكريبت، ولا تحلل مقطعًا واحدًا خارج سياقه.',
        'اربط 4104 مع 4688 أو Sysmon 1 لمعرفة العملية الأب وسطر التشغيل والجلسة.',
        'فسّر الأوامر والوسائط والوجهات؛ الكلمات المفتاحية وحدها ليست دليلًا على نشاط ضار.',
        'ابحث عن ملفات ناتجة واتصالات DNS/Network وتغييرات Registry أو Scheduled Tasks.',
        'احفظ Script Block الخام مع إخفاء الأسرار عند مشاركة التقرير، ثم صعّد إذا ثبت سلوك غير مصرح.'
      ];
    } else if (/sysmon|network|شبكة|dns|اتصال/.test(cat)) {
      specific = [
        'حدد العملية المرتبطة بالحدث والـ ProcessGuid، ثم افحص المستخدم والملف ومسار التنفيذ.',
        'في Network/DNS افحص Source/Destination IP وPort وProtocol وQueryName ونتيجة الحل.',
        'اربط الاتصال بـ Sysmon 1 و22 و3، ثم افحص الملف/Registry والاتصالات المتكررة في Timeline.',
        'تحقق من DNS resolver وProxy وNAT وVPN حتى لا تنسب المصدر إلى جهاز غير صحيح.',
        'قارن الوجهة مع Threat Intelligence وبيانات المؤسسة، مع تجنب اعتبار IP أو Domain وحده دليل اختراق.',
        'صعّد الاتصالات عالية الثقة أو المتكررة غير المصرح بها، واطلب قرار حجب/عزل وفق الصلاحيات.'
      ];
    } else if (/defender|malware|threat|antivirus|حماية/.test(cat)) {
      specific = [
        'حدد اسم التهديد وSeverity ومسار الملف والـ Hash ومصدر الكشف والحساب/الجهاز.',
        'افصل بين حدث الكشف 1116 وحدث الإجراء 1117 وحالات الفشل 1118؛ تحقق من Action وStatus.',
        'راجع Protection History وEDR telemetry والعمليات التي أنشأت الملف أو شغّلته.',
        'افحص ما إذا كان الملف قد عُزل فعلًا وهل توجد نسخ أو عمليات أخرى على أجهزة إضافية.',
        'لا تستعد ملفًا أو تضف استثناءً بناءً على False Positive غير مؤكد؛ استعن بفريق Endpoint Security.',
        'صعّد عند فشل المعالجة أو استمرار النشاط أو وجود انتشار؛ احتفظ بالـ Hash وDetection details.'
      ];
    } else if (/service|scheduled|task|استمرارية|خدمة|مهمة/.test(cat)) {
      specific = [
        'حدد اسم الخدمة/المهمة والفاعل والحساب المستخدم ومسار الملف أو Action ووقت الإنشاء/التعديل.',
        'افحص Service ImagePath أو Scheduled Task XML: Trigger وAction وPrincipal وRunLevel.',
        'اربط 4697/7045 أو 4698–4702 مع 4688/Sysmon 1 وملفات Sysmon 11 وRegistry 12–14.',
        'تحقق من توقيع الملف وHash ومالك التغيير وصلاحيات المجلد وإمكانية الكتابة عليه.',
        'قارن مع قائمة الخدمات والمهام المعتمدة وتذاكر التغيير ووقت التثبيت.',
        'إذا ثبتت Persistence غير مصرح بها، صعّد لـ L2/IR؛ لا تحذف الخدمة/المهمة قبل حفظ الأدلة والموافقة.'
      ];
    } else if (/log|audit|policy|tamper|سجل|تدقيق/.test(cat)) {
      specific = [
        'تحقق من هوية المنفذ والحساب والصلاحية والوقت والجهاز والقناة التي تأثرت.',
        'حدد هل تم مسح السجل أم تغييره أم تغيير Audit Policy، وما هي قنوات التسجيل المتأثرة.',
        'ابحث عن نفس الفترة في SIEM أو Windows Event Forwarding أو EDR أو سجلات مركزية غير موجودة على المضيف.',
        'راجع أحداث الدخول والعمليات السابقة للتغيير لتحديد النشاط الذي قد يكون المراقب حاول إخفاءه.',
        'قدّر فجوة الرؤية ومدة فقد السجلات ولا تفترض أن غياب الأحداث يثبت غياب النشاط.',
        'صعّد بسرعة إلى Incident Response / Platform Owner لحماية مصادر الأدلة وإعادة ضبط التسجيل وفق السياسة.'
      ];
    } else {
      specific = [
        'تحقق من صحة الحدث ومصدره ووقت حدوثه والجهاز الذي سجّله.',
        'حدد الفاعل والحساب/الكائن/العملية المستهدفة من الحقول الخام.',
        'راجع إعداد التسجيل والمتطلبات اللازمة لظهور الحدث، ثم قارن القيمة مع السلوك المعتاد.',
        'اربط الحدث بما سبقه وما تلاه باستخدام الحساب والجهاز والوقت والمعرفات الفريدة.',
        'قيّم الأثر والنطاق والأدلة المؤيدة والمعارضة، ولا تصدر حكمًا من Event ID منفرد.',
        'وثّق النتيجة وصعّد أو أغلق وفق Runbook وSLA المعتمدين.'
      ];
    }
    return specific;
  };

  window.renderLoginTypes = function() {
    const root = document.getElementById('loginTypesGrid');
    if (!root || !window.LOGON_TYPES) return;
    root.innerHTML = window.LOGON_TYPES.map(t => `
      <article class="logon-type-card">
        <div class="logon-type-head"><div><span class="logon-number">${t.id}</span><div><h3>${esc(t.name)}</h3><small>${esc(t.ar)}</small></div></div><span class="risk-pill">${esc(t.risk)}</span></div>
        <p class="logon-description">${esc(t.description)}</p>
        <div class="logon-where"><b>أين يظهر؟</b><p>${esc(t.where)}</p></div>
        <div class="logon-two-col"><div class="info-block good"><b>سياق طبيعي</b><p>${esc(t.normal)}</p></div><div class="info-block caution"><b>مؤشرات تستحق التحقيق</b><p>${esc(t.suspicious)}</p></div></div>
        <details class="logon-detail"><summary>الحقول والربط وخطوات SOC</summary>
          <div class="logon-detail-body"><div><b>الحقول</b><ul>${t.fields.map(x=>`<li><code>${esc(x)}</code></li>`).join('')}</ul></div>
          <div><b>أحداث وسجلات مرتبطة</b><ul>${t.correlate.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></div>
          <div><b>ما الذي يفعله محلل SOC؟</b><ol>${t.soc.map(x=>`<li>${esc(x)}</li>`).join('')}</ol></div>
          <div class="logon-caution"><b>تنبيه تحليلي:</b> ${esc(t.caution)}</div></div>
        </details>
      </article>`).join('');
  };

  window.renderSOCWorkflow = function() {
    const root = document.getElementById('socWorkflowStages');
    if (!root || !window.SOC_WORKFLOW) return;
    root.innerHTML = window.SOC_WORKFLOW.map((s,i)=>`<details class="workflow-stage" ${i===0?'open':''}>
      <summary><span class="workflow-stage-number">${s.n}</span><span class="workflow-stage-title"><b>${esc(s.title)}</b><small>${esc(s.en)}</small></span><span class="workflow-expand">تفاصيل المرحلة <b>＋</b></span></summary>
      <div class="workflow-content"><p class="workflow-purpose">${esc(s.purpose)}</p>
        <div class="workflow-cols"><div><h4>إجراءات المحلل</h4><ol>${s.tasks.map(x=>`<li>${esc(x)}</li>`).join('')}</ol></div>
        <div><h4>أسئلة يجب أن تجيب عنها</h4><ul>${s.questions.map(x=>`<li>${esc(x)}</li>`).join('')}</ul><div class="workflow-evidence"><b>مخرجات/أدلة المرحلة</b><p>${esc(s.evidence)}</p></div></div></div>
        <div class="workflow-exit"><b>معيار الانتقال للمرحلة التالية</b><p>${esc(s.exit)}</p></div>
      </div></details>`).join('');
    const severity = document.getElementById('severityGuide');
    if(severity) severity.innerHTML = window.SOC_SEVERITY_GUIDE.map(x=>`<tr><td><b>${esc(x[0])}</b></td><td>${esc(x[1])}</td><td>${esc(x[2])}</td></tr>`).join('');
  };
})();
