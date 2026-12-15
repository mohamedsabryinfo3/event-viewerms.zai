window.ROADMAP = [
  {
    "stage": "01",
    "title": "أساسيات Windows Event Logging",
    "level": "Foundations",
    "duration": "3–4 ساعات",
    "goal": "فهم بنية التسجيل قبل دراسة أرقام الأحداث.",
    "topics": [
      "Event Log Service وEvent Viewer",
      "القنوات: Security / System / Application / Operational",
      "Provider وChannel وEvent ID وLevel وTimeCreated",
      "XML Event Data مقابل General View",
      "UTC وTime Zones وHost identity",
      "Event fields: Subject / Target / Logon ID / Process ID"
    ],
    "practice": "افتح 4624 و4625 في Event Viewer، وانتقل إلى Details → XML، وحدد Provider وEventID وTimeCreated وComputer.",
    "checkpoint": "تستطيع شرح الفرق بين Channel وProvider وEvent ID، ولماذا قد لا يظهر حدث غير مفعّل."
  },
  {
    "stage": "02",
    "title": "Authentication & Account Investigation",
    "level": "SOC L1 Core",
    "duration": "5–7 ساعات",
    "goal": "تحليل تسجيل الدخول والحسابات والصلاحيات.",
    "topics": [
      "4624 / 4625 / 4634 / 4647 / 4648",
      "Logon Types 2, 3, 5, 7, 8, 9, 10, 11",
      "4672 وLogon ID correlation",
      "4720–4740 وعضويات المجموعات",
      "Brute Force مقابل Password Spraying",
      "Kerberos 4768/4769/4771 وNTLM 4776"
    ],
    "practice": "كوّن خطًا زمنيًا لمحاولات 4625 ثم 4624، واربط Logon ID مع 4672. جرّب RDP إلى جهاز المختبر وفسّر Logon Type.",
    "checkpoint": "تفرق بين أنواع الدخول، وتحدد الحساب والمصدر والسبب وتستطيع تفسير ما لا يثبته الحدث."
  },
  {
    "stage": "03",
    "title": "Process Creation & Execution",
    "level": "SOC L1 Core",
    "duration": "4–6 ساعات",
    "goal": "فهم من شغّل ماذا وتحت أي سياق.",
    "topics": [
      "4688 وحقول New Process / Parent / CommandLine",
      "تفعيل Include command line",
      "Process Tree وPID reuse",
      "Sysmon 1 وProcessGuid / ParentProcessGuid",
      "التوقيع الرقمي وSHA256 وImage path",
      "Normal admin tools vs suspicious execution"
    ],
    "practice": "نفّذ أوامر إدارية حميدة (whoami, Get-Process) وارسم Parent/Child Process tree من Event 4688 وSysmon 1.",
    "checkpoint": "تستطيع وصف شجرة العمليات، وتحديد ما يحتاج إلى triage دون افتراض أن أداة إدارية ضارة."
  },
  {
    "stage": "04",
    "title": "PowerShell & Script Telemetry",
    "level": "SOC L1 Core",
    "duration": "3–5 ساعات",
    "goal": "قراءة أوامر وسكريبتات PowerShell بصورة منهجية.",
    "topics": [
      "4103 Module Logging",
      "4104 Script Block Logging",
      "إعادة تجميع MessageNumber / MessageTotal",
      "HostApplication وScriptBlockId",
      "PowerShell 5.1 مقابل PowerShell 7 logging paths",
      "حماية السجلات والبيانات الحساسة"
    ],
    "practice": "فعّل Script Block Logging داخل VM، نفذ Get-Process وGet-LocalGroupMember، وافحص 4104 ثم اربطه بـ 4688.",
    "checkpoint": "تعيد تجميع Script Block وتشرح الفرق بين وجود أمر مشبوه وإثبات تنفيذه بنية خبيثة."
  },
  {
    "stage": "05",
    "title": "Sysmon Deep Visibility",
    "level": "SOC L1 → L2",
    "duration": "6–9 ساعات",
    "goal": "ربط العمليات بالملفات والشبكة وRegistry وWMI.",
    "topics": [
      "Sysmon installation & configuration",
      "Event 1 Process Create وProcessGuid",
      "Event 3 Network Connect و22 DNS Query",
      "Event 10 Process Access وLSASS context",
      "Event 11 File Create",
      "Events 12–14 Registry",
      "Events 19–21 WMI Persistence",
      "Filtering, exclusions, noise & event volume"
    ],
    "practice": "ثبت Sysmon في VM، راجع config موثوقًا، ثم نفّذ DNS lookup واتصالًا تجريبيًا وإنشاء ملف، واربط Event 1 و3 و11 و22.",
    "checkpoint": "تربط عملية محددة باتصال DNS/شبكة وملف عبر ProcessGuid والتوقيت."
  },
  {
    "stage": "06",
    "title": "Persistence & Defense Evasion Signals",
    "level": "SOC L2 Foundation",
    "duration": "4–6 ساعات",
    "goal": "تمييز مؤشرات الاستمرارية والتلاعب بالمراقبة.",
    "topics": [
      "4697 / 7045 Service installation",
      "4698–4702 Scheduled Tasks",
      "Sysmon Registry 12–14",
      "WMI 19–21",
      "1102 Security Log cleared",
      "4719 Audit policy changed",
      "Defender 5001 / 5007 / 5013"
    ],
    "practice": "في VM مخصصة أنشئ مهمة مجدولة حميدة وخدمة تدريبية، ثم اقرأ XML/Path/RunLevel وسجلات التثبيت. لا تمسح السجلات أو تعطل الحماية.",
    "checkpoint": "تحدد آلية Persistence المحتملة وتفصل بين حدث التغيير ودليل نجاح التنفيذ."
  },
  {
    "stage": "07",
    "title": "Microsoft Defender & Endpoint Response",
    "level": "SOC L1 → L2",
    "duration": "3–5 ساعات",
    "goal": "فهم اكتشاف التهديد والإجراء الدفاعي وحالة المعالجة.",
    "topics": [
      "1116 Detection / 1117 Action",
      "1118 Action failure",
      "5000 / 5001 RTP status",
      "5004 / 5007 configuration changes",
      "5013 Tamper Protection blocked",
      "Threat name, path, hash, action, status",
      "Containment, evidence preservation, escalation"
    ],
    "practice": "راجع Protection History في جهاز مختبر أو بيانات تدريبية، ثم طابق الاكتشاف مع الإجراء وحالة المعالجة. لا تستخدم Malware حقيقيًا.",
    "checkpoint": "تفرق بين Detection وRemediation وتحدد هل تمت المعالجة أم يلزم تصعيد."
  },
  {
    "stage": "08",
    "title": "SIEM Detection & Incident Investigation",
    "level": "SOC L1 / L2",
    "duration": "8–12 ساعات",
    "goal": "تحويل السجلات إلى تنبيهات قابلة للتفسير ثم تقرير تحقيق.",
    "topics": [
      "Windows Event Forwarding / agent / connectors",
      "Splunk SPL basics and field extraction",
      "Microsoft Sentinel KQL and ASIM normalization",
      "Time window, threshold, baseline and allow-list",
      "Correlation: user + host + IP + Logon ID + ProcessGuid",
      "MITRE ATT&CK mapping with evidence",
      "Triage, scope, impact, response and report"
    ],
    "practice": "اكتب قاعدة لرصد كثافة 4625، ثم قاعدة تجميع PowerShell 4104، ثم تقرير حادث يربط 4624 و4688 وSysmon 3/22.",
    "checkpoint": "تشرح منطق الكشف وقيوده ومصادر الضوضاء والأدلة التي تدعم قرارك."
  },
  {
    "stage": "09 · اختياري",
    "title": "Advanced Filtering & Event View Engineering",
    "level": "SOC L1 → L2 Productivity",
    "duration": "3–5 ساعات",
    "goal": "بناء Views واستعلامات قابلة لإعادة الاستخدام لتقليل وقت البحث ورفع جودة التحقيق.",
    "topics": [
      "Filter Current Log مقابل Create Custom View",
      "By log مقابل By source وEvent Levels وLogged time",
      "Includes / Excludes Event IDs وUser / Computer",
      "XML Query وXPath على System وEventData",
      "تصفية 4624 حسب LogonType مثل Type 10",
      "Export / Import Custom Views ومراجعة اختلاف القنوات",
      "Get-WinEvent: FilterHashtable وFilterXml",
      "تقليل الضوضاء ومراجعة أثر الفلاتر على نطاق النتائج"
    ],
    "practice": "أنشئ 4 Views: Authentication وRDP Type 10 وSysmon Process/Network وPowerShell. صدّر واحدة، واستخدم XML نفسه مع Get-WinEvent، ثم وثّق ما الذي استبعده الفلتر وما الذي أبقاه.",
    "checkpoint": "تستطيع اختيار مستوى الفلترة الصحيح، وكتابة/تعديل XML، وشرح حدود الفلتر والتأكد من عدم استبعاد أدلة مهمة."
  }

  ,{
    "stage": "10 · اختياري",
    "title": "SOC Command Fluency, Playbooks & Runbooks",
    "level": "SOC L1 → L2 Productivity",
    "duration": "3–5 ساعات",
    "goal": "اختيار الأداة المناسبة، واتباع الإجراء المعتمد، والتمييز بين ما يجب إتقانه وما يرجع فيه إلى المرجع.",
    "topics": [
      "Playbook vs Runbook vs Saved Query vs SOAR",
      "wevtutil: el / gl / qe / epl / gli",
      "Get-WinEvent: FilterHashtable / FilterXPath",
      "متى تبدأ من SIEM ومتى تحتاج إلى Event Viewer أو CLI",
      "صلاحيات القراءة والتصدير وتغيير الإعدادات والفرق بينها",
      "استخدام مكتبة استعلامات معتمدة وتوثيق نتائجها",
      "L1 triage مقابل L2 investigation وقيود التفويض"
    ],
    "practice": "نفّذ بحثًا عن 4625 في SIEM أو Saved Query، ثم أعد البحث محليًا باستخدام Get-WinEvent أو wevtutil qe، وقارن الحقول والنافذة الزمنية. صدّر سجلًا تجريبيًا إلى EVTX، ووثق متى تحتاج إلى Runbook ومتى تصعّد.",
    "checkpoint": "تشرح وظيفة الأداة وتختارها حسب المهمة، وتكتب الهيكل الأساسي للأوامر، وتستخدم Playbook/Saved Query دون حفظ كل الخيارات، وتعرف الأوامر الحساسة التي لا تنفذها دون تفويض."
  }

];
