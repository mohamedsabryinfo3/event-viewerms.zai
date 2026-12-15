window.LABS = [
  [
    "01",
    "استكشاف Event Viewer وXML",
    "أساسي",
    "افتح Security وSystem، واختر حدثًا، وقارن تبويب General وDetails → XML. دوّن Provider وChannel وComputer وEventID وTimeCreated.",
    "eventvwr.msc",
    "4624 / 4625",
    "لا تفترض أن كل حقل ظاهر في General؛ XML هو المرجع للتحقق من البيانات الخام."
  ],
  [
    "02",
    "توليد 4624 و4625 وتحليل Logon Type",
    "أساسي جدًا",
    "في VM تجريبية نفّذ تسجيل دخول صحيحًا ومحاولة خاطئة. جرّب RDP مصرحًا إلى جهاز المختبر وقارن Logon Type.",
    "Get-WinEvent -FilterHashtable @{LogName=\"Security\"; Id=4624,4625; StartTime=(Get-Date).AddHours(-4)}",
    "4624 / 4625",
    "لا تكرر محاولات فاشلة بكثافة ولا تختبر حسابات ليست ملكك."
  ],
  [
    "03",
    "تتبع Explicit Credentials وامتيازات الجلسة",
    "مهم",
    "أنشئ حسابًا تجريبيًا من المختبر 04 أولًا (أو استخدم حسابًا محليًا تجريبيًا مُجهزًا)، ثم شغّل runas وراجع 4648 و4624 و4672 واربط Logon ID.",
    "runas /user:.\\LabAnalyst cmd",
    "4648 / 4624 / 4672",
    "لا تستخدم بيانات اعتماد حقيقية أو حسابات إنتاج."
  ],
  [
    "04",
    "إدارة حساب ومجموعة محلية",
    "أساسي",
    "أنشئ حسابًا محليًا بكلمة مرور مختبر فقط، وأنشئ مجموعة اختبار غير حساسة ثم أضف الحساب وأزله منها. افحص Subject وMember وTarget group، ثم ارجع للمختبر 03. بعد انتهاء التدريب احذفهما بالأمرين Remove-LocalUser -Name 'LabAnalyst' ثم Remove-LocalGroup -Name 'SOC-Lab-Group'.",
    "$pw = Read-Host \"Lab-only password\" -AsSecureString; New-LocalUser -Name \"LabAnalyst\" -Password $pw; New-LocalGroup -Name \"SOC-Lab-Group\"; Add-LocalGroupMember -Group \"SOC-Lab-Group\" -Member \"LabAnalyst\"; Remove-LocalGroupMember -Group \"SOC-Lab-Group\" -Member \"LabAnalyst\"",
    "4720 / 4732 / 4733",
    "لا تضف الحساب إلى Administrators إلا داخل VM مؤقتة وبموافقة واحتياطات."
  ],
  [
    "05",
    "4688 وCommand Line Auditing",
    "أساسي جدًا",
    "فعّل Audit Process Creation وInclude command line. نفّذ whoami وGet-Process، ثم افحص NewProcess وCreatorProcess وCommandLine.",
    "whoami.exe",
    "4688",
    "سطر الأوامر قد يحتوي أسرارًا؛ اضبط الوصول والاحتفاظ."
  ],
  [
    "06",
    "PowerShell Script Block Logging",
    "أساسي جدًا",
    "فعّل Script Block Logging من Group Policy في VM، افتح جلسة جديدة ونفذ أوامر استطلاع آمنة. افحص 4104 وأعد تجميع الرسائل.",
    "Get-LocalGroupMember -Group \"Users\"",
    "4104 / 4103",
    "لا تضع كلمات مرور أو أسرارًا داخل أوامر التدريب."
  ],
  [
    "07",
    "Sysmon: Process وDNS وNetwork وFile",
    "أساسي جدًا",
    "ثبت Sysmon من Microsoft Sysinternals، استخدم إعدادًا تدريبيًا مراجعًا، ثم نفّذ Resolve-DnsName وأنشئ ملفًا تجريبيًا.",
    "Resolve-DnsName example.com",
    "Sysmon 1 / 3 / 11 / 22",
    "قد لا تظهر 3 و22 ما لم تفعّلها في Config؛ راقب حجم الأحداث."
  ],
  [
    "08",
    "Service & Scheduled Task Monitoring",
    "مهم",
    "أنشئ مهمة لمرة واحدة تشغّل Notepad بعد 10 دقائق، ثم راجع XML والحدث 4698 وأزلها قبل موعد التنفيذ باستخدام Unregister-ScheduledTask. يمكن استعراض خدمة موجودة دون تغييرها.",
    "$a=New-ScheduledTaskAction -Execute \"notepad.exe\"; $t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10); $p=New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" -LogonType Interactive -RunLevel Limited; Register-ScheduledTask -TaskName \"SOC-Lab-BenignNotepad\" -Action $a -Trigger $t -Principal $p",
    "4698 / 4702 / 7045",
    "لا تنشئ خدمة تبدأ تلقائيًا أو تعمل بصلاحيات عالية على جهازك الأساسي."
  ],
  [
    "09",
    "Defender Detection & Action Review",
    "مهم",
    "راجع Protection History وWindows Defender Operational. استخدم ملف EICAR القياسي فقط إذا كانت سياسة المختبر تسمح بذلك، أو استخدم سجلات تدريبية.",
    "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusEnabled",
    "1116 / 1117 / 5001 / 5007",
    "EICAR اختبار غير ضار لكنه قد يحذف/يعزل الملف؛ نفذه فقط داخل VM معزولة."
  ],
  [
    "10",
    "SIEM Mini Investigation",
    "أساسي جدًا",
    "ابنِ Timeline من ملفات/أحداث تدريبية: فشل دخول، نجاح، عملية، DNS، اتصال. اكتب فرضية وأدلة مؤيدة ومعارضة وخطوة تالية.",
    "Get-WinEvent -FilterHashtable @{LogName=\"Security\"; Id=4624,4625,4688}",
    "Security + Sysmon + Defender",
    "لا تصنف حادثًا على أنه اختراق دون أدلة كافية وسياق موثق."
  ],
  [
    "11",
    "Create Custom View & XML Filtering",
    "أساسي جدًا",
    "أنشئ View للمصادقة 4624/4625، ثم View لـ Sysmon 1/3/22. جرّب By log وBy source، واحفظ باسم واضح، ثم افتح XML وفلتر LogonType=10. صدّر View إلى XML واستوردها على VM أخرى إذا كانت القنوات متوفرة.",
    "eventvwr.msc → Custom Views → Create Custom View…",
    "4624 / 4625 / Sysmon 1,3,22 / LogonType=10",
    "Custom View لا تفعّل Audit Policy ولا تجمع بيانات من جهاز آخر تلقائيًا. تحقق من القناة وتوفر السجل، واختبر الاستعلام على نطاق زمني صغير."
  ]
];
