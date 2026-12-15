window.EVENTS = [
  {
    "id": "4624",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "An account was successfully logged on",
    "summary": "تسجيل دخول ناجح وإنشاء جلسة دخول.",
    "meaning": "يسجل Windows نجاح المصادقة وإنشاء Logon Session على الجهاز الذي استقبل تسجيل الدخول. الحدث لا يحدد وحده إن كان الدخول مشروعًا؛ اقرأ نوع الدخول والمصدر والحساب وسياق الجهاز، ثم اربط Logon ID بالأحداث اللاحقة.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب الذي سجل الدخول",
        "هل الحساب متوقع؟"
      ],
      [
        "TargetDomainName",
        "الدومين أو الجهاز",
        "قارن نطاق الحساب"
      ],
      [
        "LogonType",
        "طريقة الدخول",
        "2 محلي، 3 شبكة، 10 RDP"
      ],
      [
        "IpAddress",
        "عنوان المصدر",
        "هل المصدر معروف؟"
      ],
      [
        "WorkstationName",
        "اسم جهاز المصدر",
        "تحقق من هوية الجهاز"
      ],
      [
        "AuthenticationPackageName",
        "آلية المصادقة",
        "Kerberos أو NTLM أو Negotiate"
      ],
      [
        "TargetLogonId",
        "معرف الجلسة",
        "اربطه بـ 4672 وعمليات لاحقة"
      ]
    ],
    "prereq": "Audit Logon: Success. على Domain Controller، راعِ اختلاف موضع تسجيل الحدث حسب نوع المصادقة والهدف.",
    "benign": "دخول موظف في وقت العمل من جهازه المعتاد، أو اتصال خدمة/شبكة متوقع.",
    "suspicious": "RDP من عنوان غير معتاد، دخول حساب خدمة تفاعليًا، دخول إداري خارج النمط، أو نجاح بعد سلسلة 4625.",
    "investigation": "ابدأ بالمستخدم والجهاز والوقت وLogon Type. قارن IP مع CMDB/VPN. اربط TargetLogonId مع 4672 و4688، وافحص جلسات RDP والأحداث على جهاز المصدر والهدف.",
    "related": "4625, 4648, 4672, 4688",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4624\n| eval logon_type=coalesce(Logon_Type, LogonType)\n| stats count values(IpAddress) as src values(WorkstationName) as workstations by TargetUserName logon_type host",
    "kql": "SecurityEvent\n| where EventID == 4624\n| project TimeGenerated, Computer, TargetAccount, LogonType, IpAddress, WorkstationName\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "analyst.demo",
      "TargetDomainName": "CORP",
      "LogonType": "10",
      "IpAddress": "10.20.30.15",
      "WorkstationName": "WIN11-LAB",
      "AuthenticationPackageName": "Negotiate",
      "TargetLogonId": "0x8f31a2"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4625",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "An account failed to log on",
    "summary": "فشل محاولة تسجيل الدخول.",
    "meaning": "يسجل فشل محاولة المصادقة. اجمع Status وSubStatus وLogonType ومصدر الاتصال لتحديد ما إذا كان السبب كلمة مرور خاطئة أو حسابًا غير موجود أو سياسة منع أو نشاطًا آليًا.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب المستهدف",
        "حساب واحد أم عدة حسابات؟"
      ],
      [
        "LogonType",
        "طريقة الدخول",
        "حدد RDP أو Network أو Interactive"
      ],
      [
        "IpAddress",
        "عنوان المصدر",
        "تجميع حسب المصدر"
      ],
      [
        "Status / SubStatus",
        "رمز الفشل",
        "فسر سبب الرفض"
      ],
      [
        "FailureReason",
        "وصف الفشل",
        "هل كلمة المرور خاطئة؟"
      ],
      [
        "WorkstationName",
        "جهاز المصدر",
        "حدد الجهاز المسبب"
      ]
    ],
    "prereq": "Audit Logon: Failure.",
    "benign": "مستخدم نسي كلمة المرور أو خدمة قديمة تستخدم اعتمادًا منتهيًا.",
    "suspicious": "حجم متكرر من IP واحد، استهداف حسابات كثيرة بمعدل منخفض، أو فشل يتبعه نجاح غير معتاد.",
    "investigation": "احسب المحاولات حسب IP والحساب والنافذة الزمنية. ميّز Brute Force عن Password Spraying. افحص 4740 و4771 و4624 اللاحقة، وتأكد من NAT/VPN وأجهزة الإدارة.",
    "related": "4624, 4740, 4771, 4776",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4625\n| bin _time span=5m\n| stats count dc(TargetUserName) as unique_users values(TargetUserName) as users by _time IpAddress\n| where count >= 10 OR unique_users >= 5",
    "kql": "SecurityEvent\n| where EventID == 4625\n| summarize Attempts=count(), Users=dcount(TargetAccount), Accounts=make_set(TargetAccount,20) by IpAddress, bin(TimeGenerated,5m)\n| where Attempts >= 10 or Users >= 5",
    "example": {
      "TargetUserName": "Administrator",
      "LogonType": "10",
      "IpAddress": "10.20.30.50",
      "Status": "0xC000006D",
      "SubStatus": "0xC000006A",
      "FailureReason": "Unknown user name or bad password",
      "WorkstationName": "UNKNOWN-HOST"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4634",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "An account was logged off",
    "summary": "انتهاء جلسة تسجيل الدخول.",
    "meaning": "يسجل انتهاء Logon Session. قد لا يظهر دائمًا في كل سيناريو بنفس توقيت خروج المستخدم، لذا استخدم Logon ID لربطه بحدث 4624 ولا تعتبره وحده دليلًا على نشاط مشبوه.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب",
        "من أنهى جلسته؟"
      ],
      [
        "TargetLogonId",
        "معرف الجلسة",
        "اربطه بـ 4624"
      ],
      [
        "LogonType",
        "نوع الجلسة",
        "افهم سياق الجلسة"
      ]
    ],
    "prereq": "Audit Logoff: Success.",
    "benign": "تسجيل خروج طبيعي أو انتهاء جلسة.",
    "suspicious": "تتابع جلسات قصيرة غير مألوفة أو إنهاء جلسات حسابات حساسة أثناء حادث.",
    "investigation": "اربط Logon ID بحدث 4624، وراجع آخر نشاط للعمليات قبل انتهاء الجلسة.",
    "related": "4624, 4647",
    "splunk": "index=wineventlog EventCode=4634\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4634\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "analyst.demo",
      "TargetLogonId": "0x8f31a2",
      "LogonType": "10"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4647",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "User initiated logoff",
    "summary": "المستخدم بدأ تسجيل الخروج.",
    "meaning": "يسجل بدء المستخدم لعملية تسجيل الخروج. يختلف عن 4634 الذي يسجل انتهاء الجلسة. قد ترى الحدثين في جلسة واحدة، لكن ليس بالضرورة بالترتيب أو الاكتمال نفسه في جميع الحالات.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "المستخدم المبادر",
        "تأكد من الحساب"
      ],
      [
        "SubjectLogonId",
        "معرف الجلسة",
        "اربطه بـ 4624"
      ]
    ],
    "prereq": "Audit Logoff: Success.",
    "benign": "خروج يدوي من Windows.",
    "suspicious": "تسجيل خروج غير متوقع بالتزامن مع نشاط أو جلسة حساسة.",
    "investigation": "اربط SubjectLogonId مع أحداث الجلسة والعمليات في نفس الفترة.",
    "related": "4624, 4634",
    "splunk": "index=wineventlog EventCode=4647\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4647\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "analyst.demo",
      "SubjectLogonId": "0x8f31a2"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4648",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "A logon was attempted using explicit credentials",
    "summary": "استخدام بيانات اعتماد صريحة لعملية أو اتصال.",
    "meaning": "يظهر عند استخدام عملية لبيانات اعتماد صريحة بدل الاعتماد على سياق المستخدم الحالي. من الأمثلة المشروعة RunAs والمهام الإدارية، وقد يساعد في تتبع إساءة استخدام Credentials.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب الذي بدأ العملية",
        "هل هو المستخدم المتوقع؟"
      ],
      [
        "TargetUserName",
        "الحساب المستخدم",
        "هل الحساب حساس؟"
      ],
      [
        "ProcessName",
        "العملية المستدعية",
        "هل المسار موثوق؟"
      ],
      [
        "IpAddress",
        "عنوان الوجهة/الشبكة عند توفره",
        "قارن بالهدف"
      ],
      [
        "TargetServerName",
        "الخادم الهدف",
        "ما المورد الذي تم الوصول إليه؟"
      ]
    ],
    "prereq": "Audit Logon: Success (وفق النظام/الإصدار).",
    "benign": "runas أو خدمة إدارية أو مهمة موثقة.",
    "suspicious": "استخدام حساب إداري من برنامج غير معتاد أو من جهاز مستخدم عادي.",
    "investigation": "افحص ProcessName وSubject/Target. اربط بالـ 4688 والوجهة وسجلات الهدف. لا تستنتج أن كلمة المرور سُرقت من هذا الحدث وحده.",
    "related": "4624, 4688, 4776",
    "splunk": "index=wineventlog EventCode=4648\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4648\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "analyst.demo",
      "TargetUserName": "CORP\\svc_backup",
      "ProcessName": "C:\\Windows\\System32\\runas.exe",
      "TargetServerName": "FILE01"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4672",
    "source": "Security",
    "category": "الصلاحيات وإدارة الحسابات",
    "title": "Special privileges assigned to new logon",
    "summary": "إسناد صلاحيات حساسة لجلسة تسجيل دخول.",
    "meaning": "يسجل حصول جلسة جديدة على صلاحيات حساسة. شائع مع SYSTEM والحسابات الإدارية والخدمات؛ لا يعني وحده تصعيد صلاحيات. اربطه بمعرف Logon ID وهوية الحساب والعمليات اللاحقة.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب",
        "هل يتوقع امتلاكه امتيازات؟"
      ],
      [
        "SubjectLogonId",
        "معرف الجلسة",
        "اربطه بـ 4624"
      ],
      [
        "PrivilegeList",
        "قائمة الامتيازات",
        "هل الامتيازات غير معتادة؟"
      ]
    ],
    "prereq": "Audit Special Logon: Success.",
    "benign": "SYSTEM أو حساب إداري يؤدي مهمة معتمدة.",
    "suspicious": "حساب مستخدم عادي يحصل على امتيازات حساسة أو جلسة إدارية غير متوقعة.",
    "investigation": "اربط SubjectLogonId مع 4624، وافحص PrivilegeList والـ host والعملية الأم والأنشطة بعد تسجيل الدخول.",
    "related": "4624, 4688, 4670",
    "splunk": "index=wineventlog EventCode=4672\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4672\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\Administrator",
      "SubjectLogonId": "0x8f31a2",
      "PrivilegeList": "SeSecurityPrivilege; SeBackupPrivilege; SeDebugPrivilege"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4688",
    "source": "Security",
    "category": "تنفيذ العمليات",
    "title": "A new process has been created",
    "summary": "إنشاء عملية جديدة في Windows.",
    "meaning": "يسجل إنشاء Process. استخدم NewProcessName وCreatorProcessName وProcessId وCommandLine لبناء شجرة العمليات. قد لا يتوفر CommandLine دون تفعيل Include command line in process creation events.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "NewProcessName",
        "مسار العملية الجديدة",
        "هل الملف بمسار متوقع؟"
      ],
      [
        "CreatorProcessName",
        "العملية الأب",
        "هل علاقة الأب/الابن منطقية؟"
      ],
      [
        "ProcessId",
        "معرف العملية",
        "اربط بالأحداث الأخرى"
      ],
      [
        "CommandLine",
        "وسائط التشغيل",
        "هل الأمر يخالف الاستخدام المعتاد؟"
      ],
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل الحساب مخول؟"
      ],
      [
        "TokenElevationType",
        "نوع رفع الرمز",
        "هل توجد صلاحيات مرتفعة؟"
      ]
    ],
    "prereq": "Audit Process Creation: Success. فعّل سياسة Include command line in process creation events للحصول على CommandLine.",
    "benign": "تشغيل برنامج إداري معروف من مستخدم مخول.",
    "suspicious": "Office ينشئ PowerShell، أو تنفيذ من Temp/AppData، أو أوامر مخفية/مشفرة، أو سلسلة Parent/Child غير معتادة.",
    "investigation": "راجع شجرة العملية، المستخدم، التوقيع الرقمي، SHA256، CommandLine، وقت الإنشاء، ثم اربط 4688 بـ Sysmon 1 وNetwork/DNS.",
    "related": "Sysmon 1, 3, 10, 22; 4104",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4688\n| search NewProcessName=\"*\\powershell.exe\" OR NewProcessName=\"*\\cmd.exe\"\n| table _time host SubjectUserName CreatorProcessName NewProcessName Process_Command_Line",
    "kql": "SecurityEvent\n| where EventID == 4688\n| project TimeGenerated, Computer, Account, NewProcessName, ProcessCommandLine, ParentProcessName\n| order by TimeGenerated desc",
    "example": {
      "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "CreatorProcessName": "C:\\Windows\\System32\\cmd.exe",
      "ProcessId": "0x1b44",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "SubjectUserName": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4689",
    "source": "Security",
    "category": "تنفيذ العمليات",
    "title": "A process has exited",
    "summary": "انتهاء عملية.",
    "meaning": "يسجل انتهاء العملية، وقد يضيف معلومة عن وقت انتهاء Process أثناء التحقيق. ليس بديلًا عن Sysmon Event ID 5 ولا يضمن تسجيل كل تفاصيل دورة حياة العملية في كل إعداد.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "ProcessName",
        "مسار العملية",
        "طابقه مع حدث الإنشاء"
      ],
      [
        "ProcessId",
        "معرف العملية",
        "اربطه بـ 4688"
      ],
      [
        "SubjectLogonId",
        "معرف جلسة المستخدم",
        "حدد الجلسة"
      ]
    ],
    "prereq": "Audit Process Termination: Success.",
    "benign": "انتهاء طبيعي للتطبيق.",
    "suspicious": "توقف عملية حماية أو عملية حرجة في توقيت غير معتاد.",
    "investigation": "اربط ProcessId وProcessName بحدث 4688، ثم راجع أسباب الإنهاء وسجلات التطبيق/EDR.",
    "related": "4688, Sysmon 5",
    "splunk": "index=wineventlog EventCode=4689\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4689\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "ProcessName": "C:\\Windows\\System32\\notepad.exe",
      "ProcessId": "0x1b44"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4720",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "User account was created",
    "summary": "إنشاء حساب مستخدم جديد.",
    "meaning": "إنشاء حساب مستخدم جديد. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "اسم الحساب الجديد",
        "هل الاسم معتمد؟"
      ],
      [
        "SubjectUserName",
        "من أنشأ الحساب",
        "هل المنفذ مخول؟"
      ],
      [
        "TargetDomainName",
        "نطاق الحساب",
        "هل تم الإنشاء في الدومين الصحيح؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success.",
    "benign": "إنشاء موظف جديد وفق طلب موثق.",
    "suspicious": "حساب غير معروف أو خارج ساعات التغيير أو بواسطة مستخدم غير مخول.",
    "investigation": "تحقق من طالب التغيير والمنفذ وسمات الحساب، ثم تتبع 4722 وعضويات المجموعات و4624 الأول.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4720\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4720\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4722",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A user account was enabled",
    "summary": "تفعيل حساب مستخدم.",
    "meaning": "تفعيل حساب مستخدم. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب المفعّل",
        "هل كان يجب تفعيله؟"
      ],
      [
        "SubjectUserName",
        "من نفذ التفعيل",
        "هل لديه صلاحية؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success.",
    "benign": "عودة موظف من إجازة أو إعادة تفعيل معتمدة.",
    "suspicious": "تفعيل حساب قديم/معطل بعد اختراق أو خارج التغيير المصرح.",
    "investigation": "راجع سبب التعطيل السابق، تذكرة التغيير، وراقب أول تسجيل دخول 4624.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4722\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4722\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4723",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "An attempt was made to change an account password",
    "summary": "محاولة تغيير كلمة مرور الحساب.",
    "meaning": "محاولة تغيير كلمة مرور الحساب. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "صاحب كلمة المرور",
        "هل الحساب حساس؟"
      ],
      [
        "SubjectUserName",
        "من بدأ المحاولة",
        "هل هو صاحب الحساب؟"
      ],
      [
        "Status",
        "نتيجة العملية عند توفره",
        "هل نجحت؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success/Failure.",
    "benign": "مستخدم يغير كلمة مروره بنفسه.",
    "suspicious": "محاولات غير معتادة على حسابات عديدة أو حسابات إدارية.",
    "investigation": "اربط بمحاولات المصادقة 4625 وسياسة كلمات المرور وسياق المستخدم.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4723\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4723\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4724",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "An attempt was made to reset an account password",
    "summary": "محاولة إعادة تعيين كلمة مرور.",
    "meaning": "محاولة إعادة تعيين كلمة مرور. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب المستهدف",
        "هل الحساب عالي الحساسية؟"
      ],
      [
        "SubjectUserName",
        "من أعاد التعيين",
        "هل يملك صلاحية Helpdesk؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success/Failure.",
    "benign": "إعادة تعيين من Helpdesk بناء على طلب موثق.",
    "suspicious": "إعادة تعيين حساب إداري دون تذكرة أو من حساب غير مخول.",
    "investigation": "تحقق من المنفذ والموافقة، ثم راجع أول دخول بعد التغيير وعضوية المجموعات.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4724\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4724\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4725",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A user account was disabled",
    "summary": "تعطيل حساب مستخدم.",
    "meaning": "تعطيل حساب مستخدم. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب المعطل",
        "هل التعطيل متوقع؟"
      ],
      [
        "SubjectUserName",
        "من نفذ التعطيل",
        "هل لديه صلاحية؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success.",
    "benign": "مغادرة موظف أو إجراء احتواء أمني.",
    "suspicious": "تعطيل حساب أمني/حساب خدمة بما قد يوقف المراقبة أو التشغيل.",
    "investigation": "راجع التذكرة وسبب التعطيل والأنظمة المتأثرة وأحداث ما قبل التعطيل.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4725\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4725\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4726",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A user account was deleted",
    "summary": "حذف حساب مستخدم.",
    "meaning": "حذف حساب مستخدم. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب المحذوف",
        "هل الحذف معتمد؟"
      ],
      [
        "SubjectUserName",
        "من حذف الحساب",
        "هل هو مخول؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success.",
    "benign": "إزالة حساب موظف بعد انتهاء الاحتفاظ.",
    "suspicious": "حذف حساب إداري أو حساب خدمة خلال حادث أو دون تغيير معتمد.",
    "investigation": "تحقق من التغيير، وحافظ على سجلات الهوية، وابحث عن تغييرات عضوية/صلاحيات سابقة.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4726\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4726\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4728",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A member was added to a security-enabled global group",
    "summary": "إضافة عضو إلى مجموعة Domain Global.",
    "meaning": "إضافة عضو إلى مجموعة Domain Global. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "اسم المجموعة",
        "هل هي مجموعة حساسة؟"
      ],
      [
        "MemberName",
        "العضو المضاف",
        "هل الحساب معروف؟"
      ],
      [
        "SubjectUserName",
        "من نفذ الإضافة",
        "هل مخول؟"
      ]
    ],
    "prereq": "Audit Security Group Management: Success.",
    "benign": "إضافة موظف إلى مجموعة عمل بعد موافقة.",
    "suspicious": "إضافة حساب إلى Domain Admins أو مجموعة امتياز دون تغيير موثق.",
    "investigation": "افحص SID المجموعة والعضو والمنفذ، ثم راجع أول دخول وعمليات 4672/4688.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4728\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4728\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4729",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A member was removed from a security-enabled global group",
    "summary": "إزالة عضو من مجموعة Domain Global.",
    "meaning": "إزالة عضو من مجموعة Domain Global. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "المجموعة",
        "ما مستوى حساسيتها؟"
      ],
      [
        "MemberName",
        "العضو المحذوف",
        "هل الإزالة متوقعة؟"
      ],
      [
        "SubjectUserName",
        "من نفذ التغيير",
        "هل مخول؟"
      ]
    ],
    "prereq": "Audit Security Group Management: Success.",
    "benign": "تنظيف عضوية بعد انتقال موظف.",
    "suspicious": "إزالة حساب أمني/مراقبة أو تغيير عضوية أثناء حادث.",
    "investigation": "قارن العضوية قبل/بعد وتحقق من طلب التغيير والأحداث المجاورة.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4729\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4729\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4732",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A member was added to a security-enabled local group",
    "summary": "إضافة عضو إلى مجموعة محلية.",
    "meaning": "إضافة عضو إلى مجموعة محلية. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "اسم المجموعة المحلية",
        "هل Administrators أو RDP Users؟"
      ],
      [
        "MemberName",
        "العضو المضاف",
        "هل الحساب مطلوب؟"
      ],
      [
        "SubjectUserName",
        "من نفذ الإضافة",
        "هل مخول؟"
      ]
    ],
    "prereq": "Audit Security Group Management: Success.",
    "benign": "إضافة فريق دعم إلى Administrators على جهاز إدارة موثق.",
    "suspicious": "إضافة مستخدم عادي إلى Administrators أو Remote Desktop Users دون طلب.",
    "investigation": "حدد الجهاز المستهدف؛ فهذا حدث محلي غالبًا. راجع 4624 و4688 وعضوية المجموعة الحالية.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4732\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4732\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4733",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A member was removed from a security-enabled local group",
    "summary": "إزالة عضو من مجموعة محلية.",
    "meaning": "إزالة عضو من مجموعة محلية. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "المجموعة",
        "هل حساسة؟"
      ],
      [
        "MemberName",
        "العضو",
        "من تمت إزالته؟"
      ],
      [
        "SubjectUserName",
        "المنفذ",
        "هل التغيير معتمد؟"
      ]
    ],
    "prereq": "Audit Security Group Management: Success.",
    "benign": "إزالة امتياز مؤقت بعد انتهاء المهمة.",
    "suspicious": "إزالة حساب حماية/إدارة قد تشير إلى تعطيل وصول دفاعي.",
    "investigation": "قارن العضوية بخط الأساس وتحقق من توقيت التغيير.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4733\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4733\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4738",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A user account was changed",
    "summary": "تعديل خصائص حساب مستخدم.",
    "meaning": "تعديل خصائص حساب مستخدم. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب المتغير",
        "هل حساب حساس؟"
      ],
      [
        "SubjectUserName",
        "المنفذ",
        "هل مخول؟"
      ],
      [
        "ChangedAttributes",
        "السمات المتغيرة إذا توفرت",
        "ما الذي تغير؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success.",
    "benign": "تعديل وصف أو خصائص حساب بواسطة الإدارة.",
    "suspicious": "تغيير سمات حساب إداري أو إعدادات صلاحيات دون طلب.",
    "investigation": "قارن بيانات الحساب قبل وبعد، وراجع 5136 في AD إن كان متاحًا.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4738\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4738\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4740",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A user account was locked out",
    "summary": "قفل حساب بسبب سياسة القفل.",
    "meaning": "قفل حساب بسبب سياسة القفل. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب المقفول",
        "هل يتكرر؟"
      ],
      [
        "CallerComputerName",
        "الجهاز المسبب",
        "ابدأ منه"
      ],
      [
        "SubjectUserName",
        "الجهة المنفذة/النظام",
        "قد يكون SYSTEM"
      ]
    ],
    "prereq": "Audit User Account Management: Success.",
    "benign": "مستخدم أدخل كلمة مرور قديمة في عدة أجهزة.",
    "suspicious": "تكرار قفل حسابات كثيرة من مصدر واحد أو قفل حساب حساس.",
    "investigation": "استخدم CallerComputerName، وابحث عن 4625 و4771 قبل القفل، وافحص الخدمات والمهام المحفوظة لاعتمادات قديمة.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4740\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4740\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4767",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A user account was unlocked",
    "summary": "إلغاء قفل حساب.",
    "meaning": "إلغاء قفل حساب. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب المفتوح",
        "هل طلب إلغاء القفل؟"
      ],
      [
        "SubjectUserName",
        "من فتح الحساب",
        "هل Helpdesk/مسؤول؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success.",
    "benign": "إلغاء قفل بعد تحقق من هوية المستخدم.",
    "suspicious": "فتح الحساب مرارًا مع استمرار الفشل أو دون تحقق.",
    "investigation": "اربط 4740 و4625 وتحقق من مصدر محاولات الفشل قبل فتح الحساب.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4767\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4767\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4781",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "The name of an account was changed",
    "summary": "تغيير اسم حساب.",
    "meaning": "تغيير اسم حساب. هذا الحدث من سجلات إدارة الحسابات. راجع الحساب المستهدف والمنفذ واسم الدومين/الجهاز وتوقيت التغيير. لا تعتبر العملية ضارة دون التحقق من طلب التغيير وصلاحيات المنفذ.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "OldTargetUserName",
        "الاسم القديم",
        "ما سبب التغيير؟"
      ],
      [
        "NewTargetUserName",
        "الاسم الجديد",
        "هل يخفي الحساب؟"
      ],
      [
        "SubjectUserName",
        "المنفذ",
        "هل مخول؟"
      ]
    ],
    "prereq": "Audit User Account Management: Success.",
    "benign": "إعادة تسمية حساب خدمة ضمن معيار تسمية.",
    "suspicious": "إعادة تسمية حساب حساس أو حساب قديم لإخفاء هويته.",
    "investigation": "قارن SID للحساب، لا تعتمد على الاسم فقط، وافحص عضوياته وسجل الدخول.",
    "related": "4624, 4672, 4732, 5136",
    "splunk": "index=wineventlog EventCode=4781\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4781\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\analyst-temp",
      "SubjectUserName": "CORP\\it-admin",
      "MemberName": "CORP\\analyst-temp",
      "CallerComputerName": "HELPDESK-02"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4768",
    "source": "Security",
    "category": "Active Directory وKerberos",
    "title": "A Kerberos authentication ticket (TGT) was requested",
    "summary": "طلب تذكرة Kerberos TGT.",
    "meaning": "يسجل طلب Ticket Granting Ticket لدى KDC/Domain Controller. راقب الحساب والمصدر ورمز النتيجة ونوع التشفير. النشاط شائع جدًا؛ ابحث عن الانحرافات بدل إطلاق تنبيه على كل حدث.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب طالب التذكرة",
        "حساب مستخدم أم خدمة؟"
      ],
      [
        "IpAddress",
        "مصدر الطلب",
        "هل DC يرى المصدر المتوقع؟"
      ],
      [
        "Status",
        "نتيجة الطلب",
        "هل نجح؟"
      ],
      [
        "TicketEncryptionType",
        "نوع التشفير",
        "هل قديم أو غير متوقع؟"
      ],
      [
        "PreAuthType",
        "نوع المصادقة الأولية",
        "هل متوافق مع السياسة؟"
      ]
    ],
    "prereq": "Audit Kerberos Authentication Service: Success/Failure على Domain Controllers.",
    "benign": "طلبات TGT المعتادة عند دخول المستخدم أو تجديد جلساته.",
    "suspicious": "معدل غير معتاد لحساب أو جهاز، فشل متكرر أو تغيّر في نمط التشفير.",
    "investigation": "حلل معدلات الطلبات وسياق الجهاز والحساب وStatus. راجع 4771 للفشل و4769 لتذاكر الخدمات. اربط التوقيت بتسجيل الدخول.",
    "related": "4769, 4771, 4624",
    "splunk": "index=wineventlog EventCode=4768\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4768\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "analyst.demo",
      "IpAddress": "10.20.30.15",
      "Status": "0x0",
      "TicketEncryptionType": "0x12",
      "PreAuthType": "2"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4769",
    "source": "Security",
    "category": "Active Directory وKerberos",
    "title": "A Kerberos service ticket was requested",
    "summary": "طلب تذكرة Kerberos لخدمة.",
    "meaning": "يسجل طلب Service Ticket للوصول إلى خدمة SPN. يستخدم في التحقيق في Kerberoasting، لكن المعدلات الطبيعية قد تكون مرتفعة. افحص الحساب الطالب وSPN ونوع التشفير وحجم/توزيع الطلبات.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب الذي طلب التذكرة",
        "هل النشاط معتاد؟"
      ],
      [
        "ServiceName",
        "الخدمة المستهدفة / SPN",
        "هل حساب خدمة حساس؟"
      ],
      [
        "IpAddress",
        "مصدر الطلب",
        "هل جهاز المستخدم معروف؟"
      ],
      [
        "TicketEncryptionType",
        "نوع التشفير",
        "هل يوافق خط الأساس؟"
      ],
      [
        "Status",
        "نتيجة الطلب",
        "هل الطلب ناجح؟"
      ]
    ],
    "prereq": "Audit Kerberos Service Ticket Operations: Success/Failure على Domain Controllers.",
    "benign": "الوصول اليومي إلى خدمات الدومين مثل CIFS وHOST وMSSQLSvc.",
    "suspicious": "جهاز مستخدم يطلب عددًا كبيرًا من تذاكر حسابات خدمة متعددة بصورة غير معتادة.",
    "investigation": "اجمع حسب الحساب المصدر والجهاز وServiceName خلال نافذة قصيرة، ثم راجع SPN ودرجة حساسية حساب الخدمة والتشفير. لا تستخدم RC4 وحده كدليل قاطع.",
    "related": "4768, 4771, 4662",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4769\n| stats count dc(ServiceName) as services values(ServiceName) as targets by TargetUserName IpAddress\n| where count > 30 OR services > 10",
    "kql": "SecurityEvent\n| where EventID == 4769\n| summarize Requests=count(), Services=dcount(ServiceName), Targets=make_set(ServiceName,30) by TargetAccount, IpAddress, bin(TimeGenerated,15m)\n| where Requests > 30 or Services > 10",
    "example": {
      "TargetUserName": "analyst.demo",
      "ServiceName": "MSSQLSvc/SQL01.corp.local:1433",
      "IpAddress": "10.20.30.15",
      "TicketEncryptionType": "0x12",
      "Status": "0x0"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4770",
    "source": "Security",
    "category": "Active Directory وKerberos",
    "title": "A Kerberos service ticket was renewed",
    "summary": "تجديد تذكرة خدمة Kerberos.",
    "meaning": "يسجل تجديد Service Ticket. غالبًا نشاط طبيعي ضمن دورة حياة المصادقة، ويُستخدم كجزء من خط زمني للمصادقة.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب",
        "من جدد التذكرة؟"
      ],
      [
        "ServiceName",
        "الخدمة",
        "أي خدمة؟"
      ],
      [
        "IpAddress",
        "المصدر",
        "هل المصدر متوقع؟"
      ]
    ],
    "prereq": "Audit Kerberos Service Ticket Operations.",
    "benign": "تجديد تذكرة ضمن جلسة عمل مستمرة.",
    "suspicious": "نمط تجديد من مصدر غير متوقع مع أحداث مصادقة مشبوهة.",
    "investigation": "اربط مع 4769 و4624 وسياق الجهاز.",
    "related": "4769, 4768",
    "splunk": "index=wineventlog EventCode=4770\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4770\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "analyst.demo",
      "ServiceName": "cifs/FILE01",
      "IpAddress": "10.20.30.15"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4771",
    "source": "Security",
    "category": "Active Directory وKerberos",
    "title": "Kerberos pre-authentication failed",
    "summary": "فشل Kerberos Pre-Authentication.",
    "meaning": "يسجل فشل المصادقة الأولية عند طلب TGT. قد يتكرر بسبب كلمات مرور خاطئة أو انحراف الساعة أو مشكلات حساب. رمز 0x18 غالبًا يشير إلى معلومات اعتماد غير صحيحة؛ تحقق من حالة النظام والحقول.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب",
        "هل حساب واحد أم عدة؟"
      ],
      [
        "IpAddress",
        "مصدر الفشل",
        "ابحث عن التكرار"
      ],
      [
        "FailureCode",
        "رمز الفشل",
        "فسره بدقة"
      ],
      [
        "PreAuthType",
        "نوع المصادقة",
        "سياق المصادقة"
      ]
    ],
    "prereq": "Audit Kerberos Authentication Service: Failure على Domain Controllers.",
    "benign": "كلمة مرور خاطئة أو اختلاف وقت/حساب منتهي.",
    "suspicious": "فشل متكرر من IP واحد ضد حسابات متعددة أو حساب حساس.",
    "investigation": "اجمع حسب IP والحساب والرمز، اربط مع 4625 و4740، وتحقق من انحراف الوقت وسياسات القفل.",
    "related": "4768, 4625, 4740",
    "splunk": "index=wineventlog EventCode=4771\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4771\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "Administrator",
      "IpAddress": "10.20.30.50",
      "FailureCode": "0x18",
      "PreAuthType": "2"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4776",
    "source": "Security",
    "category": "Active Directory وNTLM",
    "title": "The computer attempted to validate the credentials for an account",
    "summary": "التحقق من بيانات اعتماد NTLM.",
    "meaning": "يسجل التحقق من بيانات اعتماد NTLM على الجهة التي تتحقق منها: غالبًا Domain Controller لحساب دومين أو الجهاز المحلي للحساب المحلي. لا يحتوي دائمًا على عنوان IP أو تفاصيل كافية عن الهدف.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب",
        "هل هو حساب دومين أم محلي؟"
      ],
      [
        "Workstation",
        "الجهاز الطالب",
        "حدد المصدر"
      ],
      [
        "Status",
        "نتيجة التحقق",
        "0x0 نجاح، غيره فشل غالبًا"
      ]
    ],
    "prereq": "Audit Credential Validation: Success/Failure.",
    "benign": "تطبيق قديم أو مشاركة ملفات تستخدم NTLM وفق السياسة.",
    "suspicious": "تكرار فشل NTLM، استخدام بروتوكول قديم غير متوقع، أو أجهزة مصدر غير معروفة.",
    "investigation": "اربط اسم Workstation مع سجلات 4625 وNTLM Operational عند توفرها. تحقق من سبب NTLM بدل حظر الحدث تلقائيًا.",
    "related": "4625, 4771, 4648",
    "splunk": "index=wineventlog EventCode=4776\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4776\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "TargetUserName": "CORP\\svc_legacy",
      "Workstation": "APP-LEGACY-01",
      "Status": "0xC000006D"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4697",
    "source": "Security",
    "category": "الاستمرارية والخدمات",
    "title": "A service was installed in the system",
    "summary": "تثبيت خدمة جديدة في النظام.",
    "meaning": "يسجل تثبيت خدمة في Security Log عند تفعيل تدقيق System Security Extension. راجع ServiceName وServiceFileName وحساب التشغيل والمنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "Audit Security System Extension: Success.",
    "benign": "تثبيت خدمة بواسطة برنامج موثوق أو وكيل إدارة.",
    "suspicious": "خدمة جديدة بمسار قابل للكتابة للمستخدم أو حساب تشغيل غير متوقع.",
    "investigation": "قارن الحدث مع System 7045 وSysmon 1/11؛ افحص الملف وتوقيعه وHash والعملية المنشئة.",
    "related": "7045, 4688, Sysmon 1, Sysmon 11",
    "splunk": "index=wineventlog EventCode=4697\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4697\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4698",
    "source": "Security",
    "category": "الاستمرارية والمهام المجدولة",
    "title": "A scheduled task was created",
    "summary": "إنشاء Scheduled Task جديدة.",
    "meaning": "يسجل إنشاء مهمة مجدولة. افحص TaskName وTaskContent واسم المنشئ ووقت التشغيل والـ Principal. محتوى المهمة قد يتضمن XML طويلًا؛ اقرأ Action/Trigger بدقة.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "Audit Other Object Access Events أو إعدادات Task Scheduler المناسبة حسب إصدار Windows.",
    "benign": "تحديث أو مهمة نسخ احتياطي موثقة.",
    "suspicious": "مهمة جديدة تعمل عند تسجيل الدخول أو الإقلاع وتشغل ملفًا من Temp/AppData أو بمستوى مرتفع.",
    "investigation": "افحص XML/Action/Arguments/RunLevel، اربط 4688 وSysmon 1/11، وتحقق من مسار الملف وتوقيعه.",
    "related": "4699, 4700, 4701, 4702, 4688",
    "splunk": "index=wineventlog EventCode=4698\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4698\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4699",
    "source": "Security",
    "category": "الاستمرارية والمهام المجدولة",
    "title": "A scheduled task was deleted",
    "summary": "حذف Scheduled Task.",
    "meaning": "يسجل حذف مهمة مجدولة. راجع اسم المهمة والمنفذ والتوقيت، فقد يكون تنظيفًا طبيعيًا أو حذف مهمة مرتبطة بتحقيق.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "تدقيق مهام المجدولة الملائم.",
    "benign": "حذف مهمة مؤقتة بعد إنجازها.",
    "suspicious": "حذف مهمة أمنية أو مهمة غير معروفة بعد تشغيلها.",
    "investigation": "قارن بسجل إنشاء 4698 وتحقق من XML السابق وسبب الحذف.",
    "related": "4698, 4702",
    "splunk": "index=wineventlog EventCode=4699\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4699\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4700",
    "source": "Security",
    "category": "الاستمرارية والمهام المجدولة",
    "title": "A scheduled task was enabled",
    "summary": "تفعيل Scheduled Task.",
    "meaning": "يسجل تفعيل مهمة كانت معطلة. راجع من قام بالتغيير وما المهمة وما إعدادات التشغيل.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "تدقيق مهام المجدولة الملائم.",
    "benign": "تفعيل مهمة صيانة مجدولة.",
    "suspicious": "تفعيل مهمة غير معروفة أو مرتبطة بملف مشبوه.",
    "investigation": "راجع 4698/4702 وTask XML وملف Action.",
    "related": "4698, 4701, 4702",
    "splunk": "index=wineventlog EventCode=4700\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4700\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4701",
    "source": "Security",
    "category": "الاستمرارية والمهام المجدولة",
    "title": "A scheduled task was disabled",
    "summary": "تعطيل Scheduled Task.",
    "meaning": "يسجل تعطيل مهمة مجدولة. قد يكون تغييرًا إداريًا أو تعطيلًا لمهمة دفاعية.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "تدقيق مهام المجدولة الملائم.",
    "benign": "تعطيل مهمة خلال صيانة معتمدة.",
    "suspicious": "تعطيل مهمة مراقبة أو نسخ احتياطي من حساب غير متوقع.",
    "investigation": "حدد نوع المهمة وأثر تعطيلها، وراجع سجل التغيير.",
    "related": "4698, 4700, 4702",
    "splunk": "index=wineventlog EventCode=4701\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4701\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4702",
    "source": "Security",
    "category": "الاستمرارية والمهام المجدولة",
    "title": "A scheduled task was updated",
    "summary": "تعديل مهمة مجدولة.",
    "meaning": "يسجل تعديل تعريف مهمة مجدولة. قارن Action وTrigger وPrincipal قبل وبعد التعديل إن توفرت البيانات.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "تدقيق مهام المجدولة الملائم.",
    "benign": "تغيير وقت مهمة نسخ احتياطي.",
    "suspicious": "تعديل Command/Arguments أو RunLevel لمهمة موجودة لإضافة تنفيذ غير معروف.",
    "investigation": "احفظ XML الحالي وقارنه بنسخة معتمدة، وافحص الملف والعملية المنفذة للتغيير.",
    "related": "4698, 4699, 4688",
    "splunk": "index=wineventlog EventCode=4702\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4702\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4719",
    "source": "Security",
    "category": "التلاعب بالمراقبة والسجلات",
    "title": "System audit policy was changed",
    "summary": "تغيير سياسة التدقيق الأمني.",
    "meaning": "يسجل تغيير إعدادات Audit Policy. يستحق المراجعة لأن خفض التسجيل قد يقلل الرؤية، لكنه قد يحدث أيضًا في نشر GPO أو صيانة مشروعة.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "يتم تسجيله عند تغيير سياسة التدقيق؛ راجع التغييرات في Advanced Audit Policy.",
    "benign": "تطبيق GPO معتمد أو تغيير فريق الأمن.",
    "suspicious": "تعطيل فئات تدقيق حساسة بعد نشاط مشبوه.",
    "investigation": "راجع Subject وCategory/Subcategory والتغيير، وقارن مع GPO/Change Management وسجلات DC وSIEM.",
    "related": "1102, 4624, 4688",
    "splunk": "index=wineventlog EventCode=4719\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4719\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1102",
    "source": "Security",
    "category": "التلاعب بالمراقبة والسجلات",
    "title": "The audit log was cleared",
    "summary": "مسح سجل Security.",
    "meaning": "يسجل مسح Security Audit Log. حدث عالي الأهمية للتحقيق، لكنه قد يحدث أثناء صيانة إدارية. إذا وصل إلى SIEM، احتفظ بنسخة مركزية من الأحداث قبل المسح.",
    "priority": "أساسي جدًا",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "Security Log. راجع من له صلاحية مسح السجل وسياسات جمع السجلات المركزية.",
    "benign": "إجراء موثق من فريق إدارة النظام وفق سياسة احتفاظ.",
    "suspicious": "مسح Security Log بعد دخول مريب أو قبل/بعد تغيير Audit Policy.",
    "investigation": "حدّد الحساب والوقت والجهاز؛ راجع السجلات المركزية، 4719، 4624، 4688، EDR والأنظمة المجاورة.",
    "related": "4719, System 104, 4624",
    "splunk": "index=wineventlog EventCode=1102\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1102\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "104",
    "source": "System",
    "category": "التلاعب بالمراقبة والسجلات",
    "title": "The log file was cleared",
    "summary": "مسح قناة Event Log.",
    "meaning": "يسجل EventLog Service مسح قناة سجل أحداث معينة. افحص اسم القناة وليس الرقم وحده؛ قد يتعلق بـ Security أو System أو Operational Log.",
    "priority": "مهم",
    "channel": "System",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "System – EventLog Provider.",
    "benign": "مسح قناة أثناء صيانة موثقة.",
    "suspicious": "مسح قناة PowerShell/Sysmon أو سجل أمني في توقيت حادث.",
    "investigation": "حدد Channel، المستخدم، مصدر الطلب، وقارن بسجلات SIEM المركزية و1102 إن كانت القناة Security.",
    "related": "1102, 4719",
    "splunk": "index=wineventlog EventCode=104\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 104\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "7045",
    "source": "System",
    "category": "الاستمرارية والخدمات",
    "title": "A service was installed in the system",
    "summary": "تثبيت Windows Service (System log).",
    "meaning": "يسجله Service Control Manager عند تثبيت خدمة. افحص اسم الخدمة ومسار الملف ونوع البدء وحساب الخدمة. يمكن أن يظهر حتى عندما لا يكون 4697 مفعلًا.",
    "priority": "أساسي جدًا",
    "channel": "System",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "System – Service Control Manager.",
    "benign": "تثبيت برنامج أو Agent موثوق.",
    "suspicious": "خدمة تلقائية بملف في مسار قابل للكتابة أو اسم يقلد خدمة Windows.",
    "investigation": "اربط مع 4697 و4688 وSysmon 1/11، افحص التوقيع والـ hash ووقت إنشاء الملف.",
    "related": "4697, Sysmon 1, Sysmon 11, 4688",
    "splunk": "index=wineventlog EventCode=7045\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 7045\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "7040",
    "source": "System",
    "category": "الخدمات والنظام",
    "title": "The start type of a service was changed",
    "summary": "تغيير نوع بدء خدمة.",
    "meaning": "يسجل تغيير Start Type للخدمة (Automatic/Manual/Disabled). مهم عند تغييرات خدمات الحماية أو الإدارة.",
    "priority": "مهم",
    "channel": "System",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "System – Service Control Manager.",
    "benign": "تغيير إعداد خدمة خلال تحديث موثق.",
    "suspicious": "تحويل خدمة EDR/Defender أو خدمة نسخ احتياطي إلى Disabled من حساب غير متوقع.",
    "investigation": "راجع اسم الخدمة والقيمة السابقة/الجديدة والمنفذ، ثم تحقق من حالة الخدمة وEDR.",
    "related": "7045, 5001, 5007",
    "splunk": "index=wineventlog EventCode=7040\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 7040\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "41",
    "source": "System",
    "category": "تشغيل النظام والإقلاع",
    "title": "The system has rebooted without cleanly shutting down first",
    "summary": "إعادة تشغيل أو إيقاف غير متوقع.",
    "meaning": "Kernel-Power 41 يظهر عند بدء النظام بعد إيقاف لم يكن نظيفًا. لا يحدد وحده سبب الانقطاع، وقد يكون طاقة/تعطل/توقف قسري.",
    "priority": "مهم",
    "channel": "System",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "System – Kernel-Power.",
    "benign": "انقطاع كهرباء أو تعطل نظام.",
    "suspicious": "توقف مفاجئ متزامن مع نشاط تخريبي أو تعطيل حماية.",
    "investigation": "راجع 6008 و1074 و6005 والـ BugCheck/Crash dump والأحداث قبل الانقطاع.",
    "related": "6008, 1074, 6005",
    "splunk": "index=wineventlog EventCode=41\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 41\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1074",
    "source": "System",
    "category": "تشغيل النظام والإقلاع",
    "title": "The process has initiated a shutdown/restart",
    "summary": "عملية أو مستخدم بدأ إيقاف/إعادة تشغيل.",
    "meaning": "يسجل العملية التي طلبت إيقاف التشغيل أو إعادة التشغيل والسبب/التعليق عند توفرها.",
    "priority": "مهم",
    "channel": "System",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "System – USER32.",
    "benign": "Windows Update أو مسؤول مخول.",
    "suspicious": "إعادة تشغيل من حساب غير معتاد أو بعد تثبيت خدمة مشبوهة.",
    "investigation": "افحص Process وUser وReason Code، ثم طابقه مع 7045/4688 والتغييرات قبل إعادة التشغيل.",
    "related": "41, 6008, 7045",
    "splunk": "index=wineventlog EventCode=1074\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1074\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "6005",
    "source": "System",
    "category": "تشغيل النظام والإقلاع",
    "title": "The Event Log service was started",
    "summary": "بدء خدمة Event Log.",
    "meaning": "علامة على بدء خدمة سجل الأحداث؛ غالبًا ترتبط ببدء النظام أو الخدمة.",
    "priority": "مكمل",
    "channel": "System",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "System – EventLog.",
    "benign": "بدء النظام.",
    "suspicious": "إعادة تشغيل خدمة Event Log في سياق تغيير غير متوقع.",
    "investigation": "اربط بتوقيت الإقلاع و6006 و6008 و1102/104.",
    "related": "6006, 6008",
    "splunk": "index=wineventlog EventCode=6005\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 6005\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "6006",
    "source": "System",
    "category": "تشغيل النظام والإقلاع",
    "title": "The Event Log service was stopped",
    "summary": "توقف خدمة Event Log بصورة طبيعية.",
    "meaning": "يسجل توقف خدمة Event Log، وقد يحدث أثناء إيقاف منظم. ليس دليلًا كافيًا على تعطيل السجلات عمدًا.",
    "priority": "مكمل",
    "channel": "System",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "System – EventLog.",
    "benign": "إيقاف Windows بشكل طبيعي.",
    "suspicious": "توقف خدمة السجل أثناء جلسة مستخدم دون عملية إيقاف معتمدة.",
    "investigation": "قارن مع 1074 و6005 وSystem/Service Control Manager وبيانات EDR.",
    "related": "6005, 6008",
    "splunk": "index=wineventlog EventCode=6006\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 6006\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "6008",
    "source": "System",
    "category": "تشغيل النظام والإقلاع",
    "title": "The previous system shutdown was unexpected",
    "summary": "إيقاف النظام السابق كان غير متوقع.",
    "meaning": "يظهر بعد بدء النظام ويؤكد أن الإيقاف السابق لم يكن متوقعًا، دون تحديد السبب بمفرده.",
    "priority": "مكمل",
    "channel": "System",
    "fields": [
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل هو متوقع؟"
      ],
      [
        "TargetName / Object",
        "الكائن أو الخدمة/المهمة",
        "هل هو معروف؟"
      ],
      [
        "TimeCreated",
        "وقت الحدث",
        "ما الأحداث المجاورة؟"
      ]
    ],
    "prereq": "System – EventLog.",
    "benign": "تعطل/فقدان كهرباء.",
    "suspicious": "إيقاف غير متوقع خلال نشاط حادث أو تعطيل خدمات.",
    "investigation": "اربط بتوقيت 41 و1074 وCrash logs والأحداث الأمنية قبل الإغلاق.",
    "related": "41, 1074",
    "splunk": "index=wineventlog EventCode=6008\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 6008\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\it-admin",
      "TargetName": "UpdaterTask / UpdateHelper",
      "TimeCreated": "2026-12-15T09:30:00"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4662",
    "source": "Security",
    "category": "Active Directory والوصول للكائنات",
    "title": "An operation was performed on an object",
    "summary": "تنفيذ عملية على كائن Directory أو Object خاضع للتدقيق.",
    "meaning": "يسجل وصولًا مدققًا إلى كائن. في تحقيق DCSync ابحث عن Accesses وProperties وObjectType/SACL المرتبطة بحقوق Replication، ولا يكفي Event ID وحده.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "ObjectServer / ObjectType",
        "نوع الكائن",
        "هل AD DS؟"
      ],
      [
        "ObjectName",
        "الكائن المستهدف",
        "هل Domain Root أو كائن حساس؟"
      ],
      [
        "Accesses",
        "نوع الوصول",
        "ابحث عن Replicating Directory Changes"
      ],
      [
        "SubjectUserName",
        "الحساب المنفذ",
        "هل حساب DC/خدمة معتمد؟"
      ],
      [
        "Properties",
        "GUIDs/خصائص",
        "فسر GUIDs من مصدر موثوق"
      ]
    ],
    "prereq": "Audit Directory Service Access مع SACL مناسب للكائن والحقوق المراد مراقبتها.",
    "benign": "عمليات Replication بين Domain Controllers أو أداة إدارة معتمدة.",
    "suspicious": "حساب غير DC يؤدي حقوق Replication على الدومين أو تغير غير مبرر في مصدر الطلب.",
    "investigation": "تحقق من GUIDs والـ ACE/SACL وحساب المصدر والجهاز. قارن قائمة Domain Controllers المصرح بها. اجمع 4662 مع 4624 و5136 وتليمترية EDR.",
    "related": "5136, 4624, 4670",
    "splunk": "index=wineventlog EventCode=4662\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4662\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "SubjectUserName": "CORP\\svc-sync",
      "ObjectServer": "DS",
      "ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}",
      "Accesses": "Control Access",
      "ObjectName": "DC=corp,DC=local"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4663",
    "source": "Security",
    "category": "الوصول للملفات والكائنات",
    "title": "An attempt was made to access an object",
    "summary": "محاولة وصول إلى كائن مثل ملف أو مجلد.",
    "meaning": "يسجل استخدام حق وصول على كائن عند تفعيل SACL والتدقيق المناسب. قد يولد حجمًا ضخمًا؛ حدد مجلدات حساسة بدل مراقبة كل الملفات.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "ObjectName",
        "مسار الملف/الكائن",
        "هل هو حساس؟"
      ],
      [
        "ProcessName",
        "العملية التي وصلت",
        "هل العملية موثوقة؟"
      ],
      [
        "AccessMask / Accesses",
        "نوع الصلاحية",
        "قراءة/كتابة/حذف؟"
      ],
      [
        "SubjectUserName",
        "الحساب",
        "هل مخول؟"
      ]
    ],
    "prereq": "Audit File System: Success/Failure مع SACL على الملفات والمجلدات المطلوبة.",
    "benign": "مستخدم مصرح يقرأ ملفات عمله.",
    "suspicious": "قراءة/حذف واسعة لملفات حساسة من مستخدم أو عملية غير معتادة.",
    "investigation": "راجع SACL وObjectName وProcessName والحقوق. اجمع مع 5140/5145 وSysmon 11/23 وDLP.",
    "related": "4656, 5140, 5145",
    "splunk": "index=wineventlog EventCode=4663\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4663\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "ObjectName": "D:\\Finance\\Payroll.xlsx",
      "ProcessName": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
      "Accesses": "ReadData",
      "SubjectUserName": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4670",
    "source": "Security",
    "category": "الصلاحيات والوصول للكائنات",
    "title": "Permissions on an object were changed",
    "summary": "تغيير صلاحيات كائن.",
    "meaning": "يسجل تغيير أذونات/ACL على كائن مدقق. افحص الكائن والمالك وACL السابقة/الجديدة إن توفرت.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "ObjectName",
        "الكائن المتغير",
        "هل حساس؟"
      ],
      [
        "SubjectUserName",
        "من غيّر الصلاحيات",
        "هل مخول؟"
      ],
      [
        "OldSd / NewSd",
        "واصف الأمان القديم والجديد",
        "حلل ACEs"
      ]
    ],
    "prereq": "Audit File System / Registry / Kernel Object المناسب وSACL على الكائن.",
    "benign": "تغيير صلاحيات مجلد من مسؤول النظام.",
    "suspicious": "منح Everyone أو مستخدم غير معتاد Write/Full Control على مجلد حساس.",
    "investigation": "قارن SDDL/ACEs، تحقق من المالك والمنفذ، وابحث عن استخدام الصلاحية بعد التغيير.",
    "related": "4663, 5136",
    "splunk": "index=wineventlog EventCode=4670\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4670\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "ObjectName": "C:\\ProgramData\\SecurityTool",
      "SubjectUserName": "CORP\\it-admin",
      "OldSd": "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
      "NewSd": "D:P(A;OICI;FA;;;WD)"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5136",
    "source": "Security",
    "category": "Active Directory والتغييرات",
    "title": "A directory service object was modified",
    "summary": "تعديل كائن داخل Active Directory.",
    "meaning": "يسجل تغيير خاصية في كائن AD. قد تظهر عدة أحداث لنفس العملية (قيمة أضيفت ثم أزيلت). استخدم ObjectDN وAttributeLDAPDisplayName وOperationType وSubject.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "ObjectDN",
        "المسار المميز للكائن",
        "أي OU/حساب؟"
      ],
      [
        "AttributeLDAPDisplayName",
        "الخاصية المتغيرة",
        "ما السمة؟"
      ],
      [
        "AttributeValue",
        "القيمة",
        "ما الذي تغير؟"
      ],
      [
        "OperationType",
        "إضافة/حذف قيمة",
        "ما نوع العملية؟"
      ],
      [
        "SubjectUserName",
        "المنفذ",
        "هل مخول؟"
      ]
    ],
    "prereq": "Audit Directory Service Changes مع SACL على OU/Objects المناسبة.",
    "benign": "تحديث خصائص حساب من IAM/AD Admin معتمد.",
    "suspicious": "تغيير SPN أو وصف/عضوية/سمات حساب حساس دون طلب.",
    "investigation": "اجمع أحداث العملية المتقاربة، راجع ObjectDN/Attribute ونسخة التغيير، وطابقها مع طلب التغيير وأحداث Kerberos.",
    "related": "5137, 5141, 4769",
    "splunk": "index=wineventlog EventCode=5136\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5136\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "ObjectDN": "CN=svc-sql,OU=Service Accounts,DC=corp,DC=local",
      "AttributeLDAPDisplayName": "servicePrincipalName",
      "AttributeValue": "MSSQLSvc/SQL01:1433",
      "OperationType": "Value Added",
      "SubjectUserName": "CORP\\it-admin"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5137",
    "source": "Security",
    "category": "Active Directory والتغييرات",
    "title": "A directory service object was created",
    "summary": "إنشاء كائن في Active Directory.",
    "meaning": "يسجل إنشاء كائن جديد في AD مثل User أو Group أو Computer أو كائن آخر. راجع نوع الكائن ومكانه والمنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "ObjectDN",
        "المسار المميز للكائن",
        "هل OU صحيحة؟"
      ],
      [
        "ObjectClass",
        "فئة الكائن",
        "User/Group/Computer؟"
      ],
      [
        "SubjectUserName",
        "المنشئ",
        "هل مخول؟"
      ]
    ],
    "prereq": "Audit Directory Service Changes مع SACL مناسب.",
    "benign": "إنشاء حساب وفق إجراءات الانضمام.",
    "suspicious": "كائن أو حساب مميز ينشأ في OU غير معتادة.",
    "investigation": "اربط مع 4720/4728، تحقق من خصائص الحساب والمجموعات والتوقيت.",
    "related": "4720, 4728, 5136",
    "splunk": "index=wineventlog EventCode=5137\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5137\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "ObjectDN": "CN=svc-report,OU=Service Accounts,DC=corp,DC=local",
      "ObjectClass": "user",
      "SubjectUserName": "CORP\\iam-admin"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5140",
    "source": "Security",
    "category": "مشاركة الملفات والشبكة",
    "title": "A network share object was accessed",
    "summary": "الوصول إلى مشاركة شبكية.",
    "meaning": "يسجل أول وصول إلى Network Share ضمن جلسة/اتصال معين حسب سلوك التدقيق. افحص ShareName وIpAddress والحساب؛ لا يثبت نقل البيانات أو قراءة كل الملفات.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "ShareName",
        "اسم المشاركة",
        "هل حساسة؟"
      ],
      [
        "IpAddress",
        "عنوان العميل",
        "هل معروف؟"
      ],
      [
        "SubjectUserName",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "ShareLocalPath",
        "المسار المحلي",
        "ما البيانات؟"
      ]
    ],
    "prereq": "Audit File Share: Success/Failure.",
    "benign": "وصول موظف إلى مشاركة فريقه.",
    "suspicious": "حساب يصل إلى مشاركات مالية/إدارية متعددة من جهاز غير معتاد.",
    "investigation": "اربط 5145 للحصول على تفاصيل الوصول والصلاحيات، و4663 على File Server، وDLP/EDR لتقييم النسخ/النقل.",
    "related": "5145, 4663, Sysmon 11",
    "splunk": "index=wineventlog EventCode=5140\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5140\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "ShareName": "\\\\FILE01\\Finance",
      "IpAddress": "10.20.30.15",
      "SubjectUserName": "CORP\\analyst.demo",
      "ShareLocalPath": "D:\\Shares\\Finance"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5145",
    "source": "Security",
    "category": "مشاركة الملفات والشبكة",
    "title": "A network share object was checked to see whether client can be granted desired access",
    "summary": "فحص تفصيلي لحق الوصول إلى مورد مشترك.",
    "meaning": "يسجل التحقق التفصيلي لطلب الوصول إلى ملف/مجلد عبر مشاركة SMB. يوضح RelativeTargetName وAccessMask وShareName، وقد يظهر لكل عملية وصول وينتج بيانات كثيرة.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "ShareName",
        "اسم المشاركة",
        "هل المورد حساس؟"
      ],
      [
        "RelativeTargetName",
        "المسار داخل المشاركة",
        "ما الملف المطلوب؟"
      ],
      [
        "AccessMask",
        "الصلاحيات المطلوبة",
        "قراءة/كتابة/حذف؟"
      ],
      [
        "IpAddress",
        "عنوان العميل",
        "هل معروف؟"
      ],
      [
        "SubjectUserName",
        "الحساب",
        "هل مخول؟"
      ]
    ],
    "prereq": "Audit Detailed File Share: Success/Failure.",
    "benign": "مستخدم يفتح مجلد مشترك معتاد.",
    "suspicious": "استكشاف مجلدات كثيرة أو محاولة الوصول إلى ملفات حساسة من مستخدم غير معتاد.",
    "investigation": "جمع حسب الحساب/IP والمسار، تمييز Desired Access عن نجاح العملية الفعلي، ثم ربط 5140 و4663.",
    "related": "5140, 4663",
    "splunk": "index=wineventlog EventCode=5145\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5145\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "ShareName": "\\\\FILE01\\Finance",
      "RelativeTargetName": "Payroll\\2026.xlsx",
      "AccessMask": "ReadData; WriteData",
      "IpAddress": "10.20.30.15",
      "SubjectUserName": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5156",
    "source": "Security",
    "category": "الشبكة وجدار الحماية",
    "title": "The Windows Filtering Platform has permitted a connection",
    "summary": "السماح باتصال شبكي عبر Windows Filtering Platform.",
    "meaning": "يسجل سماح WFP باتصال. يتضمن التطبيق والعناوين والمنافذ والبروتوكول. حجم الأحداث قد يكون كبيرًا؛ استخدمه للتحقيق أو قواعد مركزة.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "Application",
        "التطبيق",
        "هل مساره موثوق؟"
      ],
      [
        "SourceAddress/Port",
        "المصدر",
        "هل داخلي معروف؟"
      ],
      [
        "DestAddress/Port",
        "الوجهة",
        "هل متوقعة؟"
      ],
      [
        "Protocol",
        "البروتوكول",
        "TCP/UDP؟"
      ]
    ],
    "prereq": "Audit Filtering Platform Connection: Success.",
    "benign": "اتصال تطبيق شرعي إلى خدمة معروفة.",
    "suspicious": "عملية غير مألوفة تتصل بوجهة خارجية أو منفذ غير معتاد.",
    "investigation": "افحص Application/PID والوجهة والمنفذ والبروتوكول واربط مع Sysmon 3 وDNS/Proxy.",
    "related": "Sysmon 3, Sysmon 22",
    "splunk": "index=wineventlog EventCode=5156\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5156\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Application": "C:\\Program Files\\App\\agent.exe",
      "SourceAddress": "10.20.30.15",
      "SourcePort": "53122",
      "DestAddress": "10.20.30.20",
      "DestPort": "443",
      "Protocol": "6"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5157",
    "source": "Security",
    "category": "الشبكة وجدار الحماية",
    "title": "The Windows Filtering Platform has blocked a connection",
    "summary": "حظر اتصال شبكي عبر WFP.",
    "meaning": "يسجل اتصالًا حظره Windows Filtering Platform. لا يعني تلقائيًا وجود Malware؛ قد يكون Firewall يعمل كما صمم.",
    "priority": "مكمل",
    "channel": "Security",
    "fields": [
      [
        "Application",
        "التطبيق",
        "هل مساره موثوق؟"
      ],
      [
        "SourceAddress/Port",
        "المصدر",
        "هل داخلي معروف؟"
      ],
      [
        "DestAddress/Port",
        "الوجهة",
        "هل متوقعة؟"
      ],
      [
        "Protocol",
        "البروتوكول",
        "TCP/UDP؟"
      ]
    ],
    "prereq": "Audit Filtering Platform Connection: Failure.",
    "benign": "حظر جدار الحماية اتصالًا غير مسموح.",
    "suspicious": "محاولات متكررة من عملية غير معروفة إلى وجهات متعددة أو سلوك استطلاع.",
    "investigation": "راجع التطبيق والوجهة وقاعدة Firewall والحدث السابق/اللاحق، ثم قرر هل يتطلب حظرًا أو تصعيدًا.",
    "related": "Sysmon 3, Sysmon 22",
    "splunk": "index=wineventlog EventCode=5157\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5157\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Application": "C:\\Program Files\\App\\agent.exe",
      "SourceAddress": "10.20.30.15",
      "SourcePort": "53122",
      "DestAddress": "10.20.30.20",
      "DestPort": "443",
      "Protocol": "6"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4103",
    "source": "PowerShell",
    "category": "PowerShell Logging",
    "title": "Module logging",
    "summary": "تسجيل نشاط أوامر PowerShell داخل Modules.",
    "meaning": "يسجل تفاصيل Module Logging عند تفعيل السياسة المناسبة. قد يوفر معلومات عن الأوامر والسياق والمعاملات، لكن البنية تختلف باختلاف إصدار PowerShell والـ Module.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-PowerShell/Operational",
    "fields": [
      [
        "HostApplication",
        "التطبيق المضيف",
        "PowerShell.exe أم غيره؟"
      ],
      [
        "RunspaceId",
        "معرف مساحة التشغيل",
        "اربط أجزاء السجل"
      ],
      [
        "User / Engine",
        "سياق التنفيذ",
        "من شغل؟"
      ],
      [
        "CommandName / Payload",
        "الأمر أو المعاملات",
        "ما الوظيفة؟"
      ]
    ],
    "prereq": "Group Policy: Turn on Module Logging + تحديد Modules المطلوبة. راقب حجم السجلات والبيانات الحساسة.",
    "benign": "إدارة نظام باستخدام أوامر PowerShell موثقة.",
    "suspicious": "أوامر استطلاع أو تعديل حسابات أو وصول شبكي من مستخدم غير معتاد.",
    "investigation": "افحص HostApplication وCommandName وUser، واربط 4104 و4688/Sysmon 1. حافظ على تسلسل RunspaceId.",
    "related": "4104, 4688, Sysmon 1",
    "splunk": "index=wineventlog EventCode=4103\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 4103\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "HostApplication": "powershell.exe -NoProfile",
      "RunspaceId": "2f8d9f...",
      "User": "CORP\\analyst.demo",
      "CommandName": "Get-LocalGroupMember",
      "Payload": "Administrators"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4104",
    "source": "PowerShell",
    "category": "PowerShell Logging",
    "title": "Creating Scriptblock text (Script Block Logging)",
    "summary": "تسجيل محتوى Script Block في PowerShell.",
    "meaning": "يسجل نصوص Script Blocks عند تفعيل Script Block Logging. قد يقسم النص الطويل إلى أجزاء متعددة؛ استخدم ScriptBlockId وMessageNumber/MessageTotal لإعادة التجميع. التسجيل ليس دليلًا على تنفيذ ضار، ويجب التعامل بحذر مع أسرار قد تظهر في النصوص.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-PowerShell/Operational",
    "fields": [
      [
        "ScriptBlockText",
        "محتوى السكريبت",
        "ما الأوامر الفعلية؟"
      ],
      [
        "ScriptBlockId",
        "معرف السكريبت",
        "اجمع الأجزاء"
      ],
      [
        "MessageNumber/Total",
        "ترتيب الأجزاء",
        "هل الرسالة مكتملة؟"
      ],
      [
        "Path",
        "مسار الملف إن وجد",
        "هل مصدر السكريبت معروف؟"
      ],
      [
        "User / Host",
        "المستخدم والجهاز",
        "هل النشاط متوقع؟"
      ]
    ],
    "prereq": "Group Policy: Turn on PowerShell Script Block Logging. بعض الإصدارات توفر Protected Event Logging لتقليل مخاطر تخزين المحتوى الحساس.",
    "benign": "إدارة سيرفر أو سكريبت أتمتة معروف.",
    "suspicious": "سكريبت غير مألوف ينفذ أوامر استطلاع/تحميل/تعديل إعدادات الحماية أو بيانات الاعتماد.",
    "investigation": "أعد تجميع ScriptBlockId بالترتيب، افحص النص والسياق والمستخدم والعملية الأب. اربط 4688 وSysmon 1 وDNS/Network. لا تعتمد على كلمة مفتاحية واحدة.",
    "related": "4103, 4688, Sysmon 1, Sysmon 3, Sysmon 22",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Microsoft-Windows-PowerShell/Operational EventCode=4104\n| search ScriptBlockText=\"*Get-LocalGroupMember*\" OR ScriptBlockText=\"*DownloadString*\"\n| table _time host UserID ScriptBlockId MessageNumber MessageTotal ScriptBlockText",
    "kql": "Event\n| where EventLog == \"Microsoft-Windows-PowerShell/Operational\" and EventID == 4104\n| project TimeGenerated, Computer, UserName, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "ScriptBlockId": "4a9e7d12-0000-0000-0000-000000000000",
      "MessageNumber": "1",
      "MessageTotal": "1",
      "Path": "",
      "ScriptBlockText": "Get-LocalGroupMember -Group \"Administrators\""
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Process Create",
    "summary": "إنشاء عملية جديدة.",
    "meaning": "تفاصيل غنية عن Image وCommandLine وParentImage وProcessGuid وHashes. نقطة بداية ممتازة لبناء شجرة العمليات.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon مثبت ومهيأ؛ Event ID 1 غالبًا مسجل ضمن إعدادات أساسية.",
    "benign": "تشغيل برنامج طبيعي.",
    "suspicious": "عملية من مسار مؤقت أو سلسلة Parent/Child غير مألوفة أو Hash غير معروف.",
    "investigation": "راجع ProcessGuid/ParentProcessGuid وسطر الأوامر والحساب والـ Hash ثم اربط DNS/Network/File.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=1\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "2",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "File creation time changed",
    "summary": "تغيير وقت إنشاء ملف.",
    "meaning": "قد يساعد في رصد محاولة تغيير Timestamp (Timestomping). افحص الملف والعملية التي غيرت الزمن.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon Configuration يضم FileCreateTime.",
    "benign": "أداة نسخ/استعادة تغير وقت الملف.",
    "suspicious": "تغيير أوقات ملفات تنفيذية/ملفات Startup لتضليل Timeline.",
    "investigation": "قارن CreationUtcTime السابق/الحالي ومصدر العملية وتاريخ الملف من مصادر أخرى.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=2\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 2\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "3",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Network connection detected",
    "summary": "اتصال شبكي بدأته عملية.",
    "meaning": "يربط اتصال الشبكة بعملية محددة مع العنوانين والمنافذ والبروتوكول وProcessGuid. غالبًا يحتاج تفعيلًا في Sysmon config.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon Configuration: NetworkConnect.",
    "benign": "متصفح أو تطبيق يتصل بخدمة موثوقة.",
    "suspicious": "PowerShell أو ملف في Temp يتصل بنطاق/عنوان غير متوقع.",
    "investigation": "اربط ProcessGuid بالحدث 1 و22، افحص العملية والوجهة وسمعة النطاق والبروتوكول.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=3\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 3\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Process terminated",
    "summary": "انتهاء عملية.",
    "meaning": "يسجل انتهاء العملية ومعرفاتها، ويساعد في Timeline.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon مثبت.",
    "benign": "انتهاء تطبيق طبيعي.",
    "suspicious": "إنهاء عملية حماية أو عملية مهمة على نحو غير معتاد.",
    "investigation": "اربط ProcessGuid مع Event 1 وسجلات Defender/EDR.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=5\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "7",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Image loaded",
    "summary": "تحميل Image/DLL داخل عملية.",
    "meaning": "يسجل تحميل DLL أو image. قد يكون عالي الحجم جدًا، لذلك يحتاج فلترة حسب المسارات/العمليات.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon ImageLoad مفعّل في config؛ راقب حجم البيانات.",
    "benign": "تحميل DLL من مسار برنامج موثوق.",
    "suspicious": "تحميل DLL من مسار قابل للكتابة أو اسم مموه بواسطة عملية حساسة.",
    "investigation": "افحص ImageLoaded وHashes وSigned وSignatureStatus والعملية المستضيفة.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=7\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 7\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "8",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "CreateRemoteThread detected",
    "summary": "إنشاء Thread داخل عملية أخرى.",
    "meaning": "قد يرتبط بأساليب حقن العمليات. افحص SourceImage/TargetImage وStartAddress، ولا تعتبره دليلًا قاطعًا وحده.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon CreateRemoteThread مفعّل.",
    "benign": "أداة إدارة/تصحيح أو برنامج شرعي.",
    "suspicious": "عملية غير موثوقة تبدأ Thread في عملية حساسة.",
    "investigation": "افحص العملية المصدر والهدف والـ Signature وAccess/Memory telemetry وسياق EDR.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=8\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 8\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "10",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Process accessed",
    "summary": "عملية وصلت إلى Process أخرى.",
    "meaning": "يسجل فتح/وصول عملية إلى أخرى مع GrantedAccess. مهم عند مراقبة الوصول إلى LSASS، لكنه قد ينتج من أدوات الحماية.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon ProcessAccess مفعّل؛ ضع فلترة دقيقة لتقليل الضوضاء.",
    "benign": "EDR/AV يفحص العمليات.",
    "suspicious": "عملية غير متوقعة تصل إلى lsass.exe بصلاحيات قراءة ذاكرة عالية.",
    "investigation": "راجع SourceImage/TargetImage/GrantedAccess/CallTrace، واستثنِ أدوات الحماية المعتمدة بحذر.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=10\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 10\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "11",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "File created",
    "summary": "إنشاء أو استبدال ملف.",
    "meaning": "يسجل إنشاء ملف بواسطة عملية، مفيد لرصد إسقاط ملفات وتنزيلها أو إنشاء ملفات جديدة.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon FileCreate مفعّل؛ الحدث شائع جدًا في بعض الأجهزة.",
    "benign": "تحديث أو تنزيل ملف من برنامج موثوق.",
    "suspicious": "ملف تنفيذي جديد في ProgramData/Temp/Startup بواسطة عملية غير معتادة.",
    "investigation": "اربط TargetFilename مع Image وHashes وProcessGuid؛ افحص التوقيع والملف والأحداث 1/3/22.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=11\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 11\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "12",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Registry object create/delete",
    "summary": "إنشاء أو حذف Registry Key.",
    "meaning": "يسجل إنشاء أو حذف مفتاح/قيمة Registry. راقب المسارات الحساسة مثل Run وServices مع فلترة دقيقة.",
    "priority": "أساسي",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon RegistryEvent config يشمل RegistryEvent (Create/Delete).",
    "benign": "تثبيت برنامج يضيف إعدادًا.",
    "suspicious": "تغييرات غير متوقعة في مفاتيح بدء التشغيل أو إعدادات الحماية.",
    "investigation": "راجع EventType وTargetObject وImage وUser؛ افحص القيمة الحالية وسياق المثبت.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=12\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 12\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "13",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Registry value set",
    "summary": "تعديل قيمة Registry.",
    "meaning": "مفيد لرصد تعديل القيم بما فيها مفاتيح Run وبعض إعدادات النظام والحماية.",
    "priority": "أساسي",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "RegistryEvent (SetValue) مفعّل.",
    "benign": "تطبيق يغير إعداداته.",
    "suspicious": "إضافة Run key لتشغيل ملف غير معروف أو إضافة استثناء Defender.",
    "investigation": "افحص TargetObject وDetails وImage وHashes والملف المشار إليه.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=13\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 13\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "14",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Registry key/value renamed",
    "summary": "إعادة تسمية Registry Key/Value.",
    "meaning": "يسجل إعادة تسمية مفتاح/قيمة Registry.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "RegistryEvent Rename مفعّل.",
    "benign": "تحديث تطبيق يعيد تسمية مفاتيح.",
    "suspicious": "إعادة تسمية مفتاح أمني أو إخفاء أثر قيمة.",
    "investigation": "راجع TargetObject وNewName والعملية المنشئة.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=14\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 14\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "17",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Pipe created",
    "summary": "إنشاء Named Pipe.",
    "meaning": "يرصد إنشاء Named Pipe قد يستخدم للتواصل بين العمليات.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "PipeEvent Create مفعّل.",
    "benign": "تواصل بين مكونات خدمة شرعية.",
    "suspicious": "Pipe غير متوقع مرتبط بعملية مشبوهة.",
    "investigation": "حلل PipeName وImage وProcessGuid واربطه بأحداث الاتصال/العمليات.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=17\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 17\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "18",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Pipe connected",
    "summary": "اتصال بNamed Pipe.",
    "meaning": "يرصد اتصال عملية بـ Named Pipe.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "PipeEvent Connect مفعّل.",
    "benign": "اتصال بين مكونات برنامج معروف.",
    "suspicious": "اتصالات غير معتادة بين عمليات أو عبر أجهزة.",
    "investigation": "راجع PipeName والعمليات والأجهزة والسياق الزمني.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=18\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 18\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "19",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "WMI event filter activity",
    "summary": "تسجيل WMI Event Filter.",
    "meaning": "يسجل تسجيل WMI Event Filter وقد يرتبط بإنشاء WMI Persistence.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "WMIEvent مفعّل.",
    "benign": "أداة إدارة/مراقبة تضيف Filter معتمدًا.",
    "suspicious": "Filter دائم يراقب شرطًا غير متوقع على جهاز مستخدم.",
    "investigation": "افحص Name وQuery وEventNamespace والفاعل، واربط 20 و21.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=19\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 19\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "20",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "WMI event consumer activity",
    "summary": "تسجيل WMI Event Consumer.",
    "meaning": "يسجل Consumer الذي يحدد الإجراء عند تحقق شرط WMI.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "WMIEvent مفعّل.",
    "benign": "برنامج إدارة معتمد.",
    "suspicious": "CommandLineEventConsumer يشغل أمرًا غير معروف.",
    "investigation": "افحص ConsumerType وExecutablePath/CommandLineTemplate والمالك.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=20\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 20\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "21",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "WMI consumer binding activity",
    "summary": "ربط WMI Filter مع Consumer.",
    "meaning": "يرصد ربط Filter مع Consumer لتفعيل إجراء عند تحقق شرط.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "WMIEvent مفعّل.",
    "benign": "Binding تابع لحل إدارة موثق.",
    "suspicious": "ربط Filter/Consumer جديد لتشغيل أمر تلقائي.",
    "investigation": "اربط 19/20/21 معًا، وافحص الاستمرارية والعملية المنفذة.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=21\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 21\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "22",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "DNS query",
    "summary": "استعلام DNS.",
    "meaning": "يربط اسم النطاق بالعملية التي نفذت الاستعلام ونتيجة DNS. مفيد في التحليل حتى إن كان الاتصال لاحقًا مشفرًا.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "DnsQuery mفعّل؛ قد يتطلب DNS Client telemetry.",
    "benign": "برنامج يطلب نطاق خدمة معروفة.",
    "suspicious": "استعلامات دورية/أسماء مولدة/نطاقات غير متوقعة من عملية مشبوهة.",
    "investigation": "اربط QueryName وQueryResults مع ProcessGuid ثم Sysmon 3 وProxy/DNS logs.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=22\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 22\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "23",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "File delete archived",
    "summary": "حذف ملف مع أرشفته.",
    "meaning": "يسجل حذف ملف مع إمكانية أرشفته في Sysmon archive؛ انتبه لاستهلاك المساحة.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "FileDelete مفعّل؛ راجع ArchiveDirectory ومساحة التخزين.",
    "benign": "تنظيف ملف مؤقت.",
    "suspicious": "حذف ملفات كثيرة أو أدلة بعد نشاط مشبوه.",
    "investigation": "افحص TargetFilename وImage وHashes والملف المؤرشف ثم اربط 11 و1.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=23\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 23\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "25",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "Process tampering",
    "summary": "اكتشاف تلاعب بصورة عملية.",
    "meaning": "يرصد أنماطًا من التلاعب بعملية، مثل صور بديلة/تغييرات معينة حسب إصدار Sysmon. اعتبره مؤشرًا يحتاج تحققًا.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "Sysmon حديث بما يدعم ProcessTampering.",
    "benign": "قد يظهر مع تقنيات حماية/توافق في حالات محدودة.",
    "suspicious": "تلاعب بعملية شرعية أو صورة عملية بعد بدء التشغيل.",
    "investigation": "راجع Type وImage وProcessGuid وEDR memory telemetry.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=25\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 25\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "26",
    "source": "Sysmon",
    "category": "مراقبة النظام باستخدام Sysmon",
    "title": "File delete detected",
    "summary": "اكتشاف حذف ملف دون أرشفته.",
    "meaning": "يسجل حذف الملف دون أرشفته. مفيد للتتبع دون الاحتفاظ بنسخة الملف.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "fields": [
      [
        "UtcTime",
        "وقت UTC",
        "حوّل للمنطقة الزمنية بحذر"
      ],
      [
        "Image / TargetImage",
        "العملية أو الهدف",
        "هل المسار/التوقيع موثوق؟"
      ],
      [
        "ProcessGuid",
        "معرف العملية الفريد",
        "اربط الأحداث"
      ],
      [
        "ParentProcessGuid",
        "معرف العملية الأب",
        "ابنِ شجرة العمليات"
      ],
      [
        "CommandLine / TargetObject",
        "السياق أو الكائن",
        "ما الذي حدث؟"
      ],
      [
        "Hashes / User",
        "بصمة الملف والمستخدم",
        "تحقق من الهوية"
      ]
    ],
    "prereq": "FileDeleteDetected مفعّل.",
    "benign": "حذف ملف مؤقت.",
    "suspicious": "حذف ملفات كثيرة أو سجلات/ملفات حساسة.",
    "investigation": "اجمع حسب Image والمسارات والتكرار واربط مع 11 و23 و4688.",
    "related": "Sysmon 1, 3, 10, 11, 22",
    "splunk": "index=wineventlog EventCode=26\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 26\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "UtcTime": "2026-12-15 07:30:15.120",
      "Image": "C:\\Windows\\System32\\powershell.exe",
      "ProcessGuid": "{A1B2-C3D4-E5F6}",
      "ParentProcessGuid": "{1111-2222-3333}",
      "CommandLine": "powershell.exe -NoProfile -Command \"Get-Process\"",
      "Hashes": "SHA256=0123456789ABCDEF...",
      "User": "CORP\\analyst.demo"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1000",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus scan started",
    "summary": "بدء فحص Antivirus.",
    "meaning": "يسجل بدء الفحص. راجع Scan ID ونوع الفحص ومصدر التشغيل.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "فحص مجدول.",
    "suspicious": "فحص بدأ بسبب حدث غير متوقع أو تغيير من مستخدم غير معروف.",
    "investigation": "اربط Scan ID ووقت البداية بنتيجة 1001 والأحداث التي سببت الفحص.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=1000\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1000\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1001",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus scan completed",
    "summary": "اكتمال فحص Antivirus.",
    "meaning": "يسجل انتهاء الفحص وحالته/نتيجته. لا يعني أن كل التهديدات عولجت.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "اكتمال فحص مجدول دون تهديد.",
    "suspicious": "فحص يكتمل مع اكتشافات أخرى أو لا يفحص المسار المعني.",
    "investigation": "راجع النتائج والتهديدات 1116/1117 ونطاق الفحص.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=1001\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1001\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1015",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Behavior monitoring detected suspicious behavior",
    "summary": "اكتشاف سلوك مشبوه.",
    "meaning": "حدث متعلق برصد سلوك مشبوه من Defender. تحقق من وصف السلوك والعملية والسياق من Defender Operational/واجهة الحماية.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational؛ التفاصيل تتغير حسب المنصة/الإصدار.",
    "benign": "سلوك تم حظره أو تصنيفه وفق قواعد Defender.",
    "suspicious": "سلوك غير معتاد يتزامن مع نشاط عملية أو شبكة مشبوهة.",
    "investigation": "افتح تفاصيل الحدث وDetection ID/Threat/Process، واربط 1116/1117 وEDR telemetry.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=1015\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1015\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1116",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus detected malware or other potentially unwanted software",
    "summary": "اكتشاف Malware أو برنامج غير مرغوب.",
    "meaning": "يسجل اكتشاف تهديد. افحص Threat Name وPath وDetection Source وUser وProcess، ولا تفترض أن المعالجة تمت دون 1117 أو حالة الحماية.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "اكتشاف PUA أو ملف اختبار/ملف معروف ضمن سياسة المؤسسة.",
    "suspicious": "Trojan/Backdoor في مسار مستخدم أو على خادم حساس.",
    "investigation": "راجع اسم التهديد وSHA256 والمسار والمصدر، افحص الانتشار على بقية الأجهزة، ثم تحقق من الإجراء 1117.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=1116\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1116\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1117",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus took action to protect this machine",
    "summary": "اتخاذ إجراء لمعالجة تهديد.",
    "meaning": "يسجل إجراء Defender مثل Quarantine أو Remove أو Clean. اربطه بحدث 1116 وتحقق من نجاح الإجراء وحالة العنصر.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "عزل ملف غير مرغوب بنجاح.",
    "suspicious": "فشل/إجراء غير مكتمل أو Allow بدل إزالة عند عدم وجود استثناء معتمد.",
    "investigation": "افحص Action Name وStatus/Threat ID وملف التهديد، ثم تحقق من عدم وجود نسخ أخرى أو Persistence.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=1117\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1117\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "1118",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus Real-Time Protection encountered an error when taking action",
    "summary": "فشل إجراء Defender.",
    "meaning": "يسجل تعذر/فشل إجراء حماية في حالات معينة. يجب قراءة نص الحدث لتحديد الإجراء والسبب بدقة.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "فشل مؤقت بسبب قفل ملف أو مشكلة صلاحيات.",
    "suspicious": "فشل معالجة تهديد عالي الخطورة دون إعادة محاولة/احتواء.",
    "investigation": "راجع HRESULT/Action/Threat، وحالة الخدمة والتحديثات، ثم اتبع إجراءات التصعيد.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=1118\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 1118\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5000",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus real-time protection feature has been enabled",
    "summary": "تفعيل Real-Time Protection.",
    "meaning": "يسجل تمكين الحماية الفورية. راجع من أجرى التغيير ووقت الحدث والسياق الإداري.",
    "priority": "مكمل",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "تفعيل بعد تثبيت أو استعادة سياسة.",
    "suspicious": "تغيير متكرر ذهابًا وإيابًا أثناء تحقيق.",
    "investigation": "اربط مع 5001 و5004/5007 وGPO وإدارة الأجهزة.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=5000\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5000\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5001",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus real-time protection feature has been disabled",
    "summary": "تعطيل Real-Time Protection.",
    "meaning": "يسجل تعطيل الحماية الفورية. قد يكون تغيير سياسة/إدارة؛ تحقق من مصدره وهل هناك حماية بديلة معتمدة.",
    "priority": "أساسي جدًا",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "تغيير عبر GPO أو وضع صيانة معتمد وموثق.",
    "suspicious": "تعطيل على جهاز مستخدم دون موافقة، خصوصًا بعد تنفيذ Process مشبوه.",
    "investigation": "حدد User/Process والسياسة، افحص أحداث 5007 و5013 و4688/Sysmon، وتحقق من حالة EDR.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=5001\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5001\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5004",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus real-time protection configuration changed",
    "summary": "تغيير إعداد حماية الوقت الحقيقي.",
    "meaning": "يسجل تغييرات إعدادات Real-Time Protection. افحص اسم الإعداد وقيمته والسياق.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "تحديث سياسة Defender.",
    "suspicious": "تغيير إعدادات مراقبة أو حماية حساسة دون تغيير معتمد.",
    "investigation": "قارن القيمة القديمة والجديدة، وراجع مصدر GPO/MDM والعملية المنفذة.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=5004\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5004\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5007",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Antivirus configuration has changed",
    "summary": "تغيير إعدادات Defender.",
    "meaning": "يسجل تغيّر إعدادات Defender، وقد يتضمن Old Value/New Value. افحص الاستثناءات والخصائص التي تغيرت.",
    "priority": "أساسي",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational.",
    "benign": "تغيير عبر GPO/Intune أو تحديث موثق.",
    "suspicious": "إضافة Exclusion لمسار/عملية مشبوهة أو خفض إعدادات الحماية.",
    "investigation": "استخرج الإعداد والقيمة السابقة/الجديدة، تحقق من GPO/MDM، وابحث عن الملفات التي دخلت ضمن الاستثناء.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=5007\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5007\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "5013",
    "source": "Defender",
    "category": "Microsoft Defender وEDR",
    "title": "Microsoft Defender Tamper Protection blocked a change",
    "summary": "Tamper Protection منع تعديلًا.",
    "meaning": "يسجل منع Tamper Protection لمحاولة تغيير إعدادات محمية. يدل على محاولة تغيير منعت، وليس نجاح التلاعب.",
    "priority": "مهم",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "fields": [
      [
        "Threat / Setting",
        "التهديد أو الإعداد",
        "ما القيمة التي اكتشفت/تغيرت؟"
      ],
      [
        "Path / Process",
        "الملف أو العملية",
        "ما المصدر؟"
      ],
      [
        "User",
        "الحساب",
        "هل مخول؟"
      ],
      [
        "Action / Status",
        "الإجراء والنتيجة",
        "هل تمت المعالجة؟"
      ]
    ],
    "prereq": "Windows Defender Operational؛ يعتمد على تفعيل Tamper Protection.",
    "benign": "تغيير إداري مشروع تم منعه بسبب الحماية.",
    "suspicious": "محاولة متكررة من عملية أو مستخدم غير متوقع لتغيير إعدادات Defender.",
    "investigation": "راجع تفاصيل الحماية والعملية والمستخدم، واربط 5007/5001 والعمليات المحيطة.",
    "related": "1116, 1117, 5001, 5007, Sysmon 1",
    "splunk": "index=wineventlog EventCode=5013\n| table _time host user Computer EventCode Message\n| sort - _time",
    "kql": "WindowsEvent\n| where EventID == 5013\n| project TimeGenerated, Computer, EventID, RenderedDescription\n| order by TimeGenerated desc",
    "example": {
      "Threat": "Trojan:Win32/Example",
      "Path": "C:\\Users\\Public\\Downloads\\sample.exe",
      "Process": "MsMpEng.exe",
      "User": "CORP\\analyst.demo",
      "Action": "Quarantine",
      "Status": "Succeeded"
    },
    "mitre": "اربط السلوك بتقنية MITRE ATT&CK فقط بعد إثبات السلوك والسياق؛ لا تستنتج Technique من Event ID منفردًا."
  },
  {
    "id": "4777",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "The domain controller failed to validate the credentials for an account",
    "summary": "فشل التحقق من بيانات اعتماد حساب باستخدام NTLM على الجهة المسؤولة عن التحقق.",
    "meaning": "يفيد في متابعة NTLM failures؛ حلل الحساب وSource Workstation وStatus، واربطه بمحاولات 4625 أو 4776 الناجحة/الفاشلة.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "TargetUserName",
        "الحساب الذي فشل التحقق له",
        "هل الحساب حساس أو مستهدف بكثافة؟"
      ],
      [
        "Workstation",
        "اسم الجهاز المصدر",
        "هل الجهاز معروف؟"
      ],
      [
        "Status",
        "رمز الفشل",
        "هل السبب كلمة مرور أو سياسة أو حالة حساب؟"
      ]
    ],
    "prereq": "Audit Credential Validation: Failure، على Domain Controller للحسابات الدومينية أو الجهاز المحلي للحساب المحلي.",
    "benign": "قد ينتج عن كلمة مرور محفوظة قديمة أو خدمة شرعية أو أخطاء مستخدم.",
    "suspicious": "تكرار ضد حسابات متعددة من جهاز واحد، أو محاولات ضد حساب حساس أو جهاز غير معروف.",
    "investigation": "حدد الـ DC/المضيف الذي سجّل الحدث، وافحص الحساب وWorkstation وStatus؛ اجمع حسب المصدر والحساب، واربط 4776 و4625 و4624 اللاحقة.",
    "related": "4776, 4625, 4624",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4777\n| stats count values(Status) as status by TargetUserName Workstation host",
    "kql": "SecurityEvent\n| where EventID == 4777\n| summarize Attempts=count() by TargetAccount, Workstation, Computer",
    "example": {
      "TargetUserName": "LAB\\LabUser",
      "Workstation": "WIN11-LAB",
      "Status": "0xC000006A"
    },
    "mitre": "NTLM credential validation failure"
  },
  {
    "id": "4778",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "A session was reconnected to a Window Station",
    "summary": "إعادة الاتصال بجلسة Window Station قائمة، وقد تظهر ضمن سياقات Remote Desktop أو جلسات Terminal Services.",
    "meaning": "يساعد في فهم إعادة اتصال المستخدم بجلسة منفصلة عن إنشاء جلسة جديدة.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "Account Name",
        "الحساب الذي عاد إلى الجلسة",
        "هل هو نفس مستخدم الجلسة؟"
      ],
      [
        "Logon ID",
        "معرف الجلسة",
        "اربطه بحدث الجلسة الأصلي إن توفر."
      ],
      [
        "Client Address",
        "عنوان العميل عند توفره",
        "هل المصدر متوقع؟"
      ]
    ],
    "prereq": "Audit Other Logon/Logoff Events: Success حسب الحاجة.",
    "benign": "مستخدم يعود إلى جلسة RDP انقطعت مؤقتًا.",
    "suspicious": "إعادة اتصال من مصدر أو وقت غير معتاد، أو حساب حساس، أو عدم تطابق مع سجلات VPN/RD Gateway.",
    "investigation": "حدد Window Station وLogon ID واسم المستخدم؛ اربط 4779 و4624 Type 10 وأحداث TerminalServices وVPN.",
    "related": "4624, 4779, 4778, 4672",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4778\n| table _time host SubjectUserName LogonID ClientAddress",
    "kql": "SecurityEvent\n| where EventID == 4778\n| project TimeGenerated, Computer, Account, LogonId, ClientAddress",
    "example": {
      "AccountName": "LAB\\Analyst",
      "LogonID": "0x8f31a2",
      "ClientAddress": "10.20.30.15"
    },
    "mitre": "RDP session reconnect"
  },
  {
    "id": "4779",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "A session was disconnected from a Window Station",
    "summary": "قطع اتصال جلسة Window Station دون أن يعني ذلك بالضرورة تسجيل خروج كامل للمستخدم.",
    "meaning": "يفرق بين Disconnect وLogoff ويساعد في إعادة بناء جلسات RDP.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "Account Name",
        "الحساب",
        "هل الجلسة تخص المستخدم المتوقع؟"
      ],
      [
        "Logon ID",
        "معرف الجلسة",
        "اربطه بحدث 4778/4624."
      ],
      [
        "Client Address",
        "عنوان العميل عند توفره",
        "هل مصدر الجلسة معروف؟"
      ]
    ],
    "prereq": "Audit Other Logon/Logoff Events: Success حسب الحاجة.",
    "benign": "انقطاع شبكة RDP أو إغلاق نافذة العميل مع بقاء الجلسة.",
    "suspicious": "انقطاع متكرر غير معتاد حول نشاط مشبوه أو جلسات حساسة من مصدر غير معروف.",
    "investigation": "لا تساوِ بين قطع الاتصال والخروج؛ اربط 4779 مع 4778 و4634 و4624 Type 10 وسجلات TerminalServices.",
    "related": "4624, 4778, 4634",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4779\n| table _time host SubjectUserName LogonID ClientAddress",
    "kql": "SecurityEvent\n| where EventID == 4779\n| project TimeGenerated, Computer, Account, LogonId, ClientAddress",
    "example": {
      "AccountName": "LAB\\Analyst",
      "LogonID": "0x8f31a2",
      "ClientAddress": "10.20.30.15"
    },
    "mitre": "RDP session disconnect"
  },
  {
    "id": "4800",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "The workstation was locked",
    "summary": "تم قفل محطة العمل.",
    "meaning": "يساعد في تفسير دورة حياة الجلسة والتمييز بين القفل والخروج وإعادة الاتصال.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "المستخدم الذي نفذ القفل",
        "هل القفل متوقع؟"
      ],
      [
        "SubjectLogonId",
        "معرف جلسة المستخدم",
        "اربطه بـ 4624."
      ],
      [
        "Computer",
        "الجهاز",
        "هل هو جهاز المستخدم؟"
      ]
    ],
    "prereq": "Audit Other Logon/Logoff Events: Success حسب الحاجة.",
    "benign": "قفل تلقائي بعد الخمول أو قفل يدوي من المستخدم.",
    "suspicious": "نشاط حساس قبل القفل أو قفل/فتح في نمط غير معتاد مع أدلة أخرى.",
    "investigation": "تحقق من هوية المستخدم والجهاز، واربط 4801 و4624 و4688 إذا كان هناك نشاط لاحق غير معتاد.",
    "related": "4801, 4624, 4634",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4800\n| stats count by SubjectUserName host",
    "kql": "SecurityEvent\n| where EventID == 4800\n| project TimeGenerated, Computer, SubjectAccount, SubjectLogonId",
    "example": {
      "SubjectUserName": "LAB\\Analyst",
      "SubjectLogonId": "0x8f31a2",
      "Computer": "WIN11-LAB"
    },
    "mitre": "workstation locked"
  },
  {
    "id": "4801",
    "source": "Security",
    "category": "المصادقة وتسجيل الدخول",
    "title": "The workstation was unlocked",
    "summary": "تم فتح محطة العمل بعد قفلها.",
    "meaning": "يساعد على تحديد متى استؤنفت جلسة المستخدم ومقارنتها بأحداث القفل.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "المستخدم الذي فتح الجهاز",
        "هل هو مالك الجهاز؟"
      ],
      [
        "SubjectLogonId",
        "معرف الجلسة",
        "اربطه بحدث القفل والجلسة."
      ],
      [
        "Computer",
        "الجهاز",
        "هل الجهاز موثوق؟"
      ]
    ],
    "prereq": "Audit Other Logon/Logoff Events: Success حسب الحاجة.",
    "benign": "المستخدم المعتاد يعود إلى جهازه ويفتحه.",
    "suspicious": "فتح بواسطة مستخدم غير متوقع أو توقيت ومصدر لا يتفقان مع السياسة.",
    "investigation": "اربط 4801 مع 4800 و4624 وLogon ID؛ افحص الحساب والأصل وأي تنبيهات متزامنة.",
    "related": "4800, 4624, 4672",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4801\n| table _time host SubjectUserName SubjectLogonId",
    "kql": "SecurityEvent\n| where EventID == 4801\n| project TimeGenerated, Computer, SubjectAccount, SubjectLogonId",
    "example": {
      "SubjectUserName": "LAB\\Analyst",
      "SubjectLogonId": "0x8f31a2",
      "Computer": "WIN11-LAB"
    },
    "mitre": "workstation unlocked"
  },
  {
    "id": "4756",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A member was added to a security-enabled universal group",
    "summary": "إضافة عضو إلى مجموعة أمان من نوع Universal في Active Directory.",
    "meaning": "قد يؤثر في الصلاحيات عبر نطاقات الدومين؛ افحص المجموعة والعضو والفاعل.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "من أجرى التغيير",
        "هل المنفذ مخول؟"
      ],
      [
        "MemberName / MemberSid",
        "العضو المضاف",
        "هل الحساب معروف؟"
      ],
      [
        "TargetUserName",
        "المجموعة المستهدفة",
        "هل هي مجموعة ذات امتياز؟"
      ]
    ],
    "prereq": "Audit Security Group Management: Success على Domain Controller المناسب.",
    "benign": "تغيير عضوية موثق عبر إدارة الهوية.",
    "suspicious": "إضافة حساب غير معروف أو حساس إلى مجموعة واسعة الامتياز أو خارج نافذة التغيير.",
    "investigation": "حدد المجموعة ونوعها وعضوها، وراجع التذكرة والصلاحيات؛ افحص 4624 و4672 وأحداث استخدام العضو بعد التغيير.",
    "related": "4728, 4732, 4757, 4624",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4756\n| table _time host SubjectUserName TargetUserName MemberName",
    "kql": "SecurityEvent\n| where EventID == 4756\n| project TimeGenerated, Computer, SubjectAccount, TargetAccount, MemberName",
    "example": {
      "SubjectUserName": "CORP\\ADAdmin",
      "TargetUserName": "Tier2-Access",
      "MemberName": "CORP\\LabUser"
    },
    "mitre": "universal group member added"
  },
  {
    "id": "4757",
    "source": "Security",
    "category": "إدارة الحسابات والمجموعات",
    "title": "A member was removed from a security-enabled universal group",
    "summary": "إزالة عضو من مجموعة أمان Universal.",
    "meaning": "قد يمثل إزالة صلاحية أو تغييرًا إداريًا؛ راجع هل التغيير معتمد وما أثره.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "من أجرى التغيير",
        "هل هو مسؤول مخول؟"
      ],
      [
        "MemberName / MemberSid",
        "العضو المحذوف",
        "هل الحساب صحيح؟"
      ],
      [
        "TargetUserName",
        "المجموعة",
        "ما الصلاحيات التي فقدها؟"
      ]
    ],
    "prereq": "Audit Security Group Management: Success.",
    "benign": "إزالة عضو بعد انتهاء وظيفته أو تغيير صلاحيات معتمد.",
    "suspicious": "إزالة غير متوقعة من مجموعة حرجة أو تعطيل وصول فريق الأمن/النسخ الاحتياطي.",
    "investigation": "قارن العضويات السابقة واللاحقة وتذكرة التغيير، وحدد الخدمات المتأثرة؛ افحص أحداث إدارة المجموعات الأخرى.",
    "related": "4756, 4729, 4733",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4757\n| table _time host SubjectUserName TargetUserName MemberName",
    "kql": "SecurityEvent\n| where EventID == 4757\n| project TimeGenerated, Computer, SubjectAccount, TargetAccount, MemberName",
    "example": {
      "SubjectUserName": "CORP\\ADAdmin",
      "TargetUserName": "Tier2-Access",
      "MemberName": "CORP\\LabUser"
    },
    "mitre": "universal group member removed"
  },
  {
    "id": "5138",
    "source": "Security",
    "category": "Active Directory وDirectory Service",
    "title": "A directory service object was undeleted",
    "summary": "تمت استعادة كائن Active Directory محذوف سابقًا.",
    "meaning": "قد تكون استعادة شرعية أو استعادة كائن حساس بعد حذفه؛ افحص الكائن والمنفذ.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "من نفذ الاستعادة",
        "هل هو مسؤول AD مخول؟"
      ],
      [
        "ObjectDN",
        "المسار المميز للكائن",
        "ما الكائن المستعاد؟"
      ],
      [
        "ObjectClass",
        "نوع الكائن",
        "مستخدم أم مجموعة أم كائن آخر؟"
      ]
    ],
    "prereq": "Audit Directory Service Changes مع SACL مناسب على الكائن/الحاوية.",
    "benign": "استعادة حساب أو مجموعة بعد حذف عرضي مع طلب تغيير.",
    "suspicious": "استعادة حساب مميز أو كائن حساس دون تذكرة أو في توقيت غير معتاد.",
    "investigation": "راجع ObjectDN وObjectClass وSubject؛ تحقق من سبب الحذف والاستعادة، ثم راجع 5136 و5141 و4624 وسجل AD Recycle Bin إن وجد.",
    "related": "5136, 5137, 5141, 4720",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=5138\n| table _time host SubjectUserName ObjectDN ObjectClass",
    "kql": "SecurityEvent\n| where EventID == 5138\n| project TimeGenerated, Computer, SubjectAccount, ObjectDN, ObjectClass",
    "example": {
      "SubjectUserName": "CORP\\ADAdmin",
      "ObjectDN": "CN=LabUser,OU=Lab,DC=corp,DC=local",
      "ObjectClass": "user"
    },
    "mitre": "AD object undeleted"
  },
  {
    "id": "5139",
    "source": "Security",
    "category": "Active Directory وDirectory Service",
    "title": "A directory service object was moved",
    "summary": "تم نقل كائن داخل Active Directory من موقع إلى آخر.",
    "meaning": "قد يؤدي نقل مستخدم أو مجموعة إلى تغيير السياسات والـ OU-linked GPOs المطبقة.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "من نفذ النقل",
        "هل هو مخول؟"
      ],
      [
        "ObjectDN",
        "الكائن المنقول",
        "ما هو؟"
      ],
      [
        "OldDN / NewDN",
        "المسار قبل/بعد",
        "هل تغيرت الـ OU أو النطاق الإداري؟"
      ]
    ],
    "prereq": "Audit Directory Service Changes مع SACL مناسب.",
    "benign": "نقل موظف إلى OU جديدة وفق طلب إدارة الهوية.",
    "suspicious": "نقل حساب حساس إلى OU ذات سياسات أضعف أو خارج المسار التنظيمي المتوقع.",
    "investigation": "قارن OldDN وNewDN، وراجع GPO والامتيازات التي تنطبق بعد النقل؛ اربط 5136 و4624 وتذكرة التغيير.",
    "related": "5136, 5137, 5141",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=5139\n| table _time host SubjectUserName ObjectDN OldDN NewDN",
    "kql": "SecurityEvent\n| where EventID == 5139\n| project TimeGenerated, Computer, SubjectAccount, ObjectDN, OldDN, NewDN",
    "example": {
      "SubjectUserName": "CORP\\ADAdmin",
      "ObjectDN": "CN=LabUser,OU=Users,DC=corp,DC=local",
      "OldDN": "OU=Temp",
      "NewDN": "OU=Staff"
    },
    "mitre": "AD object moved"
  },
  {
    "id": "5141",
    "source": "Security",
    "category": "Active Directory وDirectory Service",
    "title": "A directory service object was deleted",
    "summary": "حذف كائن من Active Directory.",
    "meaning": "مهم لتتبع حذف المستخدمين والمجموعات والكائنات الحساسة، وفهم أثر التغيير.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "من نفذ الحذف",
        "هل هو مسؤول مخول؟"
      ],
      [
        "ObjectDN",
        "الكائن المحذوف",
        "ما حساسيته؟"
      ],
      [
        "ObjectClass",
        "نوع الكائن",
        "ما الوظائف التي يعتمد عليها؟"
      ]
    ],
    "prereq": "Audit Directory Service Changes مع SACL مناسب.",
    "benign": "حذف حساب موظف بعد إنهاء الخدمة وفق إجراء موثق.",
    "suspicious": "حذف حساب إداري أو مجموعة حساسة أو كائن خدمة دون موافقة.",
    "investigation": "حدد الكائن والمالك والاعتماد؛ راجع ما إذا كانت هناك أحداث 5136/5137 قبل الحذف، وافحص طلبات إعادة الإنشاء 5138 وعضويات المجموعة.",
    "related": "5136, 5137, 5138, 4726",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=5141\n| table _time host SubjectUserName ObjectDN ObjectClass",
    "kql": "SecurityEvent\n| where EventID == 5141\n| project TimeGenerated, Computer, SubjectAccount, ObjectDN, ObjectClass",
    "example": {
      "SubjectUserName": "CORP\\ADAdmin",
      "ObjectDN": "CN=OldLabUser,OU=Lab,DC=corp,DC=local",
      "ObjectClass": "user"
    },
    "mitre": "AD object deleted"
  },
  {
    "id": "4616",
    "source": "Security",
    "category": "سلامة النظام والتدقيق",
    "title": "The system time was changed",
    "summary": "تم تغيير وقت النظام.",
    "meaning": "تغيير الوقت قد يؤثر على ترتيب الأدلة والمصادقة والسجلات، لذلك يجب تفسيره وربطه بمصدر موثوق للوقت.",
    "priority": "مهم",
    "channel": "Security",
    "fields": [
      [
        "SubjectUserName",
        "من نفذ التغيير",
        "هل هو SYSTEM أو مسؤول وقت؟"
      ],
      [
        "PreviousTime",
        "الوقت السابق",
        "ما مقدار الانحراف؟"
      ],
      [
        "NewTime",
        "الوقت الجديد",
        "هل هناك قفزة غير متوقعة؟"
      ]
    ],
    "prereq": "Audit Security State Change: Success حسب السياسة.",
    "benign": "مزامنة وقت NTP أو إجراء إداري موثق.",
    "suspicious": "تغيير كبير وغير مبرر في الوقت على DC أو خادم حساس أو بالتزامن مع إخفاء نشاط.",
    "investigation": "احتفظ بالوقت القديم والجديد والمنطقة الزمنية؛ راجع Windows Time Service وNTP ومصدر التغيير، ثم صحّح Timeline باستخدام SIEM/NTP evidence.",
    "related": "4719, 1102, 4616",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=4616\n| table _time host SubjectUserName PreviousTime NewTime",
    "kql": "SecurityEvent\n| where EventID == 4616\n| project TimeGenerated, Computer, SubjectAccount, PreviousTime, NewTime",
    "example": {
      "SubjectUserName": "NT AUTHORITY\\SYSTEM",
      "PreviousTime": "2026-12-15T09:00:00Z",
      "NewTime": "2026-12-15T09:05:00Z"
    },
    "mitre": "system time changed"
  },
  {
    "id": "1100",
    "source": "Security",
    "category": "سلامة النظام والتدقيق",
    "title": "The event logging service has shut down",
    "summary": "تم إيقاف خدمة Windows Event Log.",
    "meaning": "توقف خدمة التسجيل قد يسبب فجوة في الرؤية، سواء بسبب إيقاف نظامي أو مشكلة أو تغيير متعمد.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "Provider",
        "مصدر الحدث",
        "هل هو Microsoft-Windows-Eventlog؟"
      ],
      [
        "TimeCreated",
        "وقت التوقف",
        "هل يتزامن مع تغييرات أخرى؟"
      ],
      [
        "Computer",
        "الجهاز",
        "هل هو أصل حرج؟"
      ]
    ],
    "prereq": "عادةً يولده النظام عند توقف خدمة التسجيل؛ راجع سياسة جمع السجلات والاحتفاظ.",
    "benign": "إيقاف تشغيل نظامي أو صيانة معتمدة.",
    "suspicious": "توقف مفاجئ وغير مبرر لخدمة Event Log على جهاز حساس أو بعد نشاط مشبوه.",
    "investigation": "قارن مع 6006/6005 وإعادة التشغيل وسجلات إدارة الخدمات؛ تحقق من وجود فجوة ingestion في SIEM ومصادر مركزية موازية.",
    "related": "1102, 1108, 6006, 6005",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=1100\n| table _time host Message",
    "kql": "SecurityEvent\n| where EventID == 1100\n| project TimeGenerated, Computer, Activity",
    "example": {
      "Computer": "DC01",
      "Provider": "Microsoft-Windows-Eventlog",
      "TimeCreated": "2026-12-15T10:11:00Z"
    },
    "mitre": "event logging service shutdown"
  },
  {
    "id": "1108",
    "source": "Security",
    "category": "سلامة النظام والتدقيق",
    "title": "The event logging service encountered an error",
    "summary": "واجهت خدمة Event Log خطأ أثناء معالجة حدث تدقيق وارد.",
    "meaning": "قد يشير إلى مشكلة في سلامة/معالجة السجلات، ويجب التحقق من احتمال فقد أحداث.",
    "priority": "أساسي",
    "channel": "Security",
    "fields": [
      [
        "Provider",
        "مصدر الحدث",
        "هل هو Eventlog؟"
      ],
      [
        "Error details",
        "تفاصيل الخطأ",
        "ما سبب فشل المعالجة؟"
      ],
      [
        "Computer",
        "الجهاز",
        "هل تتكرر المشكلة على أصل حرج؟"
      ]
    ],
    "prereq": "يصدر من Event Log عند وقوع خطأ في معالجة رسالة تدقيق؛ راجع صحة الخدمة والموارد.",
    "benign": "خطأ عابر أو مشكلة خدمة موثقة تم حلها.",
    "suspicious": "أخطاء متكررة أو فقد متزامن لسجلات أمنية أو نشاط غير طبيعي على الجهاز.",
    "investigation": "افحص سلامة خدمة Event Log والموارد وسجل System، وقارن أحداث SIEM لمعرفة ما إذا كانت هناك فجوات، ثم صعّد لمالك المنصة.",
    "related": "1100, 1102, 4719, System 6005/6006",
    "splunk": "index=wineventlog sourcetype=XmlWinEventLog:Security EventCode=1108\n| stats count by host Message",
    "kql": "SecurityEvent\n| where EventID == 1108\n| summarize count() by Computer, Activity",
    "example": {
      "Computer": "DC01",
      "Provider": "Microsoft-Windows-Eventlog",
      "Error": "Illustrative processing error"
    },
    "mitre": "event log processing error"
  }
];
