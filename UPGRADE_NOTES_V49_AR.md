# AEGIS v4.9 Threat Intelligence & Sandbox Upgrade

الإضافات الأساسية:

## 1. MITRE ATT&CK Mapping
- يتم توليد mapping بناءً على permissions، network indicators، dynamic indicators، secrets، overlay/accessibility، SMS، dynamic code loading.
- يظهر في report.json وHTML/PDF والواجهة.

## 2. Recommended Actions
- النظام يولد actions عملية مثل:
  - Do not install
  - Manual review recommended
  - Review network indicators
  - Review accessibility/overlay behavior
  - Run dynamic analysis
  - Rotate hardcoded secrets

## 3. Dynamic Snapshot Reset
- إضافة best-effort emulator snapshot reset باستخدام:
  adb emu avd snapshot save/load
- لو الـ emulator لا يدعم snapshot، التحليل يكمل ويتم تسجيل إن snapshot unsupported.
- يظهر في cleanup وcoverage.

## 4. Network Analysis
- تحليل network evidence من:
  - logcat
  - dumpsys connectivity
  - netstats
  - /proc/net/tcp
  - netstat
- استخراج domains / URLs / IPs / cleartext HTTP / suspicious TLDs.

ملاحظة:
هذه الإضافات تعمل كـ triage intelligence وليست حكم نهائي على أن التطبيق malware.
