# AEGIS v4.5 Dynamic Video Replay

الإضافة الأساسية في النسخة دي:

- عند تشغيل Dynamic Analysis، النظام يبدأ تسجيل فيديو من شاشة الـ emulator قبل فتح التطبيق.
- بعدها يفتح الـ APK داخل الـ emulator.
- يعمل interaction script و monkey events.
- يسحب الفيديو كـ artifact باسم:
  - dynamic/dynamic_replay.mp4
- الواجهة تعرض الفيديو مباشرة داخل:
  - Analysis -> Agent Replay -> Session Video

لو الـ emulator لا يدعم screenrecord، التحليل لا يقع، لكنه سيعرض screenshots و logcat و AppOps و filesystem diff.
