# AEGIS v4.7.2 Risk Calibration Fix

المشكلة:
- بعض التطبيقات الكبيرة كانت تتحول إلى Critical 100% بسبب كثرة permissions/domains/exported components/dynamic code indicators.
- ده كان false positive لأن Critical لازم يحتاج hard malicious evidence.

التعديل:
- permissions و domains و exported components أصبحت review context فقط وليست دليل malware حاسم.
- suspicious domains + network أو dynamic code + network أصبحوا soft strong evidence وليسوا كافيين لـ Critical.
- Critical 100% يحتاج hard evidence مثل:
  - overlay + accessibility abuse pattern
  - SMS + persistence + network combo
  - embedded secrets
  - dynamic critical/C2-like indicator
  - known bad indicator
- لو مفيش hard evidence، score بيتعمله cap غالبًا في Medium/Review band.
- التطبيقات app-store-like أو permission-heavy لم تعد تصعد تلقائيًا إلى Critical.

النتيجة:
- التطبيقات الكبيرة لن تظهر Critical 100% لمجرد أنها كثيرة الصلاحيات.
- التصنيف أصبح false-positive resistant وأكثر واقعية.
